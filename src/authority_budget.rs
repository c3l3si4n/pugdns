use std::borrow::Cow;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::config::Config;

/// Authority rate and concurrency limit for one key space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityLimit {
    /// Steady-state token refill rate.
    pub qps: u32,
    /// Maximum token bucket depth.
    pub burst: u32,
    /// Maximum requests that may be in flight at once.
    pub max_in_flight: u32,
}

impl AuthorityLimit {
    /// Create a new authority limit.
    ///
    /// # Arguments
    ///
    /// * `qps` - Steady-state queries per second.
    /// * `burst` - Token bucket burst capacity.
    /// * `max_in_flight` - Maximum concurrent requests.
    ///
    /// # Returns
    ///
    /// Limit value used by `AuthorityBudgetSet`.
    pub const fn new(qps: u32, burst: u32, max_in_flight: u32) -> Self {
        Self {
            qps,
            burst,
            max_in_flight,
        }
    }
}

/// Named authority scheduling profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityProfile {
    /// Public-authority-safe high-throughput defaults.
    FastBounded,
    /// Lower-rate profile for conservative public traffic.
    Respectful,
    /// Unbounded lab profile intended only for controlled infrastructure.
    Lab,
}

impl AuthorityProfile {
    /// Parse a profile name.
    ///
    /// # Arguments
    ///
    /// * `value` - Profile name from config.
    ///
    /// # Returns
    ///
    /// Parsed profile when the name is recognized.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "fast-bounded" => Some(Self::FastBounded),
            "respectful" => Some(Self::Respectful),
            "lab" => Some(Self::Lab),
            _ => None,
        }
    }

    /// Return default IP, `/24`, and zone limits for this profile.
    ///
    /// # Returns
    ///
    /// Authority budget configuration with empty denylists.
    pub fn limits(self) -> AuthorityBudgetConfig {
        AuthorityBudgetConfig::from_profile(self)
    }
}

/// Parsed authority budget configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityBudgetConfig {
    /// Per-authority-IP limit.
    pub ip: AuthorityLimit,
    /// Per-IPv4 `/24` limit.
    pub prefix: AuthorityLimit,
    /// Per-zone-cut limit.
    pub zone: AuthorityLimit,
    /// Denied authority IP ranges.
    pub deny_ip_ranges: Vec<Ipv4Cidr>,
    /// Denied zone names, normalized to lowercase trailing-dot form.
    pub deny_zones: Vec<String>,
}

impl AuthorityBudgetConfig {
    /// Build profile defaults.
    ///
    /// # Arguments
    ///
    /// * `profile` - Named authority scheduling profile.
    ///
    /// # Returns
    ///
    /// Budget configuration with profile limits and empty denylists.
    pub fn from_profile(profile: AuthorityProfile) -> Self {
        let (ip, prefix, zone) = match profile {
            AuthorityProfile::FastBounded => (
                AuthorityLimit::new(5_000, 10_000, 2_048),
                AuthorityLimit::new(25_000, 50_000, 8_192),
                AuthorityLimit::new(50_000, 100_000, 65_535),
            ),
            AuthorityProfile::Respectful => (
                AuthorityLimit::new(50, 100, 32),
                AuthorityLimit::new(200, 400, 128),
                AuthorityLimit::new(100, 200, 64),
            ),
            AuthorityProfile::Lab => (
                AuthorityLimit::new(50_000, 100_000, 65_535),
                AuthorityLimit::new(100_000, 200_000, 65_535),
                AuthorityLimit::new(100_000, 200_000, 65_535),
            ),
        };
        Self {
            ip,
            prefix,
            zone,
            deny_ip_ranges: Vec::new(),
            deny_zones: Vec::new(),
        }
    }

    /// Build budget configuration from runtime config.
    ///
    /// # Arguments
    ///
    /// * `config` - Validated pugdns configuration.
    ///
    /// # Returns
    ///
    /// Parsed authority budget config.
    pub fn from_config(config: &Config) -> Self {
        let profile = AuthorityProfile::parse(&config.authority_profile)
            .unwrap_or(AuthorityProfile::FastBounded);
        let mut budget = Self::from_profile(profile);
        budget.ip = override_limit(
            budget.ip,
            config.authority_ip_qps,
            config.authority_ip_burst,
            config.authority_ip_inflight,
        );
        budget.prefix = override_limit(
            budget.prefix,
            config.authority_prefix_qps,
            config.authority_prefix_burst,
            config.authority_prefix_inflight,
        );
        budget.zone = override_limit(
            budget.zone,
            config.authority_zone_qps,
            config.authority_zone_burst,
            config.authority_zone_inflight,
        );
        budget.deny_ip_ranges = config
            .authority_deny_ips
            .iter()
            .filter_map(|value| Ipv4Cidr::parse(value).ok())
            .collect();
        budget.deny_zones = config
            .authority_deny_zones
            .iter()
            .map(|zone| normalize_zone(zone).into_owned())
            .collect();
        budget
    }
}

/// IPv4 CIDR range used by authority denylists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    /// Parse an IPv4 address or CIDR range.
    ///
    /// # Arguments
    ///
    /// * `value` - Address like `192.0.2.1` or range like `192.0.2.0/24`.
    ///
    /// # Returns
    ///
    /// Parsed CIDR. Plain addresses are treated as `/32`.
    ///
    /// # Errors
    ///
    /// Returns an error when the address or prefix is invalid.
    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        let (ip_text, prefix) = match value.split_once('/') {
            Some((ip_text, prefix_text)) => {
                let prefix = prefix_text
                    .parse::<u8>()
                    .map_err(|_| format!("invalid IPv4 CIDR prefix: {value}"))?;
                (ip_text, prefix)
            }
            None => (value, 32),
        };
        if prefix > 32 {
            return Err(format!("invalid IPv4 CIDR prefix: {value}"));
        }
        let ip = ip_text
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("invalid IPv4 address: {value}"))?;
        let mask = cidr_mask(prefix);
        Ok(Self {
            network: u32::from(ip) & mask,
            prefix,
        })
    }

    /// Return whether this CIDR contains an address.
    ///
    /// # Arguments
    ///
    /// * `ip` - Address to test.
    ///
    /// # Returns
    ///
    /// `true` when the address is inside this range.
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & cidr_mask(self.prefix)) == self.network
    }
}

/// Result of attempting to admit an authority send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    /// Send may proceed immediately.
    Admitted,
    /// Send is forbidden by a configured denylist.
    Denied,
    /// Send should be retried after this delay.
    Delayed(Duration),
}

impl BudgetDecision {
    /// Return whether the send was admitted.
    ///
    /// # Returns
    ///
    /// `true` for `BudgetDecision::Admitted`.
    pub const fn is_admitted(self) -> bool {
        matches!(self, Self::Admitted)
    }
}

/// Aggregate authority budget counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthorityBudgetMetrics {
    /// Sends admitted by all budgets.
    pub admitted: u64,
    /// Sends delayed by token or in-flight limits.
    pub delayed: u64,
    /// Sends denied by IP or zone denylists.
    pub denied: u64,
    /// Maximum observed in-flight sends for one IP.
    pub ip_in_flight_high_water: u32,
    /// Maximum observed in-flight sends for one `/24`.
    pub prefix_in_flight_high_water: u32,
    /// Maximum observed in-flight sends for one zone.
    pub zone_in_flight_high_water: u32,
}

/// Runtime authority token buckets keyed by IP, `/24`, and zone.
#[derive(Debug)]
pub struct AuthorityBudgetSet {
    config: AuthorityBudgetConfig,
    ip: HashMap<Ipv4Addr, RuntimeBudget>,
    prefix: HashMap<u32, RuntimeBudget>,
    zone: HashMap<String, RuntimeBudget>,
    metrics: AuthorityBudgetMetrics,
}

impl AuthorityBudgetSet {
    /// Create an empty budget set.
    ///
    /// # Arguments
    ///
    /// * `config` - Budget limits and denylists.
    /// * `now` - Initial timestamp for token buckets.
    ///
    /// # Returns
    ///
    /// Budget set ready to admit authority sends.
    pub fn new(config: AuthorityBudgetConfig, now: Instant) -> Self {
        let _ = now;
        Self {
            config,
            ip: HashMap::new(),
            prefix: HashMap::new(),
            zone: HashMap::new(),
            metrics: AuthorityBudgetMetrics::default(),
        }
    }

    /// Try to admit one authority send.
    ///
    /// # Arguments
    ///
    /// * `ip` - Authority IP.
    /// * `zone` - Zone cut being queried.
    /// * `now` - Current scheduler time.
    ///
    /// # Returns
    ///
    /// Admission decision. Call `release` when an admitted request completes.
    pub fn admit(&mut self, ip: Ipv4Addr, zone: &str, now: Instant) -> BudgetDecision {
        if self.denied(ip, zone) {
            self.metrics.denied = self.metrics.denied.saturating_add(1);
            return BudgetDecision::Denied;
        }

        let zone = normalize_zone(zone);
        let prefix = prefix24(ip);
        let ip_delay = readiness_delay(
            self.ip
                .entry(ip)
                .or_insert_with(|| RuntimeBudget::new(self.config.ip, now)),
            now,
        );
        let prefix_delay = readiness_delay(
            self.prefix
                .entry(prefix)
                .or_insert_with(|| RuntimeBudget::new(self.config.prefix, now)),
            now,
        );
        if !self.zone.contains_key(&*zone) {
            self.zone.insert(
                zone.clone().into_owned(),
                RuntimeBudget::new(self.config.zone, now),
            );
        }
        let zone_delay = readiness_delay(
            self.zone
                .get_mut(&*zone)
                .expect("zone budget was inserted before readiness check"),
            now,
        );
        let delay = max_delay(ip_delay, max_delay(prefix_delay, zone_delay));
        if delay > Duration::ZERO {
            self.metrics.delayed = self.metrics.delayed.saturating_add(1);
            return BudgetDecision::Delayed(delay);
        }

        self.ip
            .get_mut(&ip)
            .expect("IP budget was inserted before admission")
            .admit(now);
        self.prefix
            .get_mut(&prefix)
            .expect("prefix budget was inserted before admission")
            .admit(now);
        self.zone
            .get_mut(&*zone)
            .expect("zone budget was inserted before admission")
            .admit(now);
        self.metrics.admitted = self.metrics.admitted.saturating_add(1);
        self.metrics.ip_in_flight_high_water = self
            .metrics
            .ip_in_flight_high_water
            .max(self.ip.get(&ip).map_or(0, RuntimeBudget::in_flight));
        self.metrics.prefix_in_flight_high_water = self
            .metrics
            .prefix_in_flight_high_water
            .max(self.prefix.get(&prefix).map_or(0, RuntimeBudget::in_flight));
        self.metrics.zone_in_flight_high_water = self
            .metrics
            .zone_in_flight_high_water
            .max(self.zone.get(&*zone).map_or(0, RuntimeBudget::in_flight));
        BudgetDecision::Admitted
    }

    /// Release one previously admitted authority send.
    ///
    /// # Arguments
    ///
    /// * `ip` - Authority IP.
    /// * `zone` - Zone cut that was queried.
    pub fn release(&mut self, ip: Ipv4Addr, zone: &str) {
        if let Some(budget) = self.ip.get_mut(&ip) {
            budget.release();
        }
        if let Some(budget) = self.prefix.get_mut(&prefix24(ip)) {
            budget.release();
        }
        if let Some(budget) = self.zone.get_mut(&*normalize_zone(zone)) {
            budget.release();
        }
    }

    /// Cancel one admitted send before it was submitted to the network.
    ///
    /// # Arguments
    ///
    /// * `ip` - Authority IP.
    /// * `zone` - Zone cut that was queried.
    pub fn cancel(&mut self, ip: Ipv4Addr, zone: &str) {
        if let Some(budget) = self.ip.get_mut(&ip) {
            budget.cancel();
        }
        if let Some(budget) = self.prefix.get_mut(&prefix24(ip)) {
            budget.cancel();
        }
        if let Some(budget) = self.zone.get_mut(&*normalize_zone(zone)) {
            budget.cancel();
        }
    }

    /// Return budget counters.
    ///
    /// # Returns
    ///
    /// Snapshot of admission, delay, and deny counters.
    pub const fn metrics(&self) -> AuthorityBudgetMetrics {
        self.metrics
    }

    fn denied(&self, ip: Ipv4Addr, zone: &str) -> bool {
        self.config
            .deny_ip_ranges
            .iter()
            .any(|range| range.contains(ip))
            || (!self.config.deny_zones.is_empty() && {
                let zone = normalize_zone(zone);
                self.config
                    .deny_zones
                    .iter()
                    .any(|denied| denied.as_str() == zone.as_ref())
            })
    }
}

#[derive(Debug)]
struct RuntimeBudget {
    limit: AuthorityLimit,
    tokens: f64,
    last_refill: Instant,
    in_flight: u32,
}

impl RuntimeBudget {
    fn new(limit: AuthorityLimit, now: Instant) -> Self {
        Self {
            limit,
            tokens: f64::from(limit.burst.max(1)),
            last_refill: now,
            in_flight: 0,
        }
    }

    fn readiness_delay(&mut self, now: Instant) -> Duration {
        self.refill(now);
        if self.in_flight >= self.limit.max_in_flight.max(1) {
            return Duration::from_millis(1);
        }
        if self.tokens >= 1.0 {
            return Duration::ZERO;
        }
        let qps = f64::from(self.limit.qps.max(1));
        Duration::from_secs_f64((1.0 - self.tokens) / qps)
    }

    fn admit(&mut self, now: Instant) {
        self.refill(now);
        self.tokens = (self.tokens - 1.0).max(0.0);
        self.in_flight = self.in_flight.saturating_add(1);
    }

    fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    fn cancel(&mut self) {
        self.release();
        self.tokens = (self.tokens + 1.0).min(f64::from(self.limit.burst.max(1)));
    }

    const fn in_flight(&self) -> u32 {
        self.in_flight
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        self.last_refill = now;
        let refill = elapsed.as_secs_f64() * f64::from(self.limit.qps.max(1));
        self.tokens = (self.tokens + refill).min(f64::from(self.limit.burst.max(1)));
    }
}

fn readiness_delay(budget: &mut RuntimeBudget, now: Instant) -> Duration {
    budget.readiness_delay(now)
}

fn max_delay(left: Duration, right: Duration) -> Duration {
    if left > right { left } else { right }
}

fn override_limit(
    default: AuthorityLimit,
    qps: u32,
    burst: u32,
    max_in_flight: u32,
) -> AuthorityLimit {
    AuthorityLimit {
        qps: if qps == 0 { default.qps } else { qps },
        burst: if burst == 0 { default.burst } else { burst },
        max_in_flight: if max_in_flight == 0 {
            default.max_in_flight
        } else {
            max_in_flight
        },
    }
}

fn cidr_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn prefix24(ip: Ipv4Addr) -> u32 {
    u32::from(ip) & cidr_mask(24)
}

/// Lowercase, trimmed, dot-terminated zone. Borrows `zone` when it is already
/// in that form, so the per-send budget lookups do not allocate.
fn normalize_zone(zone: &str) -> Cow<'_, str> {
    if zone.ends_with('.')
        && zone.trim() == zone
        && !zone.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Cow::Borrowed(zone);
    }
    let mut normalized = zone.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized == "." {
        return Cow::Borrowed(".");
    }
    if !normalized.ends_with('.') {
        normalized.push('.');
    }
    Cow::Owned(normalized)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn fast_bounded_profile_matches_public_authority_caps() {
        let config = AuthorityBudgetConfig::from_profile(AuthorityProfile::FastBounded);

        assert_eq!(config.ip, AuthorityLimit::new(5_000, 10_000, 2_048));
        assert_eq!(config.prefix, AuthorityLimit::new(25_000, 50_000, 8_192));
        assert_eq!(config.zone, AuthorityLimit::new(50_000, 100_000, 65_535));
    }

    #[test]
    fn token_bucket_refills_after_delay_without_exceeding_burst() {
        let limit = AuthorityLimit::new(2, 4, 16);
        let config = AuthorityBudgetConfig {
            ip: limit,
            prefix: AuthorityLimit::new(100, 100, 100),
            zone: AuthorityLimit::new(100, 100, 100),
            ..AuthorityBudgetConfig::from_profile(AuthorityProfile::FastBounded)
        };
        let start = Instant::now();
        let mut budgets = AuthorityBudgetSet::new(config, start);
        let ip = Ipv4Addr::new(192, 0, 2, 1);

        for _ in 0..4 {
            assert!(budgets.admit(ip, "example.", start).is_admitted());
            budgets.release(ip, "example.");
        }

        assert!(matches!(
            budgets.admit(ip, "example.", start),
            BudgetDecision::Delayed(_)
        ));
        assert!(
            budgets
                .admit(ip, "example.", start + Duration::from_millis(500))
                .is_admitted()
        );
    }

    #[test]
    fn in_flight_cap_blocks_until_release() {
        let config = AuthorityBudgetConfig {
            ip: AuthorityLimit::new(100, 100, 2),
            prefix: AuthorityLimit::new(100, 100, 100),
            zone: AuthorityLimit::new(100, 100, 100),
            ..AuthorityBudgetConfig::from_profile(AuthorityProfile::FastBounded)
        };
        let start = Instant::now();
        let mut budgets = AuthorityBudgetSet::new(config, start);
        let ip = Ipv4Addr::new(192, 0, 2, 2);

        assert!(budgets.admit(ip, "example.", start).is_admitted());
        assert!(budgets.admit(ip, "example.", start).is_admitted());
        assert!(matches!(
            budgets.admit(ip, "example.", start),
            BudgetDecision::Delayed(_)
        ));

        budgets.release(ip, "example.");
        assert!(budgets.admit(ip, "example.", start).is_admitted());
    }

    #[test]
    fn denylist_rejects_matching_prefix_and_zone() {
        let mut config = AuthorityBudgetConfig::from_profile(AuthorityProfile::FastBounded);
        config
            .deny_ip_ranges
            .push(Ipv4Cidr::parse("192.0.2.0/24").expect("CIDR should parse"));
        config.deny_zones.push("blocked.example.".to_owned());
        let mut budgets = AuthorityBudgetSet::new(config, Instant::now());

        assert!(matches!(
            budgets.admit(Ipv4Addr::new(192, 0, 2, 9), "example.", Instant::now()),
            BudgetDecision::Denied
        ));
        assert!(matches!(
            budgets.admit(
                Ipv4Addr::new(198, 51, 100, 9),
                "blocked.example.",
                Instant::now()
            ),
            BudgetDecision::Denied
        ));
    }
}
