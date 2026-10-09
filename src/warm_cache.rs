use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::dnsmsg::normalize_dns_name;

/// Default maximum zone cuts persisted in the warm cache.
pub const DEFAULT_MAX_ZONE_CUTS: usize = 500_000;
/// Default maximum nameserver address entries persisted in the warm cache.
pub const DEFAULT_MAX_NS_ADDRESSES: usize = 250_000;
/// Default maximum authority-health entries persisted in the warm cache.
pub const DEFAULT_MAX_AUTHORITY_HEALTH: usize = 250_000;

/// Persistent warm cache for iterative resolver metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmCache {
    zones: Vec<WarmZoneCut>,
    ns_addresses: Vec<WarmNsAddress>,
    authority_health: Vec<WarmAuthorityHealth>,
}

impl WarmCache {
    /// Add or replace a zone cut.
    ///
    /// # Arguments
    ///
    /// * `zone` - Zone cut name.
    /// * `servers` - Authority nameserver addresses.
    /// * `expires_at` - Expiration time for this cache entry.
    pub fn insert_zone_cut(
        &mut self,
        zone: &str,
        servers: Vec<WarmNameServer>,
        expires_at: SystemTime,
    ) {
        let zone = normalize_dns_name(zone);
        self.zones.retain(|entry| entry.zone != zone);
        self.zones.push(WarmZoneCut {
            zone,
            servers,
            priority: 0,
            expires_at_unix: unix_seconds(expires_at),
        });
    }

    /// Add one nameserver address.
    ///
    /// # Arguments
    ///
    /// * `name` - Nameserver owner name.
    /// * `ip` - IPv4 address.
    /// * `expires_at` - Expiration time for this cache entry.
    pub fn insert_ns_address(&mut self, name: &str, ip: Ipv4Addr, expires_at: SystemTime) {
        let name = normalize_dns_name(name);
        self.ns_addresses
            .retain(|entry| entry.name != name || entry.ip != ip);
        self.ns_addresses.push(WarmNsAddress {
            name,
            ip,
            expires_at_unix: unix_seconds(expires_at),
        });
    }

    pub(crate) fn push_unique_zone_cut(
        &mut self,
        zone: String,
        servers: Vec<WarmNameServer>,
        priority: u64,
        expires_at: SystemTime,
    ) {
        self.zones.push(WarmZoneCut {
            zone,
            servers,
            priority,
            expires_at_unix: unix_seconds(expires_at),
        });
    }

    pub(crate) fn push_unique_ns_address(
        &mut self,
        name: String,
        ip: Ipv4Addr,
        expires_at: SystemTime,
    ) {
        self.ns_addresses.push(WarmNsAddress {
            name,
            ip,
            expires_at_unix: unix_seconds(expires_at),
        });
    }

    pub(crate) fn push_unique_authority_health(&mut self, health: WarmAuthorityHealth) {
        self.authority_health.push(health);
    }

    /// Serialize unexpired cache entries as JSON.
    ///
    /// # Arguments
    ///
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// JSON string containing only resolver metadata.
    ///
    /// # Errors
    ///
    /// Returns serialization errors from `serde_json`.
    pub fn to_json(&self, now: SystemTime) -> Result<String, serde_json::Error> {
        let now = unix_seconds(now);
        let filtered = WarmCache {
            zones: self
                .zones
                .iter()
                .filter(|entry| entry.expires_at_unix > now)
                .cloned()
                .collect(),
            ns_addresses: self
                .ns_addresses
                .iter()
                .filter(|entry| entry.expires_at_unix > now)
                .cloned()
                .collect(),
            authority_health: self
                .authority_health
                .iter()
                .filter(|entry| entry.expires_at_unix > now)
                .cloned()
                .collect(),
        };
        serde_json::to_string(&filtered)
    }

    /// Parse a JSON warm cache and drop expired entries.
    ///
    /// # Arguments
    ///
    /// * `json` - Serialized cache content.
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// Loaded cache with only unexpired metadata.
    ///
    /// # Errors
    ///
    /// Returns parse errors from `serde_json`.
    pub fn from_json(json: &str, now: SystemTime) -> Result<Self, serde_json::Error> {
        let mut cache = serde_json::from_str::<Self>(json)?;
        let now = unix_seconds(now);
        cache.zones.retain(|entry| entry.expires_at_unix > now);
        cache
            .ns_addresses
            .retain(|entry| entry.expires_at_unix > now);
        cache
            .authority_health
            .retain(|entry| entry.expires_at_unix > now);
        Ok(cache)
    }

    /// Return an unexpired zone cut.
    ///
    /// # Arguments
    ///
    /// * `zone` - Zone name to look up.
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// Matching zone cut if present and unexpired.
    pub fn zone_cut(&self, zone: &str, now: SystemTime) -> Option<WarmZoneCut> {
        let zone = normalize_dns_name(zone);
        let now = unix_seconds(now);
        self.zones
            .iter()
            .find(|entry| entry.zone == zone && entry.expires_at_unix > now)
            .cloned()
    }

    /// Return unexpired nameserver addresses.
    ///
    /// # Arguments
    ///
    /// * `name` - Nameserver owner name.
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// IPv4 addresses for this nameserver.
    pub fn ns_addresses(&self, name: &str, now: SystemTime) -> Vec<Ipv4Addr> {
        let name = normalize_dns_name(name);
        let now = unix_seconds(now);
        self.ns_addresses
            .iter()
            .filter(|entry| entry.name == name && entry.expires_at_unix > now)
            .map(|entry| entry.ip)
            .collect()
    }

    /// Iterate over unexpired zone cuts.
    ///
    /// # Arguments
    ///
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// Iterator over unexpired zone cuts.
    pub fn zone_cuts(&self, now: SystemTime) -> impl Iterator<Item = &WarmZoneCut> {
        let now = unix_seconds(now);
        self.zones
            .iter()
            .filter(move |entry| entry.expires_at_unix > now)
    }

    /// Iterate over unexpired nameserver address entries.
    ///
    /// # Arguments
    ///
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// Iterator over unexpired nameserver address entries.
    pub fn ns_address_entries(&self, now: SystemTime) -> impl Iterator<Item = &WarmNsAddress> {
        let now = unix_seconds(now);
        self.ns_addresses
            .iter()
            .filter(move |entry| entry.expires_at_unix > now)
    }

    pub(crate) fn authority_health_entries(
        &self,
        now: SystemTime,
    ) -> impl Iterator<Item = &WarmAuthorityHealth> {
        let now = unix_seconds(now);
        self.authority_health
            .iter()
            .filter(move |entry| entry.expires_at_unix > now)
    }

    /// Return the number of cache entries.
    ///
    /// # Returns
    ///
    /// Count of zone-cut, nameserver-address, and authority-health entries.
    pub fn entry_count(&self) -> usize {
        self.zones
            .len()
            .saturating_add(self.ns_addresses.len())
            .saturating_add(self.authority_health.len())
    }

    /// Trim cache entries to deterministic size limits.
    ///
    /// # Arguments
    ///
    /// * `max_zones` - Maximum zone-cut entries to retain.
    /// * `max_ns_addresses` - Maximum nameserver address entries to retain.
    ///
    /// Frequently used entries are kept first, then newest-expiring entries.
    /// That favors reusable delegation metadata and prevents an unusually broad
    /// scan from producing an unbounded cache file for later runs.
    pub fn trim_to_limits(
        &mut self,
        max_zones: usize,
        max_ns_addresses: usize,
        max_authority_health: usize,
    ) {
        self.zones.sort_unstable_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| right.expires_at_unix.cmp(&left.expires_at_unix))
                .then_with(|| left.zone.cmp(&right.zone))
        });
        self.zones.truncate(max_zones);

        self.ns_addresses.sort_unstable_by(|left, right| {
            right
                .expires_at_unix
                .cmp(&left.expires_at_unix)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.ip.octets().cmp(&right.ip.octets()))
        });
        self.ns_addresses.truncate(max_ns_addresses);

        self.authority_health.sort_unstable_by(|left, right| {
            right
                .expires_at_unix
                .cmp(&left.expires_at_unix)
                .then_with(|| right.dead_until_unix.cmp(&left.dead_until_unix))
                .then_with(|| left.zone.cmp(&right.zone))
                .then_with(|| left.ip.octets().cmp(&right.ip.octets()))
        });
        self.authority_health.truncate(max_authority_health);
    }
}

/// Warm-cache zone cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmZoneCut {
    /// Zone cut name.
    pub zone: String,
    /// Authority nameserver addresses.
    pub servers: Vec<WarmNameServer>,
    /// Relative retention priority from observed zone-cut reuse.
    #[serde(default)]
    pub priority: u64,
    /// Expiration time as Unix seconds.
    pub expires_at_unix: u64,
}

/// Warm-cache nameserver address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmNameServer {
    /// Nameserver owner name.
    pub name: String,
    /// Nameserver IPv4 address.
    pub ip: Ipv4Addr,
}

impl WarmNameServer {
    /// Create a warm-cache nameserver entry.
    ///
    /// # Arguments
    ///
    /// * `name` - Nameserver owner name.
    /// * `ip` - Nameserver IPv4 address.
    ///
    /// # Returns
    ///
    /// Normalized nameserver entry.
    pub fn new(name: &str, ip: Ipv4Addr) -> Self {
        Self {
            name: normalize_dns_name(name),
            ip,
        }
    }
}

/// Warm-cache nameserver address entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmNsAddress {
    /// Nameserver owner name.
    pub name: String,
    /// Nameserver IPv4 address.
    pub ip: Ipv4Addr,
    /// Expiration time as Unix seconds.
    pub expires_at_unix: u64,
}

/// Warm-cache authority health entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmAuthorityHealth {
    /// Authority IPv4 address.
    pub ip: Ipv4Addr,
    /// Zone name for zone-scoped scores, or "." for a global authority score.
    pub zone: String,
    /// Smoothed RTT in microseconds. Zero means no RTT sample is available.
    #[serde(default)]
    pub srtt_micros: u64,
    /// RTT variance in microseconds. Zero means no variance sample is available.
    #[serde(default)]
    pub variance_micros: u64,
    /// Consecutive timeout observations.
    #[serde(default)]
    pub consecutive_timeouts: u32,
    /// Successful authority observations.
    #[serde(default)]
    pub successes: u64,
    /// Failed authority observations.
    #[serde(default)]
    pub failures: u64,
    /// Temporary dead-authority deadline as Unix seconds, or zero.
    #[serde(default)]
    pub dead_until_unix: u64,
    /// Expiration time as Unix seconds.
    pub expires_at_unix: u64,
}

/// Default maximum dead zones persisted in the health sidecar.
pub const DEFAULT_MAX_SIDECAR_ZONES: usize = 65_536;
/// Default maximum dead authorities persisted in the health sidecar.
pub const DEFAULT_MAX_SIDECAR_AUTHORITIES: usize = 65_536;

/// Small dead-zone and dead-authority record written at every iterative run exit.
///
/// The full warm cache is large and written on a slow interval, so dead-zone
/// knowledge would otherwise be lost between the short per-batch runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSidecar {
    /// Zones whose breaker was open at exit.
    #[serde(default)]
    pub zones: Vec<SidecarDeadZone>,
    /// Zone-scoped authorities with a persistent timeout streak at exit.
    #[serde(default)]
    pub authorities: Vec<SidecarDeadAuthority>,
}

/// Dead zone persisted in the health sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarDeadZone {
    /// Normalized zone cut name.
    pub zone: String,
    /// Record expiry as Unix seconds.
    pub dead_until_unix: u64,
}

/// Dead authority persisted in the health sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarDeadAuthority {
    /// Normalized zone cut name, or "." for a global authority score.
    pub zone: String,
    /// Authority IPv4 address.
    pub ip: Ipv4Addr,
    /// Consecutive timeout streak at exit.
    pub consecutive_timeouts: u32,
    /// Record expiry as Unix seconds.
    pub dead_until_unix: u64,
}

impl HealthSidecar {
    /// Serialize unexpired entries, keeping the longest-lived ones within the limits.
    ///
    /// # Arguments
    ///
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// JSON sidecar content.
    ///
    /// # Errors
    ///
    /// Returns serialization errors from `serde_json`.
    pub fn to_json(&self, now: SystemTime) -> Result<String, serde_json::Error> {
        let mut sidecar = self.clone();
        sidecar.retain_unexpired(unix_seconds(now));
        sidecar
            .zones
            .sort_by(|left, right| right.dead_until_unix.cmp(&left.dead_until_unix));
        sidecar.zones.truncate(DEFAULT_MAX_SIDECAR_ZONES);
        sidecar
            .authorities
            .sort_by(|left, right| right.dead_until_unix.cmp(&left.dead_until_unix));
        sidecar.authorities.truncate(DEFAULT_MAX_SIDECAR_AUTHORITIES);
        serde_json::to_string(&sidecar)
    }

    /// Parse a sidecar and drop expired entries.
    ///
    /// # Arguments
    ///
    /// * `json` - Serialized sidecar content.
    /// * `now` - Timestamp used for expiration filtering.
    ///
    /// # Returns
    ///
    /// Sidecar with only unexpired entries.
    ///
    /// # Errors
    ///
    /// Returns parse errors from `serde_json`.
    pub fn from_json(json: &str, now: SystemTime) -> Result<Self, serde_json::Error> {
        let mut sidecar = serde_json::from_str::<Self>(json)?;
        sidecar.retain_unexpired(unix_seconds(now));
        Ok(sidecar)
    }

    /// Return the number of persisted zone and authority entries.
    ///
    /// # Returns
    ///
    /// Zone plus authority entry count.
    pub fn entry_count(&self) -> usize {
        self.zones.len().saturating_add(self.authorities.len())
    }

    fn retain_unexpired(&mut self, now_unix: u64) {
        self.zones.retain(|entry| entry.dead_until_unix > now_unix);
        self.authorities
            .retain(|entry| entry.dead_until_unix > now_unix);
    }
}

/// Return the health sidecar path that belongs to a warm-cache file.
///
/// # Arguments
///
/// * `warm_cache_file` - Warm-cache path.
///
/// # Returns
///
/// `<warm_cache_file>.health.json`.
pub fn health_sidecar_path(warm_cache_file: &str) -> String {
    format!("{warm_cache_file}.health.json")
}

/// Count of an input suffix selected for warm-cache prewarming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmSuffixCount {
    /// Suffix name.
    pub suffix: String,
    /// Number of domains sharing this suffix.
    pub count: usize,
}

impl WarmSuffixCount {
    /// Create a suffix-count value.
    ///
    /// # Arguments
    ///
    /// * `suffix` - Normalized suffix.
    /// * `count` - Number of matching input domains.
    ///
    /// # Returns
    ///
    /// Suffix-count value.
    pub fn new(suffix: &str, count: usize) -> Self {
        Self {
            suffix: normalize_dns_name(suffix),
            count,
        }
    }
}

/// Return high-frequency registrable-style suffixes from input domains.
///
/// # Arguments
///
/// * `domains` - Normalized or raw input domains.
/// * `limit` - Maximum suffixes to return.
///
/// # Returns
///
/// Suffixes sorted by descending frequency, then lexicographically.
pub fn high_frequency_suffixes<'a>(
    domains: impl IntoIterator<Item = &'a str>,
    limit: usize,
) -> Vec<WarmSuffixCount> {
    let mut counts =
        HashMap::<String, usize, ahash::RandomState>::with_hasher(ahash::RandomState::new());
    for domain in domains {
        let suffix = scheduling_suffix(&normalize_dns_name(domain));
        *counts.entry(suffix).or_default() += 1;
    }
    let mut counts = counts
        .into_iter()
        .map(|(suffix, count)| WarmSuffixCount { suffix, count })
        .collect::<Vec<_>>();
    counts.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.suffix.cmp(&right.suffix))
    });
    counts.truncate(limit);
    counts
}

/// Return the default warm-cache path.
///
/// # Returns
///
/// XDG-compatible cache path as a string.
pub fn default_warm_cache_file() -> String {
    if let Ok(cache_home) = std::env::var("XDG_CACHE_HOME")
        && !cache_home.trim().is_empty()
    {
        return format!("{}/pugdns/iterative-warm-cache.json", cache_home);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return format!("{}/.cache/pugdns/iterative-warm-cache.json", home);
    }
    "pugdns/iterative-warm-cache.json".to_owned()
}

fn scheduling_suffix(fqdn: &str) -> String {
    let trimmed = fqdn.trim_end_matches('.');
    let labels = trimmed
        .split('.')
        .filter(|label| !label.is_empty())
        .collect::<Vec<_>>();
    if labels.len() < 2 {
        return normalize_dns_name(fqdn);
    }
    normalize_dns_name(&format!(
        "{}.{}",
        labels[labels.len() - 2],
        labels[labels.len() - 1]
    ))
}

/// Convert a system timestamp to Unix seconds.
///
/// # Arguments
///
/// * `time` - Timestamp to convert.
///
/// # Returns
///
/// Unix seconds, or zero for times before the Unix epoch.
pub fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use super::*;

    #[test]
    fn warm_cache_round_trip_skips_input_fqdns_and_expired_entries() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let mut cache = WarmCache::default();
        cache.insert_zone_cut(
            "example.",
            vec![WarmNameServer::new(
                "ns1.example.",
                Ipv4Addr::new(192, 0, 2, 53),
            )],
            now + Duration::from_secs(300),
        );
        cache.insert_zone_cut(
            "expired.example.",
            vec![WarmNameServer::new(
                "ns1.expired.example.",
                Ipv4Addr::new(192, 0, 2, 54),
            )],
            now - Duration::from_secs(1),
        );
        cache.insert_ns_address(
            "ns1.example.",
            Ipv4Addr::new(192, 0, 2, 53),
            now + Duration::from_secs(300),
        );

        let json = cache.to_json(now).expect("cache should serialize");
        assert!(!json.contains("www.example."));
        assert!(!json.contains("expired.example."));

        let loaded = WarmCache::from_json(&json, now).expect("cache should load");
        let cut = loaded
            .zone_cut("example.", now)
            .expect("unexpired zone cut should load");

        assert_eq!(cut.servers[0].ip, Ipv4Addr::new(192, 0, 2, 53));
        assert!(loaded.zone_cut("expired.example.", now).is_none());
        assert_eq!(
            loaded.ns_addresses("ns1.example.", now),
            vec![Ipv4Addr::new(192, 0, 2, 53)]
        );
    }

    #[test]
    fn high_frequency_suffixes_are_counted_without_storing_full_domains() {
        let domains = [
            "www.example.com.",
            "api.example.com.",
            "cdn.example.com.",
            "one.example.net.",
            "two.example.net.",
        ];

        let suffixes = high_frequency_suffixes(domains.iter().copied(), 2);

        assert_eq!(
            suffixes,
            vec![
                WarmSuffixCount::new("example.com.", 3),
                WarmSuffixCount::new("example.net.", 2),
            ]
        );
    }

    #[test]
    fn trim_to_limits_keeps_newest_expiring_entries_deterministically() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let mut cache = WarmCache::default();
        for idx in 0..5 {
            cache.insert_zone_cut(
                &format!("z{idx}.example."),
                vec![WarmNameServer::new(
                    &format!("ns{idx}.example."),
                    Ipv4Addr::new(192, 0, 2, idx as u8),
                )],
                now + Duration::from_secs(idx),
            );
            cache.insert_ns_address(
                &format!("ns{idx}.example."),
                Ipv4Addr::new(192, 0, 2, idx as u8),
                now + Duration::from_secs(idx),
            );
        }

        cache.trim_to_limits(2, 3, 10);

        let zones = cache
            .zone_cuts(now)
            .map(|entry| entry.zone.as_str())
            .collect::<Vec<_>>();
        let addresses = cache
            .ns_address_entries(now)
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(zones, vec!["z4.example.", "z3.example."]);
        assert_eq!(
            addresses,
            vec!["ns4.example.", "ns3.example.", "ns2.example."]
        );
    }
}
