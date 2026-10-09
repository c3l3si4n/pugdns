use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::authority_budget::Ipv4Cidr;
use crate::warm_cache::default_warm_cache_file;

/// DNS record type requested by the scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryType {
    /// IPv4 address record.
    #[default]
    #[serde(rename = "A")]
    A,
    /// IPv6 address record.
    #[serde(rename = "AAAA")]
    Aaaa,
    /// Reverse-DNS pointer record.
    #[serde(rename = "PTR")]
    Ptr,
}

impl QueryType {
    /// Return the DNS wire type code.
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
            Self::Ptr => 12,
        }
    }
}

impl From<QueryType> for RecordType {
    fn from(value: QueryType) -> Self {
        match value {
            QueryType::A => Self::A,
            QueryType::Aaaa => Self::AAAA,
            QueryType::Ptr => Self::PTR,
        }
    }
}

impl FromStr for QueryType {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "A" => Ok(Self::A),
            "AAAA" => Ok(Self::Aaaa),
            "PTR" => Ok(Self::Ptr),
            _ => Err("query type must be A, AAAA, or PTR"),
        }
    }
}

/// Runtime configuration for the pugdns binary.
///
/// Field names intentionally remain stable so existing YAML/JSON configuration
/// files keep working across releases.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Network interface used for AF_XDP packet I/O.
    #[serde(rename = "interface")]
    pub nic: String,
    /// Interface queue ID.
    pub queue_id: u32,
    /// Optional source MAC override.
    pub src_mac: String,
    /// Optional destination MAC override.
    pub dst_mac: String,
    /// Optional source IPv4 override.
    pub src_ip: String,
    /// Recursive resolver IPv4 addresses.
    pub nameservers: Vec<String>,
    /// XDP attach mode: auto, driver, or generic.
    pub xdp_mode: String,
    /// Packet transport: `xdp` (AF_XDP) or `udp` (kernel UDP sockets, iterative only).
    pub transport: String,
    /// Kernel UDP sockets opened by the `udp` transport.
    pub udp_sockets: usize,
    /// Single domain input.
    pub domain: String,
    /// Resolution mode: recursive or iterative.
    pub resolve_mode: String,
    /// DNS record type requested by the scanner.
    pub query_type: QueryType,
    /// Recursive retry timeout.
    #[serde(with = "humantime_serde")]
    pub retry_timeout: Duration,
    /// Retries per domain.
    pub retries: usize,
    /// Iterative worker count.
    pub iterative_workers: usize,
    /// Iterative engine: fused, evented, or legacy.
    pub iterative_engine: String,
    /// Authority scheduling profile: fast-bounded, respectful, or lab.
    pub authority_profile: String,
    /// Iterative per-authority timeout.
    #[serde(with = "humantime_serde")]
    pub iterative_timeout: Duration,
    /// Iterative non-TLD authority timeout. Zero inherits `iterative_timeout`.
    #[serde(with = "humantime_serde")]
    pub iterative_auth_timeout: Duration,
    /// Dynamically shorten non-TLD authority timeouts when RTT data is available.
    pub iterative_dynamic_auth_timeout: bool,
    /// Maximum time to wait for another worker resolving the same delegation cut.
    #[serde(with = "humantime_serde")]
    pub iterative_cut_coalesce_wait: Duration,
    /// Maximum iterative referral/CNAME depth.
    pub iterative_max_depth: usize,
    /// Retained for configuration compatibility; effective runtime always disables QNAME minimization.
    pub iterative_qname_minimize: bool,
    /// Ask registries for the registrable domain of deeper names and answer
    /// every name below a registry NXDOMAIN without querying (RFC 8020).
    pub iterative_nxdomain_cut: bool,
    /// Iterative CNAME behavior: stop or chase.
    pub iterative_cname: String,
    /// Maximum authorities queried per zone cut. Zero means all.
    pub iterative_authority_fanout: usize,
    /// Maximum TLD authorities queried per batch. Zero inherits authority fanout.
    pub iterative_tld_authority_fanout: usize,
    /// Maximum non-TLD authorities queried per batch. Zero inherits authority fanout.
    pub iterative_auth_authority_fanout: usize,
    /// Consecutive authority batch timeouts before a server enters cooldown.
    pub iterative_authority_cooldown_timeouts: u32,
    /// Unanswered batches (timeouts, SERVFAIL, REFUSED) before a zone breaker may open.
    /// Zero disables zone breakers.
    pub iterative_zone_breaker_min_timeouts: u32,
    /// Highest answered-batch ratio at which a zone breaker opens.
    pub iterative_zone_breaker_max_success_ratio: f64,
    /// Probe batches allowed in flight for a zone whose breaker is open.
    pub iterative_zone_breaker_probes: u32,
    /// A zone that has not answered for this long stops escalating timed-out
    /// names to its remaining servers.
    #[serde(with = "humantime_serde")]
    pub iterative_zone_escalation_window: Duration,
    /// Unanswered batches since the zone's last answer before escalation stops.
    /// Zero disables the quiet-zone escalation rule.
    pub iterative_zone_escalation_min_timeouts: u32,
    /// Lifetime of dead zones and authorities persisted in the health sidecar.
    #[serde(with = "humantime_serde")]
    pub iterative_dead_zone_ttl: Duration,
    /// Delay between authority hedge sends.
    #[serde(with = "humantime_serde")]
    pub iterative_hedge_delay: Duration,
    /// Authorities sent immediately before hedge pacing starts.
    pub iterative_hedge_initial_servers: usize,
    /// Score assigned to authorities before any RTT or success data is known.
    pub iterative_unknown_authority_score: f64,
    /// Whether zone-specific RTT is enabled.
    pub iterative_zone_rtt: bool,
    /// Coalesce concurrent no-glue nameserver address lookups.
    pub iterative_addr_coalesce: bool,
    /// Maximum wait for another worker resolving the same nameserver address.
    #[serde(with = "humantime_serde")]
    pub iterative_addr_coalesce_wait: Duration,
    /// Immediate no-glue server threshold for delegated zones.
    pub iterative_referral_immediate_servers: usize,
    /// Total wall-clock budget for resolving one referral's no-glue nameserver addresses.
    #[serde(with = "humantime_serde")]
    pub iterative_referral_address_timeout: Duration,
    /// Return the parent referral when the no-glue address budget expires.
    pub iterative_referral_address_timeout_fallback: bool,
    /// Active AF_XDP client wait before blocking on the response channel.
    #[serde(with = "humantime_serde")]
    pub iterative_xdp_client_spin: Duration,
    /// Enable persistent iterative warm cache.
    pub warm_cache_enabled: bool,
    /// Persistent iterative warm-cache path.
    pub warm_cache_file: String,
    /// Per-authority-IP QPS override. Zero inherits `authority_profile`.
    pub authority_ip_qps: u32,
    /// Per-authority-IP burst override. Zero inherits `authority_profile`.
    pub authority_ip_burst: u32,
    /// Per-authority-IP in-flight override. Zero inherits `authority_profile`.
    pub authority_ip_inflight: u32,
    /// Per-IPv4 `/24` QPS override. Zero inherits `authority_profile`.
    pub authority_prefix_qps: u32,
    /// Per-IPv4 `/24` burst override. Zero inherits `authority_profile`.
    pub authority_prefix_burst: u32,
    /// Per-IPv4 `/24` in-flight override. Zero inherits `authority_profile`.
    pub authority_prefix_inflight: u32,
    /// Per-zone QPS override. Zero inherits `authority_profile`.
    pub authority_zone_qps: u32,
    /// Per-zone burst override. Zero inherits `authority_profile`.
    pub authority_zone_burst: u32,
    /// Per-zone in-flight override. Zero inherits `authority_profile`.
    pub authority_zone_inflight: u32,
    /// Authority IP/CIDR denylist.
    pub authority_deny_ips: Vec<String>,
    /// Authority zone denylist.
    pub authority_deny_zones: Vec<String>,
    /// Maximum AF_XDP TX batch size.
    pub max_batch_size: usize,
    /// Maximum unresolved domains in flight.
    pub inflight_limit: usize,
    /// Whether `inflight_limit` was present in the loaded configuration file.
    #[serde(skip)]
    pub(crate) inflight_limit_is_explicit: bool,
    /// XDP poll timeout in milliseconds.
    pub poll_timeout_ms: u64,
    /// Enable adaptive AF_XDP TX descriptor batching.
    pub tx_batch_adaptive: bool,
    /// Minimum adaptive TX batch.
    pub tx_batch_min: usize,
    /// Starting adaptive TX batch.
    pub tx_batch_start: usize,
    /// Maximum adaptive TX batch.
    pub tx_batch_max: usize,
    /// TX coalesce wait duration.
    #[serde(with = "humantime_serde")]
    pub tx_coalesce_duration: Duration,
    /// Minimum queued packets targeted by coalescing.
    pub tx_coalesce_min: usize,
    /// Enable adaptive traffic control.
    pub adaptive_traffic: bool,
    /// Adaptive minimum in-flight domains.
    pub adaptive_min_inflight: usize,
    /// Adaptive starting in-flight domains.
    pub adaptive_start_inflight: usize,
    /// Adaptive maximum in-flight domains.
    pub adaptive_max_inflight: usize,
    /// Adaptive additive increase step.
    pub adaptive_increase_step: usize,
    /// Adaptive multiplicative decrease factor.
    pub adaptive_decrease: f64,
    /// Adaptive evaluation interval.
    #[serde(with = "humantime_serde")]
    pub adaptive_interval: Duration,
    /// Adaptive packet queue high watermark.
    pub adaptive_queue_high: f64,
    /// Adaptive retry high watermark.
    pub adaptive_retry_high: f64,
    /// Adaptive answer low watermark.
    pub adaptive_answer_low: f64,
    /// Adaptive goal: throughput, balanced, or yield.
    pub adaptive_goal: String,
    /// Adaptive EWMA alpha.
    pub adaptive_ewma_alpha: f64,
    /// Optional adaptive JSONL trace path.
    pub adaptive_trace_file: String,
    /// Enable useful-RX weighted adaptive scoring.
    pub adaptive_useful_scoring: bool,
    /// Enable dynamic adaptive retry budget scaling.
    pub adaptive_retry_budget: bool,
    /// Enable UCB resolver exploration.
    pub adaptive_resolver_ucb: bool,
    /// Enable dynamic retry timeout.
    pub adaptive_dynamic_retry: bool,
    /// Enable RTT variance guard.
    pub adaptive_retry_variance: bool,
    /// Adaptive minimum retry timeout.
    #[serde(with = "humantime_serde")]
    pub adaptive_min_retry: Duration,
    /// Adaptive maximum retry timeout.
    #[serde(with = "humantime_serde")]
    pub adaptive_max_retry: Duration,
    /// Adaptive retry RTT scale.
    pub adaptive_retry_rtt_scale: f64,
    /// Output file. Empty disables output.
    pub output_file: String,
    /// Output mode: json or names.
    pub output_mode: String,
    /// Emit JSON results only when the requested record type is answered.
    pub answers_only: bool,
    /// Optional metrics JSON file.
    pub metrics_file: String,
    /// DNS response codes to skip in output.
    pub skip_codes: Vec<u16>,
    /// Enable verbose logging.
    pub verbose: bool,
    /// Progress interval.
    pub stats_interval: String,
    /// Suppress progress and routine logs.
    pub quiet: bool,
    /// Progress display: auto, plain, or none.
    pub progress: String,
    /// Final summary: text, json, or none.
    pub summary: String,
    /// Color output: auto, always, or never.
    pub color: String,
    /// Enable lightweight timing counters.
    pub perf_timings: bool,
    /// Validate without sending packets.
    pub dry_run: bool,
}

fn default_inflight_limit() -> usize {
    16_384
}

impl Default for Config {
    fn default() -> Self {
        Self {
            nic: String::new(),
            queue_id: 0,
            src_mac: String::new(),
            dst_mac: String::new(),
            src_ip: String::new(),
            nameservers: vec![
                "8.8.8.8".to_owned(),
                "8.8.4.4".to_owned(),
                "1.1.1.1".to_owned(),
                "1.0.0.1".to_owned(),
            ],
            xdp_mode: "generic".to_owned(),
            transport: "xdp".to_owned(),
            udp_sockets: crate::udp_transport::DEFAULT_UDP_SOCKETS,
            domain: String::new(),
            resolve_mode: "recursive".to_owned(),
            query_type: QueryType::A,
            retry_timeout: Duration::from_millis(300),
            retries: 4,
            iterative_workers: 7360,
            iterative_engine: "fused".to_owned(),
            authority_profile: "fast-bounded".to_owned(),
            iterative_timeout: Duration::from_millis(250),
            iterative_auth_timeout: Duration::from_millis(800),
            iterative_dynamic_auth_timeout: false,
            iterative_cut_coalesce_wait: Duration::ZERO,
            iterative_max_depth: 32,
            iterative_qname_minimize: false,
            iterative_nxdomain_cut: true,
            iterative_cname: "stop".to_owned(),
            iterative_authority_fanout: 6,
            iterative_tld_authority_fanout: 0,
            iterative_auth_authority_fanout: 5,
            iterative_authority_cooldown_timeouts: 3,
            iterative_zone_breaker_min_timeouts: 64,
            iterative_zone_breaker_max_success_ratio: 0.02,
            iterative_zone_breaker_probes: 16,
            iterative_zone_escalation_window: Duration::from_secs(5),
            iterative_zone_escalation_min_timeouts: 32,
            iterative_dead_zone_ttl: Duration::from_secs(600),
            iterative_hedge_delay: Duration::from_millis(20),
            iterative_hedge_initial_servers: 1,
            iterative_unknown_authority_score: 5.0,
            iterative_zone_rtt: true,
            iterative_addr_coalesce: false,
            iterative_addr_coalesce_wait: Duration::from_millis(10),
            iterative_referral_immediate_servers: 1,
            iterative_referral_address_timeout: Duration::from_secs(5),
            iterative_referral_address_timeout_fallback: true,
            iterative_xdp_client_spin: Duration::ZERO,
            warm_cache_enabled: true,
            warm_cache_file: default_warm_cache_file(),
            authority_ip_qps: 5_000,
            authority_ip_burst: 10_000,
            authority_ip_inflight: 2_048,
            authority_prefix_qps: 25_000,
            authority_prefix_burst: 50_000,
            authority_prefix_inflight: 8_192,
            authority_zone_qps: 50_000,
            authority_zone_burst: 100_000,
            authority_zone_inflight: 65_535,
            authority_deny_ips: Vec::new(),
            authority_deny_zones: Vec::new(),
            max_batch_size: 524_288,
            inflight_limit: default_inflight_limit(),
            inflight_limit_is_explicit: false,
            poll_timeout_ms: 0,
            tx_batch_adaptive: true,
            tx_batch_min: 16,
            tx_batch_start: 0,
            tx_batch_max: 0,
            tx_coalesce_duration: Duration::ZERO,
            tx_coalesce_min: 32,
            adaptive_traffic: false,
            adaptive_min_inflight: 8192,
            adaptive_start_inflight: 0,
            adaptive_max_inflight: 0,
            adaptive_increase_step: 8192,
            adaptive_decrease: 0.70,
            adaptive_interval: Duration::from_millis(50),
            adaptive_queue_high: 0.85,
            adaptive_retry_high: 0.80,
            adaptive_answer_low: 0.25,
            adaptive_goal: "throughput".to_owned(),
            adaptive_ewma_alpha: 0.35,
            adaptive_trace_file: String::new(),
            adaptive_useful_scoring: true,
            adaptive_retry_budget: true,
            adaptive_resolver_ucb: true,
            adaptive_dynamic_retry: true,
            adaptive_retry_variance: true,
            adaptive_min_retry: Duration::from_millis(300),
            adaptive_max_retry: Duration::ZERO,
            adaptive_retry_rtt_scale: 1.75,
            output_file: "results.jsonl".to_owned(),
            output_mode: "json".to_owned(),
            answers_only: false,
            metrics_file: String::new(),
            skip_codes: Vec::new(),
            verbose: false,
            stats_interval: "2s".to_owned(),
            quiet: false,
            progress: "auto".to_owned(),
            summary: "text".to_owned(),
            color: "auto".to_owned(),
            perf_timings: false,
            dry_run: false,
        }
    }
}

/// Configuration load and validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Config file could not be read.
    #[error("reading config file {path}: {source}")]
    ReadFile {
        /// Config path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Config file could not be parsed.
    #[error("parsing config file {path}: {message}")]
    ParseFile {
        /// Config path.
        path: String,
        /// Parser error text.
        message: String,
    },
    /// Config file could not be written.
    #[error("writing config file {path}: {source}")]
    WriteFile {
        /// Config path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Config could not be serialized.
    #[error("serializing config file {path}: {message}")]
    SerializeFile {
        /// Config path.
        path: String,
        /// Serialization error text.
        message: String,
    },
    /// Config value is invalid.
    #[error("{0}")]
    Invalid(String),
}

impl Config {
    /// Load a YAML or JSON configuration file.
    ///
    /// # Arguments
    ///
    /// * `path` - File path to read.
    ///
    /// # Returns
    ///
    /// A config populated with defaults and file overrides.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError` when the file cannot be read or parsed.
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let path_text = path.display().to_string();
        let bytes = fs::read(path).map_err(|source| ConfigError::ReadFile {
            path: path_text.clone(),
            source,
        })?;

        let (mut config, inflight_limit_is_explicit): (Self, bool) = match lower_extension(path)
            .as_deref()
        {
            Some("json") => {
                let config =
                    serde_json::from_slice(&bytes).map_err(|source| ConfigError::ParseFile {
                        path: path_text,
                        message: source.to_string(),
                    })?;
                (config, json_has_inflight_limit(&bytes))
            }
            Some("yaml" | "yml") => {
                let config =
                    serde_yaml::from_slice(&bytes).map_err(|source| ConfigError::ParseFile {
                        path: path_text,
                        message: source.to_string(),
                    })?;
                (config, yaml_has_inflight_limit(&bytes))
            }
            _ => match serde_yaml::from_slice(&bytes) {
                Ok(config) => (config, yaml_has_inflight_limit(&bytes)),
                Err(_) => {
                    let config = serde_json::from_slice(&bytes).map_err(|source| {
                        ConfigError::ParseFile {
                            path: path_text,
                            message: source.to_string(),
                        }
                    })?;
                    (config, json_has_inflight_limit(&bytes))
                }
            },
        };
        config.inflight_limit_is_explicit = inflight_limit_is_explicit;
        Ok(config)
    }

    /// Save the configuration as YAML or JSON.
    ///
    /// # Arguments
    ///
    /// * `path` - Destination path.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError` when serialization or writing fails.
    pub fn save_file(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        let path = path.as_ref();
        let path_text = path.display().to_string();
        let bytes = match lower_extension(path).as_deref() {
            Some("json") => {
                serde_json::to_vec_pretty(self).map_err(|source| ConfigError::SerializeFile {
                    path: path_text.clone(),
                    message: source.to_string(),
                })?
            }
            _ => serde_yaml::to_string(self)
                .map_err(|source| ConfigError::SerializeFile {
                    path: path_text.clone(),
                    message: source.to_string(),
                })?
                .into_bytes(),
        };
        fs::write(path, bytes).map_err(|source| ConfigError::WriteFile {
            path: path_text,
            source,
        })
    }

    /// Validate and normalize configuration values.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::Invalid` when a setting cannot be used.
    pub fn validate(&mut self) -> Result<(), ConfigError> {
        self.resolve_mode = self.resolve_mode.trim().to_ascii_lowercase();
        if self.resolve_mode.is_empty() {
            self.resolve_mode = "recursive".to_owned();
        }
        match self.resolve_mode.as_str() {
            "recursive" | "iterative" => {}
            _ => return invalid("resolve mode must be recursive or iterative"),
        }
        if self.resolve_mode == "iterative" && self.query_type == QueryType::Aaaa {
            return invalid("AAAA query type requires recursive resolve mode");
        }

        self.xdp_mode = self.xdp_mode.trim().to_ascii_lowercase();
        if self.xdp_mode.is_empty() {
            self.xdp_mode = "auto".to_owned();
        }
        match self.xdp_mode.as_str() {
            "auto" | "driver" | "generic" => {}
            _ => return invalid("xdp mode must be auto, driver, or generic"),
        }

        self.transport = self.transport.trim().to_ascii_lowercase();
        if self.transport.is_empty() {
            self.transport = "xdp".to_owned();
        }
        match self.transport.as_str() {
            "xdp" => {}
            "udp" if self.resolve_mode == "iterative" => {}
            "udp" => return invalid("udp transport requires iterative resolve mode"),
            _ => return invalid("transport must be xdp or udp"),
        }
        if self.udp_sockets == 0 || self.udp_sockets > crate::udp_transport::MAX_UDP_SOCKETS {
            return invalid("udp sockets must be between 1 and 64");
        }

        if self.max_batch_size == 0 {
            return invalid("max batch size must be positive");
        }
        if self.inflight_limit == 0 {
            self.inflight_limit = self.max_batch_size;
        }
        if self.tx_batch_min == 0 {
            self.tx_batch_min = 16;
        }
        if self.tx_batch_max > 0 && self.tx_batch_min > self.tx_batch_max {
            self.tx_batch_min = self.tx_batch_max;
        }
        if self.tx_batch_start > 0 {
            if self.tx_batch_start < self.tx_batch_min {
                self.tx_batch_start = self.tx_batch_min;
            }
            if self.tx_batch_max > 0 && self.tx_batch_start > self.tx_batch_max {
                self.tx_batch_start = self.tx_batch_max;
            }
        }
        if self.tx_coalesce_duration > Duration::ZERO && self.tx_coalesce_min == 0 {
            self.tx_coalesce_min = 32;
        }
        if self.adaptive_interval == Duration::ZERO {
            self.adaptive_interval = Duration::from_millis(50);
        }
        if self.adaptive_min_inflight == 0 {
            self.adaptive_min_inflight = self.inflight_limit.min(8192);
        }
        if self.adaptive_max_inflight == 0 {
            self.adaptive_max_inflight = self.inflight_limit;
        }
        if self.adaptive_min_inflight > self.adaptive_max_inflight {
            self.adaptive_min_inflight = self.adaptive_max_inflight;
        }
        if self.adaptive_start_inflight > 0 {
            if self.adaptive_start_inflight < self.adaptive_min_inflight {
                self.adaptive_start_inflight = self.adaptive_min_inflight;
            }
            if self.adaptive_start_inflight > self.adaptive_max_inflight {
                self.adaptive_start_inflight = self.adaptive_max_inflight;
            }
        }
        if self.adaptive_increase_step == 0 {
            self.adaptive_increase_step = self.adaptive_min_inflight;
        }
        if !(0.0..1.0).contains(&self.adaptive_decrease) {
            return invalid("adaptive decrease factor must be greater than 0 and less than 1");
        }
        if self.adaptive_queue_high <= 0.0 || self.adaptive_queue_high > 1.0 {
            return invalid("adaptive queue high watermark must be in the range (0, 1]");
        }
        if self.adaptive_retry_high <= 0.0 {
            return invalid("adaptive retry high ratio must be positive");
        }
        if self.adaptive_answer_low < 0.0 || self.adaptive_answer_low > 1.0 {
            return invalid("adaptive answer low ratio must be in the range [0, 1]");
        }
        if self.adaptive_goal.is_empty() {
            self.adaptive_goal = "throughput".to_owned();
        }
        match self.adaptive_goal.as_str() {
            "throughput" | "balanced" | "yield" => {}
            _ => return invalid("adaptive goal must be throughput, balanced, or yield"),
        }
        if self.adaptive_ewma_alpha <= 0.0 || self.adaptive_ewma_alpha > 1.0 {
            return invalid("adaptive EWMA alpha must be in the range (0, 1]");
        }
        if self.adaptive_min_retry == Duration::ZERO {
            self.adaptive_min_retry = Duration::from_millis(300);
        }
        if self.adaptive_max_retry == Duration::ZERO {
            self.adaptive_max_retry = self.retry_timeout;
        }
        if self.adaptive_max_retry < self.adaptive_min_retry {
            self.adaptive_max_retry = self.adaptive_min_retry;
        }
        if self.adaptive_retry_rtt_scale <= 0.0 {
            return invalid("adaptive retry RTT scale must be positive");
        }
        if self.iterative_workers == 0 {
            self.iterative_workers = 7360;
        }
        self.iterative_qname_minimize = false;
        self.iterative_engine = self.iterative_engine.trim().to_ascii_lowercase();
        if self.iterative_engine.is_empty() {
            self.iterative_engine = "fused".to_owned();
        }
        match self.iterative_engine.as_str() {
            "fused" | "evented" | "legacy" => {}
            _ => return invalid("iterative engine must be fused, evented, or legacy"),
        }
        self.authority_profile = self.authority_profile.trim().to_ascii_lowercase();
        if self.authority_profile.is_empty() {
            self.authority_profile = "fast-bounded".to_owned();
        }
        match self.authority_profile.as_str() {
            "fast-bounded" | "respectful" | "lab" => {}
            _ => {
                return invalid("authority profile must be fast-bounded, respectful, or lab");
            }
        }
        self.apply_authority_profile_defaults();
        if self.warm_cache_enabled && self.warm_cache_file.trim().is_empty() {
            self.warm_cache_file = default_warm_cache_file();
        }
        self.prepare_authority_deny_ips()?;
        if self.iterative_timeout == Duration::ZERO {
            self.iterative_timeout = Duration::from_millis(200);
        }
        if self.iterative_auth_timeout == Duration::ZERO {
            self.iterative_auth_timeout = self.iterative_timeout;
        }
        if self.iterative_authority_cooldown_timeouts == 0 {
            self.iterative_authority_cooldown_timeouts = 3;
        }
        if self.iterative_zone_breaker_probes == 0 {
            self.iterative_zone_breaker_probes = 16;
        }
        if !(0.0..=1.0).contains(&self.iterative_zone_breaker_max_success_ratio) {
            return invalid("iterative zone breaker max success ratio must be between 0 and 1");
        }
        if self.iterative_dead_zone_ttl == Duration::ZERO {
            self.iterative_dead_zone_ttl = Duration::from_secs(600);
        }
        if self.iterative_cut_coalesce_wait > self.iterative_timeout {
            self.iterative_cut_coalesce_wait = self.iterative_timeout;
        }
        if self.iterative_referral_address_timeout == Duration::ZERO {
            self.iterative_referral_address_timeout = Duration::from_secs(5);
        }
        if self.iterative_hedge_initial_servers == 0 {
            self.iterative_hedge_initial_servers = 1;
        }
        if !self.iterative_unknown_authority_score.is_finite() {
            return invalid("iterative unknown authority score must be finite");
        }
        if self.iterative_max_depth == 0 {
            self.iterative_max_depth = 32;
        }
        self.iterative_cname = self.iterative_cname.trim().to_ascii_lowercase();
        if self.iterative_cname.is_empty() {
            self.iterative_cname = "stop".to_owned();
        }
        match self.iterative_cname.as_str() {
            "stop" | "chase" => {}
            _ => return invalid("iterative CNAME mode must be stop or chase"),
        }
        if self.output_mode.is_empty() {
            self.output_mode = "json".to_owned();
        }
        match self.output_mode.as_str() {
            "json" | "names" => {}
            _ => return invalid("output mode must be either json or names"),
        }
        if self.answers_only && self.output_mode != "json" {
            return invalid("answers-only requires JSON output mode");
        }
        if self.progress.is_empty() {
            self.progress = "auto".to_owned();
        }
        match self.progress.as_str() {
            "auto" | "plain" | "none" => {}
            _ => return invalid("progress must be auto, plain, or none"),
        }
        if self.summary.is_empty() {
            self.summary = "text".to_owned();
        }
        match self.summary.as_str() {
            "text" | "json" | "none" => {}
            _ => return invalid("summary must be text, json, or none"),
        }
        if self.color.is_empty() {
            self.color = "auto".to_owned();
        }
        match self.color.as_str() {
            "auto" | "always" | "never" => {}
            _ => return invalid("color must be auto, always, or never"),
        }
        if self.resolve_mode != "iterative" {
            self.prepare_nameservers()?;
        }
        Ok(())
    }

    fn apply_authority_profile_defaults(&mut self) {
        let (ip_qps, ip_burst, ip_inflight) = match self.authority_profile.as_str() {
            "respectful" => (50, 100, 32),
            "lab" => (50_000, 100_000, 65_535),
            _ => (5_000, 10_000, 2_048),
        };
        let (prefix_qps, prefix_burst, prefix_inflight) = match self.authority_profile.as_str() {
            "respectful" => (200, 400, 128),
            "lab" => (100_000, 200_000, 65_535),
            _ => (25_000, 50_000, 8_192),
        };
        let (zone_qps, zone_burst, zone_inflight) = match self.authority_profile.as_str() {
            "respectful" => (100, 200, 64),
            "lab" => (100_000, 200_000, 65_535),
            _ => (50_000, 100_000, 65_535),
        };
        fill_zero(&mut self.authority_ip_qps, ip_qps);
        fill_zero(&mut self.authority_ip_burst, ip_burst);
        fill_zero(&mut self.authority_ip_inflight, ip_inflight);
        fill_zero(&mut self.authority_prefix_qps, prefix_qps);
        fill_zero(&mut self.authority_prefix_burst, prefix_burst);
        fill_zero(&mut self.authority_prefix_inflight, prefix_inflight);
        fill_zero(&mut self.authority_zone_qps, zone_qps);
        fill_zero(&mut self.authority_zone_burst, zone_burst);
        fill_zero(&mut self.authority_zone_inflight, zone_inflight);
    }

    fn prepare_authority_deny_ips(&mut self) -> Result<(), ConfigError> {
        let mut clean = Vec::with_capacity(self.authority_deny_ips.len());
        for raw in &self.authority_deny_ips {
            let value = raw.trim();
            if value.is_empty() {
                continue;
            }
            Ipv4Cidr::parse(value).map_err(|source| {
                ConfigError::Invalid(format!("invalid authority CIDR blacklist entry: {source}"))
            })?;
            if !clean.iter().any(|existing| existing == value) {
                clean.push(value.to_owned());
            }
        }
        self.authority_deny_ips = clean;
        Ok(())
    }

    /// Normalize and deduplicate recursive IPv4 nameservers.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::Invalid` if no usable IPv4 resolver remains.
    pub fn prepare_nameservers(&mut self) -> Result<Vec<Ipv4Addr>, ConfigError> {
        let mut clean = Vec::with_capacity(self.nameservers.len());
        let mut ips = Vec::with_capacity(self.nameservers.len());
        for raw in &self.nameservers {
            let Some(normalized) = normalize_nameserver(raw) else {
                continue;
            };
            let ip = parse_ipv4_nameserver(&normalized)?;
            if ips.contains(&ip) {
                continue;
            }
            ips.push(ip);
            clean.push(ip.to_string());
        }
        if ips.is_empty() {
            return invalid("at least one valid IPv4 nameserver must be specified");
        }
        self.nameservers = clean;
        Ok(ips)
    }
}

/// Generate an example configuration file.
///
/// # Arguments
///
/// * `path` - Destination path.
///
/// # Errors
///
/// Returns `ConfigError` when the file cannot be serialized or written.
pub fn generate_example_config(path: impl AsRef<Path>) -> Result<(), ConfigError> {
    let config = Config {
        metrics_file: "metrics.json".to_owned(),
        skip_codes: vec![2, 5],
        ..Config::default()
    };
    config.save_file(path)
}

/// Normalize a resolver line, removing comments and whitespace.
///
/// # Arguments
///
/// * `value` - Raw line or address.
///
/// # Returns
///
/// A usable resolver string, or `None` for blanks/comments.
pub fn normalize_nameserver(value: &str) -> Option<String> {
    let mut value = value.trim();
    if value.is_empty() || value.starts_with('#') {
        return None;
    }
    if let Some((before, _)) = value.split_once('#') {
        value = before.trim();
    }
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

fn parse_ipv4_nameserver(value: &str) -> Result<Ipv4Addr, ConfigError> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return match addr.ip() {
            IpAddr::V4(ip) => Ok(ip),
            IpAddr::V6(_) => invalid(format!("nameserver must be IPv4: {value}")),
        };
    }
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ok(ip),
        Ok(IpAddr::V6(_)) => invalid(format!("nameserver must be IPv4: {value}")),
        Err(_) => invalid(format!("invalid nameserver IP: {value}")),
    }
}

fn yaml_has_inflight_limit(bytes: &[u8]) -> bool {
    serde_yaml::from_slice::<serde_yaml::Value>(bytes)
        .ok()
        .is_some_and(|value| {
            value.as_mapping().is_some_and(|mapping| {
                mapping
                    .keys()
                    .any(|key| key.as_str() == Some("inflight_limit"))
            })
        })
}

fn json_has_inflight_limit(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .is_some_and(|value| {
            value
                .as_object()
                .is_some_and(|object| object.contains_key("inflight_limit"))
        })
}

fn lower_extension(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
}

fn invalid<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(message.into()))
}

fn fill_zero(target: &mut u32, fallback: u32) {
    if *target == 0 {
        *target = fallback;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn load_config(contents: &str, extension: &str) -> Config {
        static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

        let file_id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pugdns-config-test-{}-{file_id}.{extension}",
            std::process::id()
        ));
        fs::write(&path, contents).expect("temporary config should be writable");
        let loaded = Config::load_file(&path);
        let _ = fs::remove_file(path);
        loaded.expect("temporary config should load")
    }

    fn load_config_formats(contents: &str) -> [Config; 2] {
        [load_config(contents, "yaml"), load_config(contents, "json")]
    }

    #[test]
    fn load_file_marks_omitted_inflight_limit_as_implicit() {
        for config in load_config_formats("{}") {
            assert_eq!(config.inflight_limit, 16_384);
            assert!(!config.inflight_limit_is_explicit);
        }
    }

    #[test]
    fn load_file_marks_explicit_4096_inflight_limit() {
        for config in load_config_formats(r#"{"inflight_limit":4096}"#) {
            assert_eq!(config.inflight_limit, 4096);
            assert!(config.inflight_limit_is_explicit);
        }
    }

    #[test]
    fn load_file_marks_explicit_default_inflight_limit() {
        let contents = r#"{"inflight_limit":16384}"#;

        for config in load_config_formats(contents) {
            assert_eq!(config.inflight_limit, 16_384);
            assert!(config.inflight_limit_is_explicit);
        }
    }

    #[test]
    fn load_file_preserves_explicit_zero_provenance_during_normalization() {
        for mut config in load_config_formats(r#"{"inflight_limit":0}"#) {
            assert_eq!(config.inflight_limit, 0);
            assert!(config.inflight_limit_is_explicit);

            config.validate().expect("zero should normalize");

            assert_eq!(config.inflight_limit, config.max_batch_size);
            assert!(config.inflight_limit_is_explicit);
        }
    }

    #[test]
    fn serialization_omits_inflight_limit_provenance() {
        let config = Config {
            inflight_limit_is_explicit: true,
            ..Config::default()
        };

        let yaml = serde_yaml::to_string(&config).expect("config should serialize as YAML");
        let json = serde_json::to_string(&config).expect("config should serialize as JSON");

        assert!(!yaml.contains("inflight_limit_is_explicit"));
        assert!(!json.contains("inflight_limit_is_explicit"));
    }

    #[test]
    fn validates_and_deduplicates_ipv4_nameservers() {
        let mut config = Config {
            nameservers: vec![
                "1.1.1.1".to_owned(),
                "1.1.1.1:53".to_owned(),
                "# comment".to_owned(),
                "8.8.8.8 # google".to_owned(),
            ],
            ..Config::default()
        };
        let ips = config
            .prepare_nameservers()
            .expect("nameservers should normalize");
        assert_eq!(
            ips,
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
        );
        assert_eq!(config.nameservers, vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn default_iterative_workers_match_measured_throughput_profile() {
        assert_eq!(Config::default().iterative_workers, 7360);
    }

    #[test]
    fn recursive_defaults_match_same_apex_profile() {
        let config = Config::default();

        assert_eq!(config.retry_timeout, Duration::from_millis(300));
        assert_eq!(config.retries, 4);
        assert_eq!(config.inflight_limit, 16_384);
        assert_eq!(config.poll_timeout_ms, 0);
        assert!(!config.adaptive_traffic);
    }

    #[test]
    fn default_referral_immediate_servers_match_measured_no_drop_profile() {
        assert_eq!(Config::default().iterative_referral_immediate_servers, 1);
    }

    #[test]
    fn default_hedge_delay_matches_measured_100k_profile() {
        assert_eq!(
            Config::default().iterative_hedge_delay,
            Duration::from_millis(20)
        );
    }

    #[test]
    fn default_unknown_authority_score_matches_measured_100k_profile() {
        assert_eq!(Config::default().iterative_unknown_authority_score, 5.0);
    }

    #[test]
    fn default_disables_iterative_address_coalescing_for_throughput() {
        assert!(!Config::default().iterative_addr_coalesce);
    }

    #[test]
    fn defaults_to_fused_fast_bounded_iterative_engine_with_warm_cache() {
        let config = Config::default();

        assert_eq!(config.iterative_engine, "fused");
        assert_eq!(config.authority_profile, "fast-bounded");
        assert!(!config.iterative_qname_minimize);
        assert!(config.warm_cache_enabled);
        assert!(
            config
                .warm_cache_file
                .ends_with("pugdns/iterative-warm-cache.json")
        );
        assert_eq!(config.authority_ip_qps, 5_000);
        assert_eq!(config.authority_ip_burst, 10_000);
        assert_eq!(config.authority_ip_inflight, 2_048);
        assert_eq!(config.authority_prefix_qps, 25_000);
        assert_eq!(config.authority_prefix_burst, 50_000);
        assert_eq!(config.authority_prefix_inflight, 8_192);
        assert_eq!(config.authority_zone_qps, 50_000);
        assert_eq!(config.authority_zone_burst, 100_000);
        assert_eq!(config.authority_zone_inflight, 65_535);
    }

    #[test]
    fn validate_forces_qname_minimization_off() {
        let mut config = Config {
            iterative_qname_minimize: true,
            ..Config::default()
        };

        config
            .validate()
            .expect("compatibility field should validate");

        assert!(!config.iterative_qname_minimize);
    }

    #[test]
    fn validates_iterative_engine_and_authority_profile() {
        let mut config = Config {
            iterative_engine: "EVENTED".to_owned(),
            authority_profile: "LAB".to_owned(),
            ..Config::default()
        };

        config
            .validate()
            .expect("known engine/profile should validate");
        assert_eq!(config.iterative_engine, "evented");
        assert_eq!(config.authority_profile, "lab");

        let mut invalid = Config {
            iterative_engine: "threads".to_owned(),
            ..Config::default()
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn validates_transport_requires_iterative_for_udp() {
        let mut config = Config {
            transport: " UDP ".to_owned(),
            resolve_mode: "iterative".to_owned(),
            ..Config::default()
        };
        config.validate().expect("udp iterative should validate");
        assert_eq!(config.transport, "udp");

        for (transport, resolve_mode, udp_sockets) in [
            ("udp", "recursive", 8),
            ("raw", "iterative", 8),
            ("udp", "iterative", 0),
            ("udp", "iterative", 65),
        ] {
            let mut invalid = Config {
                transport: transport.to_owned(),
                resolve_mode: resolve_mode.to_owned(),
                udp_sockets,
                ..Config::default()
            };
            assert!(
                invalid.validate().is_err(),
                "{transport}/{resolve_mode}/{udp_sockets} should be rejected"
            );
        }
    }

    #[test]
    fn validates_authority_cidr_blacklist() {
        let mut config = Config {
            authority_deny_ips: vec![
                " 192.0.2.0/24 ".to_owned(),
                "192.0.2.0/24".to_owned(),
                "198.51.100.53".to_owned(),
            ],
            ..Config::default()
        };

        config.validate().expect("valid CIDRs should validate");
        assert_eq!(
            config.authority_deny_ips,
            vec!["192.0.2.0/24".to_owned(), "198.51.100.53".to_owned()]
        );

        let mut invalid = Config {
            authority_deny_ips: vec!["not-a-cidr".to_owned()],
            ..Config::default()
        };
        assert!(invalid.validate().is_err());
    }
    #[test]
    fn query_type_parser_accepts_supported_dns_types() {
        assert_eq!("A".parse::<QueryType>(), Ok(QueryType::A));
        assert_eq!("AAAA".parse::<QueryType>(), Ok(QueryType::Aaaa));
        assert_eq!("PTR".parse::<QueryType>(), Ok(QueryType::Ptr));
        assert_eq!(QueryType::Ptr.code(), 12);
        assert_eq!(RecordType::from(QueryType::Ptr), RecordType::PTR);
        assert!("ptr".parse::<QueryType>().is_err());
        assert!("MX".parse::<QueryType>().is_err());
    }

    #[test]
    fn iterative_accepts_ptr_and_rejects_aaaa() {
        let mut ptr = Config {
            resolve_mode: "iterative".to_owned(),
            query_type: QueryType::Ptr,
            ..Config::default()
        };
        ptr.validate().expect("iterative PTR should validate");

        let mut aaaa = Config {
            resolve_mode: "iterative".to_owned(),
            query_type: QueryType::Aaaa,
            ..Config::default()
        };
        assert!(aaaa.validate().is_err());
    }

    #[test]
    fn answers_only_requires_json_output() {
        let mut config = Config {
            output_mode: "names".to_owned(),
            answers_only: true,
            ..Config::default()
        };

        assert!(config.validate().is_err());
    }
}
