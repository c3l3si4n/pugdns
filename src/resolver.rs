use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use dashmap::DashMap;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, NS},
};
use serde::Serialize;
use smallvec::SmallVec;
use thiserror::Error;

use crate::authority::{NameServer, authority_tie_offset, rotated_authority_rank};
use crate::config::Config;
use crate::dnsmsg::{
    JsonDnsRecord, answer_a_ips_for_name, answer_ns_records, authority_ns_records,
    follow_answer_cname_chain, has_answer_cname, has_answer_normalized, has_authority_ns,
    json_ns_records, normalize_dns_name, prepend_cname_chain,
};
use crate::deadline_heap::DeadlineHeap;
use crate::report::NetworkCounters;
use crate::tcp::{SystemTcpDnsQueryClient, TcpDnsQueryClient};
use crate::warm_cache::{
    HealthSidecar, SidecarDeadAuthority, SidecarDeadZone, WarmAuthorityHealth, WarmCache,
    WarmNameServer, unix_seconds,
};
use crate::zone_breaker::{
    ZoneAdmission, ZoneBatchOutcome, ZoneBreaker, ZoneBreakerConfig, ZoneTransition,
};

const DEFAULT_ZONE_TTL: Duration = Duration::from_secs(600);
/// Upper bound on how long a registry NXDOMAIN answers names below it.
const MAX_NXDOMAIN_CUT_TTL: Duration = Duration::from_secs(3600);
/// Entry bound for the registry NXDOMAIN cache; a full cache only stops caching.
const MAX_NXDOMAIN_CUTS: usize = 1_000_000;
const MAX_CNAME_CHAIN: usize = 16;
const ADDR_BACKGROUND_QUEUE_CAPACITY: usize = 4096;
const DEFAULT_ADDR_BACKGROUND_WORKERS: usize = 4;
const MAX_ADDR_BACKGROUND_WORKERS: usize = 16;
const ADDR_BACKGROUND_WORKER_STACK_SIZE: usize = 256 * 1024;
const MIN_DYNAMIC_AUTH_TIMEOUT: Duration = Duration::from_millis(50);
const AUTHORITY_HEALTH_TTL: Duration = Duration::from_secs(900);
const ALL_DEAD_PARENT_PROBE_SERVERS: usize = 2;
/// Longest cooldown applied to one authority after consecutive timeouts.
const MAX_AUTHORITY_COOLDOWN: Duration = Duration::from_secs(30);
/// Timeout streak kept above the cooldown threshold. Capping the streak lets a
/// couple of on-time answers revive an authority whose streak is being halved.
const MAX_TIMEOUT_STREAK_OVER_COOLDOWN: u32 = 8;
/// Streak above the cooldown threshold at which an authority is persisted as dead.
const SIDECAR_TIMEOUT_STREAK_OVER_COOLDOWN: u32 = 3;

thread_local! {
    static IN_BACKGROUND_ADDRESS_LOOKUP: Cell<bool> = const { Cell::new(false) };
}

/// Owned authority IP batch passed from resolver workers to the AF_XDP engine.
///
/// Iterative lookups usually query no more than six authorities at a time, so
/// keeping eight addresses inline avoids one heap allocation per engine request.
pub type ServerBatch = SmallVec<[Ipv4Addr; 8]>;

/// Result of one DNS resolution.
#[derive(Debug, Clone)]
pub struct ResolveOutcome {
    /// DNS response message.
    pub message: Message,
    /// Packet and byte counters collected while resolving.
    pub network: NetworkCounters,
    /// Authority IP that produced the response, when the transport exposes it.
    pub responder: Option<Ipv4Addr>,
    /// Elapsed time between sending the query batch and receiving the response.
    pub rtt: Option<Duration>,
}

/// Iterative resolver counters.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct IterativeSnapshot {
    /// Queries sent to authorities.
    pub queries: u64,
    /// Responses received from authorities.
    pub responses: u64,
    /// Query errors.
    pub query_errors: u64,
    /// Query timeouts.
    pub timeouts: u64,
    /// Root-server queries.
    pub root_queries: u64,
    /// TLD authority queries.
    pub tld_queries: u64,
    /// Non-root authority queries.
    pub auth_queries: u64,
    /// Root-server query batches that produced a response.
    pub root_responses: u64,
    /// TLD query batches that produced a response.
    pub tld_responses: u64,
    /// Non-TLD authority query batches that produced a response.
    pub auth_responses: u64,
    /// Root-server query batches that timed out.
    pub root_query_timeouts: u64,
    /// TLD query batches that timed out.
    pub tld_query_timeouts: u64,
    /// Non-TLD authority query batches that timed out.
    pub auth_query_timeouts: u64,
    /// Referral responses processed.
    pub referrals: u64,
    /// Glue A records used.
    pub glue_hits: u64,
    /// NS targets that required address resolution.
    pub glue_misses: u64,
    /// Zone-cut cache hits.
    pub cut_cache_hits: u64,
    /// Zone-cut cache misses.
    pub cut_cache_misses: u64,
    /// Concurrent zone-cut lookups satisfied by waiting for an in-flight lookup.
    pub cut_cache_coalesced: u64,
    /// Address cache hits.
    pub addr_cache_hits: u64,
    /// Address cache misses.
    pub addr_cache_misses: u64,
    /// Concurrent authority address lookups satisfied by an in-flight lookup.
    pub addr_coalesced: u64,
    /// No-glue authority address lookups that failed but did not abort referral processing.
    pub addr_lookup_errors: u64,
    /// No-glue authority address lookups skipped after enough immediate servers were available.
    pub addr_lookup_skips: u64,
    /// Referral address batches returned before every no-glue NS target was resolved.
    pub addr_early_returns: u64,
    /// Usable authority servers available when an address batch returned early.
    pub addr_immediate_servers: u64,
    /// Average usable authority servers available at early return.
    pub addr_immediate_average: f64,
    /// Background referral-address completion batches accepted.
    pub addr_background_batches: u64,
    /// Authority servers added to zone cuts by background address completion.
    pub addr_background_servers: u64,
    /// Zone-cut cache entries refreshed by background address completion.
    pub addr_background_cut_updates: u64,
    /// Background referral-address completion jobs dropped because the queue was full.
    pub addr_background_drops: u64,
    /// Timed-out delegated child zones returned as their parent referral response.
    pub referral_timeout_fallbacks: u64,
    /// Timed-out cached child zones returned as their cached parent referral response.
    pub referral_cached_timeout_fallbacks: u64,
    /// Referrals returned because no-glue nameserver address lookup timed out.
    pub referral_address_timeout_fallbacks: u64,
    /// Delegations with no usable IPv4 authorities returned as their referral response.
    pub referral_empty_fallbacks: u64,
    /// Referrals that did not produce usable IPv4 authorities.
    pub empty_referrals: u64,
    /// Truncated UDP responses.
    pub truncated: u64,
    /// DNS-over-TCP fallback attempts.
    pub tcp_attempts: u64,
    /// Successful DNS-over-TCP fallbacks.
    pub tcp_successes: u64,
    /// Failed DNS-over-TCP fallbacks.
    pub tcp_failures: u64,
    /// CNAME responses returned without chasing.
    pub cname_stops: u64,
    /// CNAME chains chased.
    pub cname_chases: u64,
    /// NXDOMAIN responses.
    pub nxdomain: u64,
    /// Registry NXDOMAIN names cached as RFC 8020 cuts.
    pub nxdomain_cut_entries: u64,
    /// Names answered NXDOMAIN from a cached cut without any query.
    pub nxdomain_cut_hits: u64,
    /// Registry probes answered NXDOMAIN for the registrable domain.
    pub registry_probe_nxdomains: u64,
    /// Inconclusive registry probes re-asked with the full name.
    pub registry_probe_fallbacks: u64,
    /// NODATA responses.
    pub nodata: u64,
    /// SERVFAIL responses.
    pub servfail: u64,
    /// REFUSED responses.
    pub refused: u64,
    /// Maximum depth exceeded.
    pub depth_exceeded: u64,
    /// Transmitted DNS payload bytes.
    pub tx_payload_bytes: u64,
    /// Received DNS payload bytes.
    pub rx_payload_bytes: u64,
    /// Authority fanout groups.
    pub fanout_groups: u64,
    /// Authority servers included in fanout sends.
    pub fanout_servers: u64,
    /// Maximum observed fanout.
    pub fanout_max: u64,
    /// Average observed fanout.
    pub fanout_average: f64,
    /// Authority responses that updated the server-health cache.
    pub authority_successes: u64,
    /// Authority timeout observations recorded in the server-health cache.
    pub authority_timeouts: u64,
    /// Authority error responses recorded in the server-health cache.
    pub authority_failures: u64,
    /// Server-health cache lookups that found a temporarily dead authority.
    pub authority_dead_hits: u64,
    /// Candidate authorities skipped because they are still cooling down.
    pub authority_dead_filtered: u64,
    /// Zone cuts failed fast because every candidate authority was cooling down.
    pub authority_dead_cut_failures: u64,
    /// Current server-health cache size.
    pub authority_score_size: usize,
    /// Consecutive authority timeouts needed before cooling down a server.
    pub authority_cooldown_timeouts: u32,
    /// Auth-zone batches whose timeout was shortened from server RTT data.
    pub dynamic_auth_timeout_batches: u64,
    /// Nanoseconds removed from auth-zone timeouts by dynamic RTT-based deadlines.
    pub dynamic_auth_timeout_saved_nanos: u64,
    /// Extra authority batches sent after an initial timeout.
    pub authority_retry_batches: u64,
    /// Authority IPs included in retry batches.
    pub authority_retry_servers: u64,
    /// Retry batches that produced a response.
    pub authority_retry_successes: u64,
    /// Queries that exhausted all authority batches without a response.
    pub authority_retry_exhausted: u64,
    /// Per-domain authority sends skipped because that exact NS was already queried.
    pub authority_duplicate_suppressed: u64,
    /// Auth zones whose breaker opened after mostly unanswered batches.
    pub zone_breaker_opened: u64,
    /// Domains failed fast as timeouts because their zone's breaker was open.
    pub zone_breaker_fast_failures: u64,
    /// Probe batches sent to zones with an open breaker.
    pub zone_breaker_probes: u64,
    /// Open zone breakers closed by successful probes.
    pub zone_breaker_closed: u64,
    /// Timed-out batches not escalated to more servers of an open or quiet zone.
    pub zone_escalation_suppressed: u64,
    /// Current cut-cache size.
    pub cut_cache_size: usize,
    /// Current address-cache size.
    pub addr_cache_size: usize,
    /// AF_XDP DNS ring records seen by the iterative engine.
    pub xdp_ring_records: u64,
    /// Malformed AF_XDP DNS ring records.
    pub xdp_malformed_records: u64,
    /// DNS replies dropped before entering the AF_XDP ring buffer.
    pub xdp_ring_drops: u64,
    /// DNS replies ignored by the eBPF active-query filter before ring copy.
    pub xdp_filtered_responses: u64,
    /// Active XDP response filter mode.
    pub xdp_filter_mode: &'static str,
    /// Ring responses without a pending DNS ID.
    pub xdp_stale_responses: u64,
    /// Ring responses rejected by source IP or destination port.
    pub xdp_source_mismatches: u64,
    /// Ring responses rejected because the DNS question did not match.
    pub xdp_question_mismatches: u64,
    /// SERVFAIL/REFUSED responses held while waiting for a better hedged response.
    pub xdp_deferred_negative_responses: u64,
    /// Deferred SERVFAIL/REFUSED responses returned after no better response arrived.
    pub xdp_returned_negative_responses: u64,
    /// Requests accepted by the AF_XDP iterative engine.
    pub xdp_engine_requests: u64,
    /// Requests completed by a matching AF_XDP response.
    pub xdp_engine_completions: u64,
    /// Requests expired by the AF_XDP engine deadline queue.
    pub xdp_engine_expirations: u64,
    /// AF_XDP engine send attempts that could not acquire a TX descriptor.
    pub xdp_engine_tx_drops: u64,
    /// Times the AF_XDP engine found TX full and paused request intake or hedges.
    pub xdp_engine_tx_stalls: u64,
    /// AF_XDP engine requests failed as transport after TX stayed full for
    /// their whole timeout.
    pub xdp_engine_tx_wait_failures: u64,
    /// Maximum concurrent pending AF_XDP engine requests.
    pub xdp_engine_pending_high_water: usize,
    /// Maximum observed AF_XDP engine request-channel backlog.
    pub xdp_engine_request_backlog_high_water: usize,
    /// Request-channel messages accepted per AF_XDP engine loop.
    pub xdp_engine_request_batch: usize,
    /// AF_XDP engine loop iterations.
    pub xdp_engine_loops: u64,
    /// AF_XDP engine ring poll calls.
    pub xdp_engine_polls: u64,
    /// Total nanoseconds spent submitting requests inside the AF_XDP engine.
    pub xdp_engine_submit_nanos: u64,
    /// Maximum nanoseconds spent submitting one request inside the AF_XDP engine.
    pub xdp_engine_submit_max_nanos: u64,
    /// Timed AF_XDP engine request-submission calls.
    pub xdp_engine_submit_calls: u64,
    /// Total nanoseconds spent draining AF_XDP response events.
    pub xdp_engine_drain_nanos: u64,
    /// Maximum nanoseconds spent in one AF_XDP response drain pass.
    pub xdp_engine_drain_max_nanos: u64,
    /// Timed AF_XDP response drain passes.
    pub xdp_engine_drain_calls: u64,
    /// Total nanoseconds spent parsing AF_XDP DNS responses.
    pub xdp_engine_parse_nanos: u64,
    /// Maximum nanoseconds spent parsing one AF_XDP DNS response.
    pub xdp_engine_parse_max_nanos: u64,
    /// Timed AF_XDP DNS response parse calls.
    pub xdp_engine_parse_calls: u64,
    /// Total nanoseconds spent expiring AF_XDP engine deadlines.
    pub xdp_engine_expire_nanos: u64,
    /// Maximum nanoseconds spent in one AF_XDP deadline-expiry pass.
    pub xdp_engine_expire_max_nanos: u64,
    /// Timed AF_XDP deadline-expiry passes.
    pub xdp_engine_expire_calls: u64,
    /// Blocking client waits for AF_XDP engine responses.
    pub xdp_client_waits: u64,
    /// Total nanoseconds spent waiting for AF_XDP engine responses.
    pub xdp_client_wait_nanos: u64,
    /// Maximum nanoseconds spent waiting for one AF_XDP engine response.
    pub xdp_client_wait_max_nanos: u64,
    /// Client waits that exceeded their local response deadline.
    pub xdp_client_wait_timeouts: u64,
    /// Engine responses consumed after their original client wait had moved on.
    pub xdp_client_stale_responses: u64,
    /// Client-side active polls before blocking on AF_XDP responses.
    pub xdp_client_spin_polls: u64,
    /// Client-side responses received during active polling.
    pub xdp_client_spin_hits: u64,
    /// Total nanoseconds spent actively polling for AF_XDP responses.
    pub xdp_client_spin_nanos: u64,
    /// Maximum nanoseconds spent in one active polling window.
    pub xdp_client_spin_max_nanos: u64,
    /// Total nanoseconds blocked while submitting AF_XDP engine requests.
    pub xdp_client_send_wait_nanos: u64,
    /// Maximum nanoseconds blocked while submitting one AF_XDP engine request.
    pub xdp_client_send_wait_max_nanos: u64,
    /// Fused iterative coordinator loop iterations.
    pub fused_loop_iterations: u64,
    /// Domains admitted by the fused iterative coordinator.
    pub fused_domains_admitted: u64,
    /// Evented continuations completed inline by the fused coordinator.
    pub fused_blocking_resumes: u64,
    /// Full blocking restarts performed inline by the fused coordinator.
    pub fused_inline_restarts: u64,
    /// Warm-cache entries loaded into resolver state.
    pub warm_cache_loaded: u64,
    /// Warm-cache entries written after the run.
    pub warm_cache_written: u64,
    /// Warm-cache load attempts skipped or failed.
    pub warm_cache_skipped: u64,
    /// Dead zones and authorities loaded from the health sidecar.
    pub health_sidecar_loaded: u64,
    /// Dead zones and authorities written to the health sidecar.
    pub health_sidecar_written: u64,
    /// Authority sends admitted by fused authority budgets.
    pub authority_budget_admitted: u64,
    /// Authority sends delayed by fused authority budgets.
    pub authority_budget_delayed: u64,
    /// Authority sends denied by fused authority budgets.
    pub authority_budget_denied: u64,
    /// Maximum per-IP in-flight count observed by fused budgets.
    pub authority_budget_ip_in_flight_high_water: u32,
    /// Maximum per-`/24` in-flight count observed by fused budgets.
    pub authority_budget_prefix_in_flight_high_water: u32,
    /// Maximum per-zone in-flight count observed by fused budgets.
    pub authority_budget_zone_in_flight_high_water: u32,
}

/// DNS resolver errors.
#[derive(Debug, Error)]
pub enum ResolveError {
    /// DNS query encoding failed.
    #[error("{0}")]
    Message(#[from] crate::dnsmsg::DnsMessageError),
    /// All queried authorities timed out.
    #[error("DNS query timed out")]
    Timeout,
    /// No usable authority exists for a zone cut.
    #[error("no usable authority servers for {0}")]
    NoAuthorities(String),
    /// Referral did not contain enough usable server addresses.
    #[error("referral for {0} did not produce usable IPv4 authorities")]
    EmptyReferral(String),
    /// Maximum referral/CNAME depth was exceeded.
    #[error("maximum iterative depth exceeded for {0}")]
    DepthExceeded(String),
    /// AF_XDP query engine failed.
    #[error("DNS query engine error: {0}")]
    Transport(String),
}

/// Transport capable of sending a DNS query to one or more servers.
pub trait DnsQueryClient: Send + Sync {
    /// Query multiple servers and return the first matching response.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination DNS servers.
    /// * `qname` - Query name.
    /// * `qtype` - Record type.
    /// * `recursion_desired` - Whether RD should be set.
    ///
    /// # Returns
    ///
    /// First matching DNS response and aggregate network counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if no server answers before the timeout.
    fn query_many(
        &self,
        servers: &[Ipv4Addr],
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
    ) -> Result<ResolveOutcome, ResolveError>;

    /// Query multiple servers with a caller-selected timeout when supported.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination DNS servers.
    /// * `qname` - Query name.
    /// * `qtype` - Record type.
    /// * `recursion_desired` - Whether RD should be set.
    /// * `timeout` - Per-query timeout for transports that can vary deadlines.
    ///
    /// # Returns
    ///
    /// First matching DNS response and aggregate network counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if no server answers before the timeout.
    fn query_many_with_timeout(
        &self,
        servers: &[Ipv4Addr],
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        _timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many(servers, qname, qtype, recursion_desired)
    }

    /// Query multiple owned server addresses with a caller-selected timeout.
    ///
    /// This default keeps simple clients slice-based. Transports that must move
    /// requests across threads can override this to avoid copying the address
    /// list after the resolver has already built it.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination DNS servers owned by the caller.
    /// * `qname` - Query name.
    /// * `qtype` - Record type.
    /// * `recursion_desired` - Whether RD should be set.
    /// * `timeout` - Per-query timeout for transports that can vary deadlines.
    ///
    /// # Returns
    ///
    /// First matching DNS response and aggregate network counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if no server answers before the timeout.
    fn query_many_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_with_timeout(&servers, qname, qtype, recursion_desired, timeout)
    }

    /// Query owned server addresses when `qname` is already normalized.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination DNS servers owned by the caller.
    /// * `qname` - Already-normalized FQDN.
    /// * `qtype` - Record type.
    /// * `recursion_desired` - Whether RD should be set.
    /// * `timeout` - Per-query timeout for transports that can vary deadlines.
    ///
    /// # Returns
    ///
    /// First matching DNS response and aggregate network counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if no server answers before the timeout.
    fn query_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_owned_with_timeout(servers, qname, qtype, recursion_desired, timeout)
    }

    /// Query multiple owned server addresses without EDNS0.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination IPv4 addresses.
    /// * `qname` - Normalized query name.
    /// * `qtype` - Requested record type.
    /// * `recursion_desired` - Whether to set RD.
    /// * `timeout` - Per-query timeout.
    ///
    /// # Returns
    ///
    /// First accepted response.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if no server answers before the timeout.
    fn query_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_normalized_owned_with_timeout(
            servers,
            qname,
            qtype,
            recursion_desired,
            timeout,
        )
    }
}

/// Evented transport capable of submitting DNS query batches without blocking.
pub trait EventedDnsQueryClient: Send + Sync {
    /// Submit owned server addresses when `qname` is already normalized.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination DNS servers owned by the caller.
    /// * `qname` - Already-normalized FQDN.
    /// * `qtype` - Record type.
    /// * `recursion_desired` - Whether RD should be set.
    /// * `timeout` - Per-query timeout for the evented transport.
    ///
    /// # Returns
    ///
    /// Evented completion handle used to match the future response.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if the transport cannot queue the request.
    fn submit_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError>;

    /// Submit owned server addresses without EDNS0.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination DNS servers owned by the caller.
    /// * `qname` - Already-normalized FQDN.
    /// * `qtype` - Record type.
    /// * `recursion_desired` - Whether RD should be set.
    /// * `timeout` - Per-query timeout for the evented transport.
    ///
    /// # Returns
    ///
    /// Evented completion handle used to match the future response.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if the transport cannot queue the request.
    fn submit_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError>;

    /// Try to drain one evented DNS completion without blocking.
    ///
    /// # Returns
    ///
    /// `Some` when a completion is ready, otherwise `None`.
    fn try_recv_evented(&self) -> Option<EventedQueryCompletion>;

    /// Drain ready evented DNS completions into caller-owned storage.
    ///
    /// # Arguments
    ///
    /// * `output` - Completion buffer reused by the caller.
    /// * `limit` - Maximum completions to drain in this call.
    ///
    /// # Returns
    ///
    /// Number of completions appended to `output`.
    fn drain_evented(&self, output: &mut Vec<EventedQueryCompletion>, limit: usize) -> usize {
        let start_len = output.len();
        for _ in 0..limit {
            let Some(completion) = self.try_recv_evented() else {
                break;
            };
            output.push(completion);
        }
        output.len() - start_len
    }
}

/// Completed evented DNS query returned by an evented transport.
#[derive(Debug)]
pub struct EventedQueryCompletion {
    /// Response sequence matching `EventedAuthorityHandle::sequence`.
    pub sequence: u64,
    /// DNS response or resolver transport error.
    pub result: Result<ResolveOutcome, ResolveError>,
}

/// Resolver accounting target for one authority query batch.
#[derive(Debug, Clone)]
pub struct AuthorityBatchTarget {
    cut_name: String,
    cut_score_hash: u64,
    servers: ServerBatch,
    timeout: Duration,
    breaker_probe: bool,
}

impl AuthorityBatchTarget {
    /// Build authority-batch metadata from the current zone cut.
    ///
    /// # Arguments
    ///
    /// * `cut_name` - Zone cut being queried.
    /// * `cut_score_hash` - Stable score hash for per-zone authority health.
    /// * `servers` - Authority IPs included in this batch.
    /// * `timeout` - Actual timeout used for this authority batch.
    ///
    /// # Returns
    ///
    /// Metadata needed to account for the later batch completion.
    pub fn new(
        cut_name: &str,
        cut_score_hash: u64,
        servers: ServerBatch,
        timeout: Duration,
    ) -> Self {
        Self {
            cut_name: cut_name.to_owned(),
            cut_score_hash,
            servers,
            timeout,
            breaker_probe: false,
        }
    }
}

/// Transport handle for one evented authority query batch.
#[derive(Debug, Clone, Copy)]
pub struct EventedAuthorityHandle {
    sequence: u64,
}

impl EventedAuthorityHandle {
    /// Build an evented transport handle.
    ///
    /// # Arguments
    ///
    /// * `sequence` - Non-zero transport completion sequence.
    ///
    /// # Returns
    ///
    /// Handle used to map a future completion back to resolver metadata.
    pub fn new(sequence: u64) -> Self {
        Self { sequence }
    }

    /// Return the transport completion sequence.
    ///
    /// # Returns
    ///
    /// Sequence used to key pending evented resolver work.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

/// Pending evented authority batch owned by a future iterative scheduler.
#[derive(Debug, Clone)]
pub struct EventedAuthorityBatch {
    target: AuthorityBatchTarget,
    handle: EventedAuthorityHandle,
}

impl EventedAuthorityBatch {
    /// Build a pending evented authority batch.
    ///
    /// # Arguments
    ///
    /// * `target` - Resolver accounting metadata for the batch.
    /// * `handle` - Transport completion handle returned by the AF_XDP client.
    ///
    /// # Returns
    ///
    /// Pending batch that can be registered on submit and completed later.
    pub fn new(target: AuthorityBatchTarget, handle: EventedAuthorityHandle) -> Self {
        Self { target, handle }
    }

    /// Return the transport completion sequence.
    ///
    /// # Returns
    ///
    /// Sequence used to key pending evented resolver work.
    pub fn sequence(&self) -> u64 {
        self.handle.sequence()
    }
}

/// Prepared authority query batch for an evented iterative resolver step.
#[derive(Debug, Clone)]
pub struct EventedAuthorityRequest {
    target: AuthorityBatchTarget,
    cut_servers: Arc<Vec<NameServer>>,
    current_name: String,
    requested_type: RecordType,
    query_name: String,
    query_type: RecordType,
    timeout: Duration,
    edns_enabled: bool,
    /// CNAME records followed from the originally requested name to `current_name`.
    cname_chain: Vec<Record>,
}

impl EventedAuthorityRequest {
    fn new(
        target: AuthorityBatchTarget,
        cut_servers: Arc<Vec<NameServer>>,
        current_name: String,
        requested_type: RecordType,
        query_name: String,
        query_type: RecordType,
        timeout: Duration,
        edns_enabled: bool,
    ) -> Self {
        Self {
            target,
            cut_servers,
            current_name,
            requested_type,
            query_name,
            query_type,
            timeout,
            edns_enabled,
            cname_chain: Vec::new(),
        }
    }

    fn with_cname_chain(mut self, cname_chain: Vec<Record>) -> Self {
        self.cname_chain = cname_chain;
        self
    }

    /// Return the normalized DNS name that will be queried.
    ///
    /// # Returns
    ///
    /// Query name after applying the resolver's current minimization policy.
    pub fn query_name(&self) -> &str {
        &self.query_name
    }

    /// Return the DNS record type that will be queried.
    ///
    /// # Returns
    ///
    /// Query record type after applying QNAME minimization rules.
    pub fn query_type(&self) -> RecordType {
        self.query_type
    }

    /// Return the zone cut whose authorities will receive this request.
    ///
    /// # Returns
    ///
    /// Normalized zone cut name used for authority accounting.
    pub fn cut_name(&self) -> &str {
        &self.target.cut_name
    }

    /// Return the authority server addresses selected for this request.
    ///
    /// # Returns
    ///
    /// Destination IPv4 authority addresses after fanout capping.
    pub fn authority_servers(&self) -> &[Ipv4Addr] {
        &self.target.servers
    }

    /// Return the timeout selected for this authority batch.
    ///
    /// # Returns
    ///
    /// Per-batch timeout including non-TLD authority and dynamic timeout policy.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Return the number of authority servers in this batch.
    ///
    /// # Returns
    ///
    /// Destination authority count after fanout capping.
    pub fn server_count(&self) -> usize {
        self.target.servers.len()
    }

    /// Return whether EDNS0 will be enabled for this batch.
    ///
    /// # Returns
    ///
    /// `true` when this request should use the normal EDNS0 authority path.
    pub fn edns_enabled(&self) -> bool {
        self.edns_enabled
    }
}

/// Evented continuation produced by one nonterminal authority response.
#[derive(Debug, Clone)]
pub struct EventedAuthorityContinuation {
    request: EventedAuthorityRequest,
    network: NetworkCounters,
}

impl EventedAuthorityContinuation {
    fn new(request: EventedAuthorityRequest, network: NetworkCounters) -> Self {
        Self { request, network }
    }

    /// Return the next authority request to submit.
    ///
    /// # Returns
    ///
    /// Prepared evented request for the next resolver step.
    pub fn request(&self) -> &EventedAuthorityRequest {
        &self.request
    }

    /// Return network counters from the completed step.
    ///
    /// # Returns
    ///
    /// Network counters the evented domain scheduler should accumulate.
    pub fn network(&self) -> NetworkCounters {
        self.network
    }
}

/// Blocking resolver continuation for an evented response that needs unsupported logic.
#[derive(Debug, Clone)]
pub struct EventedBlockingContinuation {
    request: EventedAuthorityRequest,
    outcome: ResolveOutcome,
}

impl EventedBlockingContinuation {
    fn new(request: EventedAuthorityRequest, outcome: ResolveOutcome) -> Self {
        Self { request, outcome }
    }

    /// Return network counters already accumulated before blocking fallback.
    ///
    /// # Returns
    ///
    /// Packet and byte counters from completed evented resolver work.
    pub fn network(&self) -> NetworkCounters {
        self.outcome.network
    }

    fn add_network(&mut self, network: NetworkCounters) {
        add_network(&mut self.outcome.network, network);
    }
}

#[derive(Debug)]
struct PendingAuthorityResponse {
    cut_name: String,
    cut_score_hash: u64,
    cut_servers: Arc<Vec<NameServer>>,
    query_name: String,
    message: Message,
}

/// Semantic result of applying one evented authority response to a domain state.
#[derive(Debug)]
pub enum EventedAuthorityAction {
    /// The response completed the domain resolution.
    Complete(ResolveOutcome),
    /// The response advanced the resolver to another evented authority request.
    Continue(EventedAuthorityContinuation),
    /// The response requires resolver logic not yet moved to the evented path.
    NeedsBlockingResolver(EventedBlockingContinuation),
}

/// Domain-level result after applying one evented authority completion.
#[derive(Debug)]
pub enum EventedDomainAction {
    /// The domain has been resolved.
    Complete(ResolveOutcome),
    /// The state advanced to another evented authority request.
    Continue,
    /// The response requires resolver logic not yet moved to the evented path.
    NeedsBlockingResolver(EventedBlockingContinuation),
}

/// Evented resolver state for one domain.
#[derive(Debug, Clone)]
pub struct EventedDomainState {
    current_request: EventedAuthorityRequest,
    network: NetworkCounters,
    submitted_authorities: SmallVec<[SubmittedAuthorityBatch; 8]>,
}

#[derive(Debug, Clone)]
struct SubmittedAuthorityBatch {
    cut_name: String,
    query_name: String,
    query_type: RecordType,
    servers: ServerBatch,
}

impl SubmittedAuthorityBatch {
    fn matches_request_server(&self, request: &EventedAuthorityRequest, server: Ipv4Addr) -> bool {
        self.matches_server(
            &request.target.cut_name,
            &request.query_name,
            request.query_type,
            server,
        )
    }

    fn matches_server(
        &self,
        cut_name: &str,
        query_name: &str,
        query_type: RecordType,
        server: Ipv4Addr,
    ) -> bool {
        self.cut_name == cut_name
            && self.query_name == query_name
            && self.query_type == query_type
            && self.servers.iter().any(|seen| *seen == server)
    }
}

impl EventedDomainState {
    /// Start evented resolution for one domain.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver used to prepare the first authority request.
    /// * `qname` - Requested DNS name.
    /// * `qtype` - Requested DNS record type.
    ///
    /// # Returns
    ///
    /// Domain state with its first authority request prepared.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if the resolver cannot prepare the first request.
    pub fn start(
        resolver: &IterativeResolver,
        qname: &str,
        qtype: RecordType,
    ) -> Result<Self, ResolveError> {
        Ok(Self {
            current_request: resolver.prepare_evented_authority_request(qname, qtype)?,
            network: NetworkCounters::default(),
            submitted_authorities: SmallVec::new(),
        })
    }

    /// Return the current authority request that should be submitted.
    ///
    /// # Returns
    ///
    /// Current prepared authority request.
    pub fn current_request(&self) -> &EventedAuthorityRequest {
        &self.current_request
    }

    /// Return network counters accumulated by completed nonterminal steps.
    ///
    /// # Returns
    ///
    /// Network counters accumulated so far.
    pub fn network(&self) -> NetworkCounters {
        self.network
    }

    pub(crate) fn prepare_current_request_for_submit(
        &mut self,
        resolver: &IterativeResolver,
    ) -> Result<(), ResolveError> {
        let suppressed = self.suppress_current_request_duplicates();
        record_duplicate_suppression(resolver, suppressed);
        if self.current_request.target.servers.is_empty() {
            self.current_request = resolver.prepare_evented_retry_authority_request(
                &self.current_request,
                &self.submitted_authorities,
            )?;
        }
        if self.current_request.target.servers.is_empty() {
            return Err(ResolveError::Timeout);
        }
        Ok(())
    }

    /// Rebuild the pending authority request from the resolver's latest cut cache.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver containing the current delegation cache.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if no usable authority request can be prepared.
    pub(crate) fn refresh_current_request(
        &mut self,
        resolver: &IterativeResolver,
    ) -> Result<(), ResolveError> {
        let cname_chain = std::mem::take(&mut self.current_request.cname_chain);
        // A full-name request below the root may be an inconclusive probe's
        // fallback and must stay one; a root request was never probe-eligible.
        let registry_probe_allowed = self.current_request.query_name
            != self.current_request.current_name
            || self.current_request.target.cut_name == ".";
        self.current_request = resolver
            .prepare_evented_authority_request_with_probe(
                &self.current_request.current_name,
                self.current_request.requested_type,
                registry_probe_allowed,
            )?
            .with_cname_chain(cname_chain);
        Ok(())
    }

    /// Finish this domain from a cached registry NXDOMAIN covering its current name.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver holding the NXDOMAIN cuts.
    ///
    /// # Returns
    ///
    /// Final outcome including CNAME links and network already spent, or
    /// `None` when the current name still needs an authority query.
    pub(crate) fn cached_nxdomain(&self, resolver: &IterativeResolver) -> Option<ResolveOutcome> {
        let mut outcome = resolver.cached_nxdomain(
            &self.current_request.current_name,
            self.current_request.requested_type,
        )?;
        outcome.message =
            prepend_cname_chain(outcome.message, self.current_request.cname_chain.clone());
        add_network(&mut outcome.network, self.network);
        Some(outcome)
    }

    fn mark_current_request_submitted(&mut self) {
        self.submitted_authorities.push(SubmittedAuthorityBatch {
            cut_name: self.current_request.target.cut_name.clone(),
            query_name: self.current_request.query_name.clone(),
            query_type: self.current_request.query_type,
            servers: self.current_request.target.servers.clone(),
        });
    }

    pub(crate) fn restrict_current_request_servers(&mut self, servers: ServerBatch) {
        self.current_request.target.servers = servers;
    }

    fn suppress_current_request_duplicates(&mut self) -> usize {
        let before = self.current_request.target.servers.len();
        let cut_name = self.current_request.target.cut_name.clone();
        let query_name = self.current_request.query_name.clone();
        let query_type = self.current_request.query_type;
        self.current_request.target.servers.retain(|server| {
            !self
                .submitted_authorities
                .iter()
                .any(|batch| batch.matches_server(&cut_name, &query_name, query_type, *server))
        });
        before.saturating_sub(self.current_request.target.servers.len())
    }

    /// Apply one completed authority request to this domain state.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver used to interpret the authority response.
    /// * `outcome` - Accounted transport outcome for the current authority request.
    ///
    /// # Returns
    ///
    /// Domain-level evented action after applying the completion.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if response interpretation fails.
    pub fn complete_authority_request(
        &mut self,
        resolver: &IterativeResolver,
        outcome: ResolveOutcome,
    ) -> Result<EventedDomainAction, ResolveError> {
        match resolver.complete_evented_authority_request(self.current_request.clone(), outcome)? {
            EventedAuthorityAction::Complete(mut outcome) => {
                add_network(&mut outcome.network, self.network);
                Ok(EventedDomainAction::Complete(outcome))
            }
            EventedAuthorityAction::Continue(continuation) => {
                add_network(&mut self.network, continuation.network());
                self.current_request = continuation.request().clone();
                Ok(EventedDomainAction::Continue)
            }
            EventedAuthorityAction::NeedsBlockingResolver(mut continuation) => {
                continuation.add_network(self.network);
                Ok(EventedDomainAction::NeedsBlockingResolver(continuation))
            }
        }
    }
}

/// Result of applying a transport completion to an evented domain scheduler.
#[derive(Debug)]
pub enum EventedDomainSchedulerAction {
    /// The domain has been resolved.
    Complete(ResolveOutcome),
    /// The domain was advanced and resubmitted with this new transport handle.
    Pending(EventedAuthorityHandle),
    /// The domain requires resolver logic not yet moved to the evented path.
    NeedsBlockingResolver(EventedBlockingContinuation),
}

/// Result of applying a completion without immediately resubmitting the next step.
#[derive(Debug)]
pub enum EventedDomainDeferredAction {
    /// The domain has been resolved.
    Complete(ResolveOutcome),
    /// The domain advanced to another prepared authority request.
    Ready(EventedDomainState),
    /// The domain requires resolver logic not yet moved to the evented path.
    NeedsBlockingResolver(EventedBlockingContinuation),
}

/// Sequence-indexed evented domain scheduler state.
#[derive(Debug)]
pub struct EventedDomainScheduler {
    authority: EventedAuthorityTracker,
    domains: HashMap<u64, EventedDomainPending, ahash::RandomState>,
    /// Timers keyed by sequence. `domains[sequence].deadline` is authoritative;
    /// completed or rescheduled domains leave stale timers that are discarded
    /// lazily when they reach the top.
    deadlines: DeadlineHeap<u64>,
}

#[derive(Debug, Clone)]
struct EventedDomainPending {
    state: EventedDomainState,
    deadline: Instant,
}

#[derive(Debug, Clone, Copy)]
struct EventedDomainDeadline {
    sequence: u64,
}

impl EventedDomainScheduler {
    /// Build an empty evented domain scheduler.
    ///
    /// # Arguments
    ///
    /// * `capacity` - Expected maximum number of pending domains.
    ///
    /// # Returns
    ///
    /// Empty scheduler with maps sized for the requested capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            authority: EventedAuthorityTracker::with_capacity(capacity),
            domains: HashMap::with_capacity_and_hasher(capacity, ahash::RandomState::new()),
            deadlines: DeadlineHeap::with_capacity(capacity),
        }
    }

    /// Submit a domain state's current authority request.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver owning authority counters and cache state.
    /// * `client` - Evented DNS transport.
    /// * `state` - Domain state to submit.
    ///
    /// # Returns
    ///
    /// Transport handle for the submitted authority batch.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if the transport cannot queue the request.
    pub fn submit<C>(
        &mut self,
        resolver: &IterativeResolver,
        client: &C,
        mut state: EventedDomainState,
    ) -> Result<EventedAuthorityHandle, ResolveError>
    where
        C: EventedDnsQueryClient + ?Sized,
    {
        state.prepare_current_request_for_submit(resolver)?;
        let deadline = Instant::now() + state.current_request().timeout();
        let handle = resolver.submit_evented_authority_request(
            client,
            &mut self.authority,
            state.current_request().clone(),
        )?;
        state.mark_current_request_submitted();
        let sequence = handle.sequence();
        self.domains
            .insert(sequence, EventedDomainPending { state, deadline });
        self.deadlines.push(sequence, deadline);
        Ok(handle)
    }

    /// Apply one evented transport completion.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver used to account for and interpret the completion.
    /// * `client` - Evented DNS transport used to resubmit continued states.
    /// * `completion` - Transport completion drained from the evented client.
    ///
    /// # Returns
    ///
    /// `Some` when the completion matched a pending domain, otherwise `None`.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if accounting, interpretation, or resubmission fails.
    pub fn complete<C>(
        &mut self,
        resolver: &IterativeResolver,
        client: &C,
        completion: EventedQueryCompletion,
    ) -> Option<Result<EventedDomainSchedulerAction, ResolveError>>
    where
        C: EventedDnsQueryClient + ?Sized,
    {
        let sequence = completion.sequence;
        let accounted = self
            .authority
            .complete(resolver, sequence, completion.result)?;
        let pending = self.domains.remove(&sequence)?;
        let outcome = match accounted {
            Ok(outcome) => outcome,
            Err(source) => return Some(Err(source)),
        };
        let mut state = pending.state;
        let action = match state.complete_authority_request(resolver, outcome) {
            Ok(action) => action,
            Err(source) => return Some(Err(source)),
        };
        Some(match action {
            EventedDomainAction::Complete(outcome) => {
                Ok(EventedDomainSchedulerAction::Complete(outcome))
            }
            EventedDomainAction::Continue => self
                .submit(resolver, client, state)
                .map(EventedDomainSchedulerAction::Pending),
            EventedDomainAction::NeedsBlockingResolver(outcome) => {
                Ok(EventedDomainSchedulerAction::NeedsBlockingResolver(outcome))
            }
        })
    }

    /// Apply one evented completion and return any continued state unsent.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver used to account for and interpret the completion.
    /// * `completion` - Transport completion drained from the evented client.
    ///
    /// # Returns
    ///
    /// `Some` when the completion matched a pending domain, otherwise `None`.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if accounting or response interpretation fails.
    pub fn complete_deferred(
        &mut self,
        resolver: &IterativeResolver,
        completion: EventedQueryCompletion,
    ) -> Option<Result<EventedDomainDeferredAction, ResolveError>> {
        let sequence = completion.sequence;
        let accounted = self
            .authority
            .complete(resolver, sequence, completion.result)?;
        let pending = self.domains.remove(&sequence)?;
        let outcome = match accounted {
            Ok(outcome) => outcome,
            Err(source) => return Some(Err(source)),
        };
        let mut state = pending.state;
        let action = match state.complete_authority_request(resolver, outcome) {
            Ok(action) => action,
            Err(source) => return Some(Err(source)),
        };
        Some(match action {
            EventedDomainAction::Complete(outcome) => {
                Ok(EventedDomainDeferredAction::Complete(outcome))
            }
            EventedDomainAction::Continue => Ok(EventedDomainDeferredAction::Ready(state)),
            EventedDomainAction::NeedsBlockingResolver(outcome) => {
                Ok(EventedDomainDeferredAction::NeedsBlockingResolver(outcome))
            }
        })
    }

    /// Expire the oldest due evented domain.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver used to account for the timeout.
    /// * `now` - Current scheduler time.
    ///
    /// # Returns
    ///
    /// `Some` with the expired sequence and accounted action when a pending
    /// domain is due, otherwise `None`.
    pub fn expire_due(
        &mut self,
        resolver: &IterativeResolver,
        now: Instant,
    ) -> Option<(u64, Result<EventedDomainSchedulerAction, ResolveError>)> {
        let expired = self.pop_due_deadline(now)?;
        let Some(accounted) =
            self.authority
                .complete(resolver, expired.sequence, Err(ResolveError::Timeout))
        else {
            self.domains.remove(&expired.sequence);
            return Some((expired.sequence, Err(ResolveError::Timeout)));
        };
        let Some(pending) = self.domains.remove(&expired.sequence) else {
            return Some((expired.sequence, Err(ResolveError::Timeout)));
        };
        let outcome = match accounted {
            Ok(outcome) => outcome,
            Err(source) => return Some((expired.sequence, Err(source))),
        };
        let mut state = pending.state;
        let action = match state.complete_authority_request(resolver, outcome) {
            Ok(action) => action,
            Err(source) => return Some((expired.sequence, Err(source))),
        };
        Some((
            expired.sequence,
            match action {
                EventedDomainAction::Complete(outcome) => {
                    Ok(EventedDomainSchedulerAction::Complete(outcome))
                }
                EventedDomainAction::Continue => Err(ResolveError::Timeout),
                EventedDomainAction::NeedsBlockingResolver(outcome) => {
                    Ok(EventedDomainSchedulerAction::NeedsBlockingResolver(outcome))
                }
            },
        ))
    }

    pub(crate) fn expire_due_deferred(
        &mut self,
        resolver: &IterativeResolver,
        now: Instant,
    ) -> Option<(u64, Result<EventedDomainDeferredAction, ResolveError>)> {
        let expired = self.pop_due_deadline(now)?;
        let accounted =
            self.authority
                .complete(resolver, expired.sequence, Err(ResolveError::Timeout));
        let Some(pending) = self.domains.remove(&expired.sequence) else {
            return Some((expired.sequence, Err(ResolveError::Timeout)));
        };
        let mut state = pending.state;
        let outcome = match accounted {
            Some(Ok(outcome)) => outcome,
            Some(Err(ResolveError::Timeout)) => {
                return Some((
                    expired.sequence,
                    Ok(EventedDomainDeferredAction::Ready(state)),
                ));
            }
            Some(Err(source)) => return Some((expired.sequence, Err(source))),
            None => return Some((expired.sequence, Err(ResolveError::Timeout))),
        };
        let action = match state.complete_authority_request(resolver, outcome) {
            Ok(action) => action,
            Err(source) => return Some((expired.sequence, Err(source))),
        };
        Some((
            expired.sequence,
            match action {
                EventedDomainAction::Complete(outcome) => {
                    Ok(EventedDomainDeferredAction::Complete(outcome))
                }
                EventedDomainAction::Continue => Ok(EventedDomainDeferredAction::Ready(state)),
                EventedDomainAction::NeedsBlockingResolver(outcome) => {
                    Ok(EventedDomainDeferredAction::NeedsBlockingResolver(outcome))
                }
            },
        ))
    }

    pub(crate) fn force_timeout_one(&mut self, resolver: &IterativeResolver) -> Option<u64> {
        let sequence = self.domains.keys().next().copied()?;
        let _ = self
            .authority
            .complete(resolver, sequence, Err(ResolveError::Timeout));
        self.domains.remove(&sequence);
        Some(sequence)
    }

    fn pop_due_deadline(&mut self, now: Instant) -> Option<EventedDomainDeadline> {
        let domains = &self.domains;
        if let Some((sequence, _)) = self.deadlines.pop_due(now, |sequence, deadline| {
            domains
                .get(&sequence)
                .is_some_and(|pending| pending.deadline == deadline)
        }) {
            return Some(EventedDomainDeadline { sequence });
        }
        if self.deadlines.is_empty() {
            let orphaned = self.domains.keys().next().copied()?;
            self.domains.remove(&orphaned);
            return Some(EventedDomainDeadline { sequence: orphaned });
        }
        None
    }

    /// Return the number of pending evented domains.
    ///
    /// # Returns
    ///
    /// Current pending domain count.
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    /// Return whether no evented domains are pending.
    ///
    /// # Returns
    ///
    /// `true` when no domains are pending.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }
}

/// Pending evented authority batches keyed by transport completion sequence.
#[derive(Debug)]
pub struct EventedAuthorityTracker {
    pending: HashMap<u64, EventedAuthorityBatch, ahash::RandomState>,
}

impl EventedAuthorityTracker {
    /// Build a pending-batch tracker.
    ///
    /// # Arguments
    ///
    /// * `capacity` - Expected maximum number of simultaneously pending batches.
    ///
    /// # Returns
    ///
    /// Empty tracker sized for the caller's evented scheduler window.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            pending: HashMap::with_capacity_and_hasher(capacity, ahash::RandomState::new()),
        }
    }

    /// Insert a submitted evented authority batch and record query counters.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver owning the counters and authority-health cache.
    /// * `batch` - Evented authority batch returned by the transport submit path.
    ///
    /// # Returns
    ///
    /// `true` when inserted, or `false` if the sequence is already pending.
    pub fn insert(&mut self, resolver: &IterativeResolver, batch: EventedAuthorityBatch) -> bool {
        let sequence = batch.sequence();
        if self.pending.contains_key(&sequence) {
            return false;
        }
        let batch = resolver.register_evented_authority_batch(batch);
        self.pending.insert(sequence, batch);
        true
    }

    /// Complete a pending evented authority batch.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Resolver owning the counters and authority-health cache.
    /// * `sequence` - Transport completion sequence.
    /// * `result` - DNS result drained from the evented transport.
    ///
    /// # Returns
    ///
    /// `Some` with the accounted result when the sequence was pending, otherwise
    /// `None` for a stale or unrelated completion.
    pub fn complete(
        &mut self,
        resolver: &IterativeResolver,
        sequence: u64,
        result: Result<ResolveOutcome, ResolveError>,
    ) -> Option<Result<ResolveOutcome, ResolveError>> {
        let batch = self.pending.remove(&sequence)?;
        Some(resolver.complete_evented_authority_batch(batch, result))
    }

    /// Return the number of pending evented authority batches.
    ///
    /// # Returns
    ///
    /// Current pending batch count.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Return whether no evented authority batches are pending.
    ///
    /// # Returns
    ///
    /// `true` when the tracker has no pending batches.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Registry-proven nonexistent name. RFC 8020: nothing exists below it either.
#[derive(Debug, Clone)]
struct NxdomainCut {
    expires: Instant,
    /// SOA from the registry NXDOMAIN, replayed in synthesized answers.
    soa: Record,
}

/// What a registry's answer for a registrable-domain probe means for the
/// full name the probe stands in for.
#[derive(Debug)]
enum RegistryProbeStep {
    /// The registrable domain does not exist, so neither does the full name.
    Nxdomain(Message),
    /// The registry delegated the registrable domain; follow the referral.
    Referral,
    /// The probe was inconclusive; ask the same servers for the full name.
    FullQuery,
}

#[derive(Debug, Clone)]
struct ZoneCut {
    name: String,
    score_hash: u64,
    servers: Arc<Vec<NameServer>>,
    expires: Instant,
    hits: Arc<AtomicU64>,
}

impl ZoneCut {
    fn new(
        name: String,
        score_hash: u64,
        servers: Arc<Vec<NameServer>>,
        expires: Instant,
        priority: u64,
    ) -> Self {
        Self {
            name,
            score_hash,
            servers,
            expires,
            hits: Arc::new(AtomicU64::new(priority)),
        }
    }

    fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    fn priority(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
struct AddressSet {
    addrs: AddressBatch,
    expires: Instant,
}

#[derive(Debug, Clone, Copy)]
struct ScoredServerIp {
    ip: Ipv4Addr,
    score: f64,
    rank: usize,
}

type ScoredServerBatch = SmallVec<[ScoredServerIp; 16]>;
type OrderedServerBatch = SmallVec<[Ipv4Addr; 16]>;
type AddressBatch = SmallVec<[Ipv4Addr; 4]>;
type FastDashMap<K, V> = DashMap<K, V, ahash::RandomState>;
pub(crate) type FastHashSet<T> = HashSet<T, ahash::RandomState>;

#[derive(Debug)]
struct BackgroundAddressJob {
    zone: String,
    names: Vec<String>,
    depth_left: usize,
    base_visited: FastHashSet<String>,
    initial_servers: Vec<NameServer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ZoneAuthorityKey {
    zone_hash: u64,
    ip: Ipv4Addr,
}

impl ZoneAuthorityKey {
    fn new(zone_hash: u64, ip: Ipv4Addr) -> Self {
        Self { zone_hash, ip }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ServerScore {
    srtt: Option<Duration>,
    variance: Option<Duration>,
    consecutive_timeouts: u32,
    successes: u64,
    failures: u64,
    dead_until: Option<Instant>,
    /// Persisted `dead_until` of an authority loaded from the health sidecar.
    loaded_dead_until_unix: u64,
    /// Whether this run saw the authority time out or fail.
    dead_evidence: bool,
}

#[derive(Debug, Clone)]
struct Referral {
    zone: String,
    names: Vec<String>,
}

/// Iterative DNS resolver using built-in root hints.
pub struct IterativeResolver {
    max_depth: usize,
    cname_chase: bool,
    authority_fanout: usize,
    tld_authority_fanout: usize,
    auth_authority_fanout: usize,
    authority_timeout: Duration,
    auth_authority_timeout: Duration,
    dynamic_auth_timeout_enabled: bool,
    cut_coalesce_wait: Duration,
    referral_immediate_servers: usize,
    addr_coalesce_enabled: bool,
    addr_coalesce_wait: Duration,
    cached_addr_first_enabled: bool,
    final_retry_enabled: bool,
    plain_retry_enabled: bool,
    referral_timeout_fallback_enabled: bool,
    referral_address_timeout: Duration,
    referral_address_timeout_fallback_enabled: bool,
    referral_empty_fallback_enabled: bool,
    unknown_authority_score: f64,
    authority_cooldown_timeouts: u32,
    addr_background_enabled: bool,
    cut_cache: FastDashMap<String, ZoneCut>,
    nxdomain_cut_enabled: bool,
    /// Registry-proven nonexistent names; every name below them is NXDOMAIN.
    nxdomain_cuts: FastDashMap<String, NxdomainCut>,
    discovered_ns: FastDashMap<String, JsonDnsRecord>,
    addr_cache: FastDashMap<String, AddressSet>,
    inflight_cut_lookups: Mutex<FastHashSet<String>>,
    inflight_cut_cv: Condvar,
    inflight_addr_lookups: Mutex<FastHashSet<String>>,
    inflight_addr_cv: Condvar,
    background_addr_tx: Mutex<Option<Sender<BackgroundAddressJob>>>,
    background_addr_handles: Mutex<Vec<JoinHandle<()>>>,
    background_addr_stopping: AtomicBool,
    server_scores: FastDashMap<Ipv4Addr, ServerScore>,
    zone_rtt_enabled: bool,
    root_score_hash: u64,
    zone_server_scores: FastDashMap<ZoneAuthorityKey, ServerScore>,
    zone_score_names: FastDashMap<u64, String>,
    zone_breakers: FastDashMap<u64, ZoneBreaker>,
    /// Per Auth cut, when the next all-dead probe may be sent.
    dead_cut_probes: FastDashMap<u64, Instant>,
    zone_breaker_config: ZoneBreakerConfig,
    dead_zone_ttl: Duration,
    client: Arc<dyn DnsQueryClient>,
    tcp_client: Arc<dyn TcpDnsQueryClient>,
    stats: IterativeStats,
}

#[derive(Debug, Default)]
struct IterativeStats {
    queries: AtomicU64,
    responses: AtomicU64,
    query_errors: AtomicU64,
    timeouts: AtomicU64,
    root_queries: AtomicU64,
    tld_queries: AtomicU64,
    auth_queries: AtomicU64,
    root_responses: AtomicU64,
    tld_responses: AtomicU64,
    auth_responses: AtomicU64,
    root_query_timeouts: AtomicU64,
    tld_query_timeouts: AtomicU64,
    auth_query_timeouts: AtomicU64,
    referrals: AtomicU64,
    glue_hits: AtomicU64,
    glue_misses: AtomicU64,
    cut_cache_hits: AtomicU64,
    cut_cache_misses: AtomicU64,
    cut_cache_coalesced: AtomicU64,
    addr_cache_hits: AtomicU64,
    addr_cache_misses: AtomicU64,
    addr_coalesced: AtomicU64,
    addr_lookup_errors: AtomicU64,
    addr_lookup_skips: AtomicU64,
    addr_early_returns: AtomicU64,
    addr_immediate_servers: AtomicU64,
    addr_background_batches: AtomicU64,
    addr_background_servers: AtomicU64,
    addr_background_cut_updates: AtomicU64,
    addr_background_drops: AtomicU64,
    referral_timeout_fallbacks: AtomicU64,
    referral_cached_timeout_fallbacks: AtomicU64,
    referral_address_timeout_fallbacks: AtomicU64,
    referral_empty_fallbacks: AtomicU64,
    empty_referrals: AtomicU64,
    truncated: AtomicU64,
    tcp_attempts: AtomicU64,
    tcp_successes: AtomicU64,
    tcp_failures: AtomicU64,
    cname_stops: AtomicU64,
    cname_chases: AtomicU64,
    nxdomain: AtomicU64,
    nxdomain_cut_entries: AtomicU64,
    nxdomain_cut_hits: AtomicU64,
    registry_probe_nxdomains: AtomicU64,
    registry_probe_fallbacks: AtomicU64,
    nodata: AtomicU64,
    servfail: AtomicU64,
    refused: AtomicU64,
    depth_exceeded: AtomicU64,
    tx_payload_bytes: AtomicU64,
    rx_payload_bytes: AtomicU64,
    fanout_groups: AtomicU64,
    fanout_servers: AtomicU64,
    fanout_max: AtomicU64,
    authority_successes: AtomicU64,
    authority_timeouts: AtomicU64,
    authority_failures: AtomicU64,
    authority_dead_hits: AtomicU64,
    authority_dead_filtered: AtomicU64,
    authority_dead_cut_failures: AtomicU64,
    dynamic_auth_timeout_batches: AtomicU64,
    dynamic_auth_timeout_saved_nanos: AtomicU64,
    authority_retry_batches: AtomicU64,
    authority_retry_servers: AtomicU64,
    authority_retry_successes: AtomicU64,
    authority_retry_exhausted: AtomicU64,
    authority_duplicate_suppressed: AtomicU64,
    zone_breaker_opened: AtomicU64,
    zone_breaker_fast_failures: AtomicU64,
    zone_breaker_probes: AtomicU64,
    zone_breaker_closed: AtomicU64,
    zone_escalation_suppressed: AtomicU64,
}

impl IterativeResolver {
    /// Build an iterative resolver using a caller-provided DNS query engine.
    ///
    /// # Arguments
    ///
    /// * `config` - Runtime configuration.
    /// * `client` - AF_XDP-backed DNS query engine used for authority exchanges.
    ///
    /// # Returns
    ///
    /// Resolver with root hints loaded.
    pub fn with_client(config: &Config, client: Arc<dyn DnsQueryClient>) -> Self {
        Self::with_clients(config, client, Arc::new(SystemTcpDnsQueryClient))
    }

    fn with_clients(
        config: &Config,
        client: Arc<dyn DnsQueryClient>,
        tcp_client: Arc<dyn TcpDnsQueryClient>,
    ) -> Self {
        let root_score_hash = zone_score_hash(".");
        let resolver = Self {
            max_depth: config.iterative_max_depth,
            cname_chase: config.iterative_cname == "chase",
            authority_fanout: config.iterative_authority_fanout,
            tld_authority_fanout: effective_tld_authority_fanout(config),
            auth_authority_fanout: effective_auth_authority_fanout(config),
            authority_timeout: config.iterative_timeout,
            auth_authority_timeout: effective_auth_authority_timeout(config),
            dynamic_auth_timeout_enabled: config.iterative_dynamic_auth_timeout,
            cut_coalesce_wait: config
                .iterative_cut_coalesce_wait
                .min(config.iterative_timeout),
            referral_immediate_servers: config.iterative_referral_immediate_servers,
            addr_coalesce_enabled: config.iterative_addr_coalesce,
            addr_coalesce_wait: config
                .iterative_addr_coalesce_wait
                .min(config.iterative_timeout),
            cached_addr_first_enabled: experimental_cached_addr_first_enabled(),
            final_retry_enabled: experimental_final_retry_enabled(),
            plain_retry_enabled: experimental_plain_retry_enabled(),
            referral_timeout_fallback_enabled: referral_timeout_fallback_enabled(),
            referral_address_timeout: config.iterative_referral_address_timeout,
            referral_address_timeout_fallback_enabled: config
                .iterative_referral_address_timeout_fallback,
            referral_empty_fallback_enabled: referral_empty_fallback_enabled(),
            unknown_authority_score: config.iterative_unknown_authority_score,
            authority_cooldown_timeouts: config.iterative_authority_cooldown_timeouts.max(1),
            addr_background_enabled: address_background_enabled(),
            cut_cache: fast_dashmap(),
            nxdomain_cut_enabled: config.iterative_nxdomain_cut,
            nxdomain_cuts: fast_dashmap(),
            discovered_ns: fast_dashmap(),
            addr_cache: fast_dashmap(),
            inflight_cut_lookups: Mutex::new(fast_hashset()),
            inflight_cut_cv: Condvar::new(),
            inflight_addr_lookups: Mutex::new(fast_hashset()),
            inflight_addr_cv: Condvar::new(),
            background_addr_tx: Mutex::new(None),
            background_addr_handles: Mutex::new(Vec::new()),
            background_addr_stopping: AtomicBool::new(false),
            server_scores: fast_dashmap(),
            zone_rtt_enabled: config.iterative_zone_rtt,
            root_score_hash,
            zone_server_scores: fast_dashmap(),
            zone_score_names: fast_dashmap(),
            zone_breakers: fast_dashmap(),
            dead_cut_probes: fast_dashmap(),
            zone_breaker_config: ZoneBreakerConfig {
                min_timeouts: config.iterative_zone_breaker_min_timeouts,
                max_success_ratio: config.iterative_zone_breaker_max_success_ratio,
                probes: config.iterative_zone_breaker_probes.max(1),
                escalation_window: config.iterative_zone_escalation_window,
                escalation_min_timeouts: config.iterative_zone_escalation_min_timeouts,
                probe_stall: effective_auth_authority_timeout(config)
                    .saturating_mul(4)
                    .max(Duration::from_secs(1)),
            },
            dead_zone_ttl: config.iterative_dead_zone_ttl,
            client,
            tcp_client,
            stats: IterativeStats::default(),
        };
        resolver
            .zone_score_names
            .insert(root_score_hash, ".".to_owned());
        resolver
            .cut_cache
            .insert(".".to_owned(), root_zone_cut(DEFAULT_ZONE_TTL));
        resolver
    }

    /// Start bounded background workers that complete partial referral address sets.
    ///
    /// # Arguments
    ///
    /// * `self` - Shared resolver handle used by the background workers.
    pub(crate) fn start_background_address_workers(self: &Arc<Self>) {
        if !self.addr_background_enabled {
            return;
        }
        let mut tx_slot = self
            .background_addr_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if tx_slot.is_some() {
            return;
        }
        self.background_addr_stopping
            .store(false, Ordering::Relaxed);
        let (sender, receiver) = bounded(ADDR_BACKGROUND_QUEUE_CAPACITY);
        *tx_slot = Some(sender);
        drop(tx_slot);

        let worker_count = address_background_workers();
        let mut handles = self
            .background_addr_handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        handles.reserve(worker_count);
        for worker_index in 0..worker_count {
            let resolver = Arc::clone(self);
            let receiver = receiver.clone();
            let handle = thread::Builder::new()
                .name(format!("pugdns-addr-bg-{worker_index}"))
                .stack_size(ADDR_BACKGROUND_WORKER_STACK_SIZE)
                .spawn(move || resolver.run_background_address_worker(receiver));
            if let Ok(handle) = handle {
                handles.push(handle);
            }
        }
    }

    /// Stop background referral address workers without draining queued jobs.
    pub(crate) fn stop_background_address_workers(&self) {
        self.background_addr_stopping.store(true, Ordering::Relaxed);
        self.background_addr_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let mut handles = self
            .background_addr_handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }

    /// Resolve a DNS name iteratively.
    ///
    /// # Arguments
    ///
    /// * `qname` - Query name.
    /// * `qtype` - Requested record type.
    ///
    /// # Returns
    ///
    /// Final DNS response and aggregate counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` when the iterative walk cannot produce a response.
    pub fn resolve(&self, qname: &str, qtype: RecordType) -> Result<ResolveOutcome, ResolveError> {
        let mut visited = fast_hashset();
        self.resolve_with_fast_visited(qname, qtype, &mut visited)
    }

    /// Resolve a DNS name while reusing caller-owned traversal scratch space.
    ///
    /// # Arguments
    ///
    /// * `qname` - Query name.
    /// * `qtype` - Requested record type.
    /// * `visited` - Scratch set used to detect referral and CNAME cycles.
    ///
    /// # Returns
    ///
    /// Final DNS response and aggregate counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` when the iterative walk cannot produce a response.
    pub fn resolve_with_visited(
        &self,
        qname: &str,
        qtype: RecordType,
        visited: &mut HashSet<String>,
    ) -> Result<ResolveOutcome, ResolveError> {
        visited.clear();
        self.resolve_inner(qname, qtype, self.max_depth, visited)
    }

    /// Resolve a DNS name while reusing scanner-owned fast traversal scratch space.
    ///
    /// # Arguments
    ///
    /// * `qname` - Query name.
    /// * `qtype` - Requested record type.
    /// * `visited` - Scratch set used to detect referral and CNAME cycles.
    ///
    /// # Returns
    ///
    /// Final DNS response and aggregate counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` when the iterative walk cannot produce a response.
    pub(crate) fn resolve_with_fast_visited(
        &self,
        qname: &str,
        qtype: RecordType,
        visited: &mut FastHashSet<String>,
    ) -> Result<ResolveOutcome, ResolveError> {
        visited.clear();
        self.resolve_inner(qname, qtype, self.max_depth, visited)
    }

    /// Resolve an already-normalized DNS name while reusing scanner scratch space.
    ///
    /// # Arguments
    ///
    /// * `qname` - Fully-qualified name already normalized with `normalize_dns_name`.
    /// * `qtype` - Requested record type.
    /// * `visited` - Scratch set used to detect referral and CNAME cycles.
    ///
    /// # Returns
    ///
    /// Final DNS response and aggregate counters.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` when the iterative walk cannot produce a response.
    pub(crate) fn resolve_normalized_with_fast_visited(
        &self,
        qname: &str,
        qtype: RecordType,
        visited: &mut FastHashSet<String>,
    ) -> Result<ResolveOutcome, ResolveError> {
        visited.clear();
        self.resolve_inner_normalized(qname, qtype, self.max_depth, visited, None)
    }

    /// Resume blocking resolution from an evented authority response.
    ///
    /// # Arguments
    ///
    /// * `continuation` - Evented authority response and request metadata to resume from.
    /// * `visited` - Scratch set used to detect referral and CNAME cycles.
    ///
    /// # Returns
    ///
    /// Final DNS response and aggregate counters including completed evented work.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` when the resumed walk cannot produce a response.
    pub(crate) fn resolve_evented_blocking_continuation(
        &self,
        continuation: EventedBlockingContinuation,
        visited: &mut FastHashSet<String>,
    ) -> Result<ResolveOutcome, ResolveError> {
        visited.clear();
        let qname = continuation.request.current_name.clone();
        let qtype = continuation.request.requested_type;
        self.resolve_inner_owned_with_initial(
            qname,
            qtype,
            self.max_depth,
            visited,
            Some(continuation),
            None,
        )
    }

    /// Return a snapshot of resolver counters.
    ///
    /// # Returns
    ///
    /// Point-in-time iterative counters.
    pub fn snapshot(&self) -> IterativeSnapshot {
        let fanout_groups = self.stats.fanout_groups.load(Ordering::Relaxed);
        let fanout_servers = self.stats.fanout_servers.load(Ordering::Relaxed);
        let addr_early_returns = self.stats.addr_early_returns.load(Ordering::Relaxed);
        let addr_immediate_servers = self.stats.addr_immediate_servers.load(Ordering::Relaxed);
        IterativeSnapshot {
            queries: self.stats.queries.load(Ordering::Relaxed),
            responses: self.stats.responses.load(Ordering::Relaxed),
            query_errors: self.stats.query_errors.load(Ordering::Relaxed),
            timeouts: self.stats.timeouts.load(Ordering::Relaxed),
            root_queries: self.stats.root_queries.load(Ordering::Relaxed),
            tld_queries: self.stats.tld_queries.load(Ordering::Relaxed),
            auth_queries: self.stats.auth_queries.load(Ordering::Relaxed),
            root_responses: self.stats.root_responses.load(Ordering::Relaxed),
            tld_responses: self.stats.tld_responses.load(Ordering::Relaxed),
            auth_responses: self.stats.auth_responses.load(Ordering::Relaxed),
            root_query_timeouts: self.stats.root_query_timeouts.load(Ordering::Relaxed),
            tld_query_timeouts: self.stats.tld_query_timeouts.load(Ordering::Relaxed),
            auth_query_timeouts: self.stats.auth_query_timeouts.load(Ordering::Relaxed),
            referrals: self.stats.referrals.load(Ordering::Relaxed),
            glue_hits: self.stats.glue_hits.load(Ordering::Relaxed),
            glue_misses: self.stats.glue_misses.load(Ordering::Relaxed),
            cut_cache_hits: self.stats.cut_cache_hits.load(Ordering::Relaxed),
            cut_cache_misses: self.stats.cut_cache_misses.load(Ordering::Relaxed),
            cut_cache_coalesced: self.stats.cut_cache_coalesced.load(Ordering::Relaxed),
            addr_cache_hits: self.stats.addr_cache_hits.load(Ordering::Relaxed),
            addr_cache_misses: self.stats.addr_cache_misses.load(Ordering::Relaxed),
            addr_coalesced: self.stats.addr_coalesced.load(Ordering::Relaxed),
            addr_lookup_errors: self.stats.addr_lookup_errors.load(Ordering::Relaxed),
            addr_lookup_skips: self.stats.addr_lookup_skips.load(Ordering::Relaxed),
            addr_early_returns,
            addr_immediate_servers,
            addr_immediate_average: if addr_early_returns == 0 {
                0.0
            } else {
                addr_immediate_servers as f64 / addr_early_returns as f64
            },
            addr_background_batches: self.stats.addr_background_batches.load(Ordering::Relaxed),
            addr_background_servers: self.stats.addr_background_servers.load(Ordering::Relaxed),
            addr_background_cut_updates: self
                .stats
                .addr_background_cut_updates
                .load(Ordering::Relaxed),
            addr_background_drops: self.stats.addr_background_drops.load(Ordering::Relaxed),
            referral_timeout_fallbacks: self
                .stats
                .referral_timeout_fallbacks
                .load(Ordering::Relaxed),
            referral_cached_timeout_fallbacks: self
                .stats
                .referral_cached_timeout_fallbacks
                .load(Ordering::Relaxed),
            referral_address_timeout_fallbacks: self
                .stats
                .referral_address_timeout_fallbacks
                .load(Ordering::Relaxed),
            referral_empty_fallbacks: self.stats.referral_empty_fallbacks.load(Ordering::Relaxed),
            empty_referrals: self.stats.empty_referrals.load(Ordering::Relaxed),
            truncated: self.stats.truncated.load(Ordering::Relaxed),
            tcp_attempts: self.stats.tcp_attempts.load(Ordering::Relaxed),
            tcp_successes: self.stats.tcp_successes.load(Ordering::Relaxed),
            tcp_failures: self.stats.tcp_failures.load(Ordering::Relaxed),
            cname_stops: self.stats.cname_stops.load(Ordering::Relaxed),
            cname_chases: self.stats.cname_chases.load(Ordering::Relaxed),
            nxdomain: self.stats.nxdomain.load(Ordering::Relaxed),
            nxdomain_cut_entries: self.stats.nxdomain_cut_entries.load(Ordering::Relaxed),
            nxdomain_cut_hits: self.stats.nxdomain_cut_hits.load(Ordering::Relaxed),
            registry_probe_nxdomains: self.stats.registry_probe_nxdomains.load(Ordering::Relaxed),
            registry_probe_fallbacks: self.stats.registry_probe_fallbacks.load(Ordering::Relaxed),
            nodata: self.stats.nodata.load(Ordering::Relaxed),
            servfail: self.stats.servfail.load(Ordering::Relaxed),
            refused: self.stats.refused.load(Ordering::Relaxed),
            depth_exceeded: self.stats.depth_exceeded.load(Ordering::Relaxed),
            tx_payload_bytes: self.stats.tx_payload_bytes.load(Ordering::Relaxed),
            rx_payload_bytes: self.stats.rx_payload_bytes.load(Ordering::Relaxed),
            fanout_groups,
            fanout_servers,
            fanout_max: self.stats.fanout_max.load(Ordering::Relaxed),
            fanout_average: if fanout_groups == 0 {
                0.0
            } else {
                fanout_servers as f64 / fanout_groups as f64
            },
            authority_successes: self.stats.authority_successes.load(Ordering::Relaxed),
            authority_timeouts: self.stats.authority_timeouts.load(Ordering::Relaxed),
            authority_failures: self.stats.authority_failures.load(Ordering::Relaxed),
            authority_dead_hits: self.stats.authority_dead_hits.load(Ordering::Relaxed),
            authority_dead_filtered: self.stats.authority_dead_filtered.load(Ordering::Relaxed),
            authority_dead_cut_failures: self
                .stats
                .authority_dead_cut_failures
                .load(Ordering::Relaxed),
            authority_score_size: self.server_scores.len(),
            authority_cooldown_timeouts: self.authority_cooldown_timeouts,
            dynamic_auth_timeout_batches: self
                .stats
                .dynamic_auth_timeout_batches
                .load(Ordering::Relaxed),
            dynamic_auth_timeout_saved_nanos: self
                .stats
                .dynamic_auth_timeout_saved_nanos
                .load(Ordering::Relaxed),
            authority_retry_batches: self.stats.authority_retry_batches.load(Ordering::Relaxed),
            authority_retry_servers: self.stats.authority_retry_servers.load(Ordering::Relaxed),
            authority_retry_successes: self.stats.authority_retry_successes.load(Ordering::Relaxed),
            authority_retry_exhausted: self.stats.authority_retry_exhausted.load(Ordering::Relaxed),
            authority_duplicate_suppressed: self
                .stats
                .authority_duplicate_suppressed
                .load(Ordering::Relaxed),
            zone_breaker_opened: self.stats.zone_breaker_opened.load(Ordering::Relaxed),
            zone_breaker_fast_failures: self
                .stats
                .zone_breaker_fast_failures
                .load(Ordering::Relaxed),
            zone_breaker_probes: self.stats.zone_breaker_probes.load(Ordering::Relaxed),
            zone_breaker_closed: self.stats.zone_breaker_closed.load(Ordering::Relaxed),
            zone_escalation_suppressed: self
                .stats
                .zone_escalation_suppressed
                .load(Ordering::Relaxed),
            cut_cache_size: self.cut_cache.len(),
            addr_cache_size: self.addr_cache.len(),
            xdp_ring_records: 0,
            xdp_malformed_records: 0,
            xdp_ring_drops: 0,
            xdp_filtered_responses: 0,
            xdp_filter_mode: "none",
            xdp_stale_responses: 0,
            xdp_source_mismatches: 0,
            xdp_question_mismatches: 0,
            xdp_deferred_negative_responses: 0,
            xdp_returned_negative_responses: 0,
            xdp_engine_requests: 0,
            xdp_engine_completions: 0,
            xdp_engine_expirations: 0,
            xdp_engine_tx_drops: 0,
            xdp_engine_tx_stalls: 0,
            xdp_engine_tx_wait_failures: 0,
            xdp_engine_pending_high_water: 0,
            xdp_engine_request_backlog_high_water: 0,
            xdp_engine_request_batch: 0,
            xdp_engine_loops: 0,
            xdp_engine_polls: 0,
            xdp_engine_submit_nanos: 0,
            xdp_engine_submit_max_nanos: 0,
            xdp_engine_submit_calls: 0,
            xdp_engine_drain_nanos: 0,
            xdp_engine_drain_max_nanos: 0,
            xdp_engine_drain_calls: 0,
            xdp_engine_parse_nanos: 0,
            xdp_engine_parse_max_nanos: 0,
            xdp_engine_parse_calls: 0,
            xdp_engine_expire_nanos: 0,
            xdp_engine_expire_max_nanos: 0,
            xdp_engine_expire_calls: 0,
            xdp_client_waits: 0,
            xdp_client_wait_nanos: 0,
            xdp_client_wait_max_nanos: 0,
            xdp_client_wait_timeouts: 0,
            xdp_client_stale_responses: 0,
            xdp_client_spin_polls: 0,
            xdp_client_spin_hits: 0,
            xdp_client_spin_nanos: 0,
            xdp_client_spin_max_nanos: 0,
            xdp_client_send_wait_nanos: 0,
            xdp_client_send_wait_max_nanos: 0,
            fused_loop_iterations: 0,
            fused_domains_admitted: 0,
            fused_blocking_resumes: 0,
            fused_inline_restarts: 0,
            warm_cache_loaded: 0,
            warm_cache_written: 0,
            warm_cache_skipped: 0,
            health_sidecar_loaded: 0,
            health_sidecar_written: 0,
            authority_budget_admitted: 0,
            authority_budget_delayed: 0,
            authority_budget_denied: 0,
            authority_budget_ip_in_flight_high_water: 0,
            authority_budget_prefix_in_flight_high_water: 0,
            authority_budget_zone_in_flight_high_water: 0,
        }
    }

    /// Return NS records discovered while walking iterative authorities.
    ///
    /// # Returns
    ///
    /// Deduplicated NS records sorted by owner and target.
    pub fn discovered_ns_records(&self) -> Vec<JsonDnsRecord> {
        let mut records = self
            .discovered_ns
            .iter()
            .map(|entry| entry.value().clone())
            .collect::<Vec<_>>();
        records.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.data.cmp(&right.data))
        });
        records
    }

    /// Load unexpired zone cuts and nameserver addresses from a warm cache.
    ///
    /// # Arguments
    ///
    /// * `cache` - Warm cache parsed from disk.
    /// * `now` - Current wall-clock time for expiration conversion.
    ///
    /// # Returns
    ///
    /// Number of cache entries loaded into resolver-owned state.
    pub(crate) fn load_warm_cache(&self, cache: &WarmCache, now: SystemTime) -> usize {
        let now_unix = unix_seconds(now);
        let now_instant = Instant::now();
        let mut loaded = 0usize;
        for cut in cache.zone_cuts(now) {
            if cut.zone == "." || cut.servers.is_empty() {
                continue;
            }
            let servers = cut
                .servers
                .iter()
                .map(|server| NameServer::new(server.name.clone(), server.ip.octets()))
                .collect::<Vec<_>>();
            if servers.is_empty() {
                continue;
            }
            let ttl = Duration::from_secs(cut.expires_at_unix.saturating_sub(now_unix));
            let score_hash = self.remember_zone_score_name(&cut.zone);
            self.cut_cache.insert(
                cut.zone.clone(),
                ZoneCut::new(
                    cut.zone.clone(),
                    score_hash,
                    Arc::new(servers),
                    now_instant + ttl,
                    cut.priority,
                ),
            );
            loaded = loaded.saturating_add(1);
        }

        let mut grouped = HashMap::<String, AddressSet, ahash::RandomState>::with_hasher(
            ahash::RandomState::new(),
        );
        for address in cache.ns_address_entries(now) {
            let ttl = Duration::from_secs(address.expires_at_unix.saturating_sub(now_unix));
            let entry = grouped
                .entry(address.name.clone())
                .or_insert_with(|| AddressSet {
                    addrs: AddressBatch::new(),
                    expires: now_instant + ttl,
                });
            if !entry.addrs.contains(&address.ip) {
                entry.addrs.push(address.ip);
            }
            entry.expires = entry.expires.max(now_instant + ttl);
        }
        for (name, addresses) in grouped {
            self.addr_cache.insert(name, addresses);
            loaded = loaded.saturating_add(1);
        }
        for health in cache.authority_health_entries(now) {
            let score = server_score_from_warm_health(health, now_unix, now_instant);
            if health.zone == "." {
                self.server_scores.insert(health.ip, score);
            } else {
                let zone = normalize_dns_name(&health.zone);
                let key = ZoneAuthorityKey::new(self.remember_zone_score_name(&zone), health.ip);
                self.zone_server_scores.insert(key, score);
            }
            loaded = loaded.saturating_add(1);
        }
        loaded
    }

    /// Export resolver metadata that is safe to persist across runs.
    ///
    /// # Arguments
    ///
    /// * `now` - Current wall-clock time used to convert monotonic TTLs.
    ///
    /// # Returns
    ///
    /// Warm cache containing zone cuts, nameserver addresses, and authority health.
    pub(crate) fn export_warm_cache(&self, now: SystemTime) -> WarmCache {
        let now_instant = Instant::now();
        let mut cache = WarmCache::default();
        for entry in &self.cut_cache {
            let cut = entry.value();
            if cut.name == "." {
                continue;
            }
            let ttl = cut
                .expires
                .checked_duration_since(now_instant)
                .unwrap_or(Duration::ZERO);
            if ttl == Duration::ZERO {
                continue;
            }
            let servers = cut
                .servers
                .iter()
                .map(|server| WarmNameServer::new(server.name(), Ipv4Addr::from(server.ip())))
                .collect::<Vec<_>>();
            if !servers.is_empty() {
                cache.push_unique_zone_cut(cut.name.clone(), servers, cut.priority(), now + ttl);
            }
        }
        for entry in &self.addr_cache {
            let ttl = entry
                .expires
                .checked_duration_since(now_instant)
                .unwrap_or(Duration::ZERO);
            if ttl == Duration::ZERO {
                continue;
            }
            for ip in &entry.addrs {
                cache.push_unique_ns_address(entry.key().clone(), *ip, now + ttl);
            }
        }
        for entry in &self.server_scores {
            if self.zone_rtt_enabled && !is_root_hint_ip(*entry.key()) {
                continue;
            }
            if let Some(health) =
                warm_health_from_score(".", *entry.key(), entry.value(), now, now_instant)
            {
                cache.push_unique_authority_health(health);
            }
        }
        for entry in &self.zone_server_scores {
            let Some(zone) = self.zone_score_names.get(&entry.key().zone_hash) else {
                continue;
            };
            if zone.as_str() == "." {
                continue;
            }
            if let Some(health) = warm_health_from_score(
                zone.as_str(),
                entry.key().ip,
                entry.value(),
                now,
                now_instant,
            ) {
                cache.push_unique_authority_health(health);
            }
        }
        cache
    }

    /// Restore dead zones and dead authorities from the health sidecar.
    ///
    /// Loaded zones start with an open breaker, so they are probed with the
    /// normal probe budget and close as soon as the zone answers again. Loaded
    /// authorities keep their timeout streak and cool down for at most the
    /// regular maximum cooldown; their persisted expiry is remembered so export
    /// carries it over instead of re-arming an authority this run never probed.
    ///
    /// # Arguments
    ///
    /// * `sidecar` - Parsed health sidecar.
    /// * `now` - Current wall-clock time for expiration conversion.
    ///
    /// # Returns
    ///
    /// Number of sidecar entries applied.
    pub(crate) fn load_health_sidecar(&self, sidecar: &HealthSidecar, now: SystemTime) -> usize {
        let now_unix = unix_seconds(now);
        let now_instant = Instant::now();
        let mut loaded = 0usize;
        if self.zone_breaker_config.enabled() {
            for dead_zone in &sidecar.zones {
                if dead_zone.dead_until_unix <= now_unix {
                    continue;
                }
                let zone = normalize_dns_name(&dead_zone.zone);
                if query_zone_kind(&zone) != QueryZoneKind::Auth {
                    continue;
                }
                let score_hash = self.remember_zone_score_name(&zone);
                self.zone_breakers.insert(
                    score_hash,
                    ZoneBreaker::loaded_open(dead_zone.dead_until_unix),
                );
                loaded = loaded.saturating_add(1);
            }
        }
        let streak_cap = self
            .authority_cooldown_timeouts
            .saturating_add(MAX_TIMEOUT_STREAK_OVER_COOLDOWN);
        for authority in &sidecar.authorities {
            let Some(remaining) = authority
                .dead_until_unix
                .checked_sub(now_unix)
                .filter(|seconds| *seconds > 0)
            else {
                continue;
            };
            let dead_until =
                now_instant + Duration::from_secs(remaining).min(MAX_AUTHORITY_COOLDOWN);
            let streak = authority.consecutive_timeouts.min(streak_cap);
            let restore = |score: &mut ServerScore| {
                score.consecutive_timeouts = score.consecutive_timeouts.max(streak);
                score.loaded_dead_until_unix =
                    score.loaded_dead_until_unix.max(authority.dead_until_unix);
                score.dead_until = Some(
                    score
                        .dead_until
                        .map_or(dead_until, |current| current.max(dead_until)),
                );
            };
            let zone = normalize_dns_name(&authority.zone);
            if zone == "." {
                restore(&mut self.server_scores.entry(authority.ip).or_default());
            } else {
                let key = ZoneAuthorityKey::new(self.remember_zone_score_name(&zone), authority.ip);
                restore(&mut self.zone_server_scores.entry(key).or_default());
            }
            loaded = loaded.saturating_add(1);
        }
        loaded
    }

    /// Export open zone breakers and persistently timing-out authorities.
    ///
    /// # Arguments
    ///
    /// * `now` - Current wall-clock time used for the record expiry.
    ///
    /// # Returns
    ///
    /// Health sidecar. Zones and authorities seen dead in this run expire after
    /// the dead-zone TTL; restored ones that saw no new timeout or failure keep
    /// their loaded expiry, so a stale record lapses instead of renewing itself.
    pub(crate) fn export_health_sidecar(&self, now: SystemTime) -> HealthSidecar {
        let now_unix = unix_seconds(now);
        let dead_until_unix = now_unix.saturating_add(self.dead_zone_ttl.as_secs());
        let mut sidecar = HealthSidecar::default();
        for entry in &self.zone_breakers {
            let Some(until) = entry.value().persist_until(now_unix, self.dead_zone_ttl) else {
                continue;
            };
            let Some(zone) = self.zone_score_names.get(entry.key()) else {
                continue;
            };
            sidecar.zones.push(SidecarDeadZone {
                zone: zone.clone(),
                dead_until_unix: until,
            });
        }
        let dead_streak = self
            .authority_cooldown_timeouts
            .saturating_add(SIDECAR_TIMEOUT_STREAK_OVER_COOLDOWN);
        // Re-arming every high-streak authority renewed a dead in-addr.arpa
        // cut on each exit with zero probes; PTR sweep chunks showed queries=0
        // and authority_dead_filtered=1.2M from 2026-09-30 22:46Z.
        let persist_until = |score: &ServerScore| {
            if score.consecutive_timeouts < dead_streak {
                return None;
            }
            let until = if score.dead_evidence {
                dead_until_unix
            } else {
                score.loaded_dead_until_unix
            };
            (until > now_unix).then_some(until)
        };
        if self.zone_rtt_enabled {
            for entry in &self.zone_server_scores {
                if entry.key().zone_hash == self.root_score_hash {
                    continue;
                }
                let Some(until) = persist_until(entry.value()) else {
                    continue;
                };
                let Some(zone) = self.zone_score_names.get(&entry.key().zone_hash) else {
                    continue;
                };
                sidecar.authorities.push(SidecarDeadAuthority {
                    zone: zone.clone(),
                    ip: entry.key().ip,
                    consecutive_timeouts: entry.value().consecutive_timeouts,
                    dead_until_unix: until,
                });
            }
        } else {
            for entry in &self.server_scores {
                let Some(until) = persist_until(entry.value()) else {
                    continue;
                };
                sidecar.authorities.push(SidecarDeadAuthority {
                    zone: ".".to_owned(),
                    ip: *entry.key(),
                    consecutive_timeouts: entry.value().consecutive_timeouts,
                    dead_until_unix: until,
                });
            }
        }
        sidecar
    }

    fn resolve_inner<S>(
        &self,
        qname: &str,
        qtype: RecordType,
        depth_left: usize,
        visited: &mut HashSet<String, S>,
    ) -> Result<ResolveOutcome, ResolveError>
    where
        S: BuildHasher,
    {
        let original = normalize_dns_name(qname);
        self.resolve_inner_owned_with_initial(original, qtype, depth_left, visited, None, None)
    }

    fn resolve_inner_normalized<S>(
        &self,
        qname: &str,
        qtype: RecordType,
        depth_left: usize,
        visited: &mut HashSet<String, S>,
        deadline: Option<Instant>,
    ) -> Result<ResolveOutcome, ResolveError>
    where
        S: BuildHasher,
    {
        self.resolve_inner_owned_with_initial(
            qname.to_owned(),
            qtype,
            depth_left,
            visited,
            None,
            deadline,
        )
    }

    fn resolve_inner_owned_with_initial<S>(
        &self,
        original: String,
        qtype: RecordType,
        depth_left: usize,
        visited: &mut HashSet<String, S>,
        initial: Option<EventedBlockingContinuation>,
        deadline: Option<Instant>,
    ) -> Result<ResolveOutcome, ResolveError>
    where
        S: BuildHasher,
    {
        if depth_left == 0 {
            self.stats.depth_exceeded.fetch_add(1, Ordering::Relaxed);
            return Err(ResolveError::DepthExceeded(original));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(ResolveError::Timeout);
        }
        if !visited.insert(stack_key(&original, qtype)) {
            self.stats.depth_exceeded.fetch_add(1, Ordering::Relaxed);
            return Err(ResolveError::DepthExceeded(original));
        }

        let mut qname = original.clone();
        let mut total_network = NetworkCounters::default();
        let mut cname_chain = Vec::new();
        let mut referral_timeout_fallback = None;
        // A resumed full-name request below the root may be an inconclusive
        // probe's fallback, so the blocking loop must not probe that name again.
        let mut registry_probe_allowed = initial.as_ref().is_none_or(|continuation| {
            continuation.request.query_name != continuation.request.current_name
                || continuation.request.target.cut_name == "."
        });
        let mut pending_response = initial
            .map(|mut continuation| {
                cname_chain = std::mem::take(&mut continuation.request.cname_chain);
                if continuation.outcome.message.metadata.truncation {
                    continuation.outcome = self.complete_tcp_fallback(
                        continuation.outcome,
                        &continuation.request.query_name,
                        continuation.request.query_type,
                        continuation.request.timeout,
                    )?;
                }
                add_network(&mut total_network, continuation.outcome.network);
                Ok::<PendingAuthorityResponse, ResolveError>(PendingAuthorityResponse {
                    cut_name: continuation.request.target.cut_name,
                    cut_score_hash: continuation.request.target.cut_score_hash,
                    cut_servers: continuation.request.cut_servers,
                    query_name: continuation.request.query_name,
                    message: continuation.outcome.message,
                })
            })
            .transpose()?;
        for _ in 0..depth_left {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(ResolveError::Timeout);
            }
            let (cut_name, _cut_score_hash, cut_servers, query_name, message) =
                if let Some(response) = pending_response.take() {
                    (
                        response.cut_name,
                        response.cut_score_hash,
                        response.cut_servers,
                        response.query_name,
                        response.message,
                    )
                } else {
                    if let Some(outcome) = self.cached_nxdomain(&qname, qtype) {
                        return Ok(chained_outcome(outcome.message, &mut cname_chain, total_network));
                    }
                    let cut = self.find_best_cut(&qname);
                    let (cut_lookup_guard, waited_for_cut) =
                        if self.cut_coalesce_wait > Duration::ZERO {
                            let lookup_key = next_cut_lookup_key(&cut.name, &qname);
                            self.acquire_cut_lookup(lookup_key.as_deref())
                        } else {
                            (None, false)
                        };
                    if waited_for_cut {
                        let refreshed = self.find_best_cut(&qname);
                        if refreshed.name != cut.name {
                            continue;
                        }
                    }
                    let _cut_lookup_guard = cut_lookup_guard;
                    let servers = self.ordered_server_ips(&cut, &qname)?;
                    let (query_name, query_type) =
                        self.query_for_cut(&qname, qtype, &cut.name, registry_probe_allowed);
                    let outcome = match self.query_cut(
                        &cut.name,
                        cut.score_hash,
                        &query_name,
                        query_type,
                        &servers,
                        deadline,
                    ) {
                        Ok(outcome) => outcome,
                        Err(ResolveError::Timeout)
                            if self.referral_timeout_fallback_enabled
                                && query_zone_kind(&cut.name) == QueryZoneKind::Auth =>
                        {
                            if let Some(message) = referral_timeout_fallback.take() {
                                self.stats
                                    .referral_timeout_fallbacks
                                    .fetch_add(1, Ordering::Relaxed);
                                return Ok(chained_outcome(message, &mut cname_chain, total_network));
                            }
                            if let Some(message) = cached_referral_response(&cut, &qname, qtype) {
                                self.stats
                                    .referral_cached_timeout_fallbacks
                                    .fetch_add(1, Ordering::Relaxed);
                                return Ok(chained_outcome(message, &mut cname_chain, total_network));
                            }
                            return Err(ResolveError::Timeout);
                        }
                        Err(source) => return Err(source),
                    };
                    add_network(&mut total_network, outcome.network);
                    (
                        cut.name,
                        cut.score_hash,
                        cut.servers.clone(),
                        query_name,
                        outcome.message,
                    )
                };
            if query_name != qname && is_positive_minimized_response(&message, &query_name) {
                let score_hash = self.remember_zone_score_name(&query_name);
                self.cut_cache.insert(
                    query_name.clone(),
                    ZoneCut::new(
                        query_name,
                        score_hash,
                        cut_servers,
                        Instant::now() + DEFAULT_ZONE_TTL,
                        1,
                    ),
                );
                continue;
            }
            if query_name != qname {
                match self.interpret_registry_probe(
                    &cut_name,
                    &cut_servers,
                    &query_name,
                    &qname,
                    qtype,
                    &message,
                ) {
                    RegistryProbeStep::Nxdomain(message) => {
                        self.classify_response(&message, false);
                        return Ok(chained_outcome(message, &mut cname_chain, total_network));
                    }
                    RegistryProbeStep::Referral => {}
                    RegistryProbeStep::FullQuery => {
                        registry_probe_allowed = false;
                        continue;
                    }
                }
            } else if message.metadata.response_code == ResponseCode::NXDomain {
                self.record_nxdomain_cut(&cut_name, &query_name, &message);
            }
            let has_requested_answer = has_answer_normalized(&message, &qname, qtype);
            self.classify_response(&message, has_requested_answer);

            if is_terminal_response(&message, has_requested_answer) {
                return Ok(chained_outcome(message, &mut cname_chain, total_network));
            }
            match self.cname_step(&message, &qname, qtype, &cname_chain) {
                Some(CnameStep::Finish) => {
                    return Ok(chained_outcome(message, &mut cname_chain, total_network));
                }
                Some(CnameStep::Chase { target, records }) => {
                    cname_chain.extend(records);
                    qname = target;
                    registry_probe_allowed = true;
                    // A stored referral belongs to the previous chain name.
                    referral_timeout_fallback = None;
                    continue;
                }
                None => {}
            }

            let referral = match self.build_referral_cut(
                &qname,
                &cut_name,
                &message,
                depth_left - 1,
                visited,
                deadline,
            ) {
                Ok(Some(referral)) => referral,
                Ok(None) => {
                    return Ok(chained_outcome(message, &mut cname_chain, total_network));
                }
                Err(ResolveError::EmptyReferral(_)) if self.referral_empty_fallback_enabled => {
                    self.stats
                        .referral_empty_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(chained_outcome(message, &mut cname_chain, total_network));
                }
                Err(ResolveError::Timeout) if self.referral_address_timeout_fallback_enabled => {
                    self.stats
                        .referral_address_timeout_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(chained_outcome(message, &mut cname_chain, total_network));
                }
                Err(source) => return Err(source),
            };
            if self.referral_timeout_fallback_enabled {
                referral_timeout_fallback = Some(message);
            }
            self.cut_cache.insert(referral.name.clone(), referral);
        }

        self.stats.depth_exceeded.fetch_add(1, Ordering::Relaxed);
        Err(ResolveError::DepthExceeded(original))
    }

    fn find_best_cut(&self, qname: &str) -> ZoneCut {
        let now = Instant::now();
        let mut best = None;
        for_each_normalized_candidate_suffix(qname, |candidate| {
            if let Some(cut) = self.cut_cache.get(candidate) {
                if cut.expires > now {
                    self.stats.cut_cache_hits.fetch_add(1, Ordering::Relaxed);
                    cut.record_hit();
                    best = Some(cut.clone());
                    return false;
                }
                drop(cut);
                self.cut_cache.remove(candidate);
            }
            true
        });
        if let Some(cut) = best {
            return cut;
        }
        self.stats.cut_cache_misses.fetch_add(1, Ordering::Relaxed);
        root_zone_cut(DEFAULT_ZONE_TTL)
    }

    fn acquire_cut_lookup(&self, key: Option<&str>) -> (Option<CutLookupGuard<'_>>, bool) {
        if self.cut_coalesce_wait == Duration::ZERO {
            return (None, false);
        }
        let Some(key) = key else {
            return (None, false);
        };

        let mut in_flight = lock_lookup_set(&self.inflight_cut_lookups);
        if in_flight.insert(key.to_owned()) {
            return (
                Some(CutLookupGuard {
                    resolver: self,
                    key: Some(key.to_owned()),
                }),
                false,
            );
        }

        let wait_started = Instant::now();
        let wait_limit = self.cut_coalesce_wait;
        while in_flight.contains(key) {
            let elapsed = wait_started.elapsed();
            if elapsed >= wait_limit {
                return (None, false);
            }
            let remaining = wait_limit - elapsed;
            let wait_result = self.inflight_cut_cv.wait_timeout(in_flight, remaining);
            let (guard, timeout) = match wait_result {
                Ok(result) => result,
                Err(poisoned) => poisoned.into_inner(),
            };
            in_flight = guard;
            if timeout.timed_out() {
                return (None, false);
            }
        }
        self.stats
            .cut_cache_coalesced
            .fetch_add(1, Ordering::Relaxed);
        (None, true)
    }

    fn acquire_addr_lookup(&self, key: &str) -> (Option<AddrLookupGuard<'_>>, bool) {
        let mut in_flight = lock_lookup_set(&self.inflight_addr_lookups);
        if in_flight.insert(key.to_owned()) {
            return (
                Some(AddrLookupGuard {
                    resolver: self,
                    key: Some(key.to_owned()),
                }),
                false,
            );
        }

        let wait_started = Instant::now();
        let wait_limit = self.addr_coalesce_wait.min(self.authority_timeout);
        while in_flight.contains(key) {
            let elapsed = wait_started.elapsed();
            if elapsed >= wait_limit {
                return (None, false);
            }
            let remaining = wait_limit - elapsed;
            let wait_result = self.inflight_addr_cv.wait_timeout(in_flight, remaining);
            let (guard, timeout) = match wait_result {
                Ok(result) => result,
                Err(poisoned) => poisoned.into_inner(),
            };
            in_flight = guard;
            if timeout.timed_out() {
                return (None, false);
            }
        }
        self.stats.addr_coalesced.fetch_add(1, Ordering::Relaxed);
        (None, true)
    }

    fn cached_authority_addresses(&self, ns_name: &str) -> Option<AddressBatch> {
        let now = Instant::now();
        if let Some(cached) = self.addr_cache.get(ns_name) {
            if cached.expires > now {
                self.stats.addr_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(cached.addrs.clone());
            }
            drop(cached);
            self.addr_cache.remove(ns_name);
        }
        None
    }

    fn ordered_server_ips(
        &self,
        cut: &ZoneCut,
        qname: &str,
    ) -> Result<OrderedServerBatch, ResolveError> {
        if cut.servers.is_empty() {
            return Err(ResolveError::NoAuthorities(cut.name.clone()));
        }
        let server_count = cut.servers.len();
        let now = Instant::now();
        let cut_kind = query_zone_kind(&cut.name);
        let admission = if cut_kind == QueryZoneKind::Auth {
            self.zone_breaker_admission(cut.score_hash, now)
        } else {
            ZoneAdmission::Allow
        };
        if admission == ZoneAdmission::Reject {
            self.record_zone_breaker_fast_failure();
            return Err(ResolveError::Timeout);
        }
        let dead_count = cut
            .servers
            .iter()
            .filter(|server| {
                self.authority_dead_until(cut.score_hash, Ipv4Addr::from(server.ip()), now)
                    .is_some()
            })
            .count();
        let mut filter_dead = true;
        if dead_count > 0 {
            self.stats
                .authority_dead_filtered
                .fetch_add(dead_count as u64, Ordering::Relaxed);
            if dead_count == server_count {
                if cut_kind != QueryZoneKind::Auth {
                    return Ok(self.rotated_parent_probe_server_ips(cut, qname));
                }
                if admission != ZoneAdmission::Probe {
                    // Failing fast without a single query kept a sidecar-restored
                    // dead cut dead for the whole run (PTR sweep queries=0 from
                    // 2026-09-30 22:46Z), so one authority is still probed.
                    if self.try_acquire_dead_cut_probe(cut.score_hash, now) {
                        return Ok(self.dead_cut_probe_server_ip(cut, qname, now));
                    }
                    self.stats
                        .authority_dead_cut_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(ResolveError::Timeout);
                }
                // Probes of an open breaker are how a recovered zone is
                // noticed, so they still go to cooling-down authorities.
                filter_dead = false;
            }
        }
        let batch_size = self.authority_batch_size_for_cut(&cut.name, server_count);
        if batch_size < server_count {
            return Ok(self.bounded_ordered_server_ips(cut, qname, batch_size, now, filter_dead));
        }

        Ok(self.fully_scored_server_ips(cut, qname, server_count, now, filter_dead))
    }

    fn fully_scored_server_ips(
        &self,
        cut: &ZoneCut,
        qname: &str,
        server_count: usize,
        now: Instant,
        filter_dead: bool,
    ) -> OrderedServerBatch {
        let tie_offset = authority_tie_offset(qname, server_count);
        let mut scored = ScoredServerBatch::with_capacity(server_count);
        for (index, server) in cut.servers.iter().enumerate() {
            let ip = Ipv4Addr::from(server.ip());
            if filter_dead && self.authority_dead_until(cut.score_hash, ip, now).is_some() {
                continue;
            }
            scored.push(ScoredServerIp {
                ip,
                score: self.authority_score(cut.score_hash, ip, now),
                rank: rotated_authority_rank(index, tie_offset, server_count),
            });
        }
        scored.sort_unstable_by(|left, right| {
            if left.score > right.score {
                std::cmp::Ordering::Less
            } else if left.score < right.score {
                std::cmp::Ordering::Greater
            } else {
                left.rank.cmp(&right.rank)
            }
        });
        let mut ips = OrderedServerBatch::with_capacity(server_count);
        ips.extend(scored.into_iter().map(|server| server.ip));
        ips
    }

    fn bounded_ordered_server_ips(
        &self,
        cut: &ZoneCut,
        qname: &str,
        batch_size: usize,
        now: Instant,
        filter_dead: bool,
    ) -> OrderedServerBatch {
        let servers = cut.servers.as_slice();
        let tie_offset = authority_tie_offset(qname, servers.len());
        let mut scored = ScoredServerBatch::with_capacity(servers.len());
        for (index, server) in servers.iter().enumerate() {
            let ip = Ipv4Addr::from(server.ip());
            if filter_dead && self.authority_dead_until(cut.score_hash, ip, now).is_some() {
                continue;
            }
            scored.push(ScoredServerIp {
                ip,
                score: self.authority_score(cut.score_hash, ip, now),
                rank: rotated_authority_rank(index, tie_offset, servers.len()),
            });
        }
        scored.sort_unstable_by(|left, right| {
            if left.score > right.score {
                std::cmp::Ordering::Less
            } else if left.score < right.score {
                std::cmp::Ordering::Greater
            } else {
                left.rank.cmp(&right.rank)
            }
        });
        let mut ips = OrderedServerBatch::with_capacity(servers.len());
        ips.extend(scored.iter().take(batch_size).map(|server| server.ip));
        for rank in 0..servers.len() {
            let index = if tie_offset == 0 {
                rank
            } else {
                (rank + tie_offset) % servers.len()
            };
            let ip = Ipv4Addr::from(servers[index].ip());
            if filter_dead && self.authority_dead_until(cut.score_hash, ip, now).is_some() {
                continue;
            }
            if !ips.iter().any(|selected_ip| *selected_ip == ip) {
                ips.push(ip);
            }
        }
        ips
    }

    fn rotated_parent_probe_server_ips(&self, cut: &ZoneCut, qname: &str) -> OrderedServerBatch {
        let server_count = cut.servers.len();
        let probe_count = ALL_DEAD_PARENT_PROBE_SERVERS.min(server_count);
        let tie_offset = authority_tie_offset(qname, server_count);
        let mut ips = OrderedServerBatch::with_capacity(probe_count);
        for offset in 0..probe_count {
            let index = (tie_offset + offset) % server_count;
            ips.push(Ipv4Addr::from(cut.servers[index].ip()));
        }
        ips
    }

    /// Reserve the single probe slot of an Auth cut whose authorities are all dead.
    ///
    /// The slot frees after the breaker probe stall, which outlasts a probe
    /// batch including its retries, so at most one probe per cut is in flight.
    fn try_acquire_dead_cut_probe(&self, cut_score_hash: u64, now: Instant) -> bool {
        let mut next_probe = self.dead_cut_probes.entry(cut_score_hash).or_insert(now);
        if *next_probe > now {
            return false;
        }
        *next_probe = now + self.zone_breaker_config.probe_stall;
        true
    }

    /// Authority of an all-dead cut whose cooldown ends first, i.e. the one that
    /// failed least recently or has the shortest timeout streak.
    fn dead_cut_probe_server_ip(&self, cut: &ZoneCut, qname: &str, now: Instant) -> OrderedServerBatch {
        let server_count = cut.servers.len();
        let tie_offset = authority_tie_offset(qname, server_count);
        let mut best: Option<(Instant, usize, Ipv4Addr)> = None;
        for (index, server) in cut.servers.iter().enumerate() {
            let ip = Ipv4Addr::from(server.ip());
            let dead_until = self.authority_dead_until(cut.score_hash, ip, now).unwrap_or(now);
            let rank = rotated_authority_rank(index, tie_offset, server_count);
            if best.is_none_or(|(best_until, best_rank, _)| (dead_until, rank) < (best_until, best_rank)) {
                best = Some((dead_until, rank, ip));
            }
        }
        let mut ips = OrderedServerBatch::with_capacity(1);
        ips.extend(best.map(|(_, _, ip)| ip));
        ips
    }

    fn query_cut(
        &self,
        cut_name: &str,
        cut_score_hash: u64,
        qname: &str,
        qtype: RecordType,
        servers: &[Ipv4Addr],
        deadline: Option<Instant>,
    ) -> Result<ResolveOutcome, ResolveError> {
        let batch_size = self.authority_batch_size_for_cut(cut_name, servers.len());
        let mut offset = 0usize;
        while offset < servers.len() {
            let end = (offset + batch_size).min(servers.len());
            let batch = &servers[offset..end];
            let timeout = timeout_before_deadline(
                self.timeout_for_batch(cut_score_hash, cut_name, batch),
                deadline,
            )?;
            self.observe_fanout(batch.len() as u64);
            if offset > 0 {
                self.stats
                    .authority_retry_batches
                    .fetch_add(1, Ordering::Relaxed);
                self.stats
                    .authority_retry_servers
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            match self.query_authority_batch(cut_name, cut_score_hash, qname, qtype, batch, timeout)
            {
                Ok(outcome) => {
                    if offset > 0 {
                        self.stats
                            .authority_retry_successes
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(outcome);
                }
                Err(ResolveError::Timeout)
                    if end < servers.len() && self.zone_escalation_allowed(cut_score_hash, cut_name) =>
                {
                    offset = end;
                }
                Err(ResolveError::Timeout) => {
                    if self.plain_retry_enabled {
                        let retry_end = batch_size.min(servers.len());
                        let retry_batch = &servers[..retry_end];
                        self.stats
                            .authority_retry_batches
                            .fetch_add(1, Ordering::Relaxed);
                        self.stats
                            .authority_retry_servers
                            .fetch_add(retry_batch.len() as u64, Ordering::Relaxed);
                        let retry_timeout = timeout_before_deadline(timeout, deadline)?;
                        if let Ok(outcome) = self.query_authority_batch_plain(
                            cut_name,
                            cut_score_hash,
                            qname,
                            qtype,
                            retry_batch,
                            retry_timeout,
                        ) {
                            self.stats
                                .authority_retry_successes
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(outcome);
                        }
                    }
                    if self.final_retry_enabled {
                        let retry_end = batch_size.min(servers.len());
                        let retry_batch = &servers[..retry_end];
                        self.stats
                            .authority_retry_batches
                            .fetch_add(1, Ordering::Relaxed);
                        self.stats
                            .authority_retry_servers
                            .fetch_add(retry_batch.len() as u64, Ordering::Relaxed);
                        let retry_timeout =
                            timeout_before_deadline(self.final_retry_timeout(cut_name), deadline)?;
                        if let Ok(outcome) = self.query_authority_batch(
                            cut_name,
                            cut_score_hash,
                            qname,
                            qtype,
                            retry_batch,
                            retry_timeout,
                        ) {
                            self.stats
                                .authority_retry_successes
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(outcome);
                        }
                    }
                    if offset > 0 {
                        self.stats
                            .authority_retry_exhausted
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(ResolveError::Timeout);
                }
                Err(source) => return Err(source),
            }
        }
        Err(ResolveError::NoAuthorities(cut_name.to_owned()))
    }

    /// Prepare one evented authority request from the resolver's current cut state.
    ///
    /// # Arguments
    ///
    /// * `qname` - Requested DNS name.
    /// * `qtype` - Requested DNS record type.
    ///
    /// # Returns
    ///
    /// A single evented authority request covering the first fanout batch for the
    /// best currently cached zone cut.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError::NoAuthorities` if the selected cut has no servers.
    pub fn prepare_evented_authority_request(
        &self,
        qname: &str,
        qtype: RecordType,
    ) -> Result<EventedAuthorityRequest, ResolveError> {
        self.prepare_evented_authority_request_with_probe(qname, qtype, true)
    }

    fn prepare_evented_authority_request_with_probe(
        &self,
        qname: &str,
        qtype: RecordType,
        registry_probe_allowed: bool,
    ) -> Result<EventedAuthorityRequest, ResolveError> {
        let qname = normalize_dns_name(qname);
        let cut = self.find_best_cut(&qname);
        let servers = self.ordered_server_ips(&cut, &qname)?;
        let batch_size = self.authority_batch_size_for_cut(&cut.name, servers.len());
        let batch_end = batch_size.min(servers.len());
        let batch = ServerBatch::from_slice(&servers[..batch_end]);
        let timeout = self.timeout_for_batch(cut.score_hash, &cut.name, &batch);
        let (query_name, query_type) =
            self.query_for_cut(&qname, qtype, &cut.name, registry_probe_allowed);

        Ok(EventedAuthorityRequest::new(
            AuthorityBatchTarget::new(&cut.name, cut.score_hash, batch, timeout),
            cut.servers.clone(),
            qname,
            qtype,
            query_name,
            query_type,
            timeout,
            true,
        ))
    }

    fn prepare_evented_retry_authority_request(
        &self,
        previous: &EventedAuthorityRequest,
        submitted: &[SubmittedAuthorityBatch],
    ) -> Result<EventedAuthorityRequest, ResolveError> {
        let untried = previous.cut_servers.iter().any(|server| {
            let ip = Ipv4Addr::from(server.ip());
            !submitted
                .iter()
                .any(|batch| batch.matches_request_server(previous, ip))
        });
        if !untried
            || !self.zone_escalation_allowed(previous.target.cut_score_hash, &previous.target.cut_name)
        {
            return Err(ResolveError::Timeout);
        }
        let cut = ZoneCut::new(
            previous.target.cut_name.clone(),
            previous.target.cut_score_hash,
            previous.cut_servers.clone(),
            Instant::now() + DEFAULT_ZONE_TTL,
            0,
        );
        let ordered = self.ordered_server_ips(&cut, &previous.current_name)?;
        let mut remaining = ServerBatch::new();
        for ip in ordered {
            if submitted
                .iter()
                .any(|batch| batch.matches_request_server(previous, ip))
            {
                continue;
            }
            remaining.push(ip);
        }
        if remaining.is_empty() {
            return Err(ResolveError::Timeout);
        }
        let batch_size = self.authority_batch_size_for_cut(&cut.name, remaining.len());
        let batch_end = batch_size.min(remaining.len());
        let batch = ServerBatch::from_slice(&remaining[..batch_end]);
        let timeout = self.timeout_for_batch(cut.score_hash, &cut.name, &batch);
        // A retry of a full-name fallback must not turn back into a probe.
        let (query_name, query_type) = self.query_for_cut(
            &previous.current_name,
            previous.requested_type,
            &cut.name,
            previous.query_name != previous.current_name,
        );

        Ok(EventedAuthorityRequest::new(
            AuthorityBatchTarget::new(&cut.name, cut.score_hash, batch, timeout),
            cut.servers,
            previous.current_name.clone(),
            previous.requested_type,
            query_name,
            query_type,
            timeout,
            previous.edns_enabled,
        )
        .with_cname_chain(previous.cname_chain.clone()))
    }

    /// Submit a prepared evented authority request and track its completion.
    ///
    /// # Arguments
    ///
    /// * `client` - Evented DNS transport.
    /// * `tracker` - Pending-batch tracker owned by the evented scheduler.
    /// * `request` - Prepared authority request.
    ///
    /// # Returns
    ///
    /// Completion handle returned by the transport.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if the transport cannot queue the request, or if the
    /// returned completion sequence is already pending.
    pub fn submit_evented_authority_request<C>(
        &self,
        client: &C,
        tracker: &mut EventedAuthorityTracker,
        request: EventedAuthorityRequest,
    ) -> Result<EventedAuthorityHandle, ResolveError>
    where
        C: EventedDnsQueryClient + ?Sized,
    {
        let EventedAuthorityRequest {
            mut target,
            cut_servers: _,
            current_name: _,
            requested_type: _,
            query_name,
            query_type,
            timeout,
            edns_enabled,
            cname_chain: _,
        } = request;
        self.acquire_zone_breaker_slot(&mut target)?;
        let servers = target.servers.clone();
        let submitted = if edns_enabled {
            client.submit_many_normalized_owned_with_timeout(
                servers,
                &query_name,
                query_type,
                false,
                timeout,
            )
        } else {
            client.submit_many_normalized_owned_plain_with_timeout(
                servers,
                &query_name,
                query_type,
                false,
                timeout,
            )
        };
        let handle = match submitted {
            Ok(handle) => handle,
            Err(source) => {
                self.record_zone_breaker_outcome(&target, ZoneBatchOutcome::Abandoned);
                return Err(source);
            }
        };
        let batch = EventedAuthorityBatch::new(target, handle);
        if tracker.insert(self, batch) {
            Ok(handle)
        } else {
            Err(ResolveError::Transport(format!(
                "duplicate evented DNS completion sequence {}",
                handle.sequence()
            )))
        }
    }

    /// Interpret one completed evented authority response.
    ///
    /// # Arguments
    ///
    /// * `request` - Prepared request that produced the response.
    /// * `outcome` - Accounted transport outcome for the completed authority batch.
    ///
    /// # Returns
    ///
    /// Domain-level action for an evented iterative scheduler.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` if interpreting the response fails.
    pub fn complete_evented_authority_request(
        &self,
        request: EventedAuthorityRequest,
        outcome: ResolveOutcome,
    ) -> Result<EventedAuthorityAction, ResolveError> {
        if outcome.message.metadata.truncation {
            return Ok(EventedAuthorityAction::NeedsBlockingResolver(
                EventedBlockingContinuation::new(request, outcome),
            ));
        }
        let message = outcome.message;
        if request.query_name != request.current_name
            && is_positive_minimized_response(&message, &request.query_name)
        {
            let score_hash = self.remember_zone_score_name(&request.query_name);
            self.cut_cache.insert(
                request.query_name.clone(),
                ZoneCut::new(
                    request.query_name,
                    score_hash,
                    request.cut_servers,
                    Instant::now() + DEFAULT_ZONE_TTL,
                    1,
                ),
            );
            let next_request = self
                .prepare_evented_authority_request(&request.current_name, request.requested_type)?
                .with_cname_chain(request.cname_chain);
            return Ok(EventedAuthorityAction::Continue(
                EventedAuthorityContinuation::new(next_request, outcome.network),
            ));
        }
        if request.query_name != request.current_name {
            match self.interpret_registry_probe(
                &request.target.cut_name,
                &request.cut_servers,
                &request.query_name,
                &request.current_name,
                request.requested_type,
                &message,
            ) {
                RegistryProbeStep::Nxdomain(message) => {
                    self.classify_response(&message, false);
                    return Ok(EventedAuthorityAction::Complete(ResolveOutcome {
                        message: prepend_cname_chain(message, request.cname_chain),
                        network: outcome.network,
                        responder: None,
                        rtt: None,
                    }));
                }
                RegistryProbeStep::Referral => {}
                RegistryProbeStep::FullQuery => {
                    let next_request = self
                        .prepare_evented_authority_request_with_probe(
                            &request.current_name,
                            request.requested_type,
                            false,
                        )?
                        .with_cname_chain(request.cname_chain);
                    return Ok(EventedAuthorityAction::Continue(
                        EventedAuthorityContinuation::new(next_request, outcome.network),
                    ));
                }
            }
        } else if message.metadata.response_code == ResponseCode::NXDomain {
            self.record_nxdomain_cut(&request.target.cut_name, &request.query_name, &message);
        }
        let has_requested_answer =
            has_answer_normalized(&message, &request.current_name, request.requested_type);
        if is_terminal_response(&message, has_requested_answer) {
            self.classify_response(&message, has_requested_answer);
            return Ok(EventedAuthorityAction::Complete(ResolveOutcome {
                message: prepend_cname_chain(message, request.cname_chain),
                network: outcome.network,
                responder: None,
                rtt: None,
            }));
        }
        match self.cname_step(
            &message,
            &request.current_name,
            request.requested_type,
            &request.cname_chain,
        ) {
            Some(CnameStep::Finish) => {
                return Ok(EventedAuthorityAction::Complete(ResolveOutcome {
                    message: prepend_cname_chain(message, request.cname_chain),
                    network: outcome.network,
                    responder: None,
                    rtt: None,
                }));
            }
            Some(CnameStep::Chase { target, records }) => {
                let mut cname_chain = request.cname_chain;
                cname_chain.extend(records);
                let next_request = self
                    .prepare_evented_authority_request(&target, request.requested_type)?
                    .with_cname_chain(cname_chain);
                return Ok(EventedAuthorityAction::Continue(
                    EventedAuthorityContinuation::new(next_request, outcome.network),
                ));
            }
            None => {}
        }
        if let Some(referral) = self.build_evented_glue_referral_cut(
            &request.current_name,
            &request.target.cut_name,
            &message,
        ) {
            self.classify_response(&message, has_requested_answer);
            self.cut_cache.insert(referral.name.clone(), referral);
            let next_request = self
                .prepare_evented_authority_request(&request.current_name, request.requested_type)?
                .with_cname_chain(request.cname_chain);
            return Ok(EventedAuthorityAction::Continue(
                EventedAuthorityContinuation::new(next_request, outcome.network),
            ));
        }
        Ok(EventedAuthorityAction::NeedsBlockingResolver(
            EventedBlockingContinuation::new(
                request,
                ResolveOutcome {
                    message,
                    network: outcome.network,
                    responder: None,
                    rtt: None,
                },
            ),
        ))
    }

    fn build_evented_glue_referral_cut(
        &self,
        qname: &str,
        cut_name: &str,
        message: &Message,
    ) -> Option<ZoneCut> {
        let referral = extract_referral(qname, cut_name, message)?;
        let glue = crate::dnsmsg::additional_a_records(message);
        let mut servers = Vec::with_capacity(referral.names.len());
        let mut glue_hits = 0u64;
        let mut glue_misses = 0u64;
        for ns_name in referral.names {
            let mut hits = 0u64;
            for (name, ip) in &glue {
                if name == &ns_name {
                    servers.push(NameServer::new(ns_name.clone(), ip.octets()));
                    hits = hits.saturating_add(1);
                }
            }
            if hits == 0 {
                glue_misses = glue_misses.saturating_add(1);
                if let Some(cached) = self.cached_authority_addresses(&ns_name) {
                    for ip in cached {
                        servers.push(NameServer::new(ns_name.clone(), ip.octets()));
                    }
                }
            } else {
                glue_hits = glue_hits.saturating_add(hits);
            }
        }
        dedupe_servers(&mut servers);
        if servers.is_empty() {
            return None;
        }
        if glue_misses > 0 {
            if self.referral_immediate_servers == 0
                || servers.len() < self.referral_immediate_servers
            {
                return None;
            }
            self.record_address_early_return(servers.len(), glue_misses);
        }
        self.stats.referrals.fetch_add(1, Ordering::Relaxed);
        self.stats.glue_hits.fetch_add(glue_hits, Ordering::Relaxed);
        self.stats
            .glue_misses
            .fetch_add(glue_misses, Ordering::Relaxed);
        let zone = referral.zone;
        let score_hash = self.remember_zone_score_name(&zone);
        Some(ZoneCut::new(
            zone,
            score_hash,
            Arc::new(servers),
            Instant::now() + DEFAULT_ZONE_TTL,
            1,
        ))
    }

    #[cfg(test)]
    pub(crate) fn insert_test_zone_cut(&self, zone: &str, servers: Vec<NameServer>) {
        let score_hash = self.remember_zone_score_name(zone);
        self.cut_cache.insert(
            zone.to_owned(),
            ZoneCut::new(
                zone.to_owned(),
                score_hash,
                Arc::new(servers),
                Instant::now() + DEFAULT_ZONE_TTL,
                0,
            ),
        );
    }

    /// Choose the name sent to one zone cut.
    ///
    /// A registry cut above the registrable domain (TLD, `co.uk`) only knows
    /// whether that domain is delegated, so it is asked for the registrable
    /// domain instead of the full name. A delegation comes back as the same
    /// referral either way, while an NXDOMAIN now proves every name below the
    /// registrable domain nonexistent and is cached for its siblings.
    fn query_for_cut(
        &self,
        qname: &str,
        qtype: RecordType,
        cut_name: &str,
        registry_probe_allowed: bool,
    ) -> (String, RecordType) {
        if registry_probe_allowed
            && let Some(probe) = self.registry_probe_name(qname, cut_name)
        {
            return (probe.to_owned(), qtype);
        }
        (qname.to_owned(), qtype)
    }

    fn registry_probe_name<'a>(&self, qname: &'a str, cut_name: &str) -> Option<&'a str> {
        // The root only refers to TLDs and is rarely the cut once the warm
        // cache is loaded, so probing it buys nothing.
        if !self.nxdomain_cut_enabled || cut_name == "." {
            return None;
        }
        let registrable = crate::public_suffix::registrable_domain(qname)?;
        (registrable != qname && is_strict_subdomain(registrable, cut_name)).then_some(registrable)
    }

    /// Answer a name from a cached registry NXDOMAIN for it or an ancestor.
    ///
    /// RFC 8020: a name the registry proved nonexistent has no descendants,
    /// so every name below it is NXDOMAIN without asking any authority.
    ///
    /// # Arguments
    ///
    /// * `qname` - Normalized requested name.
    /// * `qtype` - Requested record type.
    ///
    /// # Returns
    ///
    /// Synthesized NXDOMAIN carrying the registry SOA and no network cost, or
    /// `None` when no unexpired cut covers `qname`.
    pub fn cached_nxdomain(&self, qname: &str, qtype: RecordType) -> Option<ResolveOutcome> {
        if !self.nxdomain_cut_enabled {
            return None;
        }
        let now = Instant::now();
        let mut soa = None;
        for_each_normalized_candidate_suffix(qname, |candidate| {
            if let Some(cut) = self.nxdomain_cuts.get(candidate) {
                if cut.expires > now {
                    soa = Some(cut.soa.clone());
                    return false;
                }
                drop(cut);
                self.nxdomain_cuts
                    .remove_if(candidate, |_, cut| cut.expires <= now);
            }
            true
        });
        let message = synthesized_nxdomain(qname, qtype, soa?)?;
        self.stats.nxdomain_cut_hits.fetch_add(1, Ordering::Relaxed);
        Some(ResolveOutcome {
            message,
            network: NetworkCounters::default(),
            responder: None,
            rtt: None,
        })
    }

    /// Cache a registry NXDOMAIN so names below `query_name` skip the network.
    ///
    /// Only NXDOMAINs from a cut above the registrable domain count: registries
    /// answer with RFC 8020 semantics, arbitrary customer authorities do not
    /// reliably (some return NXDOMAIN for empty non-terminals).
    ///
    /// # Returns
    ///
    /// The SOA proving `query_name` nonexistent, also when its negative TTL is
    /// too short to cache, or `None` when the response is not such a proof.
    fn record_nxdomain_cut(
        &self,
        cut_name: &str,
        query_name: &str,
        message: &Message,
    ) -> Option<Record> {
        if !self.nxdomain_cut_enabled
            || message.metadata.response_code != ResponseCode::NXDomain
            || !message.metadata.authoritative
            || !crate::public_suffix::registrable_domain(query_name)
                .is_some_and(|registrable| is_strict_subdomain(registrable, cut_name))
        {
            return None;
        }
        let soa = message
            .authorities
            .iter()
            .find(|record| matches!(record.data, RData::SOA(_)))?;
        let RData::SOA(soa_data) = &soa.data else {
            return None;
        };
        let owner = normalize_dns_name(&soa.name.to_ascii());
        if (owner != cut_name && !is_strict_subdomain(&owner, cut_name))
            || !is_strict_subdomain(query_name, &owner)
        {
            return None;
        }
        // RFC 2308 negative TTL: the lesser of the SOA TTL and SOA MINIMUM.
        let ttl = Duration::from_secs(u64::from(soa.ttl.min(soa_data.minimum)))
            .min(MAX_NXDOMAIN_CUT_TTL);
        if !ttl.is_zero()
            && self.nxdomain_cuts.len() < MAX_NXDOMAIN_CUTS
            && self
                .nxdomain_cuts
                .insert(
                    query_name.to_owned(),
                    NxdomainCut {
                        expires: Instant::now() + ttl,
                        soa: soa.clone(),
                    },
                )
                .is_none()
        {
            self.stats
                .nxdomain_cut_entries
                .fetch_add(1, Ordering::Relaxed);
        }
        Some(soa.clone())
    }

    /// Decide what a registry's answer to a registrable-domain probe means
    /// for the full name `qname` it was sent on behalf of.
    fn interpret_registry_probe(
        &self,
        cut_name: &str,
        cut_servers: &Arc<Vec<NameServer>>,
        probe: &str,
        qname: &str,
        qtype: RecordType,
        message: &Message,
    ) -> RegistryProbeStep {
        if let Some(soa) = self.record_nxdomain_cut(cut_name, probe, message)
            && let Some(message) = synthesized_nxdomain(qname, qtype, soa)
        {
            self.stats
                .registry_probe_nxdomains
                .fetch_add(1, Ordering::Relaxed);
            return RegistryProbeStep::Nxdomain(message);
        }
        if message.metadata.response_code == ResponseCode::NoError
            && extract_referral(qname, cut_name, message).is_some()
        {
            return RegistryProbeStep::Referral;
        }
        self.stats
            .registry_probe_fallbacks
            .fetch_add(1, Ordering::Relaxed);
        if message.metadata.authoritative && message.metadata.response_code == ResponseCode::NoError
        {
            // The registry servers answer for the registrable domain itself
            // (a registry-hosted zone, or a node such as orphan glue). Make
            // them its cut so siblings go straight to full-name queries
            // instead of probing again.
            let score_hash = self.remember_zone_score_name(probe);
            self.cut_cache.insert(
                probe.to_owned(),
                ZoneCut::new(
                    probe.to_owned(),
                    score_hash,
                    Arc::clone(cut_servers),
                    Instant::now() + DEFAULT_ZONE_TTL,
                    1,
                ),
            );
        }
        RegistryProbeStep::FullQuery
    }

    fn query_authority_batch(
        &self,
        cut_name: &str,
        cut_score_hash: u64,
        qname: &str,
        qtype: RecordType,
        servers: &[Ipv4Addr],
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_authority_batch_with_edns(
            cut_name,
            cut_score_hash,
            qname,
            qtype,
            servers,
            timeout,
            true,
        )
    }

    fn query_authority_batch_plain(
        &self,
        cut_name: &str,
        cut_score_hash: u64,
        qname: &str,
        qtype: RecordType,
        servers: &[Ipv4Addr],
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_authority_batch_with_edns(
            cut_name,
            cut_score_hash,
            qname,
            qtype,
            servers,
            timeout,
            false,
        )
    }

    fn query_authority_batch_with_edns(
        &self,
        cut_name: &str,
        cut_score_hash: u64,
        qname: &str,
        qtype: RecordType,
        servers: &[Ipv4Addr],
        timeout: Duration,
        edns_enabled: bool,
    ) -> Result<ResolveOutcome, ResolveError> {
        let mut target = AuthorityBatchTarget::new(
            cut_name,
            cut_score_hash,
            ServerBatch::from_slice(servers),
            timeout,
        );
        self.acquire_zone_breaker_slot(&mut target)?;
        self.observe_authority_batch_submit(&target);
        let result = if edns_enabled {
            self.client.query_many_normalized_owned_with_timeout(
                target.servers.clone(),
                qname,
                qtype,
                false,
                timeout,
            )
        } else {
            self.client.query_many_normalized_owned_plain_with_timeout(
                target.servers.clone(),
                qname,
                qtype,
                false,
                timeout,
            )
        };
        let outcome = self.complete_authority_batch_target(&target, result)?;
        self.complete_tcp_fallback(outcome, qname, qtype, timeout)
    }

    fn complete_tcp_fallback(
        &self,
        outcome: ResolveOutcome,
        qname: &str,
        qtype: RecordType,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        if !outcome.message.metadata.truncation {
            return Ok(outcome);
        }
        let Some(responder) = outcome.responder else {
            self.stats.tcp_failures.fetch_add(1, Ordering::Relaxed);
            return Err(ResolveError::Timeout);
        };

        self.stats.tcp_attempts.fetch_add(1, Ordering::Relaxed);
        match self.tcp_client.query(responder, qname, qtype, timeout) {
            Ok(mut tcp_outcome) => {
                self.stats.tcp_successes.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .tx_payload_bytes
                    .fetch_add(tcp_outcome.network.tx_bytes, Ordering::Relaxed);
                self.stats
                    .rx_payload_bytes
                    .fetch_add(tcp_outcome.network.rx_bytes, Ordering::Relaxed);
                add_network(&mut tcp_outcome.network, outcome.network);
                Ok(tcp_outcome)
            }
            Err(_) => {
                self.stats.tcp_failures.fetch_add(1, Ordering::Relaxed);
                Err(ResolveError::Timeout)
            }
        }
    }

    /// Record a newly submitted evented authority batch in resolver counters.
    ///
    /// # Arguments
    ///
    /// * `batch` - Pending evented authority batch returned to the scheduler.
    ///
    /// # Returns
    ///
    /// The same batch, ready to store by completion sequence.
    pub fn register_evented_authority_batch(
        &self,
        batch: EventedAuthorityBatch,
    ) -> EventedAuthorityBatch {
        debug_assert!(batch.sequence() > 0);
        self.observe_fanout(batch.target.servers.len() as u64);
        self.observe_authority_batch_submit(&batch.target);
        batch
    }

    /// Apply a completed evented authority batch to resolver counters and scoring.
    ///
    /// # Arguments
    ///
    /// * `batch` - Pending batch previously returned by `register_evented_authority_batch`.
    /// * `result` - Transport result drained from the AF_XDP evented client.
    ///
    /// # Returns
    ///
    /// Successful resolver outcome, or the original resolver error.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError` when the evented transport result failed.
    pub fn complete_evented_authority_batch(
        &self,
        batch: EventedAuthorityBatch,
        result: Result<ResolveOutcome, ResolveError>,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.complete_authority_batch_target(&batch.target, result)
    }

    fn observe_authority_batch_submit(&self, target: &AuthorityBatchTarget) {
        self.observe_query_zone(&target.cut_name, target.servers.len() as u64);
    }

    fn complete_authority_batch_target(
        &self,
        target: &AuthorityBatchTarget,
        result: Result<ResolveOutcome, ResolveError>,
    ) -> Result<ResolveOutcome, ResolveError> {
        match result {
            Ok(outcome) => {
                self.stats.responses.fetch_add(1, Ordering::Relaxed);
                self.record_discovered_ns(&outcome.message);
                self.observe_response_zone(&target.cut_name);
                let negative = matches!(
                    outcome.message.metadata.response_code,
                    ResponseCode::ServFail | ResponseCode::Refused
                );
                self.record_zone_breaker_outcome(
                    target,
                    if negative {
                        ZoneBatchOutcome::Unanswered
                    } else {
                        ZoneBatchOutcome::Answered
                    },
                );
                if let Some(responder) = outcome.responder {
                    if negative {
                        self.record_server_failure(target.cut_score_hash, responder);
                    } else {
                        self.record_server_success(
                            target.cut_score_hash,
                            responder,
                            outcome.rtt.unwrap_or(self.authority_timeout),
                        );
                    }
                }
                self.stats
                    .tx_payload_bytes
                    .fetch_add(outcome.network.tx_bytes, Ordering::Relaxed);
                self.stats
                    .rx_payload_bytes
                    .fetch_add(outcome.network.rx_bytes, Ordering::Relaxed);
                if outcome.message.metadata.truncation {
                    self.stats.truncated.fetch_add(1, Ordering::Relaxed);
                }
                Ok(outcome)
            }
            Err(ResolveError::Timeout) => {
                self.record_zone_breaker_outcome(target, ZoneBatchOutcome::Unanswered);
                for server in &target.servers {
                    self.record_server_timeout_with_timeout(
                        target.cut_score_hash,
                        *server,
                        target.timeout,
                    );
                }
                self.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                self.observe_timeout_zone(&target.cut_name);
                Err(ResolveError::Timeout)
            }
            Err(source) => {
                self.record_zone_breaker_outcome(target, ZoneBatchOutcome::Abandoned);
                self.stats.query_errors.fetch_add(1, Ordering::Relaxed);
                Err(source)
            }
        }
    }

    fn record_discovered_ns(&self, message: &Message) {
        for record in json_ns_records(message) {
            // Root and TLD referrals repeat on every batch and describe the
            // registry, not the target, so drop them before they reach the map.
            if crate::public_suffix::is_public_suffix(&record.name) {
                continue;
            }
            let key = format!("{}\0{}", record.name, record.data);
            self.discovered_ns.entry(key).or_insert(record);
        }
    }

    fn build_referral_cut<S>(
        &self,
        qname: &str,
        cut_name: &str,
        message: &Message,
        depth_left: usize,
        visited: &mut HashSet<String, S>,
        address_deadline: Option<Instant>,
    ) -> Result<Option<ZoneCut>, ResolveError>
    where
        S: BuildHasher,
    {
        let Some(referral) = extract_referral(qname, cut_name, message) else {
            return Ok(None);
        };
        let address_deadline =
            address_deadline.unwrap_or_else(|| Instant::now() + self.referral_address_timeout);
        self.stats.referrals.fetch_add(1, Ordering::Relaxed);
        let glue = crate::dnsmsg::additional_a_records(message);
        let mut servers = Vec::with_capacity(referral.names.len());
        let mut addr_lookup_skips = 0u64;
        if !self.cached_addr_first_enabled {
            let mut background_names = Vec::new();
            for ns_name in referral.names {
                let addrs = glue
                    .iter()
                    .filter_map(|(name, ip)| if name == &ns_name { Some(*ip) } else { None })
                    .collect::<AddressBatch>();
                let addrs = if addrs.is_empty() {
                    self.stats.glue_misses.fetch_add(1, Ordering::Relaxed);
                    if self.referral_immediate_servers > 0
                        && servers.len() >= self.referral_immediate_servers
                    {
                        addr_lookup_skips += 1;
                        background_names.push(ns_name.clone());
                        AddressBatch::new()
                    } else {
                        self.resolve_authority_addresses(
                            &ns_name,
                            depth_left,
                            visited,
                            address_deadline,
                        )?
                    }
                } else {
                    self.stats
                        .glue_hits
                        .fetch_add(addrs.len() as u64, Ordering::Relaxed);
                    addrs
                };
                for ip in addrs {
                    servers.push(NameServer::new(ns_name.clone(), ip.octets()));
                }
            }
            dedupe_servers(&mut servers);
            if servers.is_empty() {
                self.stats.empty_referrals.fetch_add(1, Ordering::Relaxed);
                return Err(ResolveError::EmptyReferral(referral.zone));
            }
            if addr_lookup_skips > 0 {
                self.record_address_early_return(servers.len(), addr_lookup_skips);
            }
            let zone = referral.zone;
            self.queue_background_address_completion(
                zone.clone(),
                background_names,
                depth_left,
                visited,
                &servers,
            );
            let score_hash = self.remember_zone_score_name(&zone);
            return Ok(Some(ZoneCut::new(
                zone,
                score_hash,
                Arc::new(servers),
                Instant::now() + DEFAULT_ZONE_TTL,
                1,
            )));
        }

        let mut misses = Vec::new();
        for ns_name in &referral.names {
            let addrs = glue
                .iter()
                .filter_map(|(name, ip)| if name == ns_name { Some(*ip) } else { None })
                .collect::<AddressBatch>();
            if addrs.is_empty() {
                self.stats.glue_misses.fetch_add(1, Ordering::Relaxed);
                if let Some(cached) = self.cached_authority_addresses(ns_name) {
                    for ip in cached {
                        servers.push(NameServer::new(ns_name.clone(), ip.octets()));
                    }
                } else {
                    misses.push(ns_name.clone());
                }
            } else {
                self.stats
                    .glue_hits
                    .fetch_add(addrs.len() as u64, Ordering::Relaxed);
                for ip in addrs {
                    servers.push(NameServer::new(ns_name.clone(), ip.octets()));
                }
            }
        }
        dedupe_servers(&mut servers);
        let mut background_names = Vec::new();
        for (index, ns_name) in misses.iter().enumerate() {
            if self.referral_immediate_servers > 0
                && servers.len() >= self.referral_immediate_servers
            {
                addr_lookup_skips += (misses.len() - index) as u64;
                background_names.extend(misses[index..].iter().cloned());
                break;
            }
            let addrs =
                self.resolve_authority_addresses(ns_name, depth_left, visited, address_deadline)?;
            for ip in addrs {
                servers.push(NameServer::new(ns_name.clone(), ip.octets()));
            }
            dedupe_servers(&mut servers);
        }
        if servers.is_empty() {
            self.stats.empty_referrals.fetch_add(1, Ordering::Relaxed);
            return Err(ResolveError::EmptyReferral(referral.zone));
        }
        if addr_lookup_skips > 0 {
            self.record_address_early_return(servers.len(), addr_lookup_skips);
        }
        let zone = referral.zone;
        self.queue_background_address_completion(
            zone.clone(),
            background_names,
            depth_left,
            visited,
            &servers,
        );
        let score_hash = self.remember_zone_score_name(&zone);
        Ok(Some(ZoneCut::new(
            zone,
            score_hash,
            Arc::new(servers),
            Instant::now() + DEFAULT_ZONE_TTL,
            1,
        )))
    }

    fn resolve_authority_addresses<S>(
        &self,
        ns_name: &str,
        depth_left: usize,
        visited: &mut HashSet<String, S>,
        deadline: Instant,
    ) -> Result<AddressBatch, ResolveError>
    where
        S: BuildHasher,
    {
        let ns_name = normalize_dns_name(ns_name);
        if visited.contains(&stack_key(&ns_name, RecordType::A)) {
            return Ok(AddressBatch::new());
        }
        if let Some(addrs) = self.cached_authority_addresses(&ns_name) {
            return Ok(addrs);
        }

        let addr_lookup_guard = if self.addr_coalesce_enabled {
            let (guard, waited_for_addr) = self.acquire_addr_lookup(&ns_name);
            if waited_for_addr {
                if let Some(addrs) = self.cached_authority_addresses(&ns_name) {
                    return Ok(addrs);
                }
            } else if guard.is_some()
                && let Some(addrs) = self.cached_authority_addresses(&ns_name)
            {
                return Ok(addrs);
            }
            guard
        } else {
            None
        };
        let _addr_lookup_guard = addr_lookup_guard;

        if Instant::now() >= deadline {
            return Err(ResolveError::Timeout);
        }
        self.stats.addr_cache_misses.fetch_add(1, Ordering::Relaxed);
        let outcome = self.resolve_inner_normalized(
            &ns_name,
            RecordType::A,
            depth_left,
            visited,
            Some(deadline),
        )?;
        let addrs: AddressBatch = answer_a_ips_for_name(&outcome.message, &ns_name).collect();
        if !addrs.is_empty() {
            self.addr_cache.insert(
                ns_name.clone(),
                AddressSet {
                    addrs: addrs.clone(),
                    expires: Instant::now() + DEFAULT_ZONE_TTL,
                },
            );
        }
        Ok(addrs)
    }

    /// Decide how a nonterminal response continues along a CNAME chain from `qname`.
    ///
    /// # Arguments
    ///
    /// * `message` - Response that did not answer `qname` directly.
    /// * `qname` - Normalized name the response was for.
    /// * `qtype` - Requested record type.
    /// * `chain` - CNAME records already followed in earlier responses.
    ///
    /// # Returns
    ///
    /// `None` when no answer CNAME is owned by `qname`; otherwise whether the
    /// response finishes the domain or the chain must be chased to a new name.
    fn cname_step(
        &self,
        message: &Message,
        qname: &str,
        qtype: RecordType,
        chain: &[Record],
    ) -> Option<CnameStep> {
        let walk = follow_answer_cname_chain(message, qname, chain);
        if walk.records.is_empty() {
            return None;
        }
        if !walk.looped && has_answer_normalized(message, &walk.target, qtype) {
            return Some(CnameStep::Finish);
        }
        if walk.looped
            || !self.cname_chase
            || chain.len() + walk.records.len() > MAX_CNAME_CHAIN
        {
            self.stats.cname_stops.fetch_add(1, Ordering::Relaxed);
            return Some(CnameStep::Finish);
        }
        self.stats.cname_chases.fetch_add(1, Ordering::Relaxed);
        Some(CnameStep::Chase {
            target: walk.target,
            records: walk.records,
        })
    }

    fn classify_response(&self, message: &Message, has_requested_answer: bool) {
        match message.metadata.response_code {
            ResponseCode::NXDomain => {
                self.stats.nxdomain.fetch_add(1, Ordering::Relaxed);
            }
            ResponseCode::ServFail => {
                self.stats.servfail.fetch_add(1, Ordering::Relaxed);
            }
            ResponseCode::Refused => {
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
            }
            ResponseCode::NoError
                if !has_requested_answer
                    && !has_authority_ns(message)
                    && !has_answer_cname(message) =>
            {
                self.stats.nodata.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    fn observe_query_zone(&self, cut_name: &str, count: u64) {
        self.stats.queries.fetch_add(count, Ordering::Relaxed);
        match query_zone_kind(cut_name) {
            QueryZoneKind::Root => self.stats.root_queries.fetch_add(count, Ordering::Relaxed),
            QueryZoneKind::Tld => self.stats.tld_queries.fetch_add(count, Ordering::Relaxed),
            QueryZoneKind::Auth => self.stats.auth_queries.fetch_add(count, Ordering::Relaxed),
        };
    }

    fn observe_response_zone(&self, cut_name: &str) {
        match query_zone_kind(cut_name) {
            QueryZoneKind::Root => self.stats.root_responses.fetch_add(1, Ordering::Relaxed),
            QueryZoneKind::Tld => self.stats.tld_responses.fetch_add(1, Ordering::Relaxed),
            QueryZoneKind::Auth => self.stats.auth_responses.fetch_add(1, Ordering::Relaxed),
        };
    }

    fn observe_timeout_zone(&self, cut_name: &str) {
        match query_zone_kind(cut_name) {
            QueryZoneKind::Root => self
                .stats
                .root_query_timeouts
                .fetch_add(1, Ordering::Relaxed),
            QueryZoneKind::Tld => self
                .stats
                .tld_query_timeouts
                .fetch_add(1, Ordering::Relaxed),
            QueryZoneKind::Auth => self
                .stats
                .auth_query_timeouts
                .fetch_add(1, Ordering::Relaxed),
        };
    }

    fn observe_fanout(&self, fanout: u64) {
        self.stats.fanout_groups.fetch_add(1, Ordering::Relaxed);
        self.stats
            .fanout_servers
            .fetch_add(fanout, Ordering::Relaxed);
        loop {
            let current = self.stats.fanout_max.load(Ordering::Relaxed);
            if fanout <= current
                || self
                    .stats
                    .fanout_max
                    .compare_exchange(current, fanout, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
        }
    }

    fn record_address_early_return(&self, server_count: usize, skipped_lookups: u64) {
        self.stats
            .addr_early_returns
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .addr_immediate_servers
            .fetch_add(server_count as u64, Ordering::Relaxed);
        self.stats
            .addr_lookup_skips
            .fetch_add(skipped_lookups, Ordering::Relaxed);
    }

    fn queue_background_address_completion<S>(
        &self,
        zone: String,
        names: Vec<String>,
        depth_left: usize,
        visited: &HashSet<String, S>,
        initial_servers: &[NameServer],
    ) where
        S: BuildHasher,
    {
        if !self.addr_background_enabled || names.is_empty() || in_background_address_lookup() {
            return;
        }
        let mut base_visited = fast_hashset_with_capacity(visited.len());
        base_visited.extend(visited.iter().cloned());
        let job = BackgroundAddressJob {
            zone,
            names,
            depth_left,
            base_visited,
            initial_servers: initial_servers.to_vec(),
        };
        let tx_slot = self
            .background_addr_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(sender) = tx_slot.as_ref() else {
            return;
        };
        match sender.try_send(job) {
            Ok(()) => {
                self.stats
                    .addr_background_batches
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) => {
                self.stats
                    .addr_background_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    fn run_background_address_worker(self: Arc<Self>, receiver: Receiver<BackgroundAddressJob>) {
        loop {
            if self.background_addr_stopping.load(Ordering::Relaxed) {
                return;
            }
            match receiver.recv_timeout(Duration::from_millis(10)) {
                Ok(job) => self.run_background_address_job(job),
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn run_background_address_job(&self, job: BackgroundAddressJob) {
        IN_BACKGROUND_ADDRESS_LOOKUP.with(|flag| {
            flag.set(true);
            self.complete_background_address_job(job);
            flag.set(false);
        });
    }

    fn complete_background_address_job(&self, job: BackgroundAddressJob) {
        let mut merged = job.initial_servers;
        let initial_count = merged.len();
        let deadline = Instant::now() + self.referral_address_timeout;
        for ns_name in job.names {
            if self.background_addr_stopping.load(Ordering::Relaxed) {
                return;
            }
            let mut visited = job.base_visited.clone();
            let addrs = match self.resolve_authority_addresses(
                &ns_name,
                job.depth_left,
                &mut visited,
                deadline,
            ) {
                Ok(addrs) => addrs,
                Err(_) => {
                    self.stats
                        .addr_lookup_errors
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            for ip in addrs {
                merged.push(NameServer::new(ns_name.clone(), ip.octets()));
            }
            dedupe_servers(&mut merged);
        }
        if merged.len() <= initial_count {
            return;
        }
        let added = merged.len() - initial_count;
        let score_hash = self.remember_zone_score_name(&job.zone);
        self.cut_cache.insert(
            job.zone.clone(),
            ZoneCut::new(
                job.zone,
                score_hash,
                Arc::new(merged),
                Instant::now() + DEFAULT_ZONE_TTL,
                1,
            ),
        );
        self.stats
            .addr_background_servers
            .fetch_add(added as u64, Ordering::Relaxed);
        self.stats
            .addr_background_cut_updates
            .fetch_add(1, Ordering::Relaxed);
    }

    fn authority_score(&self, cut_score_hash: u64, ip: Ipv4Addr, now: Instant) -> f64 {
        if self.zone_rtt_enabled {
            let key = ZoneAuthorityKey::new(cut_score_hash, ip);
            if let Some(score) = self.zone_server_scores.get(&key) {
                return self.server_score_value(&score, now);
            }
        }
        let Some(score) = self.server_scores.get(&ip) else {
            return self.unknown_authority_score;
        };
        self.server_score_value(&score, now)
    }

    fn remember_zone_score_name(&self, zone: &str) -> u64 {
        let zone = normalize_dns_name(zone);
        let score_hash = zone_score_hash(&zone);
        self.zone_score_names.entry(score_hash).or_insert(zone);
        score_hash
    }

    fn authority_dead_until(
        &self,
        cut_score_hash: u64,
        ip: Ipv4Addr,
        now: Instant,
    ) -> Option<Instant> {
        if self.zone_rtt_enabled {
            let key = ZoneAuthorityKey::new(cut_score_hash, ip);
            if let Some(score) = self.zone_server_scores.get(&key) {
                if let Some(deadline) = score.dead_until {
                    if deadline > now {
                        return Some(deadline);
                    }
                }
                return None;
            }
            if cut_score_hash != self.root_score_hash {
                return None;
            }
        }
        self.server_scores.get(&ip).and_then(|score| {
            let deadline = score.dead_until?;
            (deadline > now).then_some(deadline)
        })
    }

    fn server_score_value(&self, score: &ServerScore, now: Instant) -> f64 {
        if score.dead_until.is_some_and(|deadline| deadline > now) {
            self.stats
                .authority_dead_hits
                .fetch_add(1, Ordering::Relaxed);
            return -1000.0;
        }
        let total = score.successes + score.failures;
        let success_rate = if total == 0 {
            0.50
        } else {
            score.successes as f64 / total as f64
        };
        let rtt_penalty = score.srtt.map_or(0.0, |sample| sample.as_secs_f64());
        let timeout_penalty = f64::from(score.consecutive_timeouts) * 2.0;
        (10.0 * success_rate) - rtt_penalty - timeout_penalty
    }

    fn record_server_success(&self, cut_score_hash: u64, ip: Ipv4Addr, sample: Duration) {
        if !self.zone_rtt_enabled || cut_score_hash == self.root_score_hash {
            let mut score = self.server_scores.entry(ip).or_default();
            update_score_success(&mut score, sample, self.authority_cooldown_timeouts);
        }
        if self.zone_rtt_enabled {
            let mut zone_score = self
                .zone_server_scores
                .entry(ZoneAuthorityKey::new(cut_score_hash, ip))
                .or_default();
            update_score_success(&mut zone_score, sample, self.authority_cooldown_timeouts);
        }
        self.stats
            .authority_successes
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_server_timeout_with_timeout(
        &self,
        cut_score_hash: u64,
        ip: Ipv4Addr,
        timeout: Duration,
    ) {
        if !self.zone_rtt_enabled || cut_score_hash == self.root_score_hash {
            let mut score = self.server_scores.entry(ip).or_default();
            update_score_timeout(&mut score, timeout, self.authority_cooldown_timeouts);
        }
        if self.zone_rtt_enabled {
            let mut zone_score = self
                .zone_server_scores
                .entry(ZoneAuthorityKey::new(cut_score_hash, ip))
                .or_default();
            update_score_timeout(&mut zone_score, timeout, self.authority_cooldown_timeouts);
        }
        self.stats
            .authority_timeouts
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_server_failure(&self, cut_score_hash: u64, ip: Ipv4Addr) {
        if !self.zone_rtt_enabled || cut_score_hash == self.root_score_hash {
            let mut score = self.server_scores.entry(ip).or_default();
            score.failures = score.failures.saturating_add(1);
            score.dead_evidence = true;
        }
        if self.zone_rtt_enabled {
            let mut zone_score = self
                .zone_server_scores
                .entry(ZoneAuthorityKey::new(cut_score_hash, ip))
                .or_default();
            zone_score.failures = zone_score.failures.saturating_add(1);
            zone_score.dead_evidence = true;
        }
        self.stats
            .authority_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    fn zone_breaker_admission(&self, cut_score_hash: u64, now: Instant) -> ZoneAdmission {
        let open = self
            .zone_breakers
            .get(&cut_score_hash)
            .is_some_and(|breaker| breaker.is_open());
        if !open {
            return ZoneAdmission::Allow;
        }
        self.zone_breakers
            .get_mut(&cut_score_hash)
            .map_or(ZoneAdmission::Allow, |mut breaker| {
                breaker.admission(&self.zone_breaker_config, now)
            })
    }

    fn record_zone_breaker_fast_failure(&self) {
        self.stats
            .zone_breaker_fast_failures
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .authority_dead_cut_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Reserve a probe slot when the batch's zone breaker is open.
    ///
    /// Fails the batch fast with `ResolveError::Timeout` when the open zone
    /// already has its full probe budget in flight.
    fn acquire_zone_breaker_slot(
        &self,
        target: &mut AuthorityBatchTarget,
    ) -> Result<(), ResolveError> {
        if query_zone_kind(&target.cut_name) != QueryZoneKind::Auth {
            return Ok(());
        }
        let Some(mut breaker) = self.zone_breakers.get_mut(&target.cut_score_hash) else {
            return Ok(());
        };
        match breaker.try_acquire_probe(&self.zone_breaker_config, Instant::now()) {
            Some(probe) => {
                drop(breaker);
                if probe {
                    target.breaker_probe = true;
                    self.stats
                        .zone_breaker_probes
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
            None => {
                drop(breaker);
                self.record_zone_breaker_fast_failure();
                Err(ResolveError::Timeout)
            }
        }
    }

    fn record_zone_breaker_outcome(&self, target: &AuthorityBatchTarget, outcome: ZoneBatchOutcome) {
        if !self.zone_breaker_config.tracking()
            || (outcome == ZoneBatchOutcome::Abandoned && !target.breaker_probe)
            || query_zone_kind(&target.cut_name) != QueryZoneKind::Auth
        {
            return;
        }
        let transition = self
            .zone_breakers
            .entry(target.cut_score_hash)
            .or_default()
            .record(
                &self.zone_breaker_config,
                outcome,
                target.breaker_probe,
                Instant::now(),
            );
        match transition {
            ZoneTransition::Opened => {
                // The health sidecar persists open zones by name.
                self.remember_zone_score_name(&target.cut_name);
                self.stats
                    .zone_breaker_opened
                    .fetch_add(1, Ordering::Relaxed);
            }
            ZoneTransition::Closed => {
                self.stats
                    .zone_breaker_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
            ZoneTransition::None => {}
        }
    }

    /// Return whether a timed-out batch may escalate to more servers of its zone.
    ///
    /// Escalation is suppressed for zones with an open breaker, and for zones
    /// that went unanswered for the configured window and timeout count.
    fn zone_escalation_allowed(&self, cut_score_hash: u64, cut_name: &str) -> bool {
        if !self.zone_breaker_config.tracking() || query_zone_kind(cut_name) != QueryZoneKind::Auth {
            return true;
        }
        let allowed = self.zone_breakers.get(&cut_score_hash).is_none_or(|breaker| {
            breaker.allows_escalation(&self.zone_breaker_config, Instant::now())
        });
        if !allowed {
            self.stats
                .zone_escalation_suppressed
                .fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn timeout_for_cut(&self, cut_name: &str) -> Duration {
        if query_zone_kind(cut_name) == QueryZoneKind::Auth {
            self.auth_authority_timeout
        } else {
            self.authority_timeout
        }
    }

    fn timeout_for_batch(
        &self,
        cut_score_hash: u64,
        cut_name: &str,
        servers: &[Ipv4Addr],
    ) -> Duration {
        let fallback = self.timeout_for_cut(cut_name);
        if !self.dynamic_auth_timeout_enabled || query_zone_kind(cut_name) != QueryZoneKind::Auth {
            return fallback;
        }
        let mut best = fallback;
        for server in servers {
            if let Some(timeout) = self.dynamic_timeout_for_server(cut_score_hash, *server) {
                best = best.min(timeout);
            }
        }
        let timeout = best.clamp(MIN_DYNAMIC_AUTH_TIMEOUT.min(fallback), fallback);
        if timeout < fallback {
            self.stats
                .dynamic_auth_timeout_batches
                .fetch_add(1, Ordering::Relaxed);
            self.stats.dynamic_auth_timeout_saved_nanos.fetch_add(
                (fallback - timeout).as_nanos().min(u128::from(u64::MAX)) as u64,
                Ordering::Relaxed,
            );
        }
        timeout
    }

    fn dynamic_timeout_for_server(&self, cut_score_hash: u64, ip: Ipv4Addr) -> Option<Duration> {
        if self.zone_rtt_enabled {
            let key = ZoneAuthorityKey::new(cut_score_hash, ip);
            if let Some(score) = self.zone_server_scores.get(&key) {
                return dynamic_timeout_from_score(&score);
            }
        }
        self.server_scores
            .get(&ip)
            .and_then(|score| dynamic_timeout_from_score(&score))
    }

    fn final_retry_timeout(&self, cut_name: &str) -> Duration {
        self.timeout_for_cut(cut_name).saturating_mul(2)
    }

    fn authority_batch_size_for_cut(&self, cut_name: &str, server_count: usize) -> usize {
        let fanout = match query_zone_kind(cut_name) {
            QueryZoneKind::Root => self.authority_fanout,
            QueryZoneKind::Tld => self.tld_authority_fanout,
            QueryZoneKind::Auth => self.auth_authority_fanout,
        };
        authority_batch_size(fanout, server_count)
    }
}

fn timeout_before_deadline(
    timeout: Duration,
    deadline: Option<Instant>,
) -> Result<Duration, ResolveError> {
    let Some(deadline) = deadline else {
        return Ok(timeout);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining == Duration::ZERO {
        return Err(ResolveError::Timeout);
    }
    Ok(timeout.min(remaining))
}

fn update_score_success(score: &mut ServerScore, sample: Duration, cooldown_timeouts: u32) {
    match score.srtt {
        Some(srtt) => {
            let delta = srtt.abs_diff(sample);
            score.variance = Some(match score.variance {
                Some(variance) => weighted_duration(variance, 3, delta, 1, 4),
                None => delta / 2,
            });
            score.srtt = Some(weighted_duration(srtt, 7, sample, 1, 8));
        }
        None => {
            score.srtt = Some(sample);
            score.variance = Some(sample / 2);
        }
    }
    // One answer only halves the streak: rate-limited or partly lame
    // authorities otherwise flap between dead and alive on every stray reply.
    score.consecutive_timeouts /= 2;
    if score.consecutive_timeouts < cooldown_timeouts {
        score.dead_until = None;
    }
    score.successes = score.successes.saturating_add(1);
}

fn update_score_timeout(
    score: &mut ServerScore,
    authority_timeout: Duration,
    cooldown_timeouts: u32,
) {
    score.consecutive_timeouts = score
        .consecutive_timeouts
        .saturating_add(1)
        .min(cooldown_timeouts.saturating_add(MAX_TIMEOUT_STREAK_OVER_COOLDOWN));
    score.failures = score.failures.saturating_add(1);
    score.dead_evidence = true;
    if score.consecutive_timeouts >= cooldown_timeouts {
        let shift = score
            .consecutive_timeouts
            .saturating_sub(cooldown_timeouts)
            .min(5);
        let multiplier = 1u32 << shift;
        let backoff = authority_timeout
            .saturating_mul(multiplier)
            .min(MAX_AUTHORITY_COOLDOWN);
        score.dead_until = Some(Instant::now() + backoff);
    }
}

fn dynamic_timeout_from_score(score: &ServerScore) -> Option<Duration> {
    if score
        .dead_until
        .is_some_and(|deadline| deadline > Instant::now())
    {
        return None;
    }
    let srtt = score.srtt?;
    let variance = score.variance.unwrap_or(srtt / 2);
    Some(
        srtt.saturating_mul(4)
            .saturating_add(variance.saturating_mul(2)),
    )
}

fn server_score_from_warm_health(
    health: &WarmAuthorityHealth,
    now_unix: u64,
    now_instant: Instant,
) -> ServerScore {
    ServerScore {
        srtt: duration_from_micros(health.srtt_micros),
        variance: duration_from_micros(health.variance_micros),
        consecutive_timeouts: health.consecutive_timeouts,
        successes: health.successes,
        failures: health.failures,
        dead_until: health
            .dead_until_unix
            .checked_sub(now_unix)
            .filter(|seconds| *seconds > 0)
            .map(|seconds| now_instant + Duration::from_secs(seconds)),
        ..ServerScore::default()
    }
}

fn warm_health_from_score(
    zone: &str,
    ip: Ipv4Addr,
    score: &ServerScore,
    now: SystemTime,
    now_instant: Instant,
) -> Option<WarmAuthorityHealth> {
    if score.successes == 0 && score.failures == 0 {
        return None;
    }
    let dead_until_unix = score
        .dead_until
        .and_then(|deadline| deadline.checked_duration_since(now_instant))
        .map(|ttl| unix_seconds(now + ttl))
        .unwrap_or(0);
    Some(WarmAuthorityHealth {
        ip,
        zone: normalize_dns_name(zone),
        srtt_micros: micros_from_duration(score.srtt),
        variance_micros: micros_from_duration(score.variance),
        consecutive_timeouts: score.consecutive_timeouts,
        successes: score.successes,
        failures: score.failures,
        dead_until_unix,
        expires_at_unix: unix_seconds(now + AUTHORITY_HEALTH_TTL),
    })
}

fn duration_from_micros(micros: u64) -> Option<Duration> {
    (micros > 0).then(|| Duration::from_micros(micros))
}

fn micros_from_duration(duration: Option<Duration>) -> u64 {
    duration
        .map(|value| value.as_micros().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

struct CutLookupGuard<'a> {
    resolver: &'a IterativeResolver,
    key: Option<String>,
}

impl Drop for CutLookupGuard<'_> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut in_flight = lock_lookup_set(&self.resolver.inflight_cut_lookups);
        in_flight.remove(&key);
        drop(in_flight);
        self.resolver.inflight_cut_cv.notify_all();
    }
}

struct AddrLookupGuard<'a> {
    resolver: &'a IterativeResolver,
    key: Option<String>,
}

impl Drop for AddrLookupGuard<'_> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut in_flight = lock_lookup_set(&self.resolver.inflight_addr_lookups);
        in_flight.remove(&key);
        drop(in_flight);
        self.resolver.inflight_addr_cv.notify_all();
    }
}

fn lock_lookup_set(
    mutex: &Mutex<FastHashSet<String>>,
) -> std::sync::MutexGuard<'_, FastHashSet<String>> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn experimental_cached_addr_first_enabled() -> bool {
    match std::env::var("PUGDNS_CACHED_ADDR_FIRST") {
        Ok(value) => matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on"),
        Err(_) => false,
    }
}

fn effective_auth_authority_fanout(config: &Config) -> usize {
    match (
        config.iterative_authority_fanout,
        config.iterative_auth_authority_fanout,
    ) {
        (0, 0) => 0,
        (0, auth_fanout) => auth_fanout,
        (fanout, 0) => fanout,
        (fanout, auth_fanout) => fanout.min(auth_fanout),
    }
}

fn effective_tld_authority_fanout(config: &Config) -> usize {
    if config.iterative_tld_authority_fanout == 0 {
        config.iterative_authority_fanout
    } else {
        config.iterative_tld_authority_fanout
    }
}

fn effective_auth_authority_timeout(config: &Config) -> Duration {
    if config.iterative_auth_timeout == Duration::ZERO {
        config.iterative_timeout
    } else {
        config.iterative_auth_timeout
    }
}

fn experimental_final_retry_enabled() -> bool {
    match std::env::var("PUGDNS_ITERATIVE_FINAL_RETRY") {
        Ok(value) => matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on"),
        Err(_) => false,
    }
}

fn experimental_plain_retry_enabled() -> bool {
    match std::env::var("PUGDNS_ITERATIVE_PLAIN_RETRY") {
        Ok(value) => matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on"),
        Err(_) => false,
    }
}

fn referral_timeout_fallback_enabled() -> bool {
    match std::env::var("PUGDNS_ITERATIVE_REFERRAL_FALLBACK") {
        Ok(value) => !matches!(value.as_str(), "0" | "false" | "FALSE" | "no" | "off"),
        Err(_) => true,
    }
}

fn referral_empty_fallback_enabled() -> bool {
    match std::env::var("PUGDNS_ITERATIVE_EMPTY_REFERRAL_FALLBACK") {
        Ok(value) => !matches!(value.as_str(), "0" | "false" | "FALSE" | "no" | "off"),
        Err(_) => true,
    }
}

fn address_background_enabled() -> bool {
    match std::env::var("PUGDNS_ITERATIVE_ADDR_BACKGROUND") {
        Ok(value) => matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on"),
        Err(_) => false,
    }
}

fn address_background_workers() -> usize {
    std::env::var("PUGDNS_ITERATIVE_ADDR_BACKGROUND_WORKERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .map(|value| value.min(MAX_ADDR_BACKGROUND_WORKERS))
        .unwrap_or(DEFAULT_ADDR_BACKGROUND_WORKERS)
}

fn in_background_address_lookup() -> bool {
    IN_BACKGROUND_ADDRESS_LOOKUP.with(Cell::get)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryZoneKind {
    Root,
    Tld,
    Auth,
}

fn query_zone_kind(cut_name: &str) -> QueryZoneKind {
    if cut_name == "." {
        return QueryZoneKind::Root;
    }
    let trimmed = cut_name.trim_end_matches('.');
    if !trimmed.is_empty() && !trimmed.contains('.') {
        return QueryZoneKind::Tld;
    }
    QueryZoneKind::Auth
}

fn next_cut_lookup_key(cut_name: &str, qname: &str) -> Option<String> {
    let cut_name = normalize_dns_name(cut_name);
    let qname = normalize_dns_name(qname);
    if qname == cut_name {
        return None;
    }
    if cut_name == "." {
        return qname
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .filter(|label| !label.is_empty())
            .map(|label| format!("{label}."));
    }
    let prefix = qname.strip_suffix(&cut_name)?.trim_end_matches('.');
    prefix
        .rsplit('.')
        .next()
        .filter(|label| !label.is_empty())
        .map(|label| format!("{label}.{cut_name}"))
}

/// Next step for a response whose answer section starts a CNAME chain.
enum CnameStep {
    /// Return the response: the chain reached the requested type in this
    /// response, looped, hit `MAX_CNAME_CHAIN`, or chasing is disabled.
    Finish,
    /// Resolve `target` next; `records` are the links followed in this response.
    Chase { target: String, records: Vec<Record> },
}

/// Authoritative NXDOMAIN for `qname` proven by a cached registry `soa`.
fn synthesized_nxdomain(qname: &str, qtype: RecordType, soa: Record) -> Option<Message> {
    let name = Name::from_ascii(qname).ok()?;
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.metadata.response_code = ResponseCode::NXDomain;
    message.metadata.authoritative = true;
    message.add_query(Query::query(name, qtype));
    message.add_authority(soa);
    Some(message)
}

/// Final outcome whose answers start with the CNAME links followed before `message`.
fn chained_outcome(
    message: Message,
    cname_chain: &mut Vec<Record>,
    network: NetworkCounters,
) -> ResolveOutcome {
    ResolveOutcome {
        message: prepend_cname_chain(message, std::mem::take(cname_chain)),
        network,
        responder: None,
        rtt: None,
    }
}

fn is_terminal_response(message: &Message, has_requested_answer: bool) -> bool {
    if message.metadata.response_code != ResponseCode::NoError {
        return true;
    }
    has_requested_answer || (message.metadata.authoritative && !has_answer_cname(message))
}

fn is_positive_minimized_response(message: &Message, qname: &str) -> bool {
    if message.metadata.response_code != ResponseCode::NoError {
        return false;
    }
    let qname = normalize_dns_name(qname);
    answer_ns_records(message)
        .into_iter()
        .any(|(owner, _)| owner == qname)
}

fn authority_batch_size(fanout: usize, available: usize) -> usize {
    if fanout == 0 || fanout > available {
        available
    } else {
        fanout
    }
}

fn extract_referral(qname: &str, cut_name: &str, message: &Message) -> Option<Referral> {
    let qname = normalize_dns_name(qname);
    let cut_name = normalize_dns_name(cut_name);
    let mut best_zone = String::new();
    let mut best_labels = 0usize;
    let mut names = Vec::new();

    for (zone, ns_name) in authority_ns_records(message) {
        if zone == cut_name && cut_name != "." {
            continue;
        }
        if zone != qname && !is_strict_subdomain(&qname, &zone) {
            continue;
        }
        let labels = label_count(&zone);
        if labels > best_labels {
            best_zone = zone.clone();
            best_labels = labels;
            names.clear();
        }
        if zone == best_zone && !names.iter().any(|name| name == &ns_name) {
            names.push(ns_name);
        }
    }

    if best_zone.is_empty() || names.is_empty() {
        return None;
    }
    Some(Referral {
        zone: best_zone,
        names,
    })
}

fn is_strict_subdomain(name: &str, parent: &str) -> bool {
    if parent == "." {
        return name != ".";
    }
    if name.len() <= parent.len() || !name.ends_with(parent) {
        return false;
    }
    name.as_bytes()[name.len() - parent.len() - 1] == b'.'
}

fn label_count(name: &str) -> usize {
    if name == "." {
        return 0;
    }
    name.trim_end_matches('.')
        .bytes()
        .filter(|byte| *byte == b'.')
        .count()
        + 1
}

fn weighted_duration(
    left: Duration,
    left_weight: u32,
    right: Duration,
    right_weight: u32,
    divisor: u32,
) -> Duration {
    ((left / divisor) * left_weight) + ((right / divisor) * right_weight)
}

#[cfg(test)]
fn suffixes(qname: &str) -> Vec<String> {
    let mut out = Vec::new();
    for_each_candidate_suffix(qname, |suffix| {
        out.push(suffix.to_owned());
        true
    });
    out
}

#[cfg(test)]
fn for_each_candidate_suffix<F>(qname: &str, mut visit: F)
where
    F: FnMut(&str) -> bool,
{
    let qname = normalize_dns_name(qname);
    for_each_normalized_candidate_suffix(&qname, |suffix| visit(suffix))
}

fn for_each_normalized_candidate_suffix<F>(qname: &str, mut visit: F)
where
    F: FnMut(&str) -> bool,
{
    if qname == "." {
        let _ = visit(".");
        return;
    }

    let mut start = 0usize;
    while start < qname.len() {
        if !visit(&qname[start..]) {
            return;
        }
        let Some(next_dot) = qname[start..].find('.') else {
            break;
        };
        start += next_dot + 1;
        if start >= qname.len() {
            break;
        }
    }
    let _ = visit(".");
}

fn stack_key(qname: &str, qtype: RecordType) -> String {
    format!("{qname}:{qtype:?}")
}

fn root_zone_cut(ttl: Duration) -> ZoneCut {
    ZoneCut::new(
        ".".to_owned(),
        zone_score_hash("."),
        Arc::new(root_hints()),
        Instant::now() + ttl,
        0,
    )
}

fn cached_referral_response(cut: &ZoneCut, qname: &str, qtype: RecordType) -> Option<Message> {
    if cut.servers.is_empty() {
        return None;
    }
    let query_name = Name::from_ascii(qname).ok()?;
    let zone_name = Name::from_ascii(&cut.name).ok()?;
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.add_query(Query::query(query_name, qtype));
    for server in cut.servers.iter() {
        let ns_name = Name::from_ascii(server.name()).ok()?;
        message.add_authority(Record::from_rdata(
            zone_name.clone(),
            DEFAULT_ZONE_TTL.as_secs() as u32,
            RData::NS(NS(ns_name.clone())),
        ));
        message.add_additional(Record::from_rdata(
            ns_name,
            DEFAULT_ZONE_TTL.as_secs() as u32,
            RData::A(A(Ipv4Addr::from(server.ip()))),
        ));
    }
    Some(message)
}

fn fast_dashmap<K, V>() -> FastDashMap<K, V>
where
    K: Eq + Hash,
{
    DashMap::with_hasher(ahash::RandomState::new())
}

fn fast_hashset<T>() -> FastHashSet<T>
where
    T: Eq + Hash,
{
    HashSet::with_hasher(ahash::RandomState::new())
}

fn fast_hashset_with_capacity<T>(capacity: usize) -> FastHashSet<T>
where
    T: Eq + Hash,
{
    HashSet::with_capacity_and_hasher(capacity, ahash::RandomState::new())
}

fn zone_score_hash(zone: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    zone.hash(&mut hasher);
    hasher.finish()
}

fn root_hints() -> Vec<NameServer> {
    [
        ("a.root-servers.net.", Ipv4Addr::new(198, 41, 0, 4)),
        ("b.root-servers.net.", Ipv4Addr::new(170, 247, 170, 2)),
        ("c.root-servers.net.", Ipv4Addr::new(192, 33, 4, 12)),
        ("d.root-servers.net.", Ipv4Addr::new(199, 7, 91, 13)),
        ("e.root-servers.net.", Ipv4Addr::new(192, 203, 230, 10)),
        ("f.root-servers.net.", Ipv4Addr::new(192, 5, 5, 241)),
        ("g.root-servers.net.", Ipv4Addr::new(192, 112, 36, 4)),
        ("h.root-servers.net.", Ipv4Addr::new(198, 97, 190, 53)),
        ("i.root-servers.net.", Ipv4Addr::new(192, 36, 148, 17)),
        ("j.root-servers.net.", Ipv4Addr::new(192, 58, 128, 30)),
        ("k.root-servers.net.", Ipv4Addr::new(193, 0, 14, 129)),
        ("l.root-servers.net.", Ipv4Addr::new(199, 7, 83, 42)),
        ("m.root-servers.net.", Ipv4Addr::new(202, 12, 27, 33)),
    ]
    .into_iter()
    .map(|(name, ip)| NameServer::new(name, ip.octets()))
    .collect()
}

fn is_root_hint_ip(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [198, 41, 0, 4]
            | [170, 247, 170, 2]
            | [192, 33, 4, 12]
            | [199, 7, 91, 13]
            | [192, 203, 230, 10]
            | [192, 5, 5, 241]
            | [192, 112, 36, 4]
            | [198, 97, 190, 53]
            | [192, 36, 148, 17]
            | [192, 58, 128, 30]
            | [193, 0, 14, 129]
            | [199, 7, 83, 42]
            | [202, 12, 27, 33]
    )
}

fn dedupe_servers(servers: &mut Vec<NameServer>) {
    let mut seen = fast_hashset_with_capacity(servers.len());
    servers.retain(|server| seen.insert(server.ip()));
}

fn add_network(target: &mut NetworkCounters, source: NetworkCounters) {
    target.tx_packets += source.tx_packets;
    target.rx_packets += source.rx_packets;
    target.tx_bytes += source.tx_bytes;
    target.rx_bytes += source.rx_bytes;
    target.tx_drops += source.tx_drops;
}

fn record_duplicate_suppression(resolver: &IterativeResolver, suppressed: usize) {
    if suppressed > 0 {
        resolver
            .stats
            .authority_duplicate_suppressed
            .fetch_add(suppressed as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsmsg::has_answer;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{
        Name, RData, Record,
        rdata::{A, CNAME, NS, PTR, SOA},
    };

    #[derive(Debug)]
    struct TimeoutClient;

    impl DnsQueryClient for TimeoutClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            _qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            Err(ResolveError::Timeout)
        }
    }

    #[derive(Debug)]
    struct EmptyReferralClient;

    impl DnsQueryClient for EmptyReferralClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            let mut message = Message::new(7, MessageType::Response, OpCode::Query);
            message.add_query(Query::query(test_name(qname), qtype));
            if qname == "www.child.example." {
                message.add_authority(Record::from_rdata(
                    test_name("child.example."),
                    600,
                    RData::NS(NS(test_name("ns1.child.example."))),
                ));
            } else if qname == "ns1.child.example." {
                message.metadata.authoritative = true;
            } else {
                return Err(ResolveError::Timeout);
            }
            Ok(ResolveOutcome {
                message,
                network: NetworkCounters {
                    tx_packets: 1,
                    rx_packets: 1,
                    tx_bytes: 32,
                    rx_bytes: 64,
                    tx_drops: 0,
                },
                responder: Some(Ipv4Addr::new(192, 0, 2, 53)),
                rtt: Some(Duration::from_millis(5)),
            })
        }
    }

    #[derive(Debug)]
    struct AddressTimeoutReferralClient;

    impl DnsQueryClient for AddressTimeoutReferralClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            if qname != "www.child.example." {
                return Err(ResolveError::Timeout);
            }
            let mut message = Message::new(7, MessageType::Response, OpCode::Query);
            message.add_query(Query::query(test_name(qname), qtype));
            message.add_authority(Record::from_rdata(
                test_name("child.example."),
                600,
                RData::NS(NS(test_name("ns1.child.example."))),
            ));
            Ok(ResolveOutcome {
                message,
                network: NetworkCounters {
                    tx_packets: 1,
                    rx_packets: 1,
                    tx_bytes: 32,
                    rx_bytes: 64,
                    tx_drops: 0,
                },
                responder: Some(Ipv4Addr::new(192, 0, 2, 53)),
                rtt: Some(Duration::from_millis(5)),
            })
        }
    }

    #[derive(Debug, Default)]
    struct DeadlineReferralClient {
        dead_authority_queries: AtomicU64,
        observed_timeout_nanos: AtomicU64,
    }

    impl DeadlineReferralClient {
        fn referral_outcome(qname: &str, qtype: RecordType) -> ResolveOutcome {
            let mut message = Message::new(7, MessageType::Response, OpCode::Query);
            message.add_query(Query::query(test_name(qname), qtype));
            if qname == "www.child.example." {
                for index in 0..10 {
                    message.add_authority(Record::from_rdata(
                        test_name("child.example."),
                        600,
                        RData::NS(NS(test_name(&format!("dns{index}.dead.test.")))),
                    ));
                }
            } else {
                message.add_authority(Record::from_rdata(
                    test_name("dead.test."),
                    600,
                    RData::NS(NS(test_name("ns.dead.test."))),
                ));
                for host in 1..=48 {
                    message.add_additional(Record::from_rdata(
                        test_name("ns.dead.test."),
                        600,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, host))),
                    ));
                }
            }
            ResolveOutcome {
                message,
                network: NetworkCounters {
                    tx_packets: 1,
                    rx_packets: 1,
                    tx_bytes: 32,
                    rx_bytes: 64,
                    tx_drops: 0,
                },
                responder: Some(Ipv4Addr::new(198, 41, 0, 4)),
                rtt: Some(Duration::from_millis(1)),
            }
        }
    }

    impl DnsQueryClient for DeadlineReferralClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            Ok(Self::referral_outcome(qname, qtype))
        }

        fn query_many_with_timeout(
            &self,
            servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            recursion_desired: bool,
            timeout: Duration,
        ) -> Result<ResolveOutcome, ResolveError> {
            if servers
                .iter()
                .any(|server| server.octets()[..3] == [192, 0, 2])
            {
                self.dead_authority_queries.fetch_add(1, Ordering::Relaxed);
                self.observed_timeout_nanos.store(
                    timeout.as_nanos().min(u128::from(u64::MAX)) as u64,
                    Ordering::Relaxed,
                );
                thread::sleep(timeout);
                return Err(ResolveError::Timeout);
            }
            self.query_many(servers, qname, qtype, recursion_desired)
        }
    }

    #[derive(Debug, Default)]
    struct RecordingEventedClient {
        next_sequence: AtomicU64,
        submissions: Mutex<Vec<EventedSubmitRecord>>,
    }

    #[derive(Debug)]
    struct EventedSubmitRecord {
        servers: ServerBatch,
        qname: String,
        qtype: RecordType,
        timeout: Duration,
        edns_enabled: bool,
    }

    impl RecordingEventedClient {
        fn record_submit(
            &self,
            servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            timeout: Duration,
            edns_enabled: bool,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submissions
                .lock()
                .expect("test submissions lock should not be poisoned")
                .push(EventedSubmitRecord {
                    servers,
                    qname: qname.to_owned(),
                    qtype,
                    timeout,
                    edns_enabled,
                });
            Ok(EventedAuthorityHandle::new(
                self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1,
            ))
        }

        fn take_submission(&self) -> Option<EventedSubmitRecord> {
            self.submissions
                .lock()
                .expect("test submissions lock should not be poisoned")
                .pop()
        }
    }

    impl EventedDnsQueryClient for RecordingEventedClient {
        fn submit_many_normalized_owned_with_timeout(
            &self,
            servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.record_submit(servers, qname, qtype, timeout, true)
        }

        fn submit_many_normalized_owned_plain_with_timeout(
            &self,
            servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.record_submit(servers, qname, qtype, timeout, false)
        }

        fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
            None
        }
    }

    #[test]
    fn suffixes_include_root() {
        assert_eq!(
            suffixes("www.example.com."),
            vec!["www.example.com.", "example.com.", "com.", "."]
        );
    }

    #[test]
    fn root_hints_are_ipv4() {
        assert_eq!(root_hints().len(), 13);
        assert_eq!(root_hints()[0].ip(), [198, 41, 0, 4]);
    }

    #[test]
    fn strict_subdomain_requires_label_boundary() {
        assert!(is_strict_subdomain("www.example.com.", "example.com."));
        assert!(is_strict_subdomain("example.com.", "."));
        assert!(!is_strict_subdomain("badexample.com.", "example.com."));
        assert!(!is_strict_subdomain("example.com.", "example.com."));
        assert!(!is_strict_subdomain(".", "."));
    }

    #[test]
    fn authority_cools_down_after_configured_timeouts() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let root_hash = zone_score_hash(".");
        let threshold = resolver.authority_cooldown_timeouts;

        for _ in 1..threshold {
            resolver.record_server_timeout_with_timeout(root_hash, ip, resolver.authority_timeout);
            assert!(resolver.authority_score(root_hash, ip, Instant::now()) > -1000.0);
        }

        resolver.record_server_timeout_with_timeout(root_hash, ip, resolver.authority_timeout);
        assert_eq!(
            resolver.authority_score(root_hash, ip, Instant::now()),
            -1000.0
        );
    }

    #[test]
    fn zone_rtt_keeps_authority_scores_per_cut() {
        let config = Config {
            iterative_zone_rtt: true,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let ip = Ipv4Addr::new(192, 0, 2, 2);
        let slow_hash = zone_score_hash("slow.example.");
        let fast_hash = zone_score_hash("fast.example.");

        resolver.record_server_timeout_with_timeout(slow_hash, ip, resolver.authority_timeout);
        resolver.record_server_timeout_with_timeout(slow_hash, ip, resolver.authority_timeout);
        resolver.record_server_timeout_with_timeout(slow_hash, ip, resolver.authority_timeout);
        resolver.record_server_success(fast_hash, ip, Duration::from_millis(10));

        assert_eq!(
            resolver.authority_score(slow_hash, ip, Instant::now()),
            -1000.0
        );
        assert!(resolver.authority_score(fast_hash, ip, Instant::now()) > 0.0);
    }

    #[test]
    fn warm_cache_persists_zone_authority_scores() {
        let config = Config {
            iterative_zone_rtt: true,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let ip = Ipv4Addr::new(192, 0, 2, 3);
        let slow_hash = resolver.remember_zone_score_name("slow.example.");
        let fast_hash = resolver.remember_zone_score_name("fast.example.");
        let now = SystemTime::now();

        resolver.record_server_timeout_with_timeout(slow_hash, ip, resolver.authority_timeout);
        resolver.record_server_timeout_with_timeout(slow_hash, ip, resolver.authority_timeout);
        resolver.record_server_timeout_with_timeout(slow_hash, ip, resolver.authority_timeout);
        resolver.record_server_success(fast_hash, ip, Duration::from_millis(10));

        let cache = resolver.export_warm_cache(now);
        assert!(cache.authority_health_entries(now).any(|health| {
            health.zone == "slow.example." && health.ip == ip && health.consecutive_timeouts >= 3
        }));
        assert!(cache.authority_health_entries(now).any(|health| {
            health.zone == "fast.example." && health.ip == ip && health.successes >= 1
        }));

        let loaded = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        loaded.load_warm_cache(&cache, now);
        let loaded_slow = loaded
            .zone_server_scores
            .get(&ZoneAuthorityKey::new(slow_hash, ip))
            .expect("slow zone authority score should load");

        assert_eq!(loaded_slow.consecutive_timeouts, 3);
        assert!(loaded.authority_score(fast_hash, ip, Instant::now()) > 0.0);
        assert!(
            loaded.authority_score(slow_hash, ip, Instant::now())
                < loaded.authority_score(fast_hash, ip, Instant::now())
        );
    }

    #[test]
    fn referral_immediate_servers_records_skipped_no_glue_lookups() {
        let config = Config {
            iterative_referral_immediate_servers: 1,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            600,
            RData::NS(NS(test_name("ns1.child.example."))),
        ));
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            600,
            RData::NS(NS(test_name("ns2.child.example."))),
        ));
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            600,
            RData::NS(NS(test_name("ns3.child.example."))),
        ));
        message.add_additional(Record::from_rdata(
            test_name("ns1.child.example."),
            600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));

        let mut visited = HashSet::new();
        let cut = resolver
            .build_referral_cut(
                "www.child.example.",
                "example.",
                &message,
                8,
                &mut visited,
                None,
            )
            .expect("referral should build")
            .expect("referral should exist");
        let snapshot = resolver.snapshot();

        assert_eq!(cut.servers.len(), 1);
        assert_eq!(snapshot.glue_hits, 1);
        assert_eq!(snapshot.glue_misses, 2);
        assert_eq!(snapshot.addr_lookup_skips, 2);
        assert_eq!(snapshot.addr_early_returns, 1);
        assert_eq!(snapshot.addr_immediate_servers, 1);
        assert_eq!(snapshot.addr_immediate_average, 1.0);
    }

    #[test]
    fn empty_referral_fallback_returns_delegation_response() {
        let config = Config {
            iterative_qname_minimize: false,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(EmptyReferralClient));
        let outcome = resolver
            .resolve("www.child.example.", RecordType::A)
            .expect("empty delegation should return fallback referral");
        let snapshot = resolver.snapshot();

        assert!(has_authority_ns(&outcome.message));
        assert_eq!(snapshot.empty_referrals, 1);
        assert_eq!(snapshot.referral_empty_fallbacks, 1);
    }

    #[test]
    fn address_timeout_fallback_returns_delegation_response() {
        let config = Config {
            iterative_qname_minimize: false,
            ..Config::default()
        };
        let mut resolver =
            IterativeResolver::with_client(&config, Arc::new(AddressTimeoutReferralClient));
        resolver.referral_address_timeout_fallback_enabled = true;
        let outcome = resolver
            .resolve("www.child.example.", RecordType::A)
            .expect("address timeout should return fallback referral");
        let snapshot = resolver.snapshot();

        assert!(has_authority_ns(&outcome.message));
        assert_eq!(snapshot.referral_address_timeout_fallbacks, 1);
    }

    #[test]
    fn no_glue_address_budget_returns_parent_referral() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_millis(50),
            iterative_auth_timeout: Duration::from_millis(50),
            iterative_authority_fanout: 0,
            iterative_tld_authority_fanout: 0,
            iterative_auth_authority_fanout: 0,
            iterative_referral_address_timeout: Duration::from_millis(5),
            ..Config::default()
        };
        let client = Arc::new(DeadlineReferralClient::default());
        let resolver = IterativeResolver::with_client(&config, client.clone());

        let outcome = resolver
            .resolve("www.child.example.", RecordType::PTR)
            .expect("expired address budget should return the parent referral");
        let snapshot = resolver.snapshot();

        assert!(has_authority_ns(&outcome.message));
        assert!(
            client.observed_timeout_nanos.load(Ordering::Relaxed)
                <= Duration::from_millis(5).as_nanos() as u64
        );
        // The budget stops fan-out across the ten no-glue authorities. Under CPU
        // load the 5 ms budget can expire before the first dead query is sent.
        assert!(client.dead_authority_queries.load(Ordering::Relaxed) <= 1);
        assert_eq!(snapshot.referral_address_timeout_fallbacks, 1);
    }
    #[test]
    fn normalized_fast_visited_resolution_preserves_resolver_behavior() {
        let config = Config {
            iterative_qname_minimize: false,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(EmptyReferralClient));
        let mut visited = fast_hashset();

        let outcome = resolver
            .resolve_normalized_with_fast_visited("www.child.example.", RecordType::A, &mut visited)
            .expect("normalized fast path should resolve like the regular path");

        assert!(has_authority_ns(&outcome.message));
    }

    #[test]
    fn cached_referral_timeout_fallback_returns_cached_delegation_response() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        resolver.cut_cache.insert(
            "child.example.".to_owned(),
            ZoneCut::new(
                "child.example.".to_owned(),
                zone_score_hash("child.example."),
                Arc::new(vec![NameServer::new("ns1.child.example.", [192, 0, 2, 53])]),
                Instant::now() + DEFAULT_ZONE_TTL,
                0,
            ),
        );

        let outcome = resolver
            .resolve("www.child.example.", RecordType::A)
            .expect("cached fallback should convert auth timeout to referral");
        let snapshot = resolver.snapshot();

        assert!(has_authority_ns(&outcome.message));
        assert_eq!(snapshot.referral_cached_timeout_fallbacks, 1);
        assert_eq!(snapshot.referral_timeout_fallbacks, 0);
    }

    #[test]
    fn bounded_authority_order_scores_only_first_fanout_batch() {
        let config = Config {
            iterative_authority_fanout: 2,
            iterative_auth_authority_fanout: 2,
            iterative_zone_rtt: false,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash(".");
        let servers = vec![
            NameServer::new("ns1.example.", [192, 0, 2, 1]),
            NameServer::new("ns2.example.", [192, 0, 2, 2]),
            NameServer::new("ns3.example.", [192, 0, 2, 3]),
            NameServer::new("ns4.example.", [192, 0, 2, 4]),
            NameServer::new("ns5.example.", [192, 0, 2, 5]),
        ];
        resolver.record_server_timeout_with_timeout(
            zone_hash,
            Ipv4Addr::new(192, 0, 2, 1),
            resolver.authority_timeout,
        );
        resolver.record_server_success(
            zone_hash,
            Ipv4Addr::new(192, 0, 2, 2),
            Duration::from_millis(20),
        );
        resolver.record_server_success(
            zone_hash,
            Ipv4Addr::new(192, 0, 2, 4),
            Duration::from_millis(10),
        );
        resolver.record_server_timeout_with_timeout(
            zone_hash,
            Ipv4Addr::new(192, 0, 2, 5),
            resolver.authority_timeout,
        );
        let cut = ZoneCut::new(
            ".".to_owned(),
            zone_hash,
            Arc::new(servers),
            Instant::now() + DEFAULT_ZONE_TTL,
            0,
        );

        let ordered = resolver
            .ordered_server_ips(&cut, "")
            .expect("authority order should build");

        assert_eq!(
            ordered.as_slice(),
            &[
                Ipv4Addr::new(192, 0, 2, 4),
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(192, 0, 2, 3),
                Ipv4Addr::new(192, 0, 2, 5),
            ]
        );
    }

    #[test]
    fn all_dead_tld_cut_probes_one_rotated_parent_authority() {
        let config = Config {
            iterative_tld_authority_fanout: 4,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("com.");
        let servers = vec![
            NameServer::new("a.gtld-servers.net.", [192, 0, 2, 1]),
            NameServer::new("b.gtld-servers.net.", [192, 0, 2, 2]),
            NameServer::new("c.gtld-servers.net.", [192, 0, 2, 3]),
            NameServer::new("d.gtld-servers.net.", [192, 0, 2, 4]),
        ];
        for server in &servers {
            let ip = Ipv4Addr::from(server.ip());
            for _ in 0..resolver.authority_cooldown_timeouts {
                resolver.record_server_timeout_with_timeout(
                    zone_hash,
                    ip,
                    resolver.authority_timeout,
                );
            }
        }
        let cut = ZoneCut::new(
            "com.".to_owned(),
            zone_hash,
            Arc::new(servers),
            Instant::now() + DEFAULT_ZONE_TTL,
            0,
        );

        let ordered = resolver
            .ordered_server_ips(&cut, "www.example.com.")
            .expect("dead TLD cut should still allow a parent probe");
        let snapshot = resolver.snapshot();

        assert_eq!(ordered.len(), 2);
        assert_eq!(snapshot.authority_dead_filtered, 4);
        assert_eq!(snapshot.authority_dead_cut_failures, 0);
    }

    #[test]
    fn all_dead_auth_cut_probes_its_least_recently_failed_authority_once() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("example.com.");
        let servers = vec![
            NameServer::new("ns1.example.com.", [192, 0, 2, 11]),
            NameServer::new("ns2.example.com.", [192, 0, 2, 12]),
        ];
        // ns1 keeps timing out after ns2 went quiet, so ns2 cools down first.
        for (server, extra) in servers.iter().zip([2, 0]) {
            let ip = Ipv4Addr::from(server.ip());
            for _ in 0..resolver.authority_cooldown_timeouts + extra {
                resolver.record_server_timeout_with_timeout(
                    zone_hash,
                    ip,
                    resolver.authority_timeout,
                );
            }
        }
        let cut = ZoneCut::new(
            "example.com.".to_owned(),
            zone_hash,
            Arc::new(servers),
            Instant::now() + DEFAULT_ZONE_TTL,
            0,
        );

        let probe = resolver
            .ordered_server_ips(&cut, "www.example.com.")
            .expect("all-dead auth cut should still send one probe");
        assert_eq!(probe.as_slice(), &[Ipv4Addr::new(192, 0, 2, 12)]);
        // The probe holds the cut's only slot; everything else still fails fast.
        for _ in 0..10 {
            assert!(matches!(
                resolver.ordered_server_ips(&cut, "www.example.com."),
                Err(ResolveError::Timeout)
            ));
        }
        let snapshot = resolver.snapshot();

        assert_eq!(snapshot.authority_dead_filtered, 22);
        assert_eq!(snapshot.authority_dead_cut_failures, 10);
    }

    const BREAKER_ZONE: &str = "dead.example.";
    const BREAKER_QNAME: &str = "www.dead.example.";
    const BREAKER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 21);

    fn breaker_cut(resolver: &IterativeResolver, servers: u8) -> ZoneCut {
        ZoneCut::new(
            BREAKER_ZONE.to_owned(),
            resolver.remember_zone_score_name(BREAKER_ZONE),
            Arc::new(
                (1..=servers)
                    .map(|index| {
                        NameServer::new(format!("ns{index}.dead.example."), [192, 0, 2, 20 + index])
                    })
                    .collect(),
            ),
            Instant::now() + DEFAULT_ZONE_TTL,
            0,
        )
    }

    /// Admit one batch to the breaker zone the way both submit paths do.
    fn acquire_breaker_batch(
        resolver: &IterativeResolver,
    ) -> Result<AuthorityBatchTarget, ResolveError> {
        let mut target = AuthorityBatchTarget::new(
            BREAKER_ZONE,
            zone_score_hash(BREAKER_ZONE),
            ServerBatch::from_slice(&[BREAKER_IP]),
            Duration::from_millis(800),
        );
        resolver.acquire_zone_breaker_slot(&mut target)?;
        resolver.observe_authority_batch_submit(&target);
        Ok(target)
    }

    fn run_breaker_batch(
        resolver: &IterativeResolver,
        result: Result<ResolveOutcome, ResolveError>,
    ) -> Result<ResolveOutcome, ResolveError> {
        let target = acquire_breaker_batch(resolver)?;
        resolver.complete_authority_batch_target(&target, result)
    }

    fn breaker_response(code: ResponseCode) -> Result<ResolveOutcome, ResolveError> {
        let mut message = Message::new(9, MessageType::Response, OpCode::Query);
        message.metadata.response_code = code;
        Ok(ResolveOutcome {
            message,
            network: NetworkCounters::default(),
            responder: Some(BREAKER_IP),
            rtt: Some(Duration::from_millis(10)),
        })
    }

    fn open_breaker(resolver: &IterativeResolver) {
        for _ in 0..Config::default().iterative_zone_breaker_min_timeouts {
            let _ = run_breaker_batch(resolver, Err(ResolveError::Timeout));
        }
        assert_eq!(resolver.snapshot().zone_breaker_opened, 1);
    }

    fn breaker_is_open(resolver: &IterativeResolver) -> bool {
        resolver
            .zone_breakers
            .get(&zone_score_hash(BREAKER_ZONE))
            .is_some_and(|breaker| breaker.is_open())
    }

    #[test]
    fn zone_breaker_opens_on_dead_zone_and_fails_fast_as_timeout() {
        let config = Config::default();
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let min_timeouts = config.iterative_zone_breaker_min_timeouts;
        // SERVFAIL and REFUSED count as unanswered just like timeouts.
        for index in 1..=min_timeouts {
            let result = match index % 3 {
                0 => Err(ResolveError::Timeout),
                1 => breaker_response(ResponseCode::ServFail),
                _ => breaker_response(ResponseCode::Refused),
            };
            let _ = run_breaker_batch(&resolver, result);
            assert_eq!(
                resolver.snapshot().zone_breaker_opened,
                u64::from(index == min_timeouts),
                "after {index} unanswered batches"
            );
        }

        let probes = config.iterative_zone_breaker_probes;
        let in_flight = (0..probes)
            .map(|_| acquire_breaker_batch(&resolver).expect("open zone should admit probes"))
            .collect::<Vec<_>>();
        assert!(in_flight.iter().all(|target| target.breaker_probe));
        let cut = breaker_cut(&resolver, 2);
        for _ in 0..10 {
            assert!(matches!(
                resolver.ordered_server_ips(&cut, BREAKER_QNAME),
                Err(ResolveError::Timeout)
            ));
        }
        assert!(matches!(
            acquire_breaker_batch(&resolver),
            Err(ResolveError::Timeout)
        ));
        let snapshot = resolver.snapshot();

        assert_eq!(snapshot.zone_breaker_opened, 1);
        assert_eq!(snapshot.zone_breaker_probes, u64::from(probes));
        assert_eq!(snapshot.zone_breaker_fast_failures, 11);
        assert_eq!(snapshot.authority_dead_cut_failures, 11);
    }

    #[test]
    fn zone_breaker_stays_closed_while_zone_mostly_answers() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        for index in 0..600 {
            let result = if index % 3 == 2 {
                Err(ResolveError::Timeout)
            } else {
                breaker_response(ResponseCode::NoError)
            };
            let _ = run_breaker_batch(&resolver, result);
        }
        let snapshot = resolver.snapshot();

        assert_eq!(snapshot.zone_breaker_opened, 0);
        assert_eq!(snapshot.zone_breaker_probes, 0);
        assert_eq!(snapshot.zone_breaker_fast_failures, 0);
        assert!(!breaker_is_open(&resolver));
        assert!(resolver
            .ordered_server_ips(&breaker_cut(&resolver, 2), BREAKER_QNAME)
            .is_ok());
    }

    #[test]
    fn zone_breaker_closes_only_after_probe_majority_answers() {
        let config = Config::default();
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        open_breaker(&resolver);

        // An answer to a batch sent before the breaker opened is not a probe.
        let stale = AuthorityBatchTarget::new(
            BREAKER_ZONE,
            zone_score_hash(BREAKER_ZONE),
            ServerBatch::from_slice(&[BREAKER_IP]),
            Duration::from_millis(800),
        );
        let _ = resolver
            .complete_authority_batch_target(&stale, breaker_response(ResponseCode::NoError));
        assert!(breaker_is_open(&resolver));

        let needed = config.iterative_zone_breaker_probes.div_ceil(2);
        for answered in 1..needed {
            let _ = run_breaker_batch(&resolver, breaker_response(ResponseCode::NoError));
            assert!(breaker_is_open(&resolver), "closed after {answered} probe answers");
        }
        assert_eq!(resolver.snapshot().zone_breaker_closed, 0);

        let _ = run_breaker_batch(&resolver, breaker_response(ResponseCode::NoError));
        let snapshot = resolver.snapshot();

        assert!(!breaker_is_open(&resolver));
        assert_eq!(snapshot.zone_breaker_closed, 1);
        assert_eq!(snapshot.zone_breaker_probes, u64::from(needed));
        assert!(resolver.zone_escalation_allowed(zone_score_hash(BREAKER_ZONE), BREAKER_ZONE));
    }

    #[test]
    fn authority_success_halves_timeout_streak_instead_of_clearing_it() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        let zone_hash = resolver.remember_zone_score_name("lame.example.");
        let ip = Ipv4Addr::new(192, 0, 2, 31);
        let threshold = resolver.authority_cooldown_timeouts;
        for _ in 0..threshold + MAX_TIMEOUT_STREAK_OVER_COOLDOWN + 5 {
            resolver.record_server_timeout_with_timeout(zone_hash, ip, resolver.authority_timeout);
        }
        let streak = |resolver: &IterativeResolver| {
            resolver
                .zone_server_scores
                .get(&ZoneAuthorityKey::new(zone_hash, ip))
                .expect("zone authority score should exist")
                .consecutive_timeouts
        };
        assert_eq!(streak(&resolver), threshold + MAX_TIMEOUT_STREAK_OVER_COOLDOWN);

        resolver.record_server_success(zone_hash, ip, Duration::from_millis(10));
        assert_eq!(streak(&resolver), (threshold + MAX_TIMEOUT_STREAK_OVER_COOLDOWN) / 2);
        assert!(resolver
            .authority_dead_until(zone_hash, ip, Instant::now())
            .is_some());

        resolver.record_server_success(zone_hash, ip, Duration::from_millis(10));
        assert!(streak(&resolver) < threshold);
        assert!(resolver
            .authority_dead_until(zone_hash, ip, Instant::now())
            .is_none());
    }

    #[test]
    fn health_sidecar_round_trips_and_loaded_zones_start_half_open() {
        let config = Config::default();
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        open_breaker(&resolver);
        let lame_hash = resolver.remember_zone_score_name("lame.example.");
        let lame_ip = Ipv4Addr::new(192, 0, 2, 41);
        for _ in 0..resolver.authority_cooldown_timeouts + SIDECAR_TIMEOUT_STREAK_OVER_COOLDOWN {
            resolver.record_server_timeout_with_timeout(
                lame_hash,
                lame_ip,
                resolver.authority_timeout,
            );
        }
        let now = SystemTime::now();
        let dead_until_unix = unix_seconds(now) + config.iterative_dead_zone_ttl.as_secs();

        let sidecar = resolver.export_health_sidecar(now);
        let json = sidecar.to_json(now).expect("sidecar should serialize");
        let parsed = HealthSidecar::from_json(&json, now).expect("sidecar should parse");

        assert_eq!(
            parsed.zones,
            vec![SidecarDeadZone {
                zone: BREAKER_ZONE.to_owned(),
                dead_until_unix,
            }]
        );
        assert_eq!(parsed.authorities.len(), 2, "{parsed:?}");
        assert!(parsed.authorities.iter().all(|authority| {
            authority.dead_until_unix == dead_until_unix
                && ((authority.zone == BREAKER_ZONE && authority.ip == BREAKER_IP)
                    || (authority.zone == "lame.example." && authority.ip == lame_ip))
        }));
        assert_eq!(
            HealthSidecar::from_json(&json, now + config.iterative_dead_zone_ttl)
                .expect("sidecar should parse")
                .entry_count(),
            0
        );

        let loaded = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        assert_eq!(loaded.load_health_sidecar(&parsed, now), 3);
        assert!(breaker_is_open(&loaded));
        assert!(loaded
            .authority_dead_until(lame_hash, lame_ip, Instant::now())
            .is_some());
        // Half-open: the probe budget goes out, everything else fails fast.
        let probes = (0..config.iterative_zone_breaker_probes)
            .map(|_| acquire_breaker_batch(&loaded).expect("loaded zone should admit probes"))
            .collect::<Vec<_>>();
        assert!(probes.iter().all(|target| target.breaker_probe));
        assert!(matches!(
            acquire_breaker_batch(&loaded),
            Err(ResolveError::Timeout)
        ));
        // An unexercised loaded zone keeps its persisted expiry.
        assert_eq!(
            loaded.export_health_sidecar(now).zones[0].dead_until_unix,
            dead_until_unix
        );

        for target in &probes {
            let _ = loaded
                .complete_authority_batch_target(target, breaker_response(ResponseCode::NoError));
        }
        assert!(!breaker_is_open(&loaded));
        assert!(loaded.export_health_sidecar(now).zones.is_empty());
    }

    #[test]
    fn health_sidecar_carries_over_unprobed_dead_authorities_without_rearming() {
        let config = Config::default();
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let zone = "2.0.192.in-addr.arpa.";
        let stale_ip = Ipv4Addr::new(192, 0, 2, 51);
        let failing_ip = Ipv4Addr::new(192, 0, 2, 52);
        let now = SystemTime::now();
        let ttl = config.iterative_dead_zone_ttl.as_secs();
        let loaded_until = unix_seconds(now) + ttl;
        let sidecar = HealthSidecar {
            zones: Vec::new(),
            authorities: [stale_ip, failing_ip]
                .map(|ip| SidecarDeadAuthority {
                    zone: zone.to_owned(),
                    ip,
                    consecutive_timeouts: resolver.authority_cooldown_timeouts
                        + MAX_TIMEOUT_STREAK_OVER_COOLDOWN,
                    dead_until_unix: loaded_until,
                })
                .to_vec(),
        };
        assert_eq!(resolver.load_health_sidecar(&sidecar, now), 2);
        resolver.record_server_timeout_with_timeout(
            resolver.remember_zone_score_name(zone),
            failing_ip,
            resolver.authority_timeout,
        );
        let persisted = |at: SystemTime| {
            let mut until = resolver
                .export_health_sidecar(at)
                .authorities
                .into_iter()
                .map(|authority| (authority.ip, authority.dead_until_unix))
                .collect::<Vec<_>>();
            until.sort_unstable();
            until
        };

        // Only the authority that timed out in this run gets a fresh TTL.
        let later = now + Duration::from_secs(120);
        assert_eq!(
            persisted(later),
            vec![(stale_ip, loaded_until), (failing_ip, unix_seconds(later) + ttl)]
        );
        // The never-probed record lapses at its loaded expiry.
        let expired = now + config.iterative_dead_zone_ttl;
        assert_eq!(persisted(expired), vec![(failing_ip, unix_seconds(expired) + ttl)]);
    }

    #[test]
    fn open_or_quiet_zone_does_not_escalate_to_more_servers() {
        let config = Config::default();
        let retry_request = |resolver: &IterativeResolver| {
            let cut = breaker_cut(resolver, 8);
            EventedAuthorityRequest::new(
                AuthorityBatchTarget::new(
                    BREAKER_ZONE,
                    cut.score_hash,
                    ServerBatch::from_slice(&[BREAKER_IP]),
                    Duration::from_millis(800),
                ),
                cut.servers,
                BREAKER_QNAME.to_owned(),
                RecordType::A,
                BREAKER_QNAME.to_owned(),
                RecordType::A,
                Duration::from_millis(800),
                true,
            )
        };

        let quiet = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        assert!(quiet
            .prepare_evented_retry_authority_request(&retry_request(&quiet), &[])
            .is_ok());
        for _ in 0..config.iterative_zone_escalation_min_timeouts {
            let _ = run_breaker_batch(&quiet, Err(ResolveError::Timeout));
        }
        assert!(!breaker_is_open(&quiet));
        assert!(matches!(
            quiet.prepare_evented_retry_authority_request(&retry_request(&quiet), &[]),
            Err(ResolveError::Timeout)
        ));
        let _ = run_breaker_batch(&quiet, breaker_response(ResponseCode::NoError));
        assert!(quiet
            .prepare_evented_retry_authority_request(&retry_request(&quiet), &[])
            .is_ok());

        let open = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        open_breaker(&open);
        assert!(matches!(
            open.prepare_evented_retry_authority_request(&retry_request(&open), &[]),
            Err(ResolveError::Timeout)
        ));
        assert_eq!(quiet.snapshot().zone_escalation_suppressed, 1);
        assert_eq!(open.snapshot().zone_escalation_suppressed, 1);
    }

    #[test]
    fn evented_authority_batch_records_success_like_blocking_batch() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("child.example.");
        let servers = [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)];
        let batch = resolver.register_evented_authority_batch(EventedAuthorityBatch::new(
            AuthorityBatchTarget::new(
                "child.example.",
                zone_hash,
                ServerBatch::from_slice(&servers),
                Duration::from_millis(800),
            ),
            EventedAuthorityHandle::new(77),
        ));
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            300,
            RData::NS(NS(test_name("ns1.child.example."))),
        ));
        // Registry-level delegations ride along on real referrals and must be
        // filtered rather than stored.
        message.add_authority(Record::from_rdata(
            test_name("com."),
            300,
            RData::NS(NS(test_name("a.gtld-servers.net."))),
        ));
        message.add_authority(Record::from_rdata(
            test_name("co.uk."),
            300,
            RData::NS(NS(test_name("ns1.nic.uk."))),
        ));
        let response = ResolveOutcome {
            message,
            network: NetworkCounters {
                tx_packets: 2,
                rx_packets: 1,
                tx_bytes: 80,
                rx_bytes: 120,
                tx_drops: 0,
            },
            responder: Some(Ipv4Addr::new(192, 0, 2, 11)),
            rtt: Some(Duration::from_millis(8)),
        };

        let outcome = resolver
            .complete_evented_authority_batch(batch, Ok(response))
            .expect("successful completion should be returned");
        let snapshot = resolver.snapshot();

        assert_eq!(outcome.responder, Some(Ipv4Addr::new(192, 0, 2, 11)));
        assert_eq!(snapshot.queries, 2);
        assert_eq!(snapshot.auth_queries, 2);
        assert_eq!(snapshot.responses, 1);
        assert_eq!(snapshot.auth_responses, 1);
        assert_eq!(snapshot.authority_successes, 1);
        assert_eq!(snapshot.tx_payload_bytes, 80);
        assert_eq!(snapshot.rx_payload_bytes, 120);
        assert_eq!(snapshot.authority_score_size, 0);
        let zone_score = resolver
            .zone_server_scores
            .get(&ZoneAuthorityKey::new(
                zone_hash,
                Ipv4Addr::new(192, 0, 2, 11),
            ))
            .expect("zone-scoped authority score should be recorded");
        assert_eq!(zone_score.successes, 1);
        let discovered_ns = resolver.discovered_ns_records();
        assert_eq!(discovered_ns.len(), 1, "{discovered_ns:?}");
        assert_eq!(discovered_ns[0].name, "child.example.");
        assert_eq!(discovered_ns[0].rtype, "NS");
        assert_eq!(discovered_ns[0].data, "ns1.child.example.");
    }

    #[test]
    fn evented_authority_batch_records_timeout_for_every_server() {
        let config = Config {
            iterative_authority_cooldown_timeouts: 1,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("child.example.");
        let servers = [Ipv4Addr::new(192, 0, 2, 20), Ipv4Addr::new(192, 0, 2, 21)];
        let batch = resolver.register_evented_authority_batch(EventedAuthorityBatch::new(
            AuthorityBatchTarget::new(
                "child.example.",
                zone_hash,
                ServerBatch::from_slice(&servers),
                Duration::from_secs(2),
            ),
            EventedAuthorityHandle::new(78),
        ));

        let result = resolver.complete_evented_authority_batch(batch, Err(ResolveError::Timeout));
        let snapshot = resolver.snapshot();

        assert!(matches!(result, Err(ResolveError::Timeout)));
        assert_eq!(snapshot.queries, 2);
        assert_eq!(snapshot.auth_queries, 2);
        assert_eq!(snapshot.responses, 0);
        assert_eq!(snapshot.timeouts, 1);
        assert_eq!(snapshot.auth_query_timeouts, 1);
        assert_eq!(snapshot.authority_timeouts, 2);
        assert_eq!(snapshot.authority_score_size, 0);
        for server in servers {
            let zone_score = resolver
                .zone_server_scores
                .get(&ZoneAuthorityKey::new(zone_hash, server))
                .expect("zone-scoped timeout should be recorded");
            assert_eq!(zone_score.consecutive_timeouts, 1);
            assert!(
                zone_score
                    .dead_until
                    .is_some_and(|deadline| deadline > Instant::now() + Duration::from_secs(1)),
                "cooldown should use the batch's authoritative timeout"
            );
        }
    }

    #[test]
    fn evented_authority_tracker_completes_batches_by_sequence() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("child.example.");
        let servers = [Ipv4Addr::new(192, 0, 2, 30), Ipv4Addr::new(192, 0, 2, 31)];
        let mut tracker = EventedAuthorityTracker::with_capacity(2);
        let first = EventedAuthorityBatch::new(
            AuthorityBatchTarget::new(
                "child.example.",
                zone_hash,
                ServerBatch::from_slice(&servers),
                Duration::from_millis(800),
            ),
            EventedAuthorityHandle::new(100),
        );
        let second = EventedAuthorityBatch::new(
            AuthorityBatchTarget::new(
                "child.example.",
                zone_hash,
                ServerBatch::from_slice(&servers),
                Duration::from_millis(800),
            ),
            EventedAuthorityHandle::new(101),
        );

        assert!(tracker.insert(&resolver, first));
        assert!(tracker.insert(&resolver, second));
        assert_eq!(tracker.len(), 2);
        assert_eq!(resolver.snapshot().queries, 4);

        let response = ResolveOutcome {
            message: Message::new(7, MessageType::Response, OpCode::Query),
            network: NetworkCounters {
                tx_packets: 2,
                rx_packets: 1,
                tx_bytes: 48,
                rx_bytes: 96,
                tx_drops: 0,
            },
            responder: Some(Ipv4Addr::new(192, 0, 2, 31)),
            rtt: Some(Duration::from_millis(7)),
        };
        let matched = tracker
            .complete(&resolver, 101, Ok(response))
            .expect("known sequence should complete")
            .expect("known success should return outcome");
        assert_eq!(matched.responder, Some(Ipv4Addr::new(192, 0, 2, 31)));
        assert_eq!(tracker.len(), 1);

        assert!(
            tracker
                .complete(&resolver, 999, Err(ResolveError::Timeout))
                .is_none()
        );
        assert!(matches!(
            tracker
                .complete(&resolver, 100, Err(ResolveError::Timeout))
                .expect("known timeout should complete"),
            Err(ResolveError::Timeout)
        ));
        assert!(tracker.is_empty());

        let snapshot = resolver.snapshot();
        assert_eq!(snapshot.responses, 1);
        assert_eq!(snapshot.timeouts, 1);
        assert_eq!(snapshot.authority_successes, 1);
        assert_eq!(snapshot.authority_timeouts, 2);
        assert_eq!(snapshot.tx_payload_bytes, 48);
        assert_eq!(snapshot.rx_payload_bytes, 96);
    }

    #[test]
    fn evented_authority_request_submits_requested_cached_cut_query() {
        let config = Config::default();
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("example.com.");
        let servers = vec![
            NameServer::new("ns1.example.com.", [192, 0, 2, 40]),
            NameServer::new("ns2.example.com.", [192, 0, 2, 41]),
        ];
        resolver.cut_cache.insert(
            "example.com.".to_owned(),
            ZoneCut::new(
                "example.com.".to_owned(),
                zone_hash,
                Arc::new(servers),
                Instant::now() + DEFAULT_ZONE_TTL,
                0,
            ),
        );
        let client = RecordingEventedClient::default();
        let mut tracker = EventedAuthorityTracker::with_capacity(4);

        let request = resolver
            .prepare_evented_authority_request("www.api.example.com.", RecordType::A)
            .expect("evented request should prepare from cached cut");

        assert_eq!(request.query_name(), "www.api.example.com.");
        assert_eq!(request.query_type(), RecordType::A);
        assert_eq!(request.timeout(), config.iterative_auth_timeout);
        assert_eq!(request.server_count(), 2);

        let handle = resolver
            .submit_evented_authority_request(&client, &mut tracker, request)
            .expect("evented request should submit");
        let record = client
            .take_submission()
            .expect("evented client should record one submission");

        assert_eq!(handle.sequence(), 1);
        assert_eq!(record.qname, "www.api.example.com.");
        assert_eq!(record.qtype, RecordType::A);
        assert_eq!(record.timeout, config.iterative_auth_timeout);
        assert!(record.edns_enabled);
        assert_eq!(
            record.servers.as_slice(),
            &[Ipv4Addr::new(192, 0, 2, 40), Ipv4Addr::new(192, 0, 2, 41)]
        );
        assert_eq!(tracker.len(), 1);

        let snapshot = resolver.snapshot();
        assert_eq!(snapshot.queries, 2);
        assert_eq!(snapshot.auth_queries, 2);
        assert_eq!(snapshot.fanout_groups, 1);
        assert_eq!(snapshot.fanout_servers, 2);
    }

    #[test]
    fn evented_authority_request_completes_terminal_answer() {
        let config = Config {
            iterative_qname_minimize: false,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("www.example.com.", RecordType::A)
            .expect("evented request should prepare");
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.example.com."), RecordType::A));
        message.metadata.authoritative = true;
        message.add_answer(Record::from_rdata(
            test_name("www.example.com."),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 55))),
        ));
        let outcome = ResolveOutcome {
            message,
            network: NetworkCounters {
                tx_packets: 1,
                rx_packets: 1,
                tx_bytes: 40,
                rx_bytes: 84,
                tx_drops: 0,
            },
            responder: Some(Ipv4Addr::new(198, 41, 0, 4)),
            rtt: Some(Duration::from_millis(3)),
        };

        let action = resolver
            .complete_evented_authority_request(request, outcome)
            .expect("terminal evented answer should complete");
        let EventedAuthorityAction::Complete(final_outcome) = action else {
            panic!("terminal answer should complete the domain");
        };

        assert!(has_answer(
            &final_outcome.message,
            "www.example.com.",
            RecordType::A
        ));
        assert_eq!(final_outcome.network.tx_bytes, 40);
        assert_eq!(final_outcome.network.rx_bytes, 84);
        assert_eq!(final_outcome.responder, None);
        assert_eq!(final_outcome.rtt, None);
    }

    #[test]
    fn evented_authority_request_continues_after_glue_referral() {
        let config = Config {
            iterative_qname_minimize: false,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("www.child.example.", RecordType::A)
            .expect("root request should prepare");
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.child.example."), RecordType::A));
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            600,
            RData::NS(NS(test_name("ns1.child.example."))),
        ));
        message.add_additional(Record::from_rdata(
            test_name("ns1.child.example."),
            600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 70))),
        ));

        let action = resolver
            .complete_evented_authority_request(
                request,
                ResolveOutcome {
                    message,
                    network: NetworkCounters {
                        tx_packets: 1,
                        rx_packets: 1,
                        tx_bytes: 44,
                        rx_bytes: 96,
                        tx_drops: 0,
                    },
                    responder: Some(Ipv4Addr::new(198, 41, 0, 4)),
                    rtt: Some(Duration::from_millis(6)),
                },
            )
            .expect("glue referral should continue");
        let EventedAuthorityAction::Continue(continuation) = action else {
            panic!("glue referral should prepare a child-zone request");
        };
        let next_request = continuation.request();

        assert_eq!(next_request.query_name(), "www.child.example.");
        assert_eq!(next_request.query_type(), RecordType::A);
        assert_eq!(next_request.server_count(), 1);
        let network = continuation.network();
        assert_eq!(network.tx_bytes, 44);
        assert_eq!(network.rx_bytes, 96);
        assert!(resolver.cut_cache.contains_key("child.example."));
    }

    #[test]
    fn evented_authority_request_continues_after_partial_glue_threshold() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_referral_immediate_servers: 3,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("www.child.example.", RecordType::A)
            .expect("root request should prepare");
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.child.example."), RecordType::A));
        for index in 1..=4 {
            message.add_authority(Record::from_rdata(
                test_name("child.example."),
                600,
                RData::NS(NS(test_name(&format!("ns{index}.child.example.")))),
            ));
        }
        for index in 1..=3 {
            message.add_additional(Record::from_rdata(
                test_name(&format!("ns{index}.child.example.")),
                600,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 80 + index as u8))),
            ));
        }

        let action = resolver
            .complete_evented_authority_request(
                request,
                ResolveOutcome {
                    message,
                    network: NetworkCounters::default(),
                    responder: Some(Ipv4Addr::new(198, 41, 0, 4)),
                    rtt: Some(Duration::from_millis(6)),
                },
            )
            .expect("partial glue referral should continue after threshold");
        let EventedAuthorityAction::Continue(continuation) = action else {
            panic!("partial glue referral should prepare a child-zone request");
        };
        let next_request = continuation.request();
        let snapshot = resolver.snapshot();

        assert_eq!(next_request.query_name(), "www.child.example.");
        assert_eq!(next_request.query_type(), RecordType::A);
        assert_eq!(next_request.server_count(), 3);
        assert_eq!(snapshot.glue_hits, 3);
        assert_eq!(snapshot.glue_misses, 1);
        assert_eq!(snapshot.addr_lookup_skips, 1);
        assert_eq!(snapshot.addr_early_returns, 1);
        assert!(resolver.cut_cache.contains_key("child.example."));
    }

    #[test]
    fn evented_authority_request_continues_after_cached_no_glue_referral() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_referral_immediate_servers: 1,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        resolver.addr_cache.insert(
            "ns1.child.example.".to_owned(),
            AddressSet {
                addrs: smallvec::smallvec![Ipv4Addr::new(192, 0, 2, 91)],
                expires: Instant::now() + DEFAULT_ZONE_TTL,
            },
        );
        let request = resolver
            .prepare_evented_authority_request("www.child.example.", RecordType::A)
            .expect("root request should prepare");
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.child.example."), RecordType::A));
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            600,
            RData::NS(NS(test_name("ns1.child.example."))),
        ));

        let action = resolver
            .complete_evented_authority_request(
                request,
                ResolveOutcome {
                    message,
                    network: NetworkCounters::default(),
                    responder: Some(Ipv4Addr::new(198, 41, 0, 4)),
                    rtt: Some(Duration::from_millis(6)),
                },
            )
            .expect("cached no-glue referral should continue");
        let EventedAuthorityAction::Continue(continuation) = action else {
            panic!("cached no-glue referral should prepare a child-zone request");
        };
        let next_request = continuation.request();
        let snapshot = resolver.snapshot();

        assert_eq!(next_request.query_name(), "www.child.example.");
        assert_eq!(next_request.query_type(), RecordType::A);
        assert_eq!(next_request.server_count(), 1);
        assert_eq!(snapshot.addr_cache_hits, 1);
        assert_eq!(snapshot.glue_misses, 1);
        assert!(resolver.cut_cache.contains_key("child.example."));
    }

    #[test]
    fn evented_domain_state_accumulates_network_across_continue_and_complete() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        resolver.cut_cache.insert(
            "com.".to_owned(),
            ZoneCut::new(
                "com.".to_owned(),
                zone_score_hash("com."),
                Arc::new(vec![NameServer::new("ns1.com.", [192, 0, 2, 90])]),
                Instant::now() + DEFAULT_ZONE_TTL,
                0,
            ),
        );
        let mut state = EventedDomainState::start(&resolver, "www.api.example.com.", RecordType::A)
            .expect("evented domain state should start");
        // The TLD cut is asked for the registrable domain only.
        assert_eq!(state.current_request().query_name(), "example.com.");

        let mut referral = Message::new(7, MessageType::Response, OpCode::Query);
        referral.add_query(Query::query(test_name("example.com."), RecordType::A));
        referral.add_authority(Record::from_rdata(
            test_name("example.com."),
            600,
            RData::NS(NS(test_name("ns1.example.com."))),
        ));
        referral.add_additional(Record::from_rdata(
            test_name("ns1.example.com."),
            600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 91))),
        ));
        let action = state
            .complete_authority_request(
                &resolver,
                ResolveOutcome {
                    message: referral,
                    network: NetworkCounters {
                        tx_packets: 1,
                        rx_packets: 1,
                        tx_bytes: 40,
                        rx_bytes: 80,
                        tx_drops: 0,
                    },
                    responder: Some(Ipv4Addr::new(192, 0, 2, 90)),
                    rtt: Some(Duration::from_millis(4)),
                },
            )
            .expect("referral response should advance state");
        assert!(matches!(action, EventedDomainAction::Continue));
        assert_eq!(state.current_request().query_name(), "www.api.example.com.");
        assert_eq!(state.network().tx_bytes, 40);
        assert_eq!(state.network().rx_bytes, 80);

        let mut answer = Message::new(9, MessageType::Response, OpCode::Query);
        answer.add_query(Query::query(
            test_name("www.api.example.com."),
            RecordType::A,
        ));
        answer.metadata.authoritative = true;
        answer.add_answer(Record::from_rdata(
            test_name("www.api.example.com."),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 91))),
        ));
        let action = state
            .complete_authority_request(
                &resolver,
                ResolveOutcome {
                    message: answer,
                    network: NetworkCounters {
                        tx_packets: 1,
                        rx_packets: 1,
                        tx_bytes: 52,
                        rx_bytes: 104,
                        tx_drops: 0,
                    },
                    responder: Some(Ipv4Addr::new(192, 0, 2, 90)),
                    rtt: Some(Duration::from_millis(5)),
                },
            )
            .expect("terminal response should complete state");
        let EventedDomainAction::Complete(outcome) = action else {
            panic!("terminal response should complete domain state");
        };

        assert_eq!(outcome.network.tx_bytes, 92);
        assert_eq!(outcome.network.rx_bytes, 184);
        assert!(has_answer(
            &outcome.message,
            "www.api.example.com.",
            RecordType::A
        ));
    }

    #[test]
    fn evented_domain_scheduler_resubmits_continue_and_completes_domain() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        resolver.cut_cache.insert(
            "com.".to_owned(),
            ZoneCut::new(
                "com.".to_owned(),
                zone_score_hash("com."),
                Arc::new(vec![NameServer::new("ns1.com.", [192, 0, 2, 92])]),
                Instant::now() + DEFAULT_ZONE_TTL,
                0,
            ),
        );
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let state = EventedDomainState::start(&resolver, "www.api.example.com.", RecordType::A)
            .expect("domain state should start");
        let first = scheduler
            .submit(&resolver, &client, state)
            .expect("first request should submit");
        assert_eq!(scheduler.len(), 1);

        let mut referral = Message::new(7, MessageType::Response, OpCode::Query);
        referral.add_query(Query::query(
            test_name("www.api.example.com."),
            RecordType::A,
        ));
        referral.add_authority(Record::from_rdata(
            test_name("example.com."),
            600,
            RData::NS(NS(test_name("ns1.example.com."))),
        ));
        referral.add_additional(Record::from_rdata(
            test_name("ns1.example.com."),
            600,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 93))),
        ));
        let action = scheduler
            .complete(
                &resolver,
                &client,
                EventedQueryCompletion {
                    sequence: first.sequence(),
                    result: Ok(ResolveOutcome {
                        message: referral,
                        network: NetworkCounters {
                            tx_packets: 1,
                            rx_packets: 1,
                            tx_bytes: 40,
                            rx_bytes: 80,
                            tx_drops: 0,
                        },
                        responder: Some(Ipv4Addr::new(192, 0, 2, 92)),
                        rtt: Some(Duration::from_millis(4)),
                    }),
                },
            )
            .expect("known completion should match")
            .expect("referral completion should advance");
        let EventedDomainSchedulerAction::Pending(second) = action else {
            panic!("referral completion should resubmit the domain");
        };
        assert_eq!(second.sequence(), 2);
        assert_eq!(scheduler.len(), 1);

        let mut answer = Message::new(9, MessageType::Response, OpCode::Query);
        answer.add_query(Query::query(
            test_name("www.api.example.com."),
            RecordType::A,
        ));
        answer.metadata.authoritative = true;
        answer.add_answer(Record::from_rdata(
            test_name("www.api.example.com."),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 93))),
        ));
        let action = scheduler
            .complete(
                &resolver,
                &client,
                EventedQueryCompletion {
                    sequence: second.sequence(),
                    result: Ok(ResolveOutcome {
                        message: answer,
                        network: NetworkCounters {
                            tx_packets: 1,
                            rx_packets: 1,
                            tx_bytes: 52,
                            rx_bytes: 104,
                            tx_drops: 0,
                        },
                        responder: Some(Ipv4Addr::new(192, 0, 2, 92)),
                        rtt: Some(Duration::from_millis(5)),
                    }),
                },
            )
            .expect("second completion should match")
            .expect("terminal completion should finish");
        let EventedDomainSchedulerAction::Complete(outcome) = action else {
            panic!("terminal completion should finish the scheduler domain");
        };

        assert!(scheduler.is_empty());
        assert_eq!(outcome.network.tx_bytes, 92);
        assert_eq!(outcome.network.rx_bytes, 184);
    }

    #[test]
    fn evented_domain_state_skips_already_queried_authority_ip() {
        let resolver = IterativeResolver::with_client(&Config::default(), Arc::new(TimeoutClient));
        let mut state = EventedDomainState::start(&resolver, "www.api.example.com.", RecordType::A)
            .expect("domain state should start");
        let first_server = state.current_request().authority_servers()[0];
        let second_server = Ipv4Addr::new(192, 0, 2, 200);

        state.mark_current_request_submitted();
        state.current_request.target.servers =
            ServerBatch::from_slice(&[first_server, second_server]);
        state
            .prepare_current_request_for_submit(&resolver)
            .expect("unqueried authority should remain");

        assert_eq!(
            state.current_request().authority_servers(),
            &[second_server]
        );
        assert_eq!(resolver.snapshot().authority_duplicate_suppressed, 1);
    }

    #[test]
    fn evented_domain_state_retries_next_authority_fanout() {
        let config = Config {
            iterative_authority_fanout: 2,
            iterative_auth_authority_fanout: 2,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let zone_hash = zone_score_hash("example.com.");
        resolver.cut_cache.insert(
            "example.com.".to_owned(),
            ZoneCut::new(
                "example.com.".to_owned(),
                zone_hash,
                Arc::new(vec![
                    NameServer::new("ns1.example.com.", [192, 0, 2, 1]),
                    NameServer::new("ns2.example.com.", [192, 0, 2, 2]),
                    NameServer::new("ns3.example.com.", [192, 0, 2, 3]),
                    NameServer::new("ns4.example.com.", [192, 0, 2, 4]),
                ]),
                Instant::now() + DEFAULT_ZONE_TTL,
                0,
            ),
        );
        let mut state = EventedDomainState::start(&resolver, "www.api.example.com.", RecordType::A)
            .expect("domain state should start");
        let first_batch = state.current_request().authority_servers().to_vec();

        state.mark_current_request_submitted();
        state
            .prepare_current_request_for_submit(&resolver)
            .expect("next authority batch should be selected");
        let second_batch = state.current_request().authority_servers();

        assert_eq!(first_batch.len(), 2);
        assert_eq!(second_batch.len(), 2);
        assert!(!second_batch.iter().any(|ip| first_batch.contains(ip)));
        assert_eq!(resolver.snapshot().authority_duplicate_suppressed, 2);
    }

    #[test]
    fn evented_domain_scheduler_deferred_expiration_returns_retry_state() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_millis(1),
            iterative_authority_fanout: 2,
            iterative_auth_authority_fanout: 2,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let state = EventedDomainState::start(&resolver, "www.example.com.", RecordType::A)
            .expect("domain state should start");
        let handle = scheduler
            .submit(&resolver, &client, state)
            .expect("request should submit");

        let expired = scheduler
            .expire_due_deferred(&resolver, Instant::now() + Duration::from_millis(2))
            .expect("pending domain should expire");

        assert_eq!(expired.0, handle.sequence());
        assert!(matches!(
            expired.1,
            Ok(EventedDomainDeferredAction::Ready(_))
        ));
        assert!(scheduler.is_empty());
    }

    #[test]
    fn evented_domain_scheduler_expires_pending_domain() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_millis(1),
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let state = EventedDomainState::start(&resolver, "www.example.com.", RecordType::A)
            .expect("domain state should start");
        let handle = scheduler
            .submit(&resolver, &client, state)
            .expect("request should submit");

        let expired = scheduler
            .expire_due(&resolver, Instant::now() + Duration::from_millis(2))
            .expect("pending domain should expire");

        assert_eq!(expired.0, handle.sequence());
        assert!(matches!(expired.1, Err(ResolveError::Timeout)));
        assert!(scheduler.is_empty());
    }

    #[test]
    fn evented_domain_scheduler_expires_due_deadline_behind_future_deadline() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_secs(60),
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let first = EventedDomainState::start(&resolver, "first.example.", RecordType::A)
            .expect("first domain state should start");
        let second = EventedDomainState::start(&resolver, "second.example.", RecordType::A)
            .expect("second domain state should start");
        let first_handle = scheduler
            .submit(&resolver, &client, first)
            .expect("first request should submit");
        let second_handle = scheduler
            .submit(&resolver, &client, second)
            .expect("second request should submit");
        let now = Instant::now();
        let future_deadline = now + Duration::from_secs(60);
        let due_deadline = now - Duration::from_millis(1);

        scheduler
            .domains
            .get_mut(&first_handle.sequence())
            .expect("first request should be pending")
            .deadline = future_deadline;
        scheduler
            .domains
            .get_mut(&second_handle.sequence())
            .expect("second request should be pending")
            .deadline = due_deadline;
        // The submit-time timers are now stale; only these two are live.
        scheduler
            .deadlines
            .push(first_handle.sequence(), future_deadline);
        scheduler
            .deadlines
            .push(second_handle.sequence(), due_deadline);

        let expired = scheduler
            .expire_due(&resolver, now)
            .expect("due second domain should expire behind future first domain");

        assert_eq!(expired.0, second_handle.sequence());
        assert!(matches!(expired.1, Err(ResolveError::Timeout)));
        assert_eq!(scheduler.len(), 1);
        assert!(scheduler.domains.contains_key(&first_handle.sequence()));
    }

    /// Reference model of the pre-heap scheduler: a FIFO deque scanned from
    /// the front on every call, removing stale entries in place.
    fn linear_pop_due_deadline(
        deadlines: &mut std::collections::VecDeque<(u64, Instant)>,
        domains: &mut std::collections::BTreeMap<u64, Instant>,
        now: Instant,
    ) -> Option<u64> {
        let mut index = 0usize;
        while index < deadlines.len() {
            let (sequence, deadline) = deadlines[index];
            let Some(pending) = domains.get(&sequence) else {
                deadlines.remove(index);
                continue;
            };
            if *pending != deadline {
                deadlines.remove(index);
                continue;
            }
            if deadline <= now {
                return deadlines.remove(index).map(|(sequence, _)| sequence);
            }
            index += 1;
        }
        if deadlines.is_empty() {
            let orphaned = domains.keys().next().copied()?;
            domains.remove(&orphaned);
            return Some(orphaned);
        }
        None
    }

    #[test]
    fn evented_domain_scheduler_heap_expires_same_domains_as_linear_scan() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};

        let config = Config {
            iterative_qname_minimize: false,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let template = EventedDomainState::start(&resolver, "model.example.", RecordType::A)
            .expect("domain state should start");
        let base = Instant::now();
        let timeouts = [
            Duration::from_millis(250),
            Duration::from_millis(1500),
            Duration::from_millis(800),
        ];

        for seed in 0..8u64 {
            let mut rng = StdRng::seed_from_u64(0x5eed_0000 + seed);
            let mut scheduler = EventedDomainScheduler::with_capacity(64);
            let mut model_deadlines = std::collections::VecDeque::new();
            let mut model_domains = std::collections::BTreeMap::<u64, Instant>::new();
            let mut next_sequence = 1u64;
            let mut clock = Duration::ZERO;
            let mut expired_total = 0usize;

            for _ in 0..4_000 {
                match rng.random_range(0..10) {
                    0..=4 => {
                        let timeout = if rng.random_bool(0.8) {
                            timeouts[rng.random_range(0..timeouts.len())]
                        } else {
                            Duration::from_millis(rng.random_range(1..2_000))
                        };
                        let deadline = base + clock + timeout;
                        let sequence = next_sequence;
                        next_sequence += 1;
                        scheduler.domains.insert(
                            sequence,
                            EventedDomainPending {
                                state: template.clone(),
                                deadline,
                            },
                        );
                        scheduler.deadlines.push(sequence, deadline);
                        model_domains.insert(sequence, deadline);
                        model_deadlines.push_back((sequence, deadline));
                    }
                    5 | 6 => {
                        let Some(&sequence) = model_domains
                            .keys()
                            .nth(rng.random_range(0..model_domains.len().max(1)))
                        else {
                            continue;
                        };
                        model_domains.remove(&sequence);
                        scheduler.domains.remove(&sequence);
                    }
                    7 => {
                        let Some(&sequence) = model_domains
                            .keys()
                            .nth(rng.random_range(0..model_domains.len().max(1)))
                        else {
                            continue;
                        };
                        let deadline =
                            base + clock + Duration::from_millis(rng.random_range(0..2_000));
                        model_domains.insert(sequence, deadline);
                        model_deadlines.push_back((sequence, deadline));
                        scheduler
                            .domains
                            .get_mut(&sequence)
                            .expect("model and scheduler track the same domains")
                            .deadline = deadline;
                        scheduler.deadlines.push(sequence, deadline);
                    }
                    _ => {
                        clock += Duration::from_millis(rng.random_range(0..400));
                        let now = base + clock;
                        let mut expected = Vec::new();
                        while let Some(sequence) =
                            linear_pop_due_deadline(&mut model_deadlines, &mut model_domains, now)
                        {
                            model_domains.remove(&sequence);
                            expected.push(sequence);
                        }
                        let mut actual = Vec::new();
                        let mut last_deadline = None;
                        while let Some(expired) = scheduler.pop_due_deadline(now) {
                            let pending = scheduler
                                .domains
                                .remove(&expired.sequence)
                                .expect("expired domain should be pending");
                            assert!(pending.deadline <= now);
                            assert!(
                                last_deadline.is_none_or(|last| last <= pending.deadline),
                                "heap must expire in deadline order"
                            );
                            last_deadline = Some(pending.deadline);
                            actual.push(expired.sequence);
                        }
                        expected.sort_unstable();
                        actual.sort_unstable();
                        assert_eq!(actual, expected, "seed {seed} at {clock:?}");
                        expired_total += actual.len();
                        let mut model_keys = model_domains.keys().copied().collect::<Vec<_>>();
                        let mut keys = scheduler.domains.keys().copied().collect::<Vec<_>>();
                        model_keys.sort_unstable();
                        keys.sort_unstable();
                        assert_eq!(keys, model_keys);
                    }
                }
            }
            assert!(expired_total > 0, "seed {seed} never expired anything");
        }
    }

    #[test]
    fn evented_domain_scheduler_drops_domain_when_authority_tracker_is_missing() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_millis(1),
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let state = EventedDomainState::start(&resolver, "orphan.example.", RecordType::A)
            .expect("domain state should start");
        let handle = scheduler
            .submit(&resolver, &client, state)
            .expect("request should submit");
        scheduler.authority.pending.clear();

        let expired = scheduler
            .expire_due(&resolver, Instant::now() + Duration::from_millis(2))
            .expect("orphaned scheduler domain should be dropped");

        assert_eq!(expired.0, handle.sequence());
        assert!(matches!(expired.1, Err(ResolveError::Timeout)));
        assert!(scheduler.is_empty());
    }

    #[test]
    fn evented_domain_scheduler_drops_domain_with_missing_deadline() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_millis(1),
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let state =
            EventedDomainState::start(&resolver, "missing-deadline.example.", RecordType::A)
                .expect("domain state should start");
        let handle = scheduler
            .submit(&resolver, &client, state)
            .expect("request should submit");
        scheduler.deadlines.clear();

        let expired = scheduler
            .expire_due(&resolver, Instant::now() + Duration::from_millis(2))
            .expect("domain with missing deadline should be dropped");

        assert_eq!(expired.0, handle.sequence());
        assert!(matches!(expired.1, Err(ResolveError::Timeout)));
        assert!(scheduler.is_empty());
    }

    #[test]
    fn evented_domain_scheduler_force_times_out_one_domain() {
        let config = Config {
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_secs(60),
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let client = RecordingEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(4);
        let state = EventedDomainState::start(&resolver, "tail.example.", RecordType::A)
            .expect("domain state should start");
        let handle = scheduler
            .submit(&resolver, &client, state)
            .expect("request should submit");

        assert_eq!(
            scheduler.force_timeout_one(&resolver),
            Some(handle.sequence())
        );
        assert!(scheduler.is_empty());
    }

    #[derive(Debug)]
    struct SuccessfulTcpClient;

    impl TcpDnsQueryClient for SuccessfulTcpClient {
        fn query(
            &self,
            server: Ipv4Addr,
            qname: &str,
            qtype: RecordType,
            _timeout: Duration,
        ) -> Result<ResolveOutcome, crate::tcp::TcpQueryError> {
            assert_eq!(server, Ipv4Addr::new(192, 0, 2, 53));
            Ok(ptr_outcome(qname, qtype, false, server))
        }
    }

    #[derive(Debug)]
    struct FailingTcpClient;

    impl TcpDnsQueryClient for FailingTcpClient {
        fn query(
            &self,
            _server: Ipv4Addr,
            _qname: &str,
            _qtype: RecordType,
            _timeout: Duration,
        ) -> Result<ResolveOutcome, crate::tcp::TcpQueryError> {
            Err(crate::tcp::TcpQueryError::ResponseMismatch)
        }
    }

    #[derive(Debug, Default)]
    struct TruncatedThenAnswerClient {
        queried: Mutex<Vec<Ipv4Addr>>,
    }

    impl DnsQueryClient for TruncatedThenAnswerClient {
        fn query_many(
            &self,
            servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            let server = *servers.first().expect("one authority should be queried");
            let mut queried = self
                .queried
                .lock()
                .expect("test authority lock should not be poisoned");
            queried.push(server);
            Ok(ptr_outcome(qname, qtype, queried.len() == 1, server))
        }
    }

    #[test]
    fn truncated_udp_response_completes_over_tcp() {
        let resolver = IterativeResolver::with_clients(
            &Config::default(),
            Arc::new(TimeoutClient),
            Arc::new(SuccessfulTcpClient),
        );
        let udp = ptr_outcome(
            "1.0.0.127.in-addr.arpa.",
            RecordType::PTR,
            true,
            Ipv4Addr::new(192, 0, 2, 53),
        );

        let outcome = resolver
            .complete_tcp_fallback(
                udp,
                "1.0.0.127.in-addr.arpa.",
                RecordType::PTR,
                Duration::from_secs(1),
            )
            .expect("TCP fallback should complete");
        let snapshot = resolver.snapshot();

        assert!(!outcome.message.metadata.truncation);
        assert!(has_answer(
            &outcome.message,
            "1.0.0.127.in-addr.arpa.",
            RecordType::PTR
        ));
        assert_eq!(outcome.network.tx_packets, 2);
        assert_eq!(outcome.network.rx_packets, 2);
        assert_eq!(snapshot.tcp_attempts, 1);
        assert_eq!(snapshot.tcp_successes, 1);
        assert_eq!(snapshot.tcp_failures, 0);
    }

    #[test]
    fn failed_tcp_fallback_retries_the_next_authority() {
        let mut config = Config {
            iterative_authority_fanout: 1,
            ..Config::default()
        };
        config
            .validate()
            .expect("single-authority test config should validate");
        let udp = Arc::new(TruncatedThenAnswerClient::default());
        let resolver =
            IterativeResolver::with_clients(&config, udp.clone(), Arc::new(FailingTcpClient));
        let servers = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];

        let outcome = resolver
            .query_cut(
                "0.0.127.in-addr.arpa.",
                zone_score_hash("0.0.127.in-addr.arpa."),
                "1.0.0.127.in-addr.arpa.",
                RecordType::PTR,
                &servers,
                None,
            )
            .expect("alternate authority should answer after TCP failure");
        let snapshot = resolver.snapshot();

        assert!(has_answer(
            &outcome.message,
            "1.0.0.127.in-addr.arpa.",
            RecordType::PTR
        ));
        assert_eq!(
            udp.queried
                .lock()
                .expect("test authority lock should not be poisoned")
                .as_slice(),
            servers
        );
        assert_eq!(snapshot.tcp_attempts, 1);
        assert_eq!(snapshot.tcp_successes, 0);
        assert_eq!(snapshot.tcp_failures, 1);
        assert_eq!(snapshot.authority_retry_successes, 1);
    }
    #[test]
    fn evented_truncation_resumes_through_tcp_fallback() {
        let config = Config {
            iterative_cname: "chase".to_owned(),
            ..Config::default()
        };
        let resolver = IterativeResolver::with_clients(
            &config,
            Arc::new(TimeoutClient),
            Arc::new(SuccessfulTcpClient),
        );
        let state =
            EventedDomainState::start(&resolver, "1.0.0.127.in-addr.arpa.", RecordType::PTR)
                .expect("evented PTR state should start");
        let request = state.current_request().clone();
        let udp = ptr_outcome(
            request.query_name(),
            request.query_type(),
            true,
            Ipv4Addr::new(192, 0, 2, 53),
        );
        let continuation = match resolver
            .complete_evented_authority_request(request, udp)
            .expect("truncation should be deferred")
        {
            EventedAuthorityAction::NeedsBlockingResolver(continuation) => continuation,
            action => panic!("unexpected truncation action: {action:?}"),
        };
        let mut visited = fast_hashset();

        let outcome = resolver
            .resolve_evented_blocking_continuation(continuation, &mut visited)
            .expect("blocking worker should complete TCP fallback");

        assert!(has_answer(
            &outcome.message,
            "1.0.0.127.in-addr.arpa.",
            RecordType::PTR
        ));
        assert_eq!(resolver.snapshot().tcp_successes, 1);
    }

    #[derive(Debug)]
    struct PtrCnameClient {
        loop_back: bool,
        queries: Mutex<Vec<String>>,
    }

    impl DnsQueryClient for PtrCnameClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            self.queries
                .lock()
                .expect("test CNAME query lock should not be poisoned")
                .push(qname.to_owned());
            let mut message = Message::new(12, MessageType::Response, OpCode::Query);
            message.add_query(Query::query(test_name(qname), qtype));
            message.metadata.authoritative = true;
            match qname {
                "1.0.0.127.in-addr.arpa." => {
                    message.add_answer(Record::from_rdata(
                        test_name(qname),
                        300,
                        RData::CNAME(CNAME(test_name("1.0-28.0.0.127.in-addr.arpa."))),
                    ));
                }
                "1.0-28.0.0.127.in-addr.arpa." if self.loop_back => {
                    message.add_answer(Record::from_rdata(
                        test_name(qname),
                        300,
                        RData::CNAME(CNAME(test_name("1.0.0.127.in-addr.arpa."))),
                    ));
                }
                "1.0-28.0.0.127.in-addr.arpa." => {
                    for target in ["host.example.", "alias.example."] {
                        message.add_answer(Record::from_rdata(
                            test_name(qname),
                            300,
                            RData::PTR(PTR(test_name(target))),
                        ));
                    }
                }
                _ => return Err(ResolveError::Timeout),
            }
            Ok(ResolveOutcome {
                message,
                network: NetworkCounters {
                    tx_packets: 1,
                    rx_packets: 1,
                    tx_bytes: 32,
                    rx_bytes: 64,
                    tx_drops: 0,
                },
                responder: Some(Ipv4Addr::new(192, 0, 2, 53)),
                rtt: Some(Duration::from_millis(1)),
            })
        }
    }

    #[test]
    fn rfc2317_cname_chase_retains_multiple_terminal_ptr_answers() {
        let config = Config {
            iterative_cname: "chase".to_owned(),
            ..Config::default()
        };
        let client = Arc::new(PtrCnameClient {
            loop_back: false,
            queries: Mutex::new(Vec::new()),
        });
        let resolver = IterativeResolver::with_client(&config, client.clone());

        let outcome = resolver
            .resolve("1.0.0.127.in-addr.arpa.", RecordType::PTR)
            .expect("RFC 2317 PTR chain should resolve");

        assert_eq!(
            client
                .queries
                .lock()
                .expect("test CNAME query lock should not be poisoned")
                .as_slice(),
            ["1.0.0.127.in-addr.arpa.", "1.0-28.0.0.127.in-addr.arpa."]
        );
        assert_eq!(
            outcome
                .message
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::PTR)
                .count(),
            2
        );
        assert_eq!(
            outcome.message.answers[0].name,
            test_name("1.0.0.127.in-addr.arpa."),
            "the chased result must start at the queried name"
        );
        assert_eq!(outcome.message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(resolver.snapshot().cname_chases, 1);
    }

    #[test]
    fn rfc2317_cname_loop_stops_without_requerying() {
        let config = Config {
            iterative_cname: "chase".to_owned(),
            ..Config::default()
        };
        let client = Arc::new(PtrCnameClient {
            loop_back: true,
            queries: Mutex::new(Vec::new()),
        });
        let resolver = IterativeResolver::with_client(&config, client.clone());

        let outcome = resolver
            .resolve("1.0.0.127.in-addr.arpa.", RecordType::PTR)
            .expect("a CNAME loop should stop with the chain it followed");

        assert_eq!(
            client
                .queries
                .lock()
                .expect("test CNAME query lock should not be poisoned")
                .len(),
            2
        );
        assert!(
            outcome
                .message
                .answers
                .iter()
                .all(|record| record.record_type() == RecordType::CNAME)
        );
        assert_eq!(outcome.message.answers.len(), 2);
        let snapshot = resolver.snapshot();
        assert_eq!(snapshot.cname_chases, 1);
        assert_eq!(snapshot.cname_stops, 1);
    }

    fn ptr_outcome(
        qname: &str,
        qtype: RecordType,
        truncated: bool,
        responder: Ipv4Addr,
    ) -> ResolveOutcome {
        let mut message = Message::new(11, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name(qname), qtype));
        message.metadata.authoritative = true;
        message.metadata.truncation = truncated;
        if !truncated {
            message.add_answer(Record::from_rdata(
                test_name(qname),
                300,
                RData::PTR(PTR(test_name("host.example."))),
            ));
        }
        ResolveOutcome {
            message,
            network: NetworkCounters {
                tx_packets: 1,
                rx_packets: 1,
                tx_bytes: 32,
                rx_bytes: 64,
                tx_drops: 0,
            },
            responder: Some(responder),
            rtt: Some(Duration::from_millis(1)),
        }
    }

    fn registry_resolver(config: &Config, client: Arc<dyn DnsQueryClient>) -> IterativeResolver {
        let resolver = IterativeResolver::with_client(config, client);
        resolver.insert_test_zone_cut(
            "com.",
            vec![
                NameServer::new("a.gtld-servers.net.", [192, 0, 2, 30]),
                NameServer::new("b.gtld-servers.net.", [192, 0, 2, 31]),
            ],
        );
        resolver
    }

    fn registry_soa(owner: &str, ttl: u32, minimum: u32) -> Record {
        Record::from_rdata(
            test_name(owner),
            ttl,
            RData::SOA(SOA::new(
                test_name("a.gtld-servers.net."),
                test_name("nstld.verisign-grs.com."),
                1,
                1_800,
                900,
                604_800,
                minimum,
            )),
        )
    }

    fn registry_outcome(
        qname: &str,
        rcode: ResponseCode,
        authoritative: bool,
        soa: Option<Record>,
    ) -> ResolveOutcome {
        let mut message = Message::new(9, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name(qname), RecordType::A));
        message.metadata.response_code = rcode;
        message.metadata.authoritative = authoritative;
        if let Some(soa) = soa {
            message.add_authority(soa);
        }
        ResolveOutcome {
            message,
            network: NetworkCounters {
                tx_packets: 1,
                rx_packets: 1,
                tx_bytes: 40,
                rx_bytes: 100,
                tx_drops: 0,
            },
            responder: Some(Ipv4Addr::new(192, 0, 2, 30)),
            rtt: Some(Duration::from_millis(2)),
        }
    }

    fn registry_nxdomain(qname: &str) -> ResolveOutcome {
        registry_outcome(
            qname,
            ResponseCode::NXDomain,
            true,
            Some(registry_soa("com.", 900, 86_400)),
        )
    }

    fn assert_nxdomain_for(message: &Message, qname: &str) {
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain, "{qname}");
        assert!(
            crate::dnsmsg::hickory_name_matches(message.queries[0].name(), qname),
            "{qname}: {message:?}"
        );
    }

    #[test]
    fn registry_probe_nxdomain_answers_the_name_and_its_siblings_without_queries() {
        let resolver = registry_resolver(&Config::default(), Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("a.b.farm.com.", RecordType::A)
            .expect("registry probe should prepare");
        assert_eq!(request.cut_name(), "com.");
        assert_eq!(request.query_name(), "farm.com.");

        let action = resolver
            .complete_evented_authority_request(request, registry_nxdomain("farm.com."))
            .expect("registry NXDOMAIN should complete");
        let EventedAuthorityAction::Complete(outcome) = action else {
            panic!("registry NXDOMAIN should finish the full name");
        };
        assert_nxdomain_for(&outcome.message, "a.b.farm.com.");
        assert_eq!(outcome.network.rx_bytes, 100);

        for sibling in ["farm.com.", "c.farm.com.", "x.y.farm.com."] {
            let cached = resolver
                .cached_nxdomain(sibling, RecordType::A)
                .unwrap_or_else(|| panic!("{sibling} should be answered from the cut"));
            assert_nxdomain_for(&cached.message, sibling);
            assert_eq!(
                cached.message.authorities,
                vec![registry_soa("com.", 900, 86_400)]
            );
            assert_eq!(cached.network.tx_packets, 0);
        }
        for unrelated in ["other.com.", "xfarm.com.", "farm.com.example."] {
            assert!(
                resolver.cached_nxdomain(unrelated, RecordType::A).is_none(),
                "{unrelated} is not below the cut"
            );
        }
        let snapshot = resolver.snapshot();
        assert_eq!(snapshot.registry_probe_nxdomains, 1);
        assert_eq!(snapshot.nxdomain_cut_entries, 1);
        assert_eq!(snapshot.nxdomain_cut_hits, 3);
        assert_eq!(snapshot.nxdomain, 1);
    }

    #[test]
    fn registry_probe_referral_continues_with_the_full_name() {
        let resolver = registry_resolver(&Config::default(), Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("www.shop.example.com.", RecordType::A)
            .expect("registry probe should prepare");
        assert_eq!(request.query_name(), "example.com.");
        let mut referral = registry_outcome("example.com.", ResponseCode::NoError, false, None);
        referral.message.add_authority(Record::from_rdata(
            test_name("example.com."),
            172_800,
            RData::NS(NS(test_name("ns1.example.com."))),
        ));
        referral.message.add_additional(Record::from_rdata(
            test_name("ns1.example.com."),
            172_800,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 80))),
        ));

        let action = resolver
            .complete_evented_authority_request(request, referral)
            .expect("registry referral should continue");
        let EventedAuthorityAction::Continue(continuation) = action else {
            panic!("registry referral should continue at the child zone");
        };
        let next = continuation.request();
        assert_eq!(next.cut_name(), "example.com.");
        assert_eq!(next.query_name(), "www.shop.example.com.");
        assert_eq!(next.authority_servers(), &[Ipv4Addr::new(192, 0, 2, 80)]);
        assert!(
            resolver
                .cached_nxdomain("www.shop.example.com.", RecordType::A)
                .is_none()
        );
        assert_eq!(resolver.snapshot().registry_probe_fallbacks, 0);
    }

    #[test]
    fn inconclusive_registry_probe_asks_the_full_name_and_stops_probing_the_domain() {
        let resolver = registry_resolver(&Config::default(), Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("a.glue-only.com.", RecordType::A)
            .expect("registry probe should prepare");
        assert_eq!(request.query_name(), "glue-only.com.");
        // An empty non-terminal (orphan glue below it) is NODATA, not NXDOMAIN.
        let nodata = registry_outcome(
            "glue-only.com.",
            ResponseCode::NoError,
            true,
            Some(registry_soa("com.", 900, 86_400)),
        );

        let action = resolver
            .complete_evented_authority_request(request, nodata)
            .expect("inconclusive probe should continue");
        let EventedAuthorityAction::Continue(continuation) = action else {
            panic!("inconclusive probe must not finish the full name");
        };
        assert_eq!(continuation.request().query_name(), "a.glue-only.com.");
        assert_eq!(
            continuation.request().authority_servers(),
            &[Ipv4Addr::new(192, 0, 2, 30), Ipv4Addr::new(192, 0, 2, 31)]
        );
        let sibling = resolver
            .prepare_evented_authority_request("b.glue-only.com.", RecordType::A)
            .expect("sibling should prepare");
        assert_eq!(sibling.query_name(), "b.glue-only.com.");
        assert!(
            resolver
                .cached_nxdomain("a.glue-only.com.", RecordType::A)
                .is_none()
        );
        let snapshot = resolver.snapshot();
        assert_eq!(snapshot.registry_probe_fallbacks, 1);
        assert_eq!(snapshot.nxdomain_cut_entries, 0);
    }

    #[test]
    fn nxdomain_cuts_only_trust_authoritative_registry_proofs() {
        let resolver = registry_resolver(&Config::default(), Arc::new(TimeoutClient));
        let complete = |qname: &str, response: ResolveOutcome| {
            let request = resolver
                .prepare_evented_authority_request(qname, RecordType::A)
                .expect("request should prepare");
            resolver
                .complete_evented_authority_request(request, response)
                .expect("response should be interpreted")
        };

        let unsigned = complete(
            "a.lame.com.",
            registry_outcome(
                "lame.com.",
                ResponseCode::NXDomain,
                false,
                Some(registry_soa("com.", 900, 86_400)),
            ),
        );
        let EventedAuthorityAction::Continue(continuation) = unsigned else {
            panic!("non-authoritative NXDOMAIN is no proof");
        };
        assert_eq!(continuation.request().query_name(), "a.lame.com.");

        let foreign = complete(
            "a.foreign.com.",
            registry_outcome(
                "foreign.com.",
                ResponseCode::NXDomain,
                true,
                Some(registry_soa("net.", 900, 86_400)),
            ),
        );
        let EventedAuthorityAction::Continue(continuation) = foreign else {
            panic!("an SOA outside the queried cut is no proof");
        };
        assert_eq!(continuation.request().query_name(), "a.foreign.com.");

        let uncached = complete(
            "a.zero.com.",
            registry_outcome(
                "zero.com.",
                ResponseCode::NXDomain,
                true,
                Some(registry_soa("com.", 900, 0)),
            ),
        );
        let EventedAuthorityAction::Complete(outcome) = uncached else {
            panic!("a zero negative TTL still proves the name nonexistent");
        };
        assert_nxdomain_for(&outcome.message, "a.zero.com.");
        assert!(resolver.cached_nxdomain("b.zero.com.", RecordType::A).is_none());

        // Customer authorities may return NXDOMAIN for empty non-terminals, so
        // their answers never cover descendants.
        resolver.insert_test_zone_cut(
            "example.com.",
            vec![NameServer::new("ns1.example.com.", [192, 0, 2, 80])],
        );
        let customer = complete(
            "ent.example.com.",
            registry_outcome(
                "ent.example.com.",
                ResponseCode::NXDomain,
                true,
                Some(registry_soa("example.com.", 300, 300)),
            ),
        );
        let EventedAuthorityAction::Complete(outcome) = customer else {
            panic!("customer NXDOMAIN should finish its own name");
        };
        assert_nxdomain_for(&outcome.message, "ent.example.com.");
        assert!(
            resolver
                .cached_nxdomain("host.ent.example.com.", RecordType::A)
                .is_none()
        );

        let snapshot = resolver.snapshot();
        assert_eq!(snapshot.nxdomain_cut_entries, 0);
        assert_eq!(snapshot.registry_probe_fallbacks, 2);
    }

    #[test]
    fn expired_nxdomain_cuts_stop_answering_and_are_dropped() {
        let resolver = registry_resolver(&Config::default(), Arc::new(TimeoutClient));
        resolver.nxdomain_cuts.insert(
            "gone.com.".to_owned(),
            NxdomainCut {
                expires: Instant::now(),
                soa: registry_soa("com.", 900, 86_400),
            },
        );

        assert!(resolver.cached_nxdomain("a.gone.com.", RecordType::A).is_none());
        assert!(!resolver.nxdomain_cuts.contains_key("gone.com."));
    }

    #[test]
    fn disabled_nxdomain_cut_sends_full_names_and_caches_nothing() {
        let config = Config {
            iterative_nxdomain_cut: false,
            ..Config::default()
        };
        let resolver = registry_resolver(&config, Arc::new(TimeoutClient));
        let request = resolver
            .prepare_evented_authority_request("a.b.farm.com.", RecordType::A)
            .expect("request should prepare");
        assert_eq!(request.query_name(), "a.b.farm.com.");

        let action = resolver
            .complete_evented_authority_request(request, registry_nxdomain("a.b.farm.com."))
            .expect("NXDOMAIN should complete");
        assert!(matches!(action, EventedAuthorityAction::Complete(_)));
        assert!(resolver.cached_nxdomain("c.farm.com.", RecordType::A).is_none());
        assert_eq!(resolver.snapshot().nxdomain_cut_entries, 0);
    }

    #[derive(Debug, Default)]
    struct RegistryNxClient {
        queries: Mutex<Vec<String>>,
    }

    impl DnsQueryClient for RegistryNxClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            self.queries
                .lock()
                .expect("test query lock should not be poisoned")
                .push(qname.to_owned());
            if qname == "farm.com." {
                Ok(registry_nxdomain(qname))
            } else {
                Err(ResolveError::Timeout)
            }
        }
    }

    #[test]
    fn blocking_resolution_probes_the_registry_once_for_all_siblings() {
        let client = Arc::new(RegistryNxClient::default());
        let resolver = registry_resolver(&Config::default(), client.clone());

        let first = resolver
            .resolve("a.b.farm.com.", RecordType::A)
            .expect("registry probe should prove the name nonexistent");
        assert_nxdomain_for(&first.message, "a.b.farm.com.");
        let sibling = resolver
            .resolve("c.farm.com.", RecordType::A)
            .expect("sibling should be answered from the cut");
        assert_nxdomain_for(&sibling.message, "c.farm.com.");
        assert_eq!(sibling.network.tx_packets, 0);

        assert_eq!(
            *client
                .queries
                .lock()
                .expect("test query lock should not be poisoned"),
            vec!["farm.com.".to_owned()]
        );
    }

    fn test_name(value: &str) -> Name {
        Name::from_ascii(value).expect("test DNS name should parse")
    }
}
