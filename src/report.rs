use std::fs;
use std::mem::MaybeUninit;
use std::time::{Duration, SystemTime};

use serde::Serialize;
use thiserror::Error;

use crate::config::{Config, QueryType};
use crate::output::WriterStats;
use crate::resolver::IterativeSnapshot;

const MAX_BLOCKING_ITERATIVE_WORKERS: usize = 8192;
const BLOCKING_ITERATIVE_WORKERS_PER_CPU: usize = 512;

/// Runtime scan counters.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct RunCounters {
    /// Input domains counted before dedupe.
    pub input: usize,
    /// Unique domains attempted.
    pub unique: u64,
    /// Domains processed.
    pub processed: u64,
    /// Domains with a DNS response.
    pub successful: u64,
    /// Domains that failed after retries.
    pub failed: u64,
    /// Domains failed because all selected authorities timed out.
    pub failed_timeout: u64,
    /// Domains failed because a cached or discovered cut had no authorities.
    pub failed_no_authorities: u64,
    /// Domains failed because a referral had no usable IPv4 authorities.
    pub failed_empty_referral: u64,
    /// Domains failed because referral or CNAME depth was exhausted.
    pub failed_depth_exceeded: u64,
    /// Domains failed because the AF_XDP query engine failed.
    pub failed_transport: u64,
    /// Domains failed because a DNS message could not be encoded or decoded.
    pub failed_message: u64,
}

/// Network byte and packet counters.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct NetworkCounters {
    /// Transmitted DNS queries.
    pub tx_packets: u64,
    /// Received DNS responses.
    pub rx_packets: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// AF_XDP send failures from full rings.
    pub tx_drops: u64,
}

/// Complete run report written to metrics JSON.
#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    /// Program version.
    pub version: String,
    /// Build time.
    pub build_time: String,
    /// Git commit.
    pub git_commit: String,
    /// Start time.
    pub started_at: SystemTime,
    /// Finish time.
    pub finished_at: SystemTime,
    /// Duration in seconds.
    pub duration_seconds: f64,
    /// Config values relevant to the run.
    pub config: ReportConfig,
    /// Domain counters.
    pub domains: ReportDomains,
    /// Throughput counters.
    pub throughput: ReportThroughput,
    /// Process CPU, memory, and scheduler counters.
    pub process: ReportProcess,
    /// Iterative resolver counters.
    pub iterative: IterativeSnapshot,
    /// Derived bottleneck indicators.
    pub diagnostics: ReportDiagnostics,
}

/// Config subset included in metrics.
#[derive(Debug, Clone, Serialize)]
pub struct ReportConfig {
    /// Resolve mode.
    pub resolve_mode: String,
    /// Requested DNS record type.
    pub query_type: QueryType,
    /// Iterative engine.
    pub iterative_engine: String,
    /// Authority scheduling profile.
    pub authority_profile: String,
    /// Worker count.
    pub workers: usize,
    /// Recursive resolver count.
    pub nameserver_count: usize,
    /// Retry timeout.
    pub retry_timeout: String,
    /// Whether recursive retry timeouts use resolver RTT observations.
    pub adaptive_dynamic_retry: bool,
    /// Minimum recursive adaptive retry timeout.
    pub adaptive_min_retry: String,
    /// Maximum recursive adaptive retry timeout.
    pub adaptive_max_retry: String,
    /// Recursive adaptive retry timeout RTT multiplier.
    pub adaptive_retry_rtt_scale: f64,
    /// Iterative authority timeout.
    pub iterative_timeout: String,
    /// Iterative non-TLD authority timeout.
    pub iterative_auth_timeout: String,
    /// Whether non-TLD authority timeouts are dynamically shortened from RTT data.
    pub iterative_dynamic_auth_timeout: bool,
    /// Maximum wait for another worker resolving the same delegation cut.
    pub iterative_cut_coalesce_wait: String,
    /// Whether iterative QNAME minimization is enabled.
    pub iterative_qname_minimize: bool,
    /// Whether registry probes and RFC 8020 NXDOMAIN cuts are enabled.
    pub iterative_nxdomain_cut: bool,
    /// Maximum iterative authorities queried per batch.
    pub iterative_authority_fanout: usize,
    /// Maximum TLD authorities queried per batch.
    pub iterative_tld_authority_fanout: usize,
    /// Maximum non-TLD authorities queried per batch.
    pub iterative_auth_authority_fanout: usize,
    /// Consecutive authority batch timeouts before cooldown.
    pub iterative_authority_cooldown_timeouts: u32,
    /// Delay before sending the next authority hedge packet.
    pub iterative_hedge_delay: String,
    /// Authorities sent immediately before hedge pacing starts.
    pub iterative_hedge_initial_servers: usize,
    /// Score assigned to authorities before RTT or success data is known.
    pub iterative_unknown_authority_score: f64,
    /// Whether zone RTT tracking is enabled.
    pub iterative_zone_rtt: bool,
    /// Whether concurrent no-glue nameserver address lookups are coalesced.
    pub iterative_addr_coalesce: bool,
    /// Maximum wait for shared no-glue nameserver address lookups.
    pub iterative_addr_coalesce_wait: String,
    /// Minimum glued authorities before skipping no-glue NS address lookups.
    pub iterative_referral_immediate_servers: usize,
    /// Total wall-clock budget for resolving one referral's no-glue nameserver addresses.
    pub iterative_referral_address_timeout: String,
    /// Whether no-glue address timeouts return the parent referral.
    pub iterative_referral_address_timeout_fallback: bool,
    /// Active AF_XDP client wait before blocking on the response channel.
    pub iterative_xdp_client_spin: String,
    /// Whether persistent iterative warm cache is enabled.
    pub warm_cache_enabled: bool,
    /// Persistent iterative warm-cache path.
    pub warm_cache_file: String,
    /// Per-authority-IP QPS cap.
    pub authority_ip_qps: u32,
    /// Per-authority-IP burst cap.
    pub authority_ip_burst: u32,
    /// Per-authority-IP in-flight cap.
    pub authority_ip_inflight: u32,
    /// Per-IPv4 `/24` QPS cap.
    pub authority_prefix_qps: u32,
    /// Per-IPv4 `/24` burst cap.
    pub authority_prefix_burst: u32,
    /// Per-IPv4 `/24` in-flight cap.
    pub authority_prefix_inflight: u32,
    /// Per-zone QPS cap.
    pub authority_zone_qps: u32,
    /// Per-zone burst cap.
    pub authority_zone_burst: u32,
    /// Per-zone in-flight cap.
    pub authority_zone_inflight: u32,
    /// Output enabled.
    pub output_enabled: bool,
    /// Output mode.
    pub output_mode: String,
    /// Whether output is limited to requested-type answers.
    pub answers_only: bool,
    /// XDP mode.
    pub xdp_mode: String,
    /// Whether lightweight timing counters are enabled.
    pub perf_timings: bool,
}

/// Domain counters included in metrics.
#[derive(Debug, Clone, Serialize)]
pub struct ReportDomains {
    /// Input domains counted before dedupe.
    pub input: usize,
    /// Unique domains attempted.
    pub unique: u64,
    /// Domains processed.
    pub processed: u64,
    /// Responses saved by output writer.
    pub successful: u64,
    /// Discovered NS records saved by output writer.
    pub ns_records: u64,
    /// Domains failed.
    pub failed: u64,
    /// Domains failed because all selected authorities timed out.
    pub failed_timeout: u64,
    /// Domains failed because a cached or discovered cut had no authorities.
    pub failed_no_authorities: u64,
    /// Domains failed because a referral had no usable IPv4 authorities.
    pub failed_empty_referral: u64,
    /// Domains failed because referral or CNAME depth was exhausted.
    pub failed_depth_exceeded: u64,
    /// Domains failed because the AF_XDP query engine failed.
    pub failed_transport: u64,
    /// Domains failed because a DNS message could not be encoded or decoded.
    pub failed_message: u64,
    /// Responses skipped by configured codes.
    pub skipped: u64,
    /// Output write errors.
    pub write_errors: u64,
}

/// Throughput fields included in metrics.
#[derive(Debug, Clone, Serialize)]
pub struct ReportThroughput {
    /// Domains processed per second.
    pub domains_per_second: f64,
    /// Transmitted packets per second.
    pub tx_packets_per_second: f64,
    /// Received packets per second.
    pub rx_packets_per_second: f64,
    /// Transmitted MB/s.
    pub tx_megabytes_per_second: f64,
    /// Received MB/s.
    pub rx_megabytes_per_second: f64,
    /// Total MB/s.
    pub total_megabytes_per_second: f64,
    /// Queries per processed domain.
    pub queries_per_domain: f64,
    /// Answers per query.
    pub answers_per_query: f64,
    /// AF_XDP TX drops.
    pub tx_drops: u64,
}

/// Process resource counters included in metrics.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ReportProcess {
    /// User CPU time consumed by this process.
    pub user_cpu_seconds: f64,
    /// Kernel CPU time consumed by this process.
    pub system_cpu_seconds: f64,
    /// User plus kernel CPU time consumed by this process.
    pub total_cpu_seconds: f64,
    /// Process CPU seconds divided by wall-clock runtime seconds.
    pub cpu_utilization: f64,
    /// Maximum resident set size in kilobytes.
    pub max_rss_kb: i64,
    /// Voluntary context switches.
    pub voluntary_context_switches: i64,
    /// Involuntary context switches.
    pub involuntary_context_switches: i64,
    /// Total context switches.
    pub context_switches: i64,
    /// Context switches divided by wall-clock runtime seconds.
    pub context_switches_per_second: f64,
    /// Context switches divided by processed domains.
    pub context_switches_per_domain: f64,
}

/// Derived run diagnostics for quickly finding bottlenecks.
#[derive(Debug, Clone, Serialize)]
pub struct ReportDiagnostics {
    /// Stale AF_XDP response records divided by all AF_XDP response records.
    pub stale_response_ratio: f64,
    /// eBPF-filtered inactive responses divided by all matched DNS replies.
    pub kernel_filtered_response_ratio: f64,
    /// Authority timeout observations divided by authority observations.
    pub authority_timeout_ratio: f64,
    /// Timeout failures divided by processed domains.
    pub failed_timeout_ratio: f64,
    /// Root query timeouts divided by root responses plus root query timeouts.
    pub root_query_timeout_ratio: f64,
    /// TLD query timeouts divided by TLD responses plus TLD query timeouts.
    pub tld_query_timeout_ratio: f64,
    /// Non-TLD authority query timeouts divided by auth responses plus auth query timeouts.
    pub auth_query_timeout_ratio: f64,
    /// AF_XDP engine expirations divided by accepted engine requests.
    pub xdp_engine_expiration_ratio: f64,
    /// Client-side stale AF_XDP responses divided by engine completions and expirations.
    pub xdp_client_stale_response_ratio: f64,
    /// Client active-poll hits divided by blocking client waits.
    pub xdp_client_spin_hit_ratio: f64,
    /// Skipped no-glue NS address lookups divided by all no-glue NS targets.
    pub addr_lookup_skip_ratio: f64,
    /// Empty-referral fallbacks divided by referral responses.
    pub referral_empty_fallback_ratio: f64,
    /// Average client-side wait for AF_XDP engine responses in milliseconds.
    pub xdp_client_average_wait_ms: f64,
    /// Maximum client-side wait for one AF_XDP engine response in milliseconds.
    pub xdp_client_max_wait_ms: f64,
    /// Average client-side blocked send time in microseconds.
    pub xdp_client_average_send_wait_us: f64,
    /// Maximum client-side blocked send time in microseconds.
    pub xdp_client_max_send_wait_us: f64,
    /// Average active polling window before blocking in microseconds.
    pub xdp_client_average_spin_us: f64,
    /// Maximum active polling window before blocking in microseconds.
    pub xdp_client_max_spin_us: f64,
    /// Average AF_XDP engine request-submission time in microseconds.
    pub xdp_engine_average_submit_us: f64,
    /// Maximum AF_XDP engine request-submission time in microseconds.
    pub xdp_engine_max_submit_us: f64,
    /// Average AF_XDP response-drain pass time in microseconds.
    pub xdp_engine_average_drain_us: f64,
    /// Maximum AF_XDP response-drain pass time in microseconds.
    pub xdp_engine_max_drain_us: f64,
    /// Average AF_XDP DNS response parse time in microseconds.
    pub xdp_engine_average_parse_us: f64,
    /// Maximum AF_XDP DNS response parse time in microseconds.
    pub xdp_engine_max_parse_us: f64,
    /// Average AF_XDP deadline-expiry pass time in microseconds.
    pub xdp_engine_average_expire_us: f64,
    /// Maximum AF_XDP deadline-expiry pass time in microseconds.
    pub xdp_engine_max_expire_us: f64,
    /// Iterative authority queries divided by processed domains.
    pub query_amplification: f64,
    /// Process CPU seconds divided by wall-clock runtime seconds.
    pub cpu_utilization: f64,
    /// Context switches divided by wall-clock runtime seconds.
    pub context_switches_per_second: f64,
    /// Context switches divided by processed domains.
    pub context_switches_per_domain: f64,
    /// Active bottleneck labels inferred from metric ratios.
    pub bottlenecks: Vec<String>,
}

/// Metrics write errors.
#[derive(Debug, Error)]
pub enum ReportError {
    /// Metrics could not be serialized.
    #[error("serializing metrics: {0}")]
    Serialize(String),
    /// Metrics could not be written.
    #[error("writing metrics file {path}: {source}")]
    WriteFile {
        /// Destination path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
}

/// Build a metrics report.
///
/// # Arguments
///
/// * `config` - Runtime config.
/// * `started_at` - Start timestamp.
/// * `finished_at` - Finish timestamp.
/// * `counters` - Domain counters.
/// * `network` - Network counters.
/// * `writer` - Output writer counters.
/// * `iterative` - Iterative resolver counters.
///
/// # Returns
///
/// JSON-serializable run report.
#[expect(clippy::too_many_arguments)]
pub fn build_report(
    config: &Config,
    started_at: SystemTime,
    finished_at: SystemTime,
    counters: RunCounters,
    network: NetworkCounters,
    writer: WriterStats,
    iterative: IterativeSnapshot,
    version: &str,
    build_time: &str,
    git_commit: &str,
) -> RunReport {
    let duration = finished_at
        .duration_since(started_at)
        .unwrap_or_else(|_| Duration::from_secs(0));
    let seconds = duration.as_secs_f64().max(0.000_001);
    let total_bytes = network.tx_bytes + network.rx_bytes;
    let process = collect_process_metrics(seconds, counters.processed);
    let diagnostics = build_diagnostics(&counters, &network, &iterative, &process);
    RunReport {
        version: version.to_owned(),
        build_time: build_time.to_owned(),
        git_commit: git_commit.to_owned(),
        started_at,
        finished_at,
        duration_seconds: seconds,
        config: ReportConfig {
            resolve_mode: config.resolve_mode.clone(),
            query_type: config.query_type,
            iterative_engine: config.iterative_engine.clone(),
            authority_profile: config.authority_profile.clone(),
            workers: worker_count(config),
            nameserver_count: config.nameservers.len(),
            retry_timeout: humantime::format_duration(config.retry_timeout).to_string(),
            adaptive_dynamic_retry: config.adaptive_dynamic_retry,
            adaptive_min_retry: humantime::format_duration(config.adaptive_min_retry).to_string(),
            adaptive_max_retry: humantime::format_duration(config.adaptive_max_retry).to_string(),
            adaptive_retry_rtt_scale: config.adaptive_retry_rtt_scale,
            iterative_timeout: humantime::format_duration(config.iterative_timeout).to_string(),
            iterative_auth_timeout: humantime::format_duration(config.iterative_auth_timeout)
                .to_string(),
            iterative_dynamic_auth_timeout: config.iterative_dynamic_auth_timeout,
            iterative_cut_coalesce_wait: humantime::format_duration(
                config.iterative_cut_coalesce_wait,
            )
            .to_string(),
            iterative_qname_minimize: config.iterative_qname_minimize,
            iterative_nxdomain_cut: config.iterative_nxdomain_cut,
            iterative_authority_fanout: config.iterative_authority_fanout,
            iterative_tld_authority_fanout: config.iterative_tld_authority_fanout,
            iterative_auth_authority_fanout: config.iterative_auth_authority_fanout,
            iterative_authority_cooldown_timeouts: config.iterative_authority_cooldown_timeouts,
            iterative_hedge_delay: humantime::format_duration(config.iterative_hedge_delay)
                .to_string(),
            iterative_hedge_initial_servers: config.iterative_hedge_initial_servers,
            iterative_unknown_authority_score: config.iterative_unknown_authority_score,
            iterative_zone_rtt: config.iterative_zone_rtt,
            iterative_addr_coalesce: config.iterative_addr_coalesce,
            iterative_addr_coalesce_wait: humantime::format_duration(
                config.iterative_addr_coalesce_wait,
            )
            .to_string(),
            iterative_referral_immediate_servers: config.iterative_referral_immediate_servers,
            iterative_referral_address_timeout: humantime::format_duration(
                config.iterative_referral_address_timeout,
            )
            .to_string(),
            iterative_referral_address_timeout_fallback: config
                .iterative_referral_address_timeout_fallback,
            iterative_xdp_client_spin: humantime::format_duration(config.iterative_xdp_client_spin)
                .to_string(),
            warm_cache_enabled: config.warm_cache_enabled,
            warm_cache_file: config.warm_cache_file.clone(),
            authority_ip_qps: config.authority_ip_qps,
            authority_ip_burst: config.authority_ip_burst,
            authority_ip_inflight: config.authority_ip_inflight,
            authority_prefix_qps: config.authority_prefix_qps,
            authority_prefix_burst: config.authority_prefix_burst,
            authority_prefix_inflight: config.authority_prefix_inflight,
            authority_zone_qps: config.authority_zone_qps,
            authority_zone_burst: config.authority_zone_burst,
            authority_zone_inflight: config.authority_zone_inflight,
            output_enabled: !config.output_file.is_empty(),
            output_mode: config.output_mode.clone(),
            answers_only: config.answers_only,
            xdp_mode: config.xdp_mode.clone(),
            perf_timings: config.perf_timings,
        },
        domains: ReportDomains {
            input: counters.input,
            unique: counters.unique,
            processed: counters.processed,
            successful: writer.saved,
            ns_records: writer.ns_saved,
            failed: counters.failed,
            failed_timeout: counters.failed_timeout,
            failed_no_authorities: counters.failed_no_authorities,
            failed_empty_referral: counters.failed_empty_referral,
            failed_depth_exceeded: counters.failed_depth_exceeded,
            failed_transport: counters.failed_transport,
            failed_message: counters.failed_message,
            skipped: writer.skipped,
            write_errors: writer.errors,
        },
        throughput: ReportThroughput {
            domains_per_second: counters.processed as f64 / seconds,
            tx_packets_per_second: network.tx_packets as f64 / seconds,
            rx_packets_per_second: network.rx_packets as f64 / seconds,
            tx_megabytes_per_second: megabytes_per_second(network.tx_bytes, seconds),
            rx_megabytes_per_second: megabytes_per_second(network.rx_bytes, seconds),
            total_megabytes_per_second: megabytes_per_second(total_bytes, seconds),
            queries_per_domain: ratio(network.tx_packets, counters.unique.max(1)),
            answers_per_query: ratio(counters.successful, network.tx_packets.max(1)),
            tx_drops: network.tx_drops,
        },
        process,
        iterative,
        diagnostics,
    }
}

/// Write a metrics report as pretty JSON.
///
/// # Arguments
///
/// * `path` - Destination path.
/// * `report` - Report to write.
///
/// # Errors
///
/// Returns `ReportError` if serialization or writing fails.
pub fn write_metrics(path: &str, report: &RunReport) -> Result<(), ReportError> {
    let mut data = serde_json::to_vec_pretty(report)
        .map_err(|source| ReportError::Serialize(source.to_string()))?;
    data.push(b'\n');
    fs::write(path, data).map_err(|source| ReportError::WriteFile {
        path: path.to_owned(),
        source,
    })
}

/// Render the final summary to stdout or stderr.
///
/// # Arguments
///
/// * `config` - Runtime config.
/// * `report` - Report to render.
pub fn render_summary(config: &Config, report: &RunReport) {
    if config.summary == "none" {
        return;
    }
    if config.summary == "json" {
        let summary = serde_json::json!({
            "duration_seconds": report.duration_seconds,
            "domains": {
                "processed": report.domains.processed,
                "saved": report.domains.successful,
                "failed": report.domains.failed,
                "skipped": report.domains.skipped,
                "write_errors": report.domains.write_errors,
            },
            "speed": {
                "domains_per_second": report.throughput.domains_per_second,
                "queries_per_second": report.throughput.tx_packets_per_second,
            },
            "issues": report.diagnostics.bottlenecks,
        });
        match serde_json::to_string(&summary) {
            Ok(line) => println!("{line}"),
            Err(source) => eprintln!("failed to marshal summary: {source}"),
        }
        return;
    }

    let runtime = humantime::format_duration(Duration::from_secs_f64(report.duration_seconds));
    let queries_per_second = report.throughput.tx_packets_per_second;

    eprintln!();
    eprintln!("Scan complete in {runtime}");
    eprintln!(
        "Domains: {} processed · {} saved · {} failed",
        report.domains.processed, report.domains.successful, report.domains.failed
    );
    eprintln!(
        "Speed: {:.0} domains/s · {:.0} queries/s",
        report.throughput.domains_per_second, queries_per_second
    );
    if report.domains.skipped > 0 || report.domains.write_errors > 0 {
        eprintln!(
            "Output: {} skipped · {} write errors",
            report.domains.skipped, report.domains.write_errors
        );
    }
    if !config.metrics_file.is_empty() {
        eprintln!("Metrics: {}", config.metrics_file);
    }
    if !report.diagnostics.bottlenecks.is_empty() {
        if config.verbose {
            eprintln!("Issues: {}", report.diagnostics.bottlenecks.join(", "));
        } else {
            eprintln!("Issues detected; rerun with --verbose or use --metrics-file for details");
        }
    }

    if config.verbose {
        eprintln!(
            "Details: mode={} unique={} input={} queries/domain={:.2} tx={:.2}MB/s rx={:.2}MB/s",
            report.config.resolve_mode,
            report.domains.unique,
            report.domains.input,
            report.throughput.queries_per_domain,
            report.throughput.tx_megabytes_per_second,
            report.throughput.rx_megabytes_per_second
        );
        eprintln!(
            "Process: cpu={:.2}x ctx/s={:.0} ctx/domain={:.2} maxrss={}KB",
            report.process.cpu_utilization,
            report.process.context_switches_per_second,
            report.process.context_switches_per_domain,
            report.process.max_rss_kb
        );
        if report.iterative.queries > 0 {
            eprintln!(
                "Iterative: queries={} referrals={} fallback={}/{}/{}/{} cache={}/{} addr-early={} skips={} timeouts={} errors={}",
                report.iterative.queries,
                report.iterative.referrals,
                report.iterative.referral_timeout_fallbacks,
                report.iterative.referral_cached_timeout_fallbacks,
                report.iterative.referral_address_timeout_fallbacks,
                report.iterative.referral_empty_fallbacks,
                report.iterative.cut_cache_hits,
                report.iterative.cut_cache_misses,
                report.iterative.addr_early_returns,
                report.iterative.addr_lookup_skips,
                report.iterative.timeouts,
                report.iterative.query_errors
            );
        }
        if !report.diagnostics.bottlenecks.is_empty() {
            eprintln!(
                "Diagnostics: stale={:.2}% kernel_filtered={:.2}% authority_timeouts={:.2}% failed_timeouts={:.2}%",
                report.diagnostics.stale_response_ratio * 100.0,
                report.diagnostics.kernel_filtered_response_ratio * 100.0,
                report.diagnostics.authority_timeout_ratio * 100.0,
                report.diagnostics.failed_timeout_ratio * 100.0
            );
        }
    }
}

fn build_diagnostics(
    counters: &RunCounters,
    network: &NetworkCounters,
    iterative: &IterativeSnapshot,
    process: &ReportProcess,
) -> ReportDiagnostics {
    let authority_observations = iterative
        .authority_successes
        .saturating_add(iterative.authority_timeouts)
        .saturating_add(iterative.authority_failures);
    let stale_response_ratio = ratio(
        iterative.xdp_stale_responses,
        iterative.xdp_ring_records.max(1),
    );
    let matched_response_records = iterative
        .xdp_ring_records
        .saturating_add(iterative.xdp_filtered_responses);
    let kernel_filtered_response_ratio = ratio(
        iterative.xdp_filtered_responses,
        matched_response_records.max(1),
    );
    let authority_timeout_ratio =
        ratio(iterative.authority_timeouts, authority_observations.max(1));
    let failed_timeout_ratio = ratio(counters.failed_timeout, counters.processed.max(1));
    let root_query_timeout_ratio = ratio(
        iterative.root_query_timeouts,
        iterative
            .root_responses
            .saturating_add(iterative.root_query_timeouts)
            .max(1),
    );
    let tld_query_timeout_ratio = ratio(
        iterative.tld_query_timeouts,
        iterative
            .tld_responses
            .saturating_add(iterative.tld_query_timeouts)
            .max(1),
    );
    let auth_query_timeout_ratio = ratio(
        iterative.auth_query_timeouts,
        iterative
            .auth_responses
            .saturating_add(iterative.auth_query_timeouts)
            .max(1),
    );
    let xdp_engine_expiration_ratio = ratio(
        iterative.xdp_engine_expirations,
        iterative.xdp_engine_requests.max(1),
    );
    let xdp_client_stale_response_ratio = ratio(
        iterative.xdp_client_stale_responses,
        iterative
            .xdp_engine_completions
            .saturating_add(iterative.xdp_engine_expirations)
            .max(1),
    );
    let xdp_client_spin_hit_ratio = ratio(
        iterative.xdp_client_spin_hits,
        iterative.xdp_engine_requests.max(1),
    );
    let addr_lookup_skip_ratio = ratio(iterative.addr_lookup_skips, iterative.glue_misses.max(1));
    let referral_empty_fallback_ratio = ratio(
        iterative
            .referral_empty_fallbacks
            .saturating_add(iterative.referral_address_timeout_fallbacks),
        iterative.referrals.max(1),
    );
    let xdp_client_average_wait_ms =
        nanos_average_to_ms(iterative.xdp_client_wait_nanos, iterative.xdp_client_waits);
    let xdp_client_max_wait_ms = nanos_to_ms(iterative.xdp_client_wait_max_nanos);
    let xdp_client_average_send_wait_us = nanos_average_to_us(
        iterative.xdp_client_send_wait_nanos,
        iterative.xdp_client_waits,
    );
    let xdp_client_max_send_wait_us = nanos_to_us(iterative.xdp_client_send_wait_max_nanos);
    let xdp_client_average_spin_us = nanos_average_to_us(
        iterative.xdp_client_spin_nanos,
        iterative.xdp_engine_requests,
    );
    let xdp_client_max_spin_us = nanos_to_us(iterative.xdp_client_spin_max_nanos);
    let xdp_engine_average_submit_us = nanos_average_to_us(
        iterative.xdp_engine_submit_nanos,
        iterative.xdp_engine_submit_calls,
    );
    let xdp_engine_max_submit_us = nanos_to_us(iterative.xdp_engine_submit_max_nanos);
    let xdp_engine_average_drain_us = nanos_average_to_us(
        iterative.xdp_engine_drain_nanos,
        iterative.xdp_engine_drain_calls,
    );
    let xdp_engine_max_drain_us = nanos_to_us(iterative.xdp_engine_drain_max_nanos);
    let xdp_engine_average_parse_us = nanos_average_to_us(
        iterative.xdp_engine_parse_nanos,
        iterative.xdp_engine_parse_calls,
    );
    let xdp_engine_max_parse_us = nanos_to_us(iterative.xdp_engine_parse_max_nanos);
    let xdp_engine_average_expire_us = nanos_average_to_us(
        iterative.xdp_engine_expire_nanos,
        iterative.xdp_engine_expire_calls,
    );
    let xdp_engine_max_expire_us = nanos_to_us(iterative.xdp_engine_expire_max_nanos);
    let query_amplification = ratio(iterative.queries, counters.processed.max(1));
    let mut bottlenecks = Vec::with_capacity(10);

    if stale_response_ratio >= 0.50 {
        bottlenecks.push("authority_fanout_stale_responses".to_owned());
    }
    if authority_timeout_ratio >= 0.20 {
        bottlenecks.push("authority_timeouts".to_owned());
    }
    if failed_timeout_ratio >= 0.05 {
        bottlenecks.push("domain_timeout_failures".to_owned());
    }
    if auth_query_timeout_ratio >= 0.03
        && iterative.auth_query_timeouts > iterative.tld_query_timeouts.saturating_mul(2)
    {
        bottlenecks.push("auth_stage_timeouts".to_owned());
    }
    if network.tx_drops > 0 || iterative.xdp_ring_drops > 0 {
        bottlenecks.push("xdp_ring_pressure".to_owned());
    }
    if xdp_engine_expiration_ratio >= 0.10 {
        bottlenecks.push("xdp_engine_expiration_pressure".to_owned());
    }
    if iterative.xdp_engine_request_backlog_high_water >= 768 {
        bottlenecks.push("xdp_engine_request_backlog".to_owned());
    }
    if iterative.xdp_question_mismatches > 0 {
        bottlenecks.push("response_question_mismatches".to_owned());
    }
    if iterative.xdp_client_wait_timeouts > 0 {
        bottlenecks.push("xdp_client_response_wait_timeouts".to_owned());
    }
    if xdp_client_stale_response_ratio >= 0.01 {
        bottlenecks.push("xdp_client_stale_response_backlog".to_owned());
    }
    if xdp_engine_average_submit_us >= 50.0 {
        bottlenecks.push("xdp_engine_submit_cost".to_owned());
    }
    if xdp_engine_average_drain_us >= 100.0 {
        bottlenecks.push("xdp_engine_drain_cost".to_owned());
    }
    if xdp_engine_average_parse_us >= 25.0 {
        bottlenecks.push("xdp_engine_parse_cost".to_owned());
    }
    if addr_lookup_skip_ratio >= 0.05 {
        bottlenecks.push("referral_no_glue_lookup_skips".to_owned());
    }
    if referral_empty_fallback_ratio >= 0.05 {
        bottlenecks.push("empty_referral_fallbacks".to_owned());
    }
    if iterative.glue_misses > iterative.glue_hits {
        bottlenecks.push("no_glue_address_resolution".to_owned());
    }
    if process.context_switches_per_second >= 50_000.0 {
        bottlenecks.push("scheduler_context_switch_pressure".to_owned());
    }

    ReportDiagnostics {
        stale_response_ratio,
        kernel_filtered_response_ratio,
        authority_timeout_ratio,
        failed_timeout_ratio,
        root_query_timeout_ratio,
        tld_query_timeout_ratio,
        auth_query_timeout_ratio,
        xdp_engine_expiration_ratio,
        xdp_client_stale_response_ratio,
        xdp_client_spin_hit_ratio,
        addr_lookup_skip_ratio,
        xdp_client_average_wait_ms,
        xdp_client_max_wait_ms,
        xdp_client_average_send_wait_us,
        xdp_client_max_send_wait_us,
        xdp_client_average_spin_us,
        xdp_client_max_spin_us,
        xdp_engine_average_submit_us,
        xdp_engine_max_submit_us,
        xdp_engine_average_drain_us,
        xdp_engine_max_drain_us,
        xdp_engine_average_parse_us,
        xdp_engine_max_parse_us,
        xdp_engine_average_expire_us,
        xdp_engine_max_expire_us,
        query_amplification,
        referral_empty_fallback_ratio,
        cpu_utilization: process.cpu_utilization,
        context_switches_per_second: process.context_switches_per_second,
        context_switches_per_domain: process.context_switches_per_domain,
        bottlenecks,
    }
}

fn collect_process_metrics(seconds: f64, processed_domains: u64) -> ReportProcess {
    let Some(usage) = get_resource_usage() else {
        return ReportProcess::default();
    };
    let user_cpu_seconds = timeval_seconds(usage.ru_utime);
    let system_cpu_seconds = timeval_seconds(usage.ru_stime);
    let total_cpu_seconds = user_cpu_seconds + system_cpu_seconds;
    let context_switches = usage.ru_nvcsw.saturating_add(usage.ru_nivcsw);
    ReportProcess {
        user_cpu_seconds,
        system_cpu_seconds,
        total_cpu_seconds,
        cpu_utilization: total_cpu_seconds / seconds,
        max_rss_kb: peak_rss_kb().unwrap_or(usage.ru_maxrss),
        voluntary_context_switches: usage.ru_nvcsw,
        involuntary_context_switches: usage.ru_nivcsw,
        context_switches,
        context_switches_per_second: context_switches as f64 / seconds,
        context_switches_per_domain: context_switches as f64 / processed_domains.max(1) as f64,
    }
}

fn get_resource_usage() -> Option<libc::rusage> {
    let mut usage = MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: `usage` points to writable memory for one `rusage`, and `getrusage`
    // initializes it when returning zero.
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if result == 0 {
        // SAFETY: `getrusage` returned success, so the kernel initialized `usage`.
        Some(unsafe { usage.assume_init() })
    } else {
        None
    }
}

/// Peak RSS of this process image in kilobytes.
///
/// `ru_maxrss` survives `exec`, so when pugdns is spawned by a large parent it
/// reports the parent's peak instead. `VmHWM` belongs to the current address
/// space and starts fresh at `exec`.
fn peak_rss_kb() -> Option<i64> {
    parse_vm_hwm_kb(&std::fs::read_to_string("/proc/self/status").ok()?)
}

fn parse_vm_hwm_kb(status: &str) -> Option<i64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()
}

fn timeval_seconds(value: libc::timeval) -> f64 {
    value.tv_sec as f64 + (value.tv_usec as f64 / 1_000_000.0)
}

fn worker_count(config: &Config) -> usize {
    let requested = if config.resolve_mode == "iterative" {
        config.iterative_workers
    } else {
        config.inflight_limit
    };
    let parallelism = std::thread::available_parallelism().map_or(1, usize::from);
    requested.clamp(
        1,
        parallelism
            .saturating_mul(BLOCKING_ITERATIVE_WORKERS_PER_CPU)
            .clamp(128, MAX_BLOCKING_ITERATIVE_WORKERS),
    )
}

fn megabytes_per_second(bytes: u64, seconds: f64) -> f64 {
    bytes as f64 / seconds / 1_000_000.0
}

fn ratio(numerator: u64, denominator: u64) -> f64 {
    numerator as f64 / denominator as f64
}

fn nanos_average_to_ms(total_nanos: u64, count: u64) -> f64 {
    if count == 0 {
        0.0
    } else {
        nanos_to_ms(total_nanos / count)
    }
}

fn nanos_average_to_us(total_nanos: u64, count: u64) -> f64 {
    if count == 0 {
        0.0
    } else {
        nanos_to_us(total_nanos / count)
    }
}

fn nanos_to_ms(nanos: u64) -> f64 {
    nanos as f64 / 1_000_000.0
}

fn nanos_to_us(nanos: u64) -> f64 {
    nanos as f64 / 1_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peak_rss_reads_vm_hwm_not_vm_rss() {
        let status = "Name:\tpugdns\nVmPeak:\t 9000000 kB\nVmHWM:\t  123456 kB\nVmRSS:\t   65432 kB\n";
        assert_eq!(parse_vm_hwm_kb(status), Some(123_456));
        assert_eq!(parse_vm_hwm_kb("Name:\tpugdns\nVmRSS:\t 65432 kB\n"), None);
    }

    #[test]
    fn report_serializes_effective_ptr_mode_and_tcp_counters() {
        let config = Config {
            resolve_mode: "iterative".to_owned(),
            query_type: QueryType::Ptr,
            authority_profile: "respectful".to_owned(),
            answers_only: true,
            ..Config::default()
        };
        let report = build_report(
            &config,
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            RunCounters::default(),
            NetworkCounters::default(),
            WriterStats::default(),
            IterativeSnapshot {
                tcp_attempts: 3,
                tcp_successes: 2,
                tcp_failures: 1,
                ..IterativeSnapshot::default()
            },
            "test",
            "test",
            "test",
        );

        let value = serde_json::to_value(report).expect("report should serialize");
        assert_eq!(value["config"]["query_type"], "PTR");
        assert_eq!(value["config"]["authority_profile"], "respectful");
        assert_eq!(value["config"]["answers_only"], true);
        assert_eq!(value["config"]["iterative_referral_address_timeout"], "5s");
        assert_eq!(value["iterative"]["tcp_attempts"], 3);
        assert_eq!(value["iterative"]["tcp_successes"], 2);
        assert_eq!(value["iterative"]["tcp_failures"], 1);
    }
}
