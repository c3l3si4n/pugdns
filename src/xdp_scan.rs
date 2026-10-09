use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use aya::maps::{Array as BpfArray, HashMap as BpfHashMap, MapData, PerCpuArray, XskMap};
use aya::programs::{Xdp, XdpFlags as AyaXdpFlags, links::FdLink};
use aya::{Ebpf, include_bytes_aligned};
use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded, unbounded};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use netring::afxdp::{XdpMode, XdpSocketBuilder};
use smallvec::SmallVec;
use thiserror::Error;

use crate::config::{Config, QueryType};
use crate::deadline_heap::DeadlineHeap;
use crate::dns_wire::{QueryOptions, SameApexQueryEncoder, write_query_payload};
use crate::dnsmsg::{
    hickory_name_matches, normalize_dns_name, normalize_dns_name_owned,
    parse_canonical_nxdomain_soa, parse_message,
};
use crate::input::{DomainSource, InputError};
use crate::output::{OutputError, ResultWriter, WriterResult, WriterStats};
use crate::packet::{PacketFields, PacketTemplate};
use crate::report::{NetworkCounters, RunCounters};
use crate::resolver::{
    DnsQueryClient, EventedAuthorityHandle, EventedDnsQueryClient, EventedQueryCompletion,
    IterativeResolver, IterativeSnapshot, ResolveError, ResolveOutcome, ServerBatch,
};
use crate::scan::{
    ScanResult, run_evented_iterative_scan_with_resolver, run_fused_iterative_scan_with_resolver,
    run_iterative_scan_with_resolver,
};
use crate::warm_cache::{
    DEFAULT_MAX_AUTHORITY_HEALTH, DEFAULT_MAX_NS_ADDRESSES, DEFAULT_MAX_ZONE_CUTS, HealthSidecar,
    WarmCache, health_sidecar_path,
};

const FRAME_SIZE: usize = 2048;
const XDP_FRAME_COUNT: usize = 8_192;
const XDP_FRAME_COUNT_ENV: &str = "PUGDNS_XDP_FRAME_COUNT";
const RECURSIVE_DEDUPE_ENV: &str = "PUGDNS_RECURSIVE_DEDUPE";
const RECURSIVE_RD_ENV: &str = "PUGDNS_RECURSIVE_RD";
const RECURSIVE_EDNS_ENV: &str = "PUGDNS_RECURSIVE_EDNS";
const RECURSIVE_FINAL_RETRY_ROUNDS_ENV: &str = "PUGDNS_RECURSIVE_FINAL_RETRY_ROUNDS";
const RECURSIVE_FINAL_RETRY_COOLDOWN_MS_ENV: &str = "PUGDNS_RECURSIVE_FINAL_RETRY_COOLDOWN_MS";
const DEFAULT_XDP_ENGINE_REQUEST_BATCH: usize = 1024;
const BLOCKING_RESPONSE_CHANNEL_CAPACITY: usize = 16;
const MAX_DNS_PAYLOAD: usize = 1500;
const DEFAULT_DNS_RING_POLL_TIMEOUT: Duration = Duration::from_micros(500);
const DEFAULT_XDP_ENGINE_RING_POLL_TIMEOUT: Duration = Duration::ZERO;
const DNS_QTYPE_A: u16 = 1;
const DNS_QCLASS_IN: u16 = 1;
const RECURSIVE_RESOLVER_SELECTION_POWER: usize = 4;
pub(crate) const PUGDNS_MIN_DNS_SOURCE_PORT: u16 = 61_000;
pub(crate) const PUGDNS_MAX_DNS_SOURCE_PORT: u16 = 65_535;
const MAX_PENDING_DNS_IDS: usize = u16::MAX as usize;
const RECURSIVE_PENDING_SLOT_COUNT: usize = MAX_PENDING_DNS_IDS + 1;
const RECURSIVE_AUTO_MAX_INFLIGHT: usize = 16_384;
const WARM_CACHE_WRITE_INTERVAL_ENV: &str = "PUGDNS_WARM_CACHE_WRITE_INTERVAL_SECS";
const SELECTIVE_DNS_XDP_OBJECT: &[u8] =
    include_bytes_aligned!(concat!(env!("OUT_DIR"), "/selective_dns_xdp.o"));

thread_local! {
    static XDP_RESPONSE_CHANNEL: RefCell<Option<XdpClientResponseChannel>> =
        RefCell::new(None);
}

/// AF_XDP scan errors.
#[derive(Debug, Error)]
pub enum XdpScanError {
    /// Config is invalid for AF_XDP.
    #[error("{0}")]
    Config(String),
    /// Input failed.
    #[error("{0}")]
    Input(#[from] InputError),
    /// Output failed.
    #[error("{0}")]
    Output(#[from] OutputError),
    /// Packet creation failed.
    #[error("{0}")]
    Packet(#[from] crate::packet::PacketError),
    /// DNS encoding failed.
    #[error("{0}")]
    Wire(#[from] crate::dns_wire::WireError),
    /// AF_XDP socket failed.
    #[error("AF_XDP error: {0}")]
    Xdp(String),
    /// Network identity could not be discovered.
    #[error("{0}")]
    Network(String),
}

/// Run recursive mode using AF_XDP packet I/O.
///
/// # Arguments
///
/// * `config` - Runtime configuration.
/// * `source` - Domain source.
/// * `total_domains` - Input domain count.
///
/// # Returns
///
/// Scan counters and writer stats.
///
/// # Errors
///
/// Returns `XdpScanError` when setup, I/O, or writing fails.
pub fn run_recursive_xdp_scan(
    config: &mut Config,
    source: DomainSource,
    total_domains: usize,
) -> Result<ScanResult, XdpScanError> {
    if config.resolve_mode != "recursive" {
        return Err(XdpScanError::Config(
            "recursive AF_XDP scan requires -resolve-mode recursive".to_owned(),
        ));
    }
    let nameservers = config
        .prepare_nameservers()
        .map_err(|source| XdpScanError::Config(source.to_string()))?;
    let network_identity = NetworkIdentity::discover(config, nameservers[0])?;
    let template = PacketTemplate::new(
        network_identity.src_ip.octets(),
        network_identity.src_mac,
        network_identity.dst_mac,
    );
    let mut runtime = build_xdp_runtime(config)?;
    let discard_names_output = recursive_discard_names_output(config);
    let writer = if discard_names_output {
        None
    } else {
        Some(ResultWriter::start(config)?)
    };
    let writer_sender = writer.as_ref().and_then(ResultWriter::sender);
    if !discard_names_output && writer_sender.is_none() {
        return Err(OutputError::Closed.into());
    }
    let mut discard_saved = 0u64;

    let mut queue = Vec::<String>::with_capacity(total_domains.min(1_000_000) as usize);
    source.for_each(|domain| {
        queue.push(normalize_dns_name_owned(domain));
        Ok(())
    })?;
    let mut queue_head = 0usize;

    let mut inflight_controller = RecursiveInflightController::new(config, Instant::now());
    let retry_limit = recursive_retry_limit(config, recursive_inflight_limit(config));
    let mut pending = RecursivePendingMap::new();
    let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
    let same_apex_encoder = build_same_apex_encoder(&queue);
    let recursive_rd = recursive_rd_enabled();
    let recursive_edns = recursive_edns_enabled();
    let mut seen = if recursive_dedupe_enabled() {
        Some(
            HashSet::<String, ahash::RandomState>::with_capacity_and_hasher(
                queue.len().min(1_000_000),
                ahash::RandomState::new(),
            ),
        )
    } else {
        None
    };
    let resolver_lookup = nameservers
        .iter()
        .enumerate()
        .map(|(index, ip)| (*ip, index))
        .collect::<HashMap<Ipv4Addr, usize>>();
    let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
    let mut counters = RunCounters {
        input: total_domains,
        ..RunCounters::default()
    };
    let mut network = NetworkCounters::default();
    let (mut next_dns_id, mut next_source_port) = random_query_key_start();
    let mut next_ip_id = 1u16;
    let mut resolver_index = queue
        .len()
        .wrapping_mul(1_664_525)
        .wrapping_add(1_013_904_223);
    let mut payload = [0u8; 512];
    let mut frame = [0u8; FRAME_SIZE];
    let poll_timeout = Duration::from_millis(config.poll_timeout_ms);
    let mut final_retry_rounds = recursive_final_retry_rounds();
    let final_retry_cooldown = recursive_final_retry_cooldown();
    let mut final_retry_domains = Vec::<String>::new();
    let mut next_retry_due = None;

    while queue_head < queue.len() || !pending.is_empty() {
        while pending.len() < inflight_controller.window() && queue_head < queue.len() {
            let mut domain = std::mem::take(&mut queue[queue_head]);
            queue_head += 1;
            if let Some(seen) = &mut seen
                && !seen.insert(domain.clone())
            {
                continue;
            }
            let key =
                next_available_recursive_key(&pending, &mut next_dns_id, &mut next_source_port);
            let dns_id = engine_key_dns_id(key);
            let source_port = engine_key_source_port(key);
            let selected_resolver = select_recursive_resolver(
                &resolver_pool,
                config,
                &mut resolver_index,
                None,
                None,
                false,
            );
            let server = nameservers[selected_resolver];
            runtime.rx.activate_query(source_port, dns_id)?;
            let sent = match send_xdp_query(
                &mut runtime,
                &template,
                &mut payload,
                &mut frame,
                &domain,
                server,
                source_port,
                dns_id,
                next_ip_id,
                config.query_type,
                same_apex_encoder.as_ref(),
                recursive_rd,
                recursive_edns,
            ) {
                Ok(sent) => sent,
                Err(source) => {
                    runtime.rx.deactivate_query(source_port, dns_id);
                    return Err(source);
                }
            };
            if let Some(frame_len) = sent {
                let sent_at = Instant::now();
                next_ip_id = next_ip_id.wrapping_add(1);
                counters.unique += 1;
                resolver_pool.record_sent(selected_resolver);
                network.tx_packets += 1;
                network.tx_bytes += frame_len as u64;
                let due = sent_at + resolver_pool.retry_timeout(config, selected_resolver);
                include_recursive_retry_due(&mut next_retry_due, due);
                pending.insert(
                    key,
                    PendingQuery {
                        domain,
                        query_type: config.query_type,
                        query_class: DNS_QCLASS_IN,
                        server_index: selected_resolver,
                        attempts: 0,
                        due,
                        sent_at,
                        timeout_recorded: false,
                        edns_retry: false,
                    },
                );
            } else {
                runtime.rx.deactivate_query(source_port, dns_id);
                network.tx_drops += 1;
                if let Some(seen) = &mut seen {
                    seen.remove(&domain);
                }
                queue_head -= 1;
                queue[queue_head] = domain;
                break;
            }
        }
        runtime.flush_recursive_touched()?;

        let drained_responses = drain_xdp_responses(
            &mut runtime.rx,
            &mut runtime.sockets,
            &mut pending,
            &mut retry_history,
            writer_sender.as_ref(),
            &mut discard_saved,
            &mut counters,
            &mut network,
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            config.adaptive_traffic,
            config.adaptive_ewma_alpha,
            config.output_mode == "names",
            same_apex_encoder.as_ref(),
        )?;
        retry_due_queries(
            config,
            &mut runtime,
            &template,
            &nameservers,
            &mut payload,
            &mut frame,
            &mut pending,
            &mut next_retry_due,
            &mut retry_history,
            &mut network,
            &mut counters,
            &mut next_ip_id,
            &mut resolver_pool,
            &mut resolver_index,
            retry_limit,
            same_apex_encoder.as_ref(),
            recursive_rd,
            recursive_edns,
            &mut final_retry_domains,
        )?;
        inflight_controller.evaluate(
            Instant::now(),
            pending.len(),
            counters.successful,
            resolver_pool.total_timeouts,
            network.tx_drops,
            config,
        );
        if pending.is_empty()
            && queue_head >= queue.len()
            && final_retry_rounds > 0
            && !final_retry_domains.is_empty()
        {
            final_retry_rounds -= 1;
            requeue_recursive_final_retries(
                &mut queue,
                &mut queue_head,
                &mut seen,
                &mut counters,
                &mut final_retry_domains,
                final_retry_cooldown,
            );
            continue;
        }
        if pending.is_empty() {
            continue;
        }
        if drained_responses == 0 {
            runtime.rx.poll(&runtime.sockets, poll_timeout);
        }
    }

    drop(writer_sender);
    let writer_stats = if let Some(writer) = writer {
        writer.finish()?
    } else {
        WriterStats {
            saved: discard_saved,
            ..WriterStats::default()
        }
    };
    Ok(ScanResult {
        counters,
        network,
        writer: writer_stats,
        iterative: IterativeSnapshot::default(),
    })
}

/// Run iterative mode using the Rust AF_XDP DNS exchange engine.
///
/// # Arguments
///
/// * `config` - Runtime configuration.
/// * `source` - Domain source.
/// * `total_domains` - Input domain count.
///
/// # Returns
///
/// Scan counters and writer stats.
///
/// # Errors
///
/// Returns `XdpScanError` when setup or scanning fails.
pub fn run_iterative_xdp_scan(
    config: &mut Config,
    source: DomainSource,
    total_domains: usize,
) -> Result<ScanResult, XdpScanError> {
    if config.resolve_mode != "iterative" {
        return Err(XdpScanError::Config(
            "iterative AF_XDP scan requires -resolve-mode iterative".to_owned(),
        ));
    }
    let engine = XdpDnsEngine::start(config, Ipv4Addr::new(198, 41, 0, 4))?;
    let client = engine
        .client()
        .ok_or_else(|| XdpScanError::Xdp("AF_XDP DNS engine did not expose a client".to_owned()))?;
    let resolver = Arc::new(IterativeResolver::with_client(
        config,
        Arc::new(client.clone()),
    ));
    let (warm_cache_loaded, warm_cache_skipped) = load_iterative_warm_cache(config, &resolver);
    let health_sidecar_loaded = load_iterative_health_sidecar(config, &resolver);
    let mut result = match iterative_engine(config) {
        "fused" => run_fused_iterative_scan_with_resolver(
            config,
            source,
            total_domains,
            Arc::clone(&resolver),
            &client,
        ),
        "evented" => {
            resolver.start_background_address_workers();
            run_evented_iterative_scan_with_resolver(
                config,
                source,
                total_domains,
                Arc::clone(&resolver),
                &client,
            )
        }
        "legacy" => {
            resolver.start_background_address_workers();
            run_iterative_scan_with_resolver(config, source, total_domains, Arc::clone(&resolver))
        }
        _ => unreachable!("config validation restricts iterative_engine"),
    }
    .map_err(|source| XdpScanError::Xdp(source.to_string()));
    let warm_cache_written = if result.is_ok() {
        write_iterative_warm_cache(config, &resolver)
    } else {
        0
    };
    // Dead-zone knowledge is persisted at every exit, independent of the
    // warm-cache write interval and of the scan result.
    let health_sidecar_written = write_iterative_health_sidecar(config, &resolver);
    drop(resolver);
    drop(client);
    let stats = engine.shutdown();
    if let Ok(scan) = &mut result {
        scan.iterative.xdp_ring_records = stats.ring_records;
        scan.iterative.xdp_malformed_records = stats.malformed_records;
        scan.iterative.xdp_ring_drops = stats.ring_drops;
        scan.iterative.xdp_filtered_responses = stats.filtered_responses;
        scan.iterative.xdp_filter_mode = stats.filter_mode;
        scan.iterative.xdp_stale_responses = stats.stale_responses;
        scan.iterative.xdp_source_mismatches = stats.source_mismatches;
        scan.iterative.xdp_question_mismatches = stats.question_mismatches;
        scan.iterative.xdp_deferred_negative_responses = stats.deferred_negative_responses;
        scan.iterative.xdp_returned_negative_responses = stats.returned_negative_responses;
        scan.iterative.xdp_engine_requests = stats.engine_requests;
        scan.iterative.xdp_engine_completions = stats.engine_completions;
        scan.iterative.xdp_engine_expirations = stats.engine_expirations;
        scan.iterative.xdp_engine_tx_drops = stats.engine_tx_drops;
        scan.iterative.xdp_engine_tx_stalls = stats.engine_tx_stalls;
        scan.iterative.xdp_engine_tx_wait_failures = stats.engine_tx_wait_failures;
        scan.iterative.xdp_engine_pending_high_water = stats.engine_pending_high_water;
        scan.iterative.xdp_engine_request_backlog_high_water =
            stats.engine_request_backlog_high_water;
        scan.iterative.xdp_engine_request_batch = stats.engine_request_batch;
        scan.iterative.xdp_engine_loops = stats.engine_loops;
        scan.iterative.xdp_engine_polls = stats.engine_polls;
        scan.iterative.xdp_engine_submit_nanos = stats.engine_submit_nanos;
        scan.iterative.xdp_engine_submit_max_nanos = stats.engine_submit_max_nanos;
        scan.iterative.xdp_engine_submit_calls = stats.engine_submit_calls;
        scan.iterative.xdp_engine_drain_nanos = stats.engine_drain_nanos;
        scan.iterative.xdp_engine_drain_max_nanos = stats.engine_drain_max_nanos;
        scan.iterative.xdp_engine_drain_calls = stats.engine_drain_calls;
        scan.iterative.xdp_engine_parse_nanos = stats.engine_parse_nanos;
        scan.iterative.xdp_engine_parse_max_nanos = stats.engine_parse_max_nanos;
        scan.iterative.xdp_engine_parse_calls = stats.engine_parse_calls;
        scan.iterative.xdp_engine_expire_nanos = stats.engine_expire_nanos;
        scan.iterative.xdp_engine_expire_max_nanos = stats.engine_expire_max_nanos;
        scan.iterative.xdp_engine_expire_calls = stats.engine_expire_calls;
        scan.iterative.xdp_client_waits = stats.client_waits;
        scan.iterative.xdp_client_wait_nanos = stats.client_wait_nanos;
        scan.iterative.xdp_client_wait_max_nanos = stats.client_wait_max_nanos;
        scan.iterative.xdp_client_wait_timeouts = stats.client_wait_timeouts;
        scan.iterative.xdp_client_stale_responses = stats.client_stale_responses;
        scan.iterative.xdp_client_spin_polls = stats.client_spin_polls;
        scan.iterative.xdp_client_spin_hits = stats.client_spin_hits;
        scan.iterative.xdp_client_spin_nanos = stats.client_spin_nanos;
        scan.iterative.xdp_client_spin_max_nanos = stats.client_spin_max_nanos;
        scan.iterative.xdp_client_send_wait_nanos = stats.client_send_wait_nanos;
        scan.iterative.xdp_client_send_wait_max_nanos = stats.client_send_wait_max_nanos;
        scan.iterative.warm_cache_loaded = warm_cache_loaded;
        scan.iterative.warm_cache_written = warm_cache_written;
        scan.iterative.warm_cache_skipped = warm_cache_skipped;
        scan.iterative.health_sidecar_loaded = health_sidecar_loaded;
        scan.iterative.health_sidecar_written = health_sidecar_written;
    }
    result
}

pub(crate) fn iterative_engine(config: &Config) -> &str {
    match config.iterative_engine.as_str() {
        "evented" => "evented",
        "legacy" => "legacy",
        _ => "fused",
    }
}

pub(crate) fn load_iterative_warm_cache(config: &Config, resolver: &IterativeResolver) -> (u64, u64) {
    if !config.warm_cache_enabled || config.warm_cache_file.trim().is_empty() {
        return (0, 1);
    }
    let content = match fs::read_to_string(&config.warm_cache_file) {
        Ok(content) => content,
        Err(_) => return (0, 1),
    };
    let now = SystemTime::now();
    let cache = match WarmCache::from_json(&content, now) {
        Ok(cache) => cache,
        Err(_) => return (0, 1),
    };
    (resolver.load_warm_cache(&cache, now) as u64, 0)
}

pub(crate) fn write_iterative_warm_cache(config: &Config, resolver: &IterativeResolver) -> u64 {
    if !config.warm_cache_enabled || config.warm_cache_file.trim().is_empty() {
        return 0;
    }
    let now = SystemTime::now();
    let path = Path::new(&config.warm_cache_file);
    if should_skip_warm_cache_write(path, now) {
        return 0;
    }
    let mut cache = resolver.export_warm_cache(now);
    cache.trim_to_limits(
        DEFAULT_MAX_ZONE_CUTS,
        DEFAULT_MAX_NS_ADDRESSES,
        DEFAULT_MAX_AUTHORITY_HEALTH,
    );
    let count = cache.entry_count() as u64;
    let Ok(json) = cache.to_json(now) else {
        return 0;
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && fs::create_dir_all(parent).is_err()
    {
        return 0;
    }
    if write_file_atomic(path, json.as_bytes()).is_ok() {
        count
    } else {
        0
    }
}

/// Load dead zones and authorities from the warm cache's health sidecar.
///
/// # Arguments
///
/// * `config` - Scan configuration naming the warm-cache file.
/// * `resolver` - Resolver receiving the dead-zone state.
///
/// # Returns
///
/// Number of sidecar entries applied.
pub(crate) fn load_iterative_health_sidecar(config: &Config, resolver: &IterativeResolver) -> u64 {
    if !config.warm_cache_enabled || config.warm_cache_file.trim().is_empty() {
        return 0;
    }
    let Ok(content) = fs::read_to_string(health_sidecar_path(&config.warm_cache_file)) else {
        return 0;
    };
    let now = SystemTime::now();
    let Ok(sidecar) = HealthSidecar::from_json(&content, now) else {
        return 0;
    };
    resolver.load_health_sidecar(&sidecar, now) as u64
}

/// Atomically write the health sidecar of the warm cache.
///
/// Unlike the warm cache this is written at every exit, so a dead zone seen by
/// one short run is not re-learned by the next run.
///
/// # Arguments
///
/// * `config` - Scan configuration naming the warm-cache file.
/// * `resolver` - Resolver whose dead-zone state is exported.
///
/// # Returns
///
/// Number of entries written, or zero when disabled or the write failed.
pub(crate) fn write_iterative_health_sidecar(config: &Config, resolver: &IterativeResolver) -> u64 {
    if !config.warm_cache_enabled || config.warm_cache_file.trim().is_empty() {
        return 0;
    }
    let now = SystemTime::now();
    let sidecar_path = health_sidecar_path(&config.warm_cache_file);
    let path = Path::new(&sidecar_path);
    let sidecar = resolver.export_health_sidecar(now);
    let Ok(json) = sidecar.to_json(now) else {
        return 0;
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && fs::create_dir_all(parent).is_err()
    {
        return 0;
    }
    if write_file_atomic(path, json.as_bytes()).is_ok() {
        // The written file may be the empty sidecar that clears a recovered zone.
        sidecar.entry_count() as u64
    } else {
        0
    }
}

fn should_skip_warm_cache_write(path: &Path, now: SystemTime) -> bool {
    let interval = warm_cache_write_interval();
    if interval.is_zero() {
        return false;
    }
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let Ok(age) = now.duration_since(modified) else {
        return false;
    };
    age < interval
}

fn warm_cache_write_interval() -> Duration {
    env::var(WARM_CACHE_WRITE_INTERVAL_ENV)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::ZERO)
}

fn write_file_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let temp_path = temp_path_for(path);
    fs::write(&temp_path, content)?;
    fs::rename(&temp_path, path).or_else(|error| {
        let _ = fs::remove_file(&temp_path);
        Err(error)
    })
}

fn temp_path_for(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("iterative-warm-cache.json");
    path.with_file_name(format!("{file_name}.{}.tmp", std::process::id()))
}

fn build_same_apex_encoder(queue: &[String]) -> Option<SameApexQueryEncoder> {
    let first = queue.first()?;
    let suffix_start = first.find('.')?.saturating_add(1);
    if suffix_start >= first.len() {
        return None;
    }
    SameApexQueryEncoder::new(&first[suffix_start..]).ok()
}

#[expect(clippy::too_many_arguments)]
fn send_xdp_query(
    runtime: &mut XdpRuntime,
    template: &PacketTemplate,
    payload: &mut [u8],
    frame: &mut [u8],
    domain: &str,
    server: Ipv4Addr,
    source_port: u16,
    dns_id: u16,
    ip_id: u16,
    query_type: QueryType,
    same_apex_encoder: Option<&SameApexQueryEncoder>,
    recursion_desired: bool,
    edns_enabled: bool,
) -> Result<Option<usize>, XdpScanError> {
    let frame_len = write_xdp_query_frame(
        template,
        payload,
        frame,
        domain,
        server,
        dns_id,
        source_port,
        ip_id,
        query_type.code(),
        recursion_desired,
        edns_enabled,
        same_apex_encoder,
    )?;
    if runtime.send_recursive_frame(&frame[..frame_len])? {
        Ok(Some(frame_len))
    } else {
        Ok(None)
    }
}

#[expect(clippy::too_many_arguments)]
fn write_xdp_query_frame(
    template: &PacketTemplate,
    payload: &mut [u8],
    frame: &mut [u8],
    domain: &str,
    server: Ipv4Addr,
    dns_id: u16,
    source_port: u16,
    ip_id: u16,
    qtype: u16,
    recursion_desired: bool,
    edns_enabled: bool,
    same_apex_encoder: Option<&SameApexQueryEncoder>,
) -> Result<usize, XdpScanError> {
    let options = if edns_enabled {
        QueryOptions::new(dns_id, qtype, recursion_desired, 1232)
    } else {
        QueryOptions::without_edns(dns_id, qtype, recursion_desired)
    };
    let payload_len = if let Some(encoder) = same_apex_encoder {
        if qtype == DNS_QTYPE_A {
            match encoder.try_write_recursive_a_payload(
                payload,
                domain,
                dns_id,
                recursion_desired,
                edns_enabled,
            )? {
                Some(len) => len,
                None => write_query_payload(payload, domain, options)?,
            }
        } else {
            match encoder.try_write_query_payload(payload, domain, options)? {
                Some(len) => len,
                None => write_query_payload(payload, domain, options)?,
            }
        }
    } else {
        write_query_payload(payload, domain, options)?
    };
    let frame_len = template.write_dns_packet(
        frame,
        &payload[..payload_len],
        PacketFields {
            dst_ip: server.octets(),
            src_port: source_port,
            ip_id,
            dns_id,
            rewrite_dns_id: false,
        },
    )?;
    Ok(frame_len)
}

fn drain_xdp_responses(
    rx: &mut DnsRingProgram,
    sockets: &mut [QueuedXdpSocket],
    pending: &mut RecursivePendingMap,
    retry_history: &mut RecursiveRetryHistory,
    writer: Option<&crate::output::ResultWriterSender>,
    discard_saved: &mut u64,
    counters: &mut RunCounters,
    network: &mut NetworkCounters,
    resolver_lookup: &HashMap<Ipv4Addr, usize>,
    nameservers: &[Ipv4Addr],
    resolver_pool: &mut RecursiveResolverPool,
    adaptive_traffic: bool,
    ewma_alpha: f64,
    names_output: bool,
    same_apex_encoder: Option<&SameApexQueryEncoder>,
) -> Result<usize, XdpScanError> {
    let mut write_error = None;
    let mut drained_events = 0usize;
    let deactivate_completed = rx.active_filter_mode != ActiveFilterMode::None;
    let mut completed_keys = Vec::new();
    rx.drain_events(sockets, |event| {
        let Some(event) = event else {
            return;
        };
        drained_events = drained_events.saturating_add(1);
        let payload = event.payload;
        let Some(key) = recursive_event_key(&event) else {
            return;
        };
        let Some(query) = pending.remove(&key) else {
            return;
        };
        let previous_attempt = retry_history.get(&key);
        if !recursive_response_source_matches(
            &query,
            previous_attempt,
            event.source_ip,
            nameservers,
        ) {
            pending.insert(key, query);
            return;
        }
        match classify_recursive_reply(&payload, &query, same_apex_encoder) {
            RecursiveReplyVerdict::Answer => {}
            RecursiveReplyVerdict::Foreign => {
                pending.insert(key, query);
                return;
            }
            RecursiveReplyVerdict::Undecidable => {
                let mut query = query;
                query.due = Instant::now();
                query.timeout_recorded = false;
                pending.insert(key, query);
                return;
            }
            RecursiveReplyVerdict::Truncated => {
                // A TC=1 reply is never an answer: an RRL slip carries no
                // records at all, and a genuinely oversized answer is cut.
                // Treat it as a lost reply: the query keeps its retry
                // deadline (so rate-limited servers see the normal backoff,
                // not an immediate re-query), and the retry advertises EDNS0
                // so an oversized answer can fit. A name that only ever gets
                // TC replies exhausts its retries and is reported unanswered.
                network.rx_packets += 1;
                network.rx_bytes += payload.len() as u64;
                let mut query = query;
                query.edns_retry = true;
                pending.insert(key, query);
                return;
            }
        }
        network.rx_packets += 1;
        network.rx_bytes += payload.len() as u64;
        if names_output {
            record_recursive_success(
                &query,
                key,
                retry_history,
                event.source_ip,
                resolver_lookup,
                nameservers,
                resolver_pool,
                adaptive_traffic,
                counters,
                ewma_alpha,
                deactivate_completed,
                &mut completed_keys,
            );
            let rcode = u16::from(payload[3] & 0x0f);
            if let Some(writer) = writer {
                if let Err(source) = writer.send_name(query.domain, rcode) {
                    write_error = Some(source);
                    return;
                }
            } else {
                *discard_saved = discard_saved.saturating_add(1);
            }
            return;
        }
        let canonical_message = (query.query_type == QueryType::A)
            .then_some(same_apex_encoder)
            .flatten()
            .and_then(|encoder| encoder.recursive_a_question_end(&payload, &query.domain))
            .and_then(|question_end| parse_canonical_nxdomain_soa(&payload, question_end));
        let parsed_message = canonical_message
            .map(Ok)
            .unwrap_or_else(|| parse_message(&payload));
        match parsed_message {
            Ok(message) => {
                record_recursive_success(
                    &query,
                    key,
                    retry_history,
                    event.source_ip,
                    resolver_lookup,
                    nameservers,
                    resolver_pool,
                    adaptive_traffic,
                    counters,
                    ewma_alpha,
                    deactivate_completed,
                    &mut completed_keys,
                );
                let Some(writer) = writer else {
                    write_error = Some(OutputError::Closed);
                    return;
                };
                if let Err(source) = writer.send(WriterResult::new(query.domain, message)) {
                    write_error = Some(source);
                    return;
                }
            }
            Err(_) => {
                let mut query = query;
                query.due = Instant::now();
                query.timeout_recorded = false;
                pending.insert(key, query);
            }
        }
    });
    if deactivate_completed {
        for key in completed_keys {
            rx.deactivate_query(engine_key_source_port(key), engine_key_dns_id(key));
        }
    }
    if let Some(source) = write_error {
        return Err(source.into());
    }
    Ok(drained_events)
}

/// Header flags byte 2 bit for TC (truncated), RFC 1035 §4.1.1.
const DNS_FLAGS_HIGH_TRUNCATED: u8 = 0x02;

/// How the bulk recursive loop treats a reply that hit a pending `(port, id)` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecursiveReplyVerdict {
    /// The reply answers the pending query and may be finalized.
    Answer,
    /// The reply does not echo the pending question (stale reply from an
    /// earlier run or attempt, question-less RRL slip); keep waiting.
    Foreign,
    /// The question could not be decoded by the fast matchers; retry now.
    Undecidable,
    /// The reply echoes the pending question but has TC=1, so it is not an answer.
    Truncated,
}

/// Classify a reply already matched to `query` by key and source address.
///
/// The question is checked first so a stale truncated reply is `Foreign`, not
/// a truncation of the live query.
fn classify_recursive_reply(
    payload: &[u8],
    query: &PendingQuery,
    same_apex_encoder: Option<&SameApexQueryEncoder>,
) -> RecursiveReplyVerdict {
    let same_apex_match = (query.query_type == QueryType::A)
        .then_some(same_apex_encoder)
        .flatten()
        .and_then(|encoder| encoder.recursive_a_question_matches(payload, &query.domain))
        .map(|matched| {
            if matched {
                WireQuestionMatch::Match
            } else {
                WireQuestionMatch::Mismatch
            }
        });
    let question_match = same_apex_match.unwrap_or_else(|| {
        recursive_wire_question_match(
            payload,
            &query.domain,
            query.query_type,
            query.query_class,
        )
    });
    match question_match {
        WireQuestionMatch::Mismatch => RecursiveReplyVerdict::Foreign,
        WireQuestionMatch::Undecidable => RecursiveReplyVerdict::Undecidable,
        WireQuestionMatch::Match if payload[2] & DNS_FLAGS_HIGH_TRUNCATED != 0 => {
            RecursiveReplyVerdict::Truncated
        }
        WireQuestionMatch::Match => RecursiveReplyVerdict::Answer,
    }
}

#[expect(clippy::too_many_arguments)]
fn record_recursive_success(
    query: &PendingQuery,
    key: EngineQueryKey,
    retry_history: &mut RecursiveRetryHistory,
    source_ip: Ipv4Addr,
    resolver_lookup: &HashMap<Ipv4Addr, usize>,
    nameservers: &[Ipv4Addr],
    resolver_pool: &mut RecursiveResolverPool,
    adaptive_traffic: bool,
    counters: &mut RunCounters,
    ewma_alpha: f64,
    deactivate_completed: bool,
    completed_keys: &mut Vec<EngineQueryKey>,
) {
    let previous_attempt = retry_history.remove(&key);
    if query.attempts == 0 {
        debug_assert!(previous_attempt.is_none());
    } else {
        debug_assert!(previous_attempt.is_some());
    }
    let resolver_index = recursive_response_resolver_index(
        query,
        previous_attempt.as_ref(),
        source_ip,
        nameservers,
        resolver_lookup,
    );
    if adaptive_traffic {
        let sent_at = previous_attempt
            .filter(|previous| previous.server_index == resolver_index)
            .map_or(query.sent_at, |previous| previous.sent_at);
        resolver_pool.record_success(resolver_index, sent_at.elapsed(), ewma_alpha);
    } else {
        resolver_pool.record_nonadaptive_success(resolver_index);
    }
    if resolver_index != query.server_index {
        resolver_pool.record_abandoned(query.server_index);
    }
    if deactivate_completed {
        completed_keys.push(key);
    }
    counters.successful += 1;
    counters.processed += 1;
}

fn recursive_response_source_matches(
    query: &PendingQuery,
    previous_attempt: Option<&PreviousAttempt>,
    source_ip: Ipv4Addr,
    nameservers: &[Ipv4Addr],
) -> bool {
    nameservers
        .get(query.server_index)
        .is_some_and(|server| *server == source_ip)
        || previous_attempt.is_some_and(|previous| {
            nameservers
                .get(previous.server_index)
                .is_some_and(|server| *server == source_ip)
        })
}

fn recursive_response_resolver_index(
    query: &PendingQuery,
    previous_attempt: Option<&PreviousAttempt>,
    source_ip: Ipv4Addr,
    nameservers: &[Ipv4Addr],
    resolver_lookup: &HashMap<Ipv4Addr, usize>,
) -> usize {
    if nameservers
        .get(query.server_index)
        .is_some_and(|server| *server == source_ip)
    {
        return query.server_index;
    }
    if let Some(previous) = previous_attempt
        && nameservers
            .get(previous.server_index)
            .is_some_and(|server| *server == source_ip)
    {
        return previous.server_index;
    }
    resolver_lookup
        .get(&source_ip)
        .copied()
        .unwrap_or(query.server_index)
}

fn include_recursive_retry_due(next_retry_due: &mut Option<Instant>, due: Instant) {
    *next_retry_due = Some(next_retry_due.map_or(due, |current| current.min(due)));
}

fn recursive_retry_scan_due(next_retry_due: Option<Instant>, now: Instant) -> bool {
    next_retry_due.is_none_or(|due| due <= now)
}

fn refresh_recursive_retry_due(
    next_retry_due: &mut Option<Instant>,
    pending: &RecursivePendingMap,
) {
    *next_retry_due = pending.values().map(|query| query.due).min();
}

#[expect(clippy::too_many_arguments)]
fn retry_due_queries(
    config: &Config,
    runtime: &mut XdpRuntime,
    template: &PacketTemplate,
    nameservers: &[Ipv4Addr],
    payload: &mut [u8],
    frame: &mut [u8],
    pending: &mut RecursivePendingMap,
    next_retry_due: &mut Option<Instant>,
    retry_history: &mut RecursiveRetryHistory,
    network: &mut NetworkCounters,
    counters: &mut RunCounters,
    next_ip_id: &mut u16,
    resolver_pool: &mut RecursiveResolverPool,
    resolver_cursor: &mut usize,
    retry_limit: usize,
    same_apex_encoder: Option<&SameApexQueryEncoder>,
    recursion_desired: bool,
    edns_enabled: bool,
    final_retry_domains: &mut Vec<String>,
) -> Result<(), XdpScanError> {
    if pending.is_empty() {
        *next_retry_due = None;
        return Ok(());
    }
    let now = Instant::now();
    if !recursive_retry_scan_due(*next_retry_due, now) {
        return Ok(());
    }
    let defer_due = now + Duration::from_millis(25);
    let mut retries_sent = 0usize;
    let due_keys = pending
        .iter()
        .filter_map(|(key, query)| if query.due <= now { Some(*key) } else { None })
        .collect::<Vec<EngineQueryKey>>();
    for key in due_keys {
        let Some(query) = pending.get_mut(&key) else {
            continue;
        };
        if query.attempts >= config.retries {
            if !query.timeout_recorded {
                resolver_pool.record_timeout(query.server_index, now, config.adaptive_ewma_alpha);
            }
            let removed = pending.remove(&key);
            retry_history.remove(&key);
            if let Some(query) = removed {
                runtime
                    .rx
                    .deactivate_query(engine_key_source_port(key), engine_key_dns_id(key));
                counters.failed += 1;
                counters.failed_timeout += 1;
                counters.processed += 1;
                final_retry_domains.push(query.domain);
            }
            continue;
        }
        if retries_sent >= retry_limit {
            query.due = defer_due;
            continue;
        }
        if !query.timeout_recorded {
            resolver_pool.record_timeout(query.server_index, now, config.adaptive_ewma_alpha);
            query.timeout_recorded = true;
        }
        let next_attempt = query.attempts + 1;
        let next_server_index = select_recursive_resolver(
            resolver_pool,
            config,
            resolver_cursor,
            Some(query.server_index),
            Some(now),
            true,
        );
        let server = nameservers[next_server_index];
        let sent = send_xdp_query(
            runtime,
            template,
            payload,
            frame,
            &query.domain,
            server,
            engine_key_source_port(key),
            engine_key_dns_id(key),
            *next_ip_id,
            query.query_type,
            same_apex_encoder,
            recursion_desired,
            edns_enabled || query.edns_retry,
        )?;
        if let Some(frame_len) = sent {
            let sent_at = Instant::now();
            retry_history.insert(
                key,
                PreviousAttempt {
                    server_index: query.server_index,
                    sent_at: query.sent_at,
                },
            );
            query.attempts = next_attempt;
            query.server_index = next_server_index;
            query.due = sent_at + resolver_pool.retry_timeout(config, next_server_index);
            query.sent_at = sent_at;
            query.timeout_recorded = false;
            resolver_pool.record_sent(next_server_index);
            *next_ip_id = (*next_ip_id).wrapping_add(1);
            network.tx_packets += 1;
            network.tx_bytes += frame_len as u64;
            retries_sent += 1;
        } else {
            network.tx_drops += 1;
            query.due = Instant::now() + DEFAULT_DNS_RING_POLL_TIMEOUT;
        }
    }
    runtime.flush_recursive_touched()?;
    refresh_recursive_retry_due(next_retry_due, pending);
    Ok(())
}

fn cpu_ids_from_affinity_set(cpuset: &libc::cpu_set_t) -> Vec<usize> {
    let max_cpus = std::mem::size_of::<libc::cpu_set_t>() * 8;
    (0..max_cpus)
        .filter(|cpu_id| unsafe { libc::CPU_ISSET(*cpu_id, cpuset) })
        .collect()
}

fn allowed_cpu_ids() -> Result<Vec<usize>, XdpScanError> {
    let mut cpuset = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    let result =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut cpuset) };
    if result != 0 {
        return Err(XdpScanError::Network(format!(
            "reading scanner CPU affinity: {}",
            std::io::Error::last_os_error()
        )));
    }
    let cpu_ids = cpu_ids_from_affinity_set(&cpuset);
    if cpu_ids.is_empty() {
        return Err(XdpScanError::Config(
            "recursive AF_XDP requires at least one allowed CPU".to_owned(),
        ));
    }
    Ok(cpu_ids)
}

fn recursive_tx_worker_cpu(
    allowed_cpu_ids: &[usize],
    queue_id: u32,
) -> Result<usize, XdpScanError> {
    if allowed_cpu_ids.is_empty() {
        return Err(XdpScanError::Config(
            "recursive AF_XDP requires at least one allowed CPU".to_owned(),
        ));
    }
    Ok(allowed_cpu_ids[queue_id as usize % allowed_cpu_ids.len()])
}

fn build_xdp_runtime(config: &Config) -> Result<XdpRuntime, XdpScanError> {
    validate_source_port_window()?;
    let mut queue_ids = xdp_rx_queue_ids(&config.nic)?;
    if let Some(primary_index) = queue_ids
        .iter()
        .position(|queue_id| *queue_id == config.queue_id)
    {
        queue_ids.rotate_left(primary_index);
    } else {
        queue_ids.insert(0, config.queue_id);
    }
    let tx_worker_cpus = if config.resolve_mode == "recursive" {
        Some(allowed_cpu_ids()?)
    } else {
        None
    };
    let mut sockets = Vec::with_capacity(queue_ids.len());
    for queue_id in queue_ids {
        let tx_worker_cpu = tx_worker_cpus
            .as_deref()
            .map(|cpu_ids| recursive_tx_worker_cpu(cpu_ids, queue_id))
            .transpose()?;
        sockets.push(QueuedXdpSocket {
            queue_id,
            socket: build_xdp_socket(config, queue_id, tx_worker_cpu)?,
        });
    }
    let rx = DnsRingProgram::attach(config, &sockets)?;
    let recursive_tx_touched = vec![false; sockets.len()];
    Ok(XdpRuntime {
        rx,
        sockets,
        recursive_tx_cursor: 0,
        recursive_tx_touched,
    })
}

fn build_xdp_socket(
    config: &Config,
    queue_id: u32,
    tx_worker_cpu: Option<usize>,
) -> Result<netring::XdpSocket, XdpScanError> {
    let tx_frame_count = xdp_frame_count();
    let rx_prefill = u32::try_from(tx_frame_count).unwrap_or(u32::MAX);
    let builder = XdpSocketBuilder::default()
        .interface(&config.nic)
        .queue_id(queue_id)
        .frame_size(FRAME_SIZE)
        .frame_count(tx_frame_count.saturating_mul(2))
        .mode(XdpMode::Custom {
            prefill: rx_prefill,
        });
    let builder = if let Some(cpu_id) = tx_worker_cpu {
        builder.tx_kick_worker_cpu(cpu_id)
    } else {
        builder
    };
    builder
        .build()
        .map_err(|source| XdpScanError::Xdp(source.to_string()))
}

fn xdp_rx_queue_ids(interface: &str) -> Result<Vec<u32>, XdpScanError> {
    let path = Path::new("/sys/class/net").join(interface).join("queues");
    let entries = fs::read_dir(&path).map_err(|source| {
        XdpScanError::Xdp(format!(
            "reading RX queues from {}: {source}",
            path.display()
        ))
    })?;
    let mut queues = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|name| {
            name.strip_prefix("rx-")
                .and_then(|id| id.parse::<u32>().ok())
        })
        .collect::<Vec<_>>();
    queues.sort_unstable();
    if queues.is_empty() {
        return Err(XdpScanError::Xdp(format!(
            "no RX queues found for interface {interface}"
        )));
    }
    Ok(queues)
}

fn xdp_frame_count() -> usize {
    env::var(XDP_FRAME_COUNT_ENV)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(XDP_FRAME_COUNT)
}

fn recursive_dedupe_enabled() -> bool {
    env::var(RECURSIVE_DEDUPE_ENV)
        .map(|value| !matches!(value.as_str(), "0" | "false" | "FALSE" | "off" | "OFF"))
        .unwrap_or(false)
}

fn recursive_rd_enabled() -> bool {
    env::var(RECURSIVE_RD_ENV)
        .map(|value| !matches!(value.as_str(), "0" | "false" | "FALSE" | "off" | "OFF"))
        .unwrap_or(false)
}

fn recursive_edns_enabled() -> bool {
    env::var(RECURSIVE_EDNS_ENV)
        .map(|value| !matches!(value.as_str(), "0" | "false" | "FALSE" | "off" | "OFF"))
        .unwrap_or(false)
}

fn recursive_discard_names_output(config: &Config) -> bool {
    config.output_mode == "names"
        && config.skip_codes.is_empty()
        && (config.output_file.is_empty() || config.output_file == "/dev/null")
}

fn recursive_final_retry_rounds() -> usize {
    env::var(RECURSIVE_FINAL_RETRY_ROUNDS_ENV)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1)
}

fn recursive_final_retry_cooldown() -> Duration {
    env::var(RECURSIVE_FINAL_RETRY_COOLDOWN_MS_ENV)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::ZERO)
}

fn requeue_recursive_final_retries(
    queue: &mut Vec<String>,
    queue_head: &mut usize,
    seen: &mut Option<HashSet<String, ahash::RandomState>>,
    counters: &mut RunCounters,
    final_retry_domains: &mut Vec<String>,
    cooldown: Duration,
) {
    if !cooldown.is_zero() {
        thread::sleep(cooldown);
    }
    if *queue_head >= queue.len() {
        queue.clear();
        *queue_head = 0;
    }
    let retry_count = final_retry_domains.len() as u64;
    counters.failed = counters.failed.saturating_sub(retry_count);
    counters.failed_timeout = counters.failed_timeout.saturating_sub(retry_count);
    counters.processed = counters.processed.saturating_sub(retry_count);
    counters.unique = counters.unique.saturating_sub(retry_count);
    for domain in final_retry_domains.drain(..) {
        if let Some(seen) = seen.as_mut() {
            seen.remove(&domain);
        }
        queue.push(domain);
    }
}

struct QueuedXdpSocket {
    queue_id: u32,
    socket: netring::XdpSocket,
}

trait RecursiveTxQueue {
    fn try_send_recursive(&mut self, frame: &[u8]) -> Result<bool, XdpScanError>;
    fn request_recursive_flush(&self) -> Result<(), XdpScanError>;
    fn flush_recursive_and_wait(&self) -> Result<(), XdpScanError>;
}

impl RecursiveTxQueue for QueuedXdpSocket {
    fn try_send_recursive(&mut self, frame: &[u8]) -> Result<bool, XdpScanError> {
        self.socket
            .send(frame)
            .map_err(|source| XdpScanError::Xdp(source.to_string()))
    }

    fn request_recursive_flush(&self) -> Result<(), XdpScanError> {
        self.socket
            .flush_nonblocking()
            .map_err(|source| XdpScanError::Xdp(source.to_string()))
    }

    fn flush_recursive_and_wait(&self) -> Result<(), XdpScanError> {
        self.socket
            .flush()
            .map_err(|source| XdpScanError::Xdp(source.to_string()))
    }
}

fn submit_recursive_frame<Q: RecursiveTxQueue>(
    queues: &mut [Q],
    next_queue: &mut usize,
    touched: &mut [bool],
    frame: &[u8],
) -> Result<bool, XdpScanError> {
    if queues.is_empty() {
        return Err(XdpScanError::Config(
            "recursive AF_XDP TX requires at least one active queue".to_owned(),
        ));
    }
    debug_assert_eq!(queues.len(), touched.len());
    let queue_index = *next_queue % queues.len();
    *next_queue = (queue_index + 1) % queues.len();
    if queues[queue_index].try_send_recursive(frame)? {
        touched[queue_index] = true;
        return Ok(true);
    }

    queues[queue_index].flush_recursive_and_wait()?;
    touched[queue_index] = false;
    let queued = queues[queue_index].try_send_recursive(frame)?;
    touched[queue_index] = queued;
    Ok(queued)
}

fn flush_touched_recursive_queues<Q: RecursiveTxQueue>(
    queues: &[Q],
    touched: &mut [bool],
) -> Result<(), XdpScanError> {
    debug_assert_eq!(queues.len(), touched.len());
    for (queue, touched) in queues.iter().zip(touched.iter_mut()) {
        if !*touched {
            continue;
        }
        queue.request_recursive_flush()?;
        *touched = false;
    }
    Ok(())
}

fn for_each_recursive_queue<Q, F>(queues: &mut [Q], mut visit: F)
where
    F: FnMut(&mut Q),
{
    for queue in queues {
        visit(queue);
    }
}

fn recursive_event_key(event: &DnsRingEvent<'_>) -> Option<EngineQueryKey> {
    let dns_id = u16::from_be_bytes([*event.payload.first()?, *event.payload.get(1)?]);
    Some(active_query_key(event.dest_port, dns_id))
}

struct XdpRuntime {
    rx: DnsRingProgram,
    sockets: Vec<QueuedXdpSocket>,
    recursive_tx_cursor: usize,
    recursive_tx_touched: Vec<bool>,
}

impl XdpRuntime {
    fn send_recursive_frame(&mut self, frame: &[u8]) -> Result<bool, XdpScanError> {
        submit_recursive_frame(
            &mut self.sockets,
            &mut self.recursive_tx_cursor,
            &mut self.recursive_tx_touched,
            frame,
        )
    }

    fn flush_recursive_touched(&mut self) -> Result<(), XdpScanError> {
        flush_touched_recursive_queues(&self.sockets, &mut self.recursive_tx_touched)
    }
}

struct DnsRingProgram {
    _bpf: Ebpf,
    _link: FdLink,
    _xsks: XskMap<MapData>,
    filtered: PerCpuArray<MapData, u64>,
    active: BpfHashMap<MapData, u32, u32>,
    active_ports: BpfArray<MapData, u32>,
    port_refcounts: Vec<u16>,
    active_filter_mode: ActiveFilterMode,
}

impl DnsRingProgram {
    fn attach(config: &Config, sockets: &[QueuedXdpSocket]) -> Result<Self, XdpScanError> {
        let mut bpf = Ebpf::load(SELECTIVE_DNS_XDP_OBJECT)
            .map_err(|source| XdpScanError::Xdp(format!("loading selective DNS XDP: {source}")))?;
        let active_filter_mode = active_filter_mode(config);
        let program_name = match active_filter_mode {
            ActiveFilterMode::None => "xdp_sock_prog",
            ActiveFilterMode::Hash => "xdp_sock_prog_active",
            ActiveFilterMode::Port => "xdp_sock_prog_port_active",
        };
        let link = {
            let program: &mut Xdp = bpf
                .program_mut(program_name)
                .ok_or_else(|| XdpScanError::Xdp(format!("missing {program_name}")))?
                .try_into()
                .map_err(|source: aya::programs::ProgramError| {
                    XdpScanError::Xdp(source.to_string())
                })?;
            program
                .load()
                .map_err(|source| XdpScanError::Xdp(format!("loading XDP program: {source}")))?;
            let link_id = program
                .attach(&config.nic, aya_xdp_flags(config))
                .map_err(|source| {
                    XdpScanError::Xdp(format!("attaching XDP program to {}: {source}", config.nic))
                })?;
            program
                .take_link(link_id)
                .map_err(|source| XdpScanError::Xdp(source.to_string()))?
                .try_into()
                .map_err(|source: aya::programs::links::LinkError| {
                    XdpScanError::Xdp(source.to_string())
                })?
        };
        let xsks_map = bpf
            .take_map("xsks_map")
            .ok_or_else(|| XdpScanError::Xdp("missing AF_XDP socket map".to_owned()))?;
        let mut xsks =
            XskMap::try_from(xsks_map).map_err(|source| XdpScanError::Xdp(source.to_string()))?;
        for queued in sockets {
            xsks.set(queued.queue_id, queued.socket.as_raw_fd(), 0)
                .map_err(|source| XdpScanError::Xdp(source.to_string()))?;
        }
        let filtered_map = bpf
            .take_map("filtered")
            .ok_or_else(|| XdpScanError::Xdp("missing DNS filtered counter map".to_owned()))?;
        let filtered = PerCpuArray::try_from(filtered_map)
            .map_err(|source| XdpScanError::Xdp(source.to_string()))?;
        let active_map = bpf
            .take_map("active_dns_queries")
            .ok_or_else(|| XdpScanError::Xdp("missing active DNS query map".to_owned()))?;
        let active = BpfHashMap::try_from(active_map)
            .map_err(|source| XdpScanError::Xdp(source.to_string()))?;
        let active_ports_map = bpf
            .take_map("active_dns_ports")
            .ok_or_else(|| XdpScanError::Xdp("missing active DNS port map".to_owned()))?;
        let active_ports = BpfArray::try_from(active_ports_map)
            .map_err(|source| XdpScanError::Xdp(source.to_string()))?;
        Ok(Self {
            _bpf: bpf,
            _link: link,
            _xsks: xsks,
            filtered,
            active,
            active_ports,
            port_refcounts: vec![0; usize::from(u16::MAX) + 1],
            active_filter_mode,
        })
    }

    fn drain_events<F>(&mut self, sockets: &mut [QueuedXdpSocket], mut visit: F)
    where
        F: for<'event> FnMut(Option<DnsRingEvent<'event>>),
    {
        for_each_recursive_queue(sockets, |queued| {
            while let Some(batch) = queued.socket.next_batch() {
                for packet in &batch {
                    visit(dns_event_from_xdp_frame(packet.data()));
                }
            }
        });
    }

    fn poll(&self, sockets: &[QueuedXdpSocket], timeout: Duration) {
        // ppoll takes a timespec, so sub-millisecond PUGDNS_XDP_RING_POLL_US
        // values are honoured instead of rounding up to a whole millisecond.
        let timespec = libc::timespec {
            tv_sec: timeout.as_secs().try_into().unwrap_or(libc::time_t::MAX),
            tv_nsec: timeout.subsec_nanos().into(),
        };
        let mut pollfds = SmallVec::<[libc::pollfd; 8]>::new();
        pollfds.extend(sockets.iter().map(|queued| libc::pollfd {
            fd: queued.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }));
        loop {
            let result = unsafe {
                libc::ppoll(
                    pollfds.as_mut_ptr(),
                    pollfds.len().try_into().unwrap_or(libc::nfds_t::MAX),
                    &timespec,
                    std::ptr::null(),
                )
            };
            if result >= 0 {
                return;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return;
            }
        }
    }

    fn ring_drops(&self, sockets: &[QueuedXdpSocket]) -> u64 {
        sockets.iter().fold(0, |drops, queued| {
            drops.saturating_add(
                queued
                    .socket
                    .statistics()
                    .map(|statistics| statistics.rx_dropped)
                    .unwrap_or(0),
            )
        })
    }

    fn filtered_responses(&self) -> u64 {
        self.filtered
            .get(&0, 0)
            .map(|values| values.iter().copied().sum())
            .unwrap_or(0)
    }

    fn activate_query(&mut self, source_port: u16, dns_id: u16) -> Result<(), XdpScanError> {
        match self.active_filter_mode {
            ActiveFilterMode::None => Ok(()),
            ActiveFilterMode::Hash => {
                let key = active_query_key(source_port, dns_id);
                self.active
                    .insert(key, 1u32, 0)
                    .map_err(|source| XdpScanError::Xdp(source.to_string()))
            }
            ActiveFilterMode::Port => {
                let count = &mut self.port_refcounts[usize::from(source_port)];
                *count = count.saturating_add(1);
                if *count == 1 {
                    self.active_ports
                        .set(u32::from(source_port), 1u32, 0)
                        .map_err(|source| XdpScanError::Xdp(source.to_string()))?;
                }
                Ok(())
            }
        }
    }

    fn deactivate_query(&mut self, source_port: u16, dns_id: u16) {
        match self.active_filter_mode {
            ActiveFilterMode::None => {}
            ActiveFilterMode::Hash => {
                let key = active_query_key(source_port, dns_id);
                let _ = self.active.remove(&key);
            }
            ActiveFilterMode::Port => {
                let count = &mut self.port_refcounts[usize::from(source_port)];
                if *count == 0 {
                    return;
                }
                *count -= 1;
                if *count == 0 {
                    let _ = self.active_ports.set(u32::from(source_port), 0u32, 0);
                }
            }
        }
    }
}

fn aya_xdp_flags(config: &Config) -> AyaXdpFlags {
    match config.xdp_mode.as_str() {
        "driver" => AyaXdpFlags::DRV_MODE,
        "generic" | "auto" => AyaXdpFlags::SKB_MODE,
        _ => AyaXdpFlags::SKB_MODE,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveFilterMode {
    None,
    Hash,
    Port,
}

impl ActiveFilterMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hash => "hash",
            Self::Port => "port",
        }
    }
}

fn active_filter_mode(config: &Config) -> ActiveFilterMode {
    if config.resolve_mode != "iterative" {
        return ActiveFilterMode::None;
    }
    if port_filter_enabled() {
        return ActiveFilterMode::Port;
    }
    if experimental_active_filter_enabled() {
        return ActiveFilterMode::Hash;
    }
    ActiveFilterMode::None
}

fn port_filter_enabled() -> bool {
    match std::env::var("PUGDNS_XDP_PORT_FILTER") {
        Ok(value) => !matches!(value.as_str(), "0" | "false" | "FALSE" | "no" | "off"),
        Err(_) => false,
    }
}

fn experimental_active_filter_enabled() -> bool {
    match std::env::var("PUGDNS_XDP_ACTIVE_FILTER") {
        Ok(value) => matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on"),
        Err(_) => false,
    }
}

struct DnsRingEvent<'a> {
    source_ip: Ipv4Addr,
    dest_port: u16,
    payload: &'a [u8],
}

fn dns_event_from_xdp_frame(frame: &[u8]) -> Option<DnsRingEvent<'_>> {
    const ETHERNET_HEADER_LEN: usize = 14;
    const IPV4_MIN_HEADER_LEN: usize = 20;
    const UDP_HEADER_LEN: usize = 8;

    if frame.len() < ETHERNET_HEADER_LEN + IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN
        || frame[12..14] != [0x08, 0x00]
    {
        return None;
    }
    let ip = &frame[ETHERNET_HEADER_LEN..];
    if ip[0] >> 4 != 4 || ip[9] != libc::IPPROTO_UDP as u8 {
        return None;
    }
    let ip_header_len = usize::from(ip[0] & 0x0f).checked_mul(4)?;
    if ip_header_len < IPV4_MIN_HEADER_LEN {
        return None;
    }
    let udp_offset = ETHERNET_HEADER_LEN.checked_add(ip_header_len)?;
    let udp_header_end = udp_offset.checked_add(UDP_HEADER_LEN)?;
    if udp_header_end > frame.len() {
        return None;
    }
    let udp = &frame[udp_offset..];
    if u16::from_be_bytes([udp[0], udp[1]]) != 53 {
        return None;
    }
    let dest_port = u16::from_be_bytes([udp[2], udp[3]]);
    if !(PUGDNS_MIN_DNS_SOURCE_PORT..=PUGDNS_MAX_DNS_SOURCE_PORT).contains(&dest_port) {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len <= UDP_HEADER_LEN {
        return None;
    }
    let payload_size = udp_len - UDP_HEADER_LEN;
    if payload_size > MAX_DNS_PAYLOAD {
        return None;
    }
    let payload_end = udp_offset.checked_add(udp_len)?;
    if payload_end > frame.len() {
        return None;
    }
    Some(DnsRingEvent {
        source_ip: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        dest_port,
        payload: &frame[udp_header_end..payload_end],
    })
}

/// Random per-run starting `(DNS ID, source port)` for query key allocation.
///
/// Runs are launched back to back (convenient resolves zone after zone against
/// the same authorities). Starting every run at ID 1 / port 61000 made the
/// previous run's late replies land on exactly the keys the next run hands out
/// first; a random start makes such a collision a 1-in-2^32 event.
fn random_query_key_start() -> (u16, u16) {
    (
        rand::random_range(1..=u16::MAX),
        rand::random_range(PUGDNS_MIN_DNS_SOURCE_PORT..=PUGDNS_MAX_DNS_SOURCE_PORT),
    )
}

fn next_available_recursive_key(
    pending: &RecursivePendingMap,
    next_dns_id: &mut u16,
    next_source_port: &mut u16,
) -> EngineQueryKey {
    loop {
        let dns_id = *next_dns_id;
        *next_dns_id = next_dns_id.wrapping_add(1);
        if *next_dns_id == 0 {
            *next_dns_id = 1;
        }
        if dns_id == 0 || pending.dns_id_occupied(dns_id) {
            continue;
        }

        let source_port = *next_source_port;
        *next_source_port = next_dns_source_port(source_port);
        return active_query_key(source_port, dns_id);
    }
}

fn active_query_key(source_port: u16, dns_id: u16) -> u32 {
    (u32::from(source_port) << 16) | u32::from(dns_id)
}

fn next_dns_source_port(source_port: u16) -> u16 {
    if source_port < PUGDNS_MAX_DNS_SOURCE_PORT {
        source_port + 1
    } else {
        PUGDNS_MIN_DNS_SOURCE_PORT
    }
}

fn validate_source_port_window() -> Result<(), XdpScanError> {
    let text = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").map_err(|source| {
        XdpScanError::Network(format!(
            "reading /proc/sys/net/ipv4/ip_local_port_range: {source}"
        ))
    })?;
    let fields = text.split_whitespace().collect::<Vec<&str>>();
    if fields.len() != 2 {
        return Err(XdpScanError::Network(
            "invalid /proc/sys/net/ipv4/ip_local_port_range".to_owned(),
        ));
    }
    let local_min = fields[0]
        .parse::<u16>()
        .map_err(|_| XdpScanError::Network("invalid local ephemeral port minimum".to_owned()))?;
    let local_max = fields[1]
        .parse::<u16>()
        .map_err(|_| XdpScanError::Network("invalid local ephemeral port maximum".to_owned()))?;
    if ranges_overlap(
        local_min,
        local_max,
        PUGDNS_MIN_DNS_SOURCE_PORT,
        PUGDNS_MAX_DNS_SOURCE_PORT,
    ) {
        return Err(XdpScanError::Network(format!(
            "refusing to attach AF_XDP: Linux ephemeral UDP range {local_min}-{local_max} \
             overlaps pugdns DNS source port window {PUGDNS_MIN_DNS_SOURCE_PORT}-\
             {PUGDNS_MAX_DNS_SOURCE_PORT}"
        )));
    }
    Ok(())
}

fn ranges_overlap(left_min: u16, left_max: u16, right_min: u16, right_max: u16) -> bool {
    left_min <= right_max && right_min <= left_max
}

#[derive(Debug, Clone)]
struct PendingQuery {
    domain: String,
    query_type: QueryType,
    query_class: u16,
    server_index: usize,
    attempts: usize,
    due: Instant,
    sent_at: Instant,
    timeout_recorded: bool,
    /// A UDP reply came back with TC=1; retries advertise EDNS0.
    edns_retry: bool,
}

#[derive(Debug, Clone, Copy)]
struct PreviousAttempt {
    server_index: usize,
    sent_at: Instant,
}

type RecursiveRetryHistory = HashMap<EngineQueryKey, PreviousAttempt, BuildIdentityHasher>;

#[derive(Debug)]
struct RecursivePendingEntry {
    key: EngineQueryKey,
    query: PendingQuery,
}

#[derive(Debug)]
struct RecursivePendingMap {
    slots: Box<[Option<RecursivePendingEntry>]>,
    len: usize,
}

impl RecursivePendingMap {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(RECURSIVE_PENDING_SLOT_COUNT);
        slots.resize_with(RECURSIVE_PENDING_SLOT_COUNT, || None);
        Self {
            slots: slots.into_boxed_slice(),
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn dns_id_occupied(&self, dns_id: u16) -> bool {
        dns_id != 0 && self.slots[usize::from(dns_id)].is_some()
    }

    fn insert(&mut self, key: EngineQueryKey, query: PendingQuery) -> Option<PendingQuery> {
        let dns_id = engine_key_dns_id(key);
        assert_ne!(dns_id, 0, "recursive pending DNS ID zero is invalid");
        let slot = &mut self.slots[usize::from(dns_id)];
        match slot {
            None => {
                *slot = Some(RecursivePendingEntry { key, query });
                self.len += 1;
                None
            }
            Some(entry) if entry.key == key => Some(std::mem::replace(&mut entry.query, query)),
            Some(entry) => {
                panic!(
                    "recursive pending DNS ID collision: existing key {} new key {key}",
                    entry.key
                )
            }
        }
    }

    fn remove(&mut self, key: &EngineQueryKey) -> Option<PendingQuery> {
        let slot = &mut self.slots[usize::from(engine_key_dns_id(*key))];
        if slot.as_ref().is_none_or(|entry| entry.key != *key) {
            return None;
        }
        self.len -= 1;
        slot.take().map(|entry| entry.query)
    }

    fn get_mut(&mut self, key: &EngineQueryKey) -> Option<&mut PendingQuery> {
        self.slots[usize::from(engine_key_dns_id(*key))]
            .as_mut()
            .filter(|entry| entry.key == *key)
            .map(|entry| &mut entry.query)
    }

    fn iter(&self) -> impl Iterator<Item = (&EngineQueryKey, &PendingQuery)> {
        self.slots
            .iter()
            .filter_map(|slot| slot.as_ref().map(|entry| (&entry.key, &entry.query)))
    }

    fn values(&self) -> impl Iterator<Item = &PendingQuery> {
        self.slots
            .iter()
            .filter_map(|slot| slot.as_ref().map(|entry| &entry.query))
    }

    #[cfg(test)]
    fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
    }
}

#[derive(Debug, Clone, Copy)]
struct RecursiveResolverState {
    sent: u64,
    answers: u64,
    timeouts: u64,
    in_flight: u64,
    consecutive_timeouts: u32,
    srtt: Option<Duration>,
    rtt_variance_nanos: f64,
    ewma_success: f64,
    dead_until: Option<Instant>,
}

struct RecursiveResolverPool {
    states: Vec<RecursiveResolverState>,
    total_in_flight: u64,
    total_selections: u64,
    total_timeouts: u64,
}

impl RecursiveResolverPool {
    fn new(len: usize) -> Self {
        Self {
            states: vec![RecursiveResolverState::new(); len],
            total_in_flight: 0,
            total_selections: 0,
            total_timeouts: 0,
        }
    }

    fn len(&self) -> usize {
        self.states.len()
    }

    fn state(&self, index: usize) -> Option<&RecursiveResolverState> {
        self.states.get(index)
    }

    fn record_sent(&mut self, index: usize) {
        let Some(state) = self.states.get_mut(index) else {
            return;
        };
        state.sent = state.sent.saturating_add(1);
        state.in_flight = state.in_flight.saturating_add(1);
        self.total_in_flight = self.total_in_flight.saturating_add(1);
        self.total_selections = self.total_selections.saturating_add(1);
    }

    fn record_success(&mut self, index: usize, sample: Duration, alpha: f64) {
        let Some(state) = self.states.get_mut(index) else {
            return;
        };
        state.answers = state.answers.saturating_add(1);
        recursive_record_abandoned(state, &mut self.total_in_flight);
        state.consecutive_timeouts = 0;
        state.dead_until = None;
        state.ewma_success = recursive_ewma(state.ewma_success, 1.0, alpha);
        let sample_nanos = duration_nanos_f64(sample);
        if let Some(current) = state.srtt {
            let current_nanos = duration_nanos_f64(current);
            let delta = sample_nanos - current_nanos;
            state.rtt_variance_nanos =
                recursive_ewma(state.rtt_variance_nanos, delta * delta, alpha);
        }
        state.srtt = Some(match state.srtt {
            Some(current) => recursive_weighted_duration(current, sample, alpha),
            None => sample,
        });
    }

    fn record_nonadaptive_success(&mut self, index: usize) {
        let Some(state) = self.states.get_mut(index) else {
            return;
        };
        state.answers = state.answers.saturating_add(1);
        recursive_record_abandoned(state, &mut self.total_in_flight);
        state.consecutive_timeouts = 0;
        state.dead_until = None;
    }

    fn record_timeout(&mut self, index: usize, now: Instant, alpha: f64) {
        let Some(state) = self.states.get_mut(index) else {
            return;
        };
        state.timeouts = state.timeouts.saturating_add(1);
        self.total_timeouts = self.total_timeouts.saturating_add(1);
        recursive_record_abandoned(state, &mut self.total_in_flight);
        state.consecutive_timeouts = state.consecutive_timeouts.saturating_add(1);
        state.ewma_success = recursive_ewma(state.ewma_success, 0.0, alpha);
        if state.consecutive_timeouts >= 3 {
            let failures = u64::from(state.consecutive_timeouts);
            let cooldown_ms = failures
                .saturating_mul(failures)
                .saturating_mul(25)
                .min(2_000);
            let cooldown = Duration::from_millis(cooldown_ms);
            state.dead_until = Some(now + cooldown);
        }
    }

    fn record_abandoned(&mut self, index: usize) {
        let Some(state) = self.states.get_mut(index) else {
            return;
        };
        recursive_record_abandoned(state, &mut self.total_in_flight);
    }

    fn retry_timeout(&self, config: &Config, index: usize) -> Duration {
        if !config.adaptive_traffic || !config.adaptive_dynamic_retry {
            return config.retry_timeout;
        }
        recursive_retry_timeout(config, self.state(index))
    }
}

impl RecursiveResolverState {
    fn new() -> Self {
        Self {
            sent: 0,
            answers: 0,
            timeouts: 0,
            in_flight: 0,
            consecutive_timeouts: 0,
            srtt: None,
            rtt_variance_nanos: 0.0,
            ewma_success: 0.5,
            dead_until: None,
        }
    }
}

fn select_recursive_resolver(
    pool: &RecursiveResolverPool,
    config: &Config,
    cursor: &mut usize,
    avoid: Option<usize>,
    now: Option<Instant>,
    retry: bool,
) -> usize {
    if pool.len() == 0 {
        return 0;
    }

    if !config.adaptive_traffic {
        for _ in 0..pool.len() {
            let index = next_recursive_candidate(cursor, pool.len());
            if Some(index) != avoid || pool.len() == 1 {
                return index;
            }
        }
        return next_recursive_candidate(cursor, pool.len());
    }
    let now = now.unwrap_or_else(Instant::now);
    let mut best_index = None;
    let mut best_score = f64::NEG_INFINITY;
    let samples = pool.len().min(recursive_resolver_selection_power(config));
    for _ in 0..samples {
        let index = next_recursive_candidate(cursor, pool.len());
        if Some(index) == avoid && pool.len() > 1 {
            continue;
        }
        let score = recursive_resolver_score(pool, config, index, now, retry);
        if score > best_score {
            best_index = Some(index);
            best_score = score;
        }
    }

    best_index
        .or_else(|| lowest_recursive_pressure_index(pool, avoid, now, true))
        .or_else(|| lowest_recursive_pressure_index(pool, avoid, now, false))
        .unwrap_or_else(|| next_recursive_candidate(cursor, pool.len()))
}

fn next_recursive_candidate(cursor: &mut usize, len: usize) -> usize {
    *cursor = cursor.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    ((*cursor >> 16) ^ *cursor) % len
}

fn lowest_recursive_pressure_index(
    pool: &RecursiveResolverPool,
    avoid: Option<usize>,
    now: Instant,
    honor_cooldown: bool,
) -> Option<usize> {
    let mut best_index = None;
    let mut best_in_flight = u64::MAX;
    for (index, state) in pool.states.iter().enumerate() {
        if Some(index) == avoid && pool.len() > 1 {
            continue;
        }
        if honor_cooldown && matches!(state.dead_until, Some(dead_until) if dead_until > now) {
            continue;
        }
        if state.in_flight < best_in_flight {
            best_index = Some(index);
            best_in_flight = state.in_flight;
        }
    }
    best_index
}

fn recursive_resolver_score(
    pool: &RecursiveResolverPool,
    config: &Config,
    index: usize,
    now: Instant,
    retry: bool,
) -> f64 {
    let Some(state) = pool.state(index) else {
        return f64::NEG_INFINITY;
    };
    if matches!(state.dead_until, Some(dead_until) if dead_until > now) {
        return f64::NEG_INFINITY;
    }

    let finished = state.answers + state.timeouts;
    let success_rate = if finished == 0 {
        0.5
    } else {
        state.answers as f64 / finished as f64
    };
    let ewma_success = if state.ewma_success == 0.0 {
        success_rate
    } else {
        state.ewma_success
    };
    let rtt_penalty = state
        .srtt
        .map(|duration| duration.as_secs_f64().min(2.5))
        .unwrap_or(0.0);
    let average_in_flight = (pool.total_in_flight as f64 / pool.len() as f64).max(1.0);
    let in_flight_ratio = state.in_flight as f64 / average_in_flight;
    let mut in_flight_penalty = (state.in_flight as f64).ln_1p() * 0.015;
    if in_flight_ratio > 1.5 {
        in_flight_penalty += (in_flight_ratio - 1.5) * 0.10;
    }
    let mut exploration_bonus = 0.35 / ((state.sent + 1) as f64).sqrt();
    let mut exploration_weight = 1.0;
    if config.adaptive_resolver_ucb {
        let total = if pool.total_selections == 0 {
            pool.len() as u64 + 1
        } else {
            pool.total_selections
        };
        exploration_bonus = (((total + 1) as f64).ln() / (state.sent + 1) as f64).sqrt();
        exploration_weight = match config.adaptive_goal.as_str() {
            "throughput" => 0.20,
            "yield" => 0.35,
            _ => 0.25,
        } * recursive_resolver_ucb_scale(pool.len());
    }
    let mut failure_penalty = f64::from(state.consecutive_timeouts) * 0.15;
    if retry {
        failure_penalty *= 1.5;
    }

    match config.adaptive_goal.as_str() {
        "throughput" => {
            (2.5 * ewma_success) + (1.5 * success_rate) + (exploration_weight * exploration_bonus)
                - (0.5 * rtt_penalty)
                - in_flight_penalty
                - (0.5 * failure_penalty)
        }
        "yield" => {
            (4.0 * ewma_success) + (3.0 * success_rate) + (exploration_weight * exploration_bonus)
                - rtt_penalty
                - in_flight_penalty
                - failure_penalty
        }
        _ => {
            (3.0 * ewma_success) + (2.0 * success_rate) + (exploration_weight * exploration_bonus)
                - (0.75 * rtt_penalty)
                - in_flight_penalty
                - failure_penalty
        }
    }
}

fn recursive_resolver_selection_power(config: &Config) -> usize {
    if config.adaptive_goal == "yield" {
        6
    } else {
        RECURSIVE_RESOLVER_SELECTION_POWER
    }
}

fn recursive_inflight_limit(config: &Config) -> usize {
    config.inflight_limit.clamp(1, MAX_PENDING_DNS_IDS)
}

struct RecursiveInflightController {
    window: usize,
    min_window: usize,
    max_window: usize,
    increase_step: usize,
    decrease: f64,
    interval: Duration,
    next_evaluation: Instant,
    previous_successful: u64,
    previous_timeouts: u64,
    previous_tx_drops: u64,
}

impl RecursiveInflightController {
    fn new(config: &Config, now: Instant) -> Self {
        let fixed_limit = recursive_inflight_limit(config);
        let (min_window, window, max_window) = if !config.adaptive_traffic {
            (fixed_limit, fixed_limit, fixed_limit)
        } else if config.inflight_limit_is_explicit {
            let max_window = config.adaptive_max_inflight.clamp(1, fixed_limit);
            let min_window = config.adaptive_min_inflight.clamp(1, max_window);
            let window = if config.adaptive_start_inflight == 0 {
                min_window
            } else {
                config.adaptive_start_inflight.clamp(min_window, max_window)
            };
            (min_window, window, max_window)
        } else {
            let max_window = RECURSIVE_AUTO_MAX_INFLIGHT.min(MAX_PENDING_DNS_IDS);
            let min_window = config.adaptive_min_inflight.clamp(1, max_window);
            let window = config.inflight_limit.clamp(min_window, max_window);
            (min_window, window, max_window)
        };
        let interval = config.adaptive_interval;
        Self {
            window,
            min_window,
            max_window,
            increase_step: config.adaptive_increase_step,
            decrease: config.adaptive_decrease,
            interval,
            next_evaluation: now.checked_add(interval).unwrap_or(now),
            previous_successful: 0,
            previous_timeouts: 0,
            previous_tx_drops: 0,
        }
    }

    fn window(&self) -> usize {
        self.window
    }

    fn evaluate(
        &mut self,
        now: Instant,
        pending: usize,
        successful: u64,
        total_timeouts: u64,
        total_tx_drops: u64,
        config: &Config,
    ) {
        if now < self.next_evaluation {
            return;
        }
        self.next_evaluation = now.checked_add(self.interval).unwrap_or(now);

        let answers = successful.saturating_sub(self.previous_successful);
        let timeouts = total_timeouts.saturating_sub(self.previous_timeouts);
        self.previous_successful = successful;
        self.previous_timeouts = total_timeouts;
        self.previous_tx_drops = total_tx_drops;

        let observations = answers.saturating_add(timeouts);
        let unhealthy = observations > 0
            && ((timeouts as f64 / observations as f64) >= config.adaptive_retry_high
                || (answers as f64 / observations as f64) < config.adaptive_answer_low);
        if unhealthy {
            self.window = ((self.window as f64 * self.decrease) as usize)
                .clamp(self.min_window, self.max_window);
        } else if answers > 0 && pending as f64 >= config.adaptive_queue_high * self.window as f64 {
            self.window = self
                .window
                .saturating_add(self.increase_step)
                .min(self.max_window);
        }
        debug_assert!((1..=MAX_PENDING_DNS_IDS).contains(&self.window));
    }
}

fn recursive_retry_limit(config: &Config, inflight_limit: usize) -> usize {
    if !config.adaptive_traffic {
        return usize::MAX;
    }
    let divisor = match config.adaptive_goal.as_str() {
        "throughput" => 4,
        "yield" => 16,
        _ => 8,
    };
    let limit = inflight_limit / divisor;
    limit.clamp(1024, 65_536)
}

fn recursive_resolver_ucb_scale(count: usize) -> f64 {
    if count <= 1 {
        return 0.0;
    }
    ((count as f64).ln() / 4096.0_f64.ln()).clamp(0.20, 1.0)
}

fn recursive_record_abandoned(state: &mut RecursiveResolverState, total_in_flight: &mut u64) {
    if state.in_flight > 0 {
        state.in_flight -= 1;
        if *total_in_flight > 0 {
            *total_in_flight -= 1;
        }
    }
}

fn recursive_retry_timeout(config: &Config, state: Option<&RecursiveResolverState>) -> Duration {
    let Some(state) = state else {
        return config.retry_timeout;
    };
    let Some(srtt) = state.srtt else {
        return config.retry_timeout;
    };
    if !config.adaptive_traffic || !config.adaptive_dynamic_retry {
        return config.retry_timeout;
    }
    let mut timeout_nanos = duration_nanos_f64(srtt) * config.adaptive_retry_rtt_scale;
    if config.adaptive_retry_variance && state.rtt_variance_nanos > 0.0 {
        let variance_bound = duration_nanos_f64(srtt) + (2.0 * state.rtt_variance_nanos.sqrt());
        timeout_nanos = timeout_nanos.max(variance_bound);
    }
    let min_nanos = duration_nanos_f64(config.adaptive_min_retry);
    let max_nanos = duration_nanos_f64(config.adaptive_max_retry);
    let capped = timeout_nanos
        .clamp(min_nanos, max_nanos)
        .min(u64::MAX as f64);
    Duration::from_nanos(capped as u64)
}

fn recursive_weighted_duration(current: Duration, sample: Duration, alpha: f64) -> Duration {
    let nanos = recursive_ewma(
        duration_nanos_f64(current),
        duration_nanos_f64(sample),
        alpha,
    );
    let capped = nanos.min(u64::MAX as f64);
    Duration::from_nanos(capped as u64)
}

fn recursive_ewma(current: f64, sample: f64, alpha: f64) -> f64 {
    if current == 0.0 {
        sample
    } else {
        (alpha * sample) + ((1.0 - alpha) * current)
    }
}

fn duration_nanos_f64(duration: Duration) -> f64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as f64
}

fn record_atomic_duration(total: &AtomicU64, max: &AtomicU64, duration: Duration) {
    let nanos = duration.as_nanos().min(u128::from(u64::MAX)) as u64;
    total.fetch_add(nanos, Ordering::Relaxed);
    atomic_max(max, nanos);
}

fn record_atomic_timed_call(
    total: &AtomicU64,
    max: &AtomicU64,
    calls: &AtomicU64,
    duration: Duration,
) {
    record_atomic_duration(total, max, duration);
    calls.fetch_add(1, Ordering::Relaxed);
}

fn atomic_max(target: &AtomicU64, value: u64) {
    let mut current = target.load(Ordering::Relaxed);
    while value > current {
        match target.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

/// Background AF_XDP DNS query engine.
pub struct XdpDnsEngine {
    sender: Option<Sender<XdpEngineRequest>>,
    handle: Option<JoinHandle<()>>,
    timeout: Duration,
    stats: Arc<XdpEngineStats>,
    timings_enabled: bool,
    filter_mode: ActiveFilterMode,
    client_spin: Duration,
}

impl XdpDnsEngine {
    /// Start an AF_XDP DNS engine.
    ///
    /// # Arguments
    ///
    /// * `config` - Runtime config.
    /// * `mac_target` - IP used to resolve the destination MAC or gateway MAC.
    ///
    /// # Returns
    ///
    /// Running engine with a cloneable client handle.
    ///
    /// # Errors
    ///
    /// Returns `XdpScanError` if AF_XDP or network identity setup fails.
    pub fn start(config: &Config, mac_target: Ipv4Addr) -> Result<Self, XdpScanError> {
        let network_identity = NetworkIdentity::discover(config, mac_target)?;
        let template = PacketTemplate::new(
            network_identity.src_ip.octets(),
            network_identity.src_mac,
            network_identity.dst_mac,
        );
        let runtime = build_xdp_runtime(config)?;
        let filter_mode = runtime.rx.active_filter_mode;
        let request_capacity = if config.inflight_limit == 0 {
            config.max_batch_size
        } else {
            config.inflight_limit
        }
        .clamp(1024, 65_536);
        let (sender, receiver) = bounded::<XdpEngineRequest>(request_capacity);
        let timeout = if config.resolve_mode == "iterative" {
            config.iterative_timeout
        } else {
            config.retry_timeout
        };
        let hedge_delay = config.iterative_hedge_delay;
        let hedge_initial_servers = config.iterative_hedge_initial_servers.max(1);
        let timings_enabled = config.perf_timings;
        let stats = Arc::new(XdpEngineStats::default());
        let engine_stats = Arc::clone(&stats);
        let handle = thread::spawn(move || {
            run_xdp_engine(
                runtime,
                template,
                receiver,
                hedge_delay,
                hedge_initial_servers,
                engine_stats,
                timings_enabled,
            );
        });
        Ok(Self {
            sender: Some(sender),
            handle: Some(handle),
            timeout,
            stats,
            timings_enabled,
            filter_mode,
            client_spin: config.iterative_xdp_client_spin,
        })
    }

    /// Return a cloneable DNS client handle.
    ///
    /// # Returns
    ///
    /// AF_XDP DNS client.
    pub fn client(&self) -> Option<XdpDnsClient> {
        self.sender.as_ref().map(|sender| {
            let (event_response_tx, event_response_rx) = unbounded();
            XdpDnsClient {
                sender: sender.clone(),
                timeout: self.timeout,
                stats: Arc::clone(&self.stats),
                timings_enabled: self.timings_enabled,
                client_spin: self.client_spin,
                event_response_tx,
                event_response_rx,
                next_event_sequence: Arc::new(AtomicU64::new(1)),
            }
        })
    }

    /// Stop the engine, wait for its thread, and return final counters.
    fn shutdown(mut self) -> XdpEngineSnapshot {
        self.sender.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let mut snapshot = self.stats.snapshot();
        snapshot.filter_mode = self.filter_mode.as_str();
        snapshot
    }
}

#[derive(Debug, Default)]
struct XdpEngineStats {
    ring_records: AtomicU64,
    malformed_records: AtomicU64,
    ring_drops: AtomicU64,
    filtered_responses: AtomicU64,
    stale_responses: AtomicU64,
    source_mismatches: AtomicU64,
    question_mismatches: AtomicU64,
    deferred_negative_responses: AtomicU64,
    returned_negative_responses: AtomicU64,
    engine_requests: AtomicU64,
    engine_completions: AtomicU64,
    engine_expirations: AtomicU64,
    engine_tx_drops: AtomicU64,
    engine_tx_stalls: AtomicU64,
    engine_tx_wait_failures: AtomicU64,
    engine_pending_high_water: AtomicU64,
    engine_request_backlog_high_water: AtomicU64,
    engine_request_batch: AtomicU64,
    engine_loops: AtomicU64,
    engine_polls: AtomicU64,
    engine_submit_nanos: AtomicU64,
    engine_submit_max_nanos: AtomicU64,
    engine_submit_calls: AtomicU64,
    engine_drain_nanos: AtomicU64,
    engine_drain_max_nanos: AtomicU64,
    engine_drain_calls: AtomicU64,
    engine_parse_nanos: AtomicU64,
    engine_parse_max_nanos: AtomicU64,
    engine_parse_calls: AtomicU64,
    engine_expire_nanos: AtomicU64,
    engine_expire_max_nanos: AtomicU64,
    engine_expire_calls: AtomicU64,
    client_waits: AtomicU64,
    client_wait_nanos: AtomicU64,
    client_wait_max_nanos: AtomicU64,
    client_wait_timeouts: AtomicU64,
    client_stale_responses: AtomicU64,
    client_spin_polls: AtomicU64,
    client_spin_hits: AtomicU64,
    client_spin_nanos: AtomicU64,
    client_spin_max_nanos: AtomicU64,
    client_send_wait_nanos: AtomicU64,
    client_send_wait_max_nanos: AtomicU64,
}

impl XdpEngineStats {
    fn snapshot(&self) -> XdpEngineSnapshot {
        XdpEngineSnapshot {
            ring_records: self.ring_records.load(Ordering::Relaxed),
            malformed_records: self.malformed_records.load(Ordering::Relaxed),
            ring_drops: self.ring_drops.load(Ordering::Relaxed),
            filtered_responses: self.filtered_responses.load(Ordering::Relaxed),
            filter_mode: "none",
            stale_responses: self.stale_responses.load(Ordering::Relaxed),
            source_mismatches: self.source_mismatches.load(Ordering::Relaxed),
            question_mismatches: self.question_mismatches.load(Ordering::Relaxed),
            deferred_negative_responses: self.deferred_negative_responses.load(Ordering::Relaxed),
            returned_negative_responses: self.returned_negative_responses.load(Ordering::Relaxed),
            engine_requests: self.engine_requests.load(Ordering::Relaxed),
            engine_completions: self.engine_completions.load(Ordering::Relaxed),
            engine_expirations: self.engine_expirations.load(Ordering::Relaxed),
            engine_tx_drops: self.engine_tx_drops.load(Ordering::Relaxed),
            engine_tx_stalls: self.engine_tx_stalls.load(Ordering::Relaxed),
            engine_tx_wait_failures: self.engine_tx_wait_failures.load(Ordering::Relaxed),
            engine_pending_high_water: self.engine_pending_high_water.load(Ordering::Relaxed)
                as usize,
            engine_request_backlog_high_water: self
                .engine_request_backlog_high_water
                .load(Ordering::Relaxed) as usize,
            engine_request_batch: self.engine_request_batch.load(Ordering::Relaxed) as usize,
            engine_loops: self.engine_loops.load(Ordering::Relaxed),
            engine_polls: self.engine_polls.load(Ordering::Relaxed),
            engine_submit_nanos: self.engine_submit_nanos.load(Ordering::Relaxed),
            engine_submit_max_nanos: self.engine_submit_max_nanos.load(Ordering::Relaxed),
            engine_submit_calls: self.engine_submit_calls.load(Ordering::Relaxed),
            engine_drain_nanos: self.engine_drain_nanos.load(Ordering::Relaxed),
            engine_drain_max_nanos: self.engine_drain_max_nanos.load(Ordering::Relaxed),
            engine_drain_calls: self.engine_drain_calls.load(Ordering::Relaxed),
            engine_parse_nanos: self.engine_parse_nanos.load(Ordering::Relaxed),
            engine_parse_max_nanos: self.engine_parse_max_nanos.load(Ordering::Relaxed),
            engine_parse_calls: self.engine_parse_calls.load(Ordering::Relaxed),
            engine_expire_nanos: self.engine_expire_nanos.load(Ordering::Relaxed),
            engine_expire_max_nanos: self.engine_expire_max_nanos.load(Ordering::Relaxed),
            engine_expire_calls: self.engine_expire_calls.load(Ordering::Relaxed),
            client_waits: self.client_waits.load(Ordering::Relaxed),
            client_wait_nanos: self.client_wait_nanos.load(Ordering::Relaxed),
            client_wait_max_nanos: self.client_wait_max_nanos.load(Ordering::Relaxed),
            client_wait_timeouts: self.client_wait_timeouts.load(Ordering::Relaxed),
            client_stale_responses: self.client_stale_responses.load(Ordering::Relaxed),
            client_spin_polls: self.client_spin_polls.load(Ordering::Relaxed),
            client_spin_hits: self.client_spin_hits.load(Ordering::Relaxed),
            client_spin_nanos: self.client_spin_nanos.load(Ordering::Relaxed),
            client_spin_max_nanos: self.client_spin_max_nanos.load(Ordering::Relaxed),
            client_send_wait_nanos: self.client_send_wait_nanos.load(Ordering::Relaxed),
            client_send_wait_max_nanos: self.client_send_wait_max_nanos.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default)]
struct EngineRuntimeCounters {
    ring_records: u64,
    malformed_records: u64,
    stale_responses: u64,
    source_mismatches: u64,
    question_mismatches: u64,
    deferred_negative_responses: u64,
    returned_negative_responses: u64,
}

impl EngineRuntimeCounters {
    fn publish(&self, stats: &XdpEngineStats) {
        stats
            .ring_records
            .store(self.ring_records, Ordering::Relaxed);
        stats
            .malformed_records
            .store(self.malformed_records, Ordering::Relaxed);
        stats
            .stale_responses
            .store(self.stale_responses, Ordering::Relaxed);
        stats
            .source_mismatches
            .store(self.source_mismatches, Ordering::Relaxed);
        stats
            .question_mismatches
            .store(self.question_mismatches, Ordering::Relaxed);
        stats
            .deferred_negative_responses
            .store(self.deferred_negative_responses, Ordering::Relaxed);
        stats
            .returned_negative_responses
            .store(self.returned_negative_responses, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct XdpEngineSnapshot {
    ring_records: u64,
    malformed_records: u64,
    ring_drops: u64,
    filtered_responses: u64,
    filter_mode: &'static str,
    stale_responses: u64,
    source_mismatches: u64,
    question_mismatches: u64,
    deferred_negative_responses: u64,
    returned_negative_responses: u64,
    engine_requests: u64,
    engine_completions: u64,
    engine_expirations: u64,
    engine_tx_drops: u64,
    engine_tx_stalls: u64,
    engine_tx_wait_failures: u64,
    engine_pending_high_water: usize,
    engine_request_backlog_high_water: usize,
    engine_request_batch: usize,
    engine_loops: u64,
    engine_polls: u64,
    engine_submit_nanos: u64,
    engine_submit_max_nanos: u64,
    engine_submit_calls: u64,
    engine_drain_nanos: u64,
    engine_drain_max_nanos: u64,
    engine_drain_calls: u64,
    engine_parse_nanos: u64,
    engine_parse_max_nanos: u64,
    engine_parse_calls: u64,
    engine_expire_nanos: u64,
    engine_expire_max_nanos: u64,
    engine_expire_calls: u64,
    client_waits: u64,
    client_wait_nanos: u64,
    client_wait_max_nanos: u64,
    client_wait_timeouts: u64,
    client_stale_responses: u64,
    client_spin_polls: u64,
    client_spin_hits: u64,
    client_spin_nanos: u64,
    client_spin_max_nanos: u64,
    client_send_wait_nanos: u64,
    client_send_wait_max_nanos: u64,
}

/// Cloneable AF_XDP DNS client used by the iterative resolver.
#[derive(Clone)]
pub struct XdpDnsClient {
    sender: Sender<XdpEngineRequest>,
    timeout: Duration,
    stats: Arc<XdpEngineStats>,
    timings_enabled: bool,
    client_spin: Duration,
    event_response_tx: Sender<XdpEngineResponse>,
    event_response_rx: Receiver<XdpEngineResponse>,
    next_event_sequence: Arc<AtomicU64>,
}

/// Submitted AF_XDP query handle for future evented iterative resolvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpSubmittedQuery {
    sequence: u64,
    submitted_at: Instant,
    timeout: Duration,
}

impl XdpSubmittedQuery {
    /// Return the engine response sequence for this submitted query.
    ///
    /// # Returns
    ///
    /// Monotonic non-zero sequence used to match completions.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Return the local submission timestamp.
    ///
    /// # Returns
    ///
    /// The instant just before the request was queued to the AF_XDP engine.
    pub fn submitted_at(&self) -> Instant {
        self.submitted_at
    }

    /// Return the engine-side timeout requested for this query.
    ///
    /// # Returns
    ///
    /// Per-query timeout supplied at submission.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Completed AF_XDP query returned by the evented response drain.
#[derive(Debug)]
pub struct XdpCompletedQuery {
    /// Response sequence matching `XdpSubmittedQuery::sequence`.
    pub sequence: u64,
    /// DNS response or resolver transport error.
    pub result: Result<ResolveOutcome, ResolveError>,
}

struct XdpClientResponseChannel {
    sender: Sender<XdpEngineResponse>,
    receiver: Receiver<XdpEngineResponse>,
    next_sequence: u64,
}

fn new_blocking_response_channel() -> XdpClientResponseChannel {
    let (sender, receiver) = bounded(BLOCKING_RESPONSE_CHANNEL_CAPACITY);
    XdpClientResponseChannel {
        sender,
        receiver,
        next_sequence: 1,
    }
}

impl DnsQueryClient for XdpDnsClient {
    fn query_many(
        &self,
        servers: &[Ipv4Addr],
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_with_timeout(servers, qname, qtype, recursion_desired, self.timeout)
    }

    fn query_many_with_timeout(
        &self,
        servers: &[Ipv4Addr],
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_owned_with_timeout(
            ServerBatch::from_slice(servers),
            qname,
            qtype,
            recursion_desired,
            timeout,
        )
    }

    fn query_many_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_prepared_owned_with_timeout(
            servers,
            normalize_dns_name(qname),
            qtype,
            recursion_desired,
            timeout,
            true,
        )
    }

    fn query_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_prepared_owned_with_timeout(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            true,
        )
    }

    fn query_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<ResolveOutcome, ResolveError> {
        self.query_many_prepared_owned_with_timeout(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            false,
        )
    }
}

impl EventedDnsQueryClient for XdpDnsClient {
    fn submit_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        XdpDnsClient::submit_many_normalized_owned_with_timeout(
            self,
            servers,
            qname,
            qtype,
            recursion_desired,
            timeout,
        )
        .map(|submitted| EventedAuthorityHandle::new(submitted.sequence()))
    }

    fn submit_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        XdpDnsClient::submit_many_normalized_owned_plain_with_timeout(
            self,
            servers,
            qname,
            qtype,
            recursion_desired,
            timeout,
        )
        .map(|submitted| EventedAuthorityHandle::new(submitted.sequence()))
    }

    fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
        XdpDnsClient::try_recv_evented(self).map(|completion| EventedQueryCompletion {
            sequence: completion.sequence,
            result: completion.result,
        })
    }
}

impl XdpDnsClient {
    /// Submit one normalized query batch without blocking for its response.
    ///
    /// This is the AF_XDP completion primitive needed by an evented iterative
    /// state machine: many authority batches can be submitted, then completions
    /// can be drained centrally with `try_recv_evented`.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination authority IPv4 addresses.
    /// * `qname` - Already-normalized FQDN.
    /// * `qtype` - Requested DNS record type.
    /// * `recursion_desired` - Whether the DNS RD bit should be set.
    /// * `timeout` - Per-query engine timeout.
    ///
    /// # Returns
    ///
    /// A submitted query handle containing the completion sequence.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError::Transport` if the AF_XDP engine has stopped.
    pub fn submit_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<XdpSubmittedQuery, ResolveError> {
        self.submit_many_prepared_owned_with_timeout(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            true,
        )
    }

    /// Submit one normalized query batch without EDNS0.
    ///
    /// # Arguments
    ///
    /// * `servers` - Destination authority IPv4 addresses.
    /// * `qname` - Already-normalized FQDN.
    /// * `qtype` - Requested DNS record type.
    /// * `recursion_desired` - Whether the DNS RD bit should be set.
    /// * `timeout` - Per-query engine timeout.
    ///
    /// # Returns
    ///
    /// A submitted query handle containing the completion sequence.
    ///
    /// # Errors
    ///
    /// Returns `ResolveError::Transport` if the AF_XDP engine has stopped.
    pub fn submit_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<XdpSubmittedQuery, ResolveError> {
        self.submit_many_prepared_owned_with_timeout(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            false,
        )
    }

    /// Try to drain one evented AF_XDP query completion.
    ///
    /// # Returns
    ///
    /// `Some` when a completion is ready, otherwise `None`.
    pub fn try_recv_evented(&self) -> Option<XdpCompletedQuery> {
        match self.event_response_rx.try_recv() {
            Ok(response) => Some(XdpCompletedQuery {
                sequence: response.sequence,
                result: response.result.and_then(parse_engine_outcome),
            }),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        }
    }

    /// Drain ready evented AF_XDP query completions into caller-owned storage.
    ///
    /// # Arguments
    ///
    /// * `output` - Completion buffer reused by the caller.
    /// * `limit` - Maximum completions to drain in this call.
    ///
    /// # Returns
    ///
    /// Number of completions appended to `output`.
    pub fn drain_evented(&self, output: &mut Vec<XdpCompletedQuery>, limit: usize) -> usize {
        let start_len = output.len();
        for _ in 0..limit {
            let Some(completion) = self.try_recv_evented() else {
                break;
            };
            output.push(completion);
        }
        output.len() - start_len
    }

    fn query_many_prepared_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: String,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
        edns_enabled: bool,
    ) -> Result<ResolveOutcome, ResolveError> {
        XDP_RESPONSE_CHANNEL.with(|slot| {
            let mut slot = slot.borrow_mut();
            let channel = slot.get_or_insert_with(new_blocking_response_channel);
            let sequence = channel.next_sequence;
            channel.next_sequence = channel.next_sequence.wrapping_add(1).max(1);
            let request = XdpEngineRequest {
                servers,
                qname,
                qtype,
                recursion_desired,
                timeout,
                edns_enabled,
                response_sequence: sequence,
                response_tx: channel.sender.clone(),
            };
            let send_started = self.timings_enabled.then(Instant::now);
            self.sender
                .send(request)
                .map_err(|_| ResolveError::Transport("AF_XDP DNS engine is stopped".to_owned()))?;
            if let Some(send_started) = send_started {
                record_atomic_duration(
                    &self.stats.client_send_wait_nanos,
                    &self.stats.client_send_wait_max_nanos,
                    send_started.elapsed(),
                );
            }

            if self.timings_enabled {
                self.stats.client_waits.fetch_add(1, Ordering::Relaxed);
            }
            let wait = timeout + Duration::from_secs(1);
            let started = Instant::now();
            if self.client_spin > Duration::ZERO {
                let spin_started = Instant::now();
                let spin_deadline = spin_started + self.client_spin;
                let mut spin_polls = 0u64;
                loop {
                    spin_polls = spin_polls.saturating_add(1);
                    match channel.receiver.try_recv() {
                        Ok(response) if response.sequence == sequence => {
                            self.record_client_spin(spin_started, spin_polls, true);
                            self.record_client_wait(started, false);
                            return response.result.and_then(parse_engine_outcome);
                        }
                        Ok(_) => {
                            self.stats
                                .client_stale_responses
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(TryRecvError::Empty) => {
                            if Instant::now() >= spin_deadline {
                                self.record_client_spin(spin_started, spin_polls, false);
                                break;
                            }
                            std::hint::spin_loop();
                        }
                        Err(TryRecvError::Disconnected) => {
                            self.record_client_spin(spin_started, spin_polls, false);
                            self.record_client_wait(started, true);
                            return Err(ResolveError::Timeout);
                        }
                    }
                }
            }
            loop {
                let Some(remaining) = wait.checked_sub(started.elapsed()) else {
                    self.record_client_wait(started, true);
                    return Err(ResolveError::Timeout);
                };
                match channel.receiver.recv_timeout(remaining) {
                    Ok(response) if response.sequence == sequence => {
                        self.record_client_wait(started, false);
                        return response.result.and_then(parse_engine_outcome);
                    }
                    Ok(_) => {
                        self.stats
                            .client_stale_responses
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Err(_) => {
                        self.record_client_wait(started, true);
                        return Err(ResolveError::Timeout);
                    }
                }
            }
        })
    }

    fn submit_many_prepared_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: String,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
        edns_enabled: bool,
    ) -> Result<XdpSubmittedQuery, ResolveError> {
        let submitted_at = Instant::now();
        let sequence = next_event_sequence(&self.next_event_sequence);
        let request = XdpEngineRequest {
            servers,
            qname,
            qtype,
            recursion_desired,
            timeout,
            edns_enabled,
            response_sequence: sequence,
            response_tx: self.event_response_tx.clone(),
        };
        self.sender
            .send(request)
            .map_err(|_| ResolveError::Transport("AF_XDP DNS engine is stopped".to_owned()))?;
        Ok(XdpSubmittedQuery {
            sequence,
            submitted_at,
            timeout,
        })
    }

    fn record_client_wait(&self, started: Instant, timed_out: bool) {
        if !self.timings_enabled {
            return;
        }
        if timed_out {
            self.stats
                .client_wait_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
        record_atomic_duration(
            &self.stats.client_wait_nanos,
            &self.stats.client_wait_max_nanos,
            started.elapsed(),
        );
    }

    fn record_client_spin(&self, started: Instant, polls: u64, hit: bool) {
        self.stats
            .client_spin_polls
            .fetch_add(polls, Ordering::Relaxed);
        if hit {
            self.stats.client_spin_hits.fetch_add(1, Ordering::Relaxed);
        }
        record_atomic_duration(
            &self.stats.client_spin_nanos,
            &self.stats.client_spin_max_nanos,
            started.elapsed(),
        );
    }
}

fn next_event_sequence(sequence: &AtomicU64) -> u64 {
    let value = sequence.fetch_add(1, Ordering::Relaxed);
    if value == 0 {
        sequence.store(2, Ordering::Relaxed);
        1
    } else {
        value
    }
}

struct XdpEngineResponse {
    sequence: u64,
    result: Result<EngineOutcome, ResolveError>,
}

enum EngineOutcome {
    Parsed(ResolveOutcome),
    Raw(RawEngineOutcome),
}

struct RawEngineOutcome {
    payload: Vec<u8>,
    network: NetworkCounters,
    responder: Option<Ipv4Addr>,
    rtt: Option<Duration>,
}

fn parse_engine_outcome(outcome: EngineOutcome) -> Result<ResolveOutcome, ResolveError> {
    match outcome {
        EngineOutcome::Parsed(outcome) => Ok(outcome),
        EngineOutcome::Raw(raw) => {
            let message = parse_message(&raw.payload)?;
            Ok(ResolveOutcome {
                message,
                network: raw.network,
                responder: raw.responder,
                rtt: raw.rtt,
            })
        }
    }
}

struct XdpEngineRequest {
    servers: ServerBatch,
    qname: String,
    qtype: RecordType,
    recursion_desired: bool,
    edns_enabled: bool,
    timeout: Duration,
    response_sequence: u64,
    response_tx: Sender<XdpEngineResponse>,
}

struct PendingXdpQuery {
    response_tx: Sender<XdpEngineResponse>,
    response_sequence: u64,
    timeout: Duration,
    deadline: Instant,
    sent_at: Instant,
    network: NetworkCounters,
    qname: String,
    qtype: RecordType,
    recursion_desired: bool,
    edns_enabled: bool,
    servers: ServerBatch,
    negative_server_mask: u64,
    last_negative: Option<DeferredNegativeResponse>,
    next_server_index: usize,
    next_hedge_at: Option<Instant>,
}

struct DeferredNegativeResponse {
    message: DeferredNegativeMessage,
    responder: Ipv4Addr,
    rtt: Duration,
}

enum DeferredNegativeMessage {
    Parsed(Message),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, Copy)]
struct EngineDeadline {
    key: EngineQueryKey,
    deadline: Instant,
}

type EngineQueryKey = u32;
type EnginePendingMap = HashMap<EngineQueryKey, PendingXdpQuery, BuildIdentityHasher>;

#[derive(Debug, Clone, Default)]
struct BuildIdentityHasher;

#[derive(Debug, Clone, Default)]
struct IdentityHasher {
    value: u64,
}

impl BuildHasher for BuildIdentityHasher {
    type Hasher = IdentityHasher;

    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher::default()
    }
}

impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.value
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut value = 0u64;
        for (index, byte) in bytes.iter().take(8).enumerate() {
            value |= u64::from(*byte) << (index * 8);
        }
        self.value = value;
    }

    fn write_u32(&mut self, value: u32) {
        self.value = u64::from(value);
    }

    fn write_u64(&mut self, value: u64) {
        self.value = value;
    }
}

/// Engine-side TX and active-query filter operations, split out so the engine
/// state machine can run against a fake in tests.
trait EngineIo {
    fn activate_query(&mut self, source_port: u16, dns_id: u16) -> Result<(), XdpScanError>;
    fn deactivate_query(&mut self, source_port: u16, dns_id: u16);
    /// Whether a TX descriptor and UMEM frame are free, recycling completions
    /// first when the frame pool is empty.
    fn tx_ready(&mut self) -> bool;
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, netring::Error>;
}

struct XdpEngineIo<'a> {
    socket: &'a mut netring::XdpSocket,
    rx: &'a mut DnsRingProgram,
}

impl EngineIo for XdpEngineIo<'_> {
    fn activate_query(&mut self, source_port: u16, dns_id: u16) -> Result<(), XdpScanError> {
        self.rx.activate_query(source_port, dns_id)
    }

    fn deactivate_query(&mut self, source_port: u16, dns_id: u16) {
        self.rx.deactivate_query(source_port, dns_id);
    }

    fn tx_ready(&mut self) -> bool {
        self.socket.tx_ready()
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, netring::Error> {
        send_xdp_engine_frame(self.socket, frame)
    }
}

impl XdpRuntime {
    fn engine_io(&mut self) -> XdpEngineIo<'_> {
        XdpEngineIo {
            socket: &mut self.sockets[0].socket,
            rx: &mut self.rx,
        }
    }
}

/// Request held back because TX had no free descriptor when it was submitted.
struct TxBlockedRequest {
    request: XdpEngineRequest,
    first_attempt: Instant,
}

#[derive(Debug, Default, Clone, Copy)]
struct EngineTxCounters {
    /// Send attempts that could not acquire a TX descriptor.
    drops: u64,
    /// Times a request or hedge found TX full and was held for a later loop.
    stalls: u64,
    /// Held requests failed as transport after TX stayed full for their timeout.
    wait_failures: u64,
}

/// Pending-query state of the AF_XDP engine thread.
struct XdpEngineCore {
    template: PacketTemplate,
    payload: [u8; 512],
    frame: [u8; FRAME_SIZE],
    pending: EnginePendingMap,
    expirations: DeadlineHeap<EngineQueryKey>,
    hedges: VecDeque<EngineDeadline>,
    tx_blocked: Option<TxBlockedRequest>,
    next_dns_id: u16,
    next_source_port: u16,
    next_ip_id: u16,
    hedge_delay: Duration,
    hedge_initial_servers: usize,
    tx: EngineTxCounters,
}

impl XdpEngineCore {
    fn new(template: PacketTemplate, hedge_delay: Duration, hedge_initial_servers: usize) -> Self {
        let (next_dns_id, next_source_port) = random_query_key_start();
        Self {
            template,
            payload: [0u8; 512],
            frame: [0u8; FRAME_SIZE],
            pending: EnginePendingMap::with_capacity_and_hasher(
                MAX_PENDING_DNS_IDS,
                BuildIdentityHasher,
            ),
            expirations: DeadlineHeap::with_capacity(MAX_PENDING_DNS_IDS),
            hedges: VecDeque::new(),
            tx_blocked: None,
            next_dns_id,
            next_source_port,
            next_ip_id: 1,
            hedge_delay,
            hedge_initial_servers,
            tx: EngineTxCounters::default(),
        }
    }

    /// Whether new requests may be taken from the request channel. While a
    /// request is held for TX space, the rest wait in the bounded channel.
    fn accepting_requests(&self) -> bool {
        self.tx_blocked.is_none()
    }

    fn is_idle(&self) -> bool {
        self.pending.is_empty() && self.tx_blocked.is_none()
    }

    /// Submit a request, holding it for a later loop if TX is full.
    fn offer<I: EngineIo>(&mut self, io: &mut I, request: XdpEngineRequest, now: Instant) {
        debug_assert!(self.tx_blocked.is_none());
        if let Some(request) = self.submit(io, request, now) {
            self.tx.stalls = self.tx.stalls.saturating_add(1);
            self.tx_blocked = Some(TxBlockedRequest {
                request,
                first_attempt: now,
            });
        }
    }

    /// Retry the held request. It fails as a transport error only once TX has
    /// stayed full for the request's whole timeout.
    fn retry_tx_blocked<I: EngineIo>(&mut self, io: &mut I, now: Instant) {
        let Some(blocked) = self.tx_blocked.take() else {
            return;
        };
        let first_attempt = blocked.first_attempt;
        let Some(request) = self.submit(io, blocked.request, now) else {
            return;
        };
        if now.saturating_duration_since(first_attempt) >= request.timeout {
            self.tx.wait_failures = self.tx.wait_failures.saturating_add(1);
            let _ = request.response_tx.send(XdpEngineResponse {
                sequence: request.response_sequence,
                result: Err(ResolveError::Transport(
                    "AF_XDP TX ring stayed full for the query timeout".to_owned(),
                )),
            });
        } else {
            self.tx_blocked = Some(TxBlockedRequest {
                request,
                first_attempt,
            });
        }
    }

    /// Send the initial query frames. Returns the request when TX had no room
    /// for any of them, so the caller can retry it without losing it.
    fn submit<I: EngineIo>(
        &mut self,
        io: &mut I,
        request: XdpEngineRequest,
        now: Instant,
    ) -> Option<XdpEngineRequest> {
        if request.servers.is_empty() {
            let _ = request.response_tx.send(XdpEngineResponse {
                sequence: request.response_sequence,
                result: Err(ResolveError::NoAuthorities(request.qname)),
            });
            return None;
        }
        if !io.tx_ready() {
            return Some(request);
        }
        let key = next_available_engine_key(
            &self.pending,
            &mut self.next_dns_id,
            &mut self.next_source_port,
        );
        let dns_id = engine_key_dns_id(key);
        let source_port = engine_key_source_port(key);
        if let Err(source) = io.activate_query(source_port, dns_id) {
            let _ = request.response_tx.send(XdpEngineResponse {
                sequence: request.response_sequence,
                result: Err(ResolveError::Transport(source.to_string())),
            });
            return None;
        }
        let mut network = NetworkCounters::default();
        let qtype = qtype_to_code(request.qtype);
        let server_count = request.servers.len();
        let initial_servers = if self.hedge_delay > Duration::ZERO {
            self.hedge_initial_servers.min(server_count).max(1)
        } else {
            server_count
        };
        for server in request.servers.iter().take(initial_servers) {
            match send_xdp_engine_query(
                io,
                &self.template,
                &mut self.payload,
                &mut self.frame,
                &request.qname,
                *server,
                dns_id,
                source_port,
                &mut self.next_ip_id,
                qtype,
                request.recursion_desired,
                request.edns_enabled,
            ) {
                Ok(Some(frame_len)) => {
                    network.tx_packets += 1;
                    network.tx_bytes += frame_len as u64;
                }
                Ok(None) => {
                    network.tx_drops += 1;
                }
                Err(source) => {
                    self.tx.drops = self.tx.drops.saturating_add(network.tx_drops);
                    io.deactivate_query(source_port, dns_id);
                    let _ = request.response_tx.send(XdpEngineResponse {
                        sequence: request.response_sequence,
                        result: Err(ResolveError::Transport(source.to_string())),
                    });
                    return None;
                }
            }
        }
        self.tx.drops = self.tx.drops.saturating_add(network.tx_drops);
        if network.tx_packets == 0 {
            io.deactivate_query(source_port, dns_id);
            return Some(request);
        }
        let deadline = now + request.timeout;
        let next_hedge_at = if self.hedge_delay > Duration::ZERO && initial_servers < server_count
        {
            Some(now + self.hedge_delay)
        } else {
            None
        };
        self.pending.insert(
            key,
            PendingXdpQuery {
                response_tx: request.response_tx,
                response_sequence: request.response_sequence,
                timeout: request.timeout,
                deadline,
                sent_at: now,
                network,
                qname: request.qname,
                qtype: request.qtype,
                recursion_desired: request.recursion_desired,
                edns_enabled: request.edns_enabled,
                servers: request.servers,
                negative_server_mask: 0,
                last_negative: None,
                next_server_index: initial_servers,
                next_hedge_at,
            },
        );
        self.expirations.push(key, deadline);
        if let Some(deadline) = next_hedge_at {
            self.hedges.push_back(EngineDeadline { key, deadline });
        }
        None
    }

    /// Send hedges that are due. A hedge that finds TX full stays queued for
    /// the next loop. Returns the number of hedge frames sent.
    fn send_due_hedges<I: EngineIo>(&mut self, io: &mut I, now: Instant) -> usize {
        let mut failures = Vec::new();
        let mut sent = 0usize;
        while let Some(hedge) = self.hedges.front().copied() {
            if hedge.deadline > now {
                break;
            }
            let Some(query) = self.pending.get_mut(&hedge.key) else {
                self.hedges.pop_front();
                continue;
            };
            if query.next_hedge_at != Some(hedge.deadline) {
                self.hedges.pop_front();
                continue;
            }
            if query.next_server_index >= query.servers.len() {
                self.hedges.pop_front();
                query.next_hedge_at = None;
                continue;
            }
            if !io.tx_ready() {
                self.tx.stalls = self.tx.stalls.saturating_add(1);
                break;
            }

            let server = query.servers[query.next_server_index];
            let qtype = qtype_to_code(query.qtype);
            match send_xdp_engine_query(
                io,
                &self.template,
                &mut self.payload,
                &mut self.frame,
                &query.qname,
                server,
                engine_key_dns_id(hedge.key),
                engine_key_source_port(hedge.key),
                &mut self.next_ip_id,
                qtype,
                query.recursion_desired,
                query.edns_enabled,
            ) {
                Ok(Some(frame_len)) => {
                    sent += 1;
                    query.network.tx_packets += 1;
                    query.network.tx_bytes += frame_len as u64;
                    let deadline = hedged_engine_deadline(
                        query.deadline,
                        query.sent_at,
                        now,
                        query.timeout,
                        self.hedge_delay,
                    );
                    if deadline != query.deadline {
                        query.deadline = deadline;
                        self.expirations.push(hedge.key, deadline);
                    }
                }
                Ok(None) => {
                    query.network.tx_drops += 1;
                    self.tx.drops = self.tx.drops.saturating_add(1);
                    self.tx.stalls = self.tx.stalls.saturating_add(1);
                    break;
                }
                Err(source) => failures.push((hedge.key, source.to_string())),
            }

            self.hedges.pop_front();
            query.next_server_index += 1;
            query.next_hedge_at = if query.next_server_index < query.servers.len() {
                Some(now + self.hedge_delay)
            } else {
                None
            };
            if let Some(deadline) = query.next_hedge_at {
                self.hedges.push_back(EngineDeadline {
                    key: hedge.key,
                    deadline,
                });
            }
        }

        for (key, message) in failures {
            if let Some(query) = self.pending.remove(&key) {
                io.deactivate_query(engine_key_source_port(key), engine_key_dns_id(key));
                let _ = query.response_tx.send(XdpEngineResponse {
                    sequence: query.response_sequence,
                    result: Err(ResolveError::Transport(message)),
                });
            }
        }
        sent
    }

    /// Expire pending queries whose deadline passed, earliest deadline first.
    fn expire<I: EngineIo>(
        &mut self,
        io: &mut I,
        now: Instant,
        runtime_counters: &mut EngineRuntimeCounters,
    ) -> u64 {
        let mut expired = 0u64;
        loop {
            let pending = &self.pending;
            let Some((key, _)) = self.expirations.pop_due(now, |key, deadline| {
                pending
                    .get(&key)
                    .is_some_and(|query| query.deadline == deadline)
            }) else {
                break;
            };
            let Some(query) = self.pending.remove(&key) else {
                continue;
            };
            io.deactivate_query(engine_key_source_port(key), engine_key_dns_id(key));
            expired += 1;
            if query.last_negative.is_some() {
                let Some(outcome) = negative_response_outcome(query) else {
                    continue;
                };
                runtime_counters.returned_negative_responses += 1;
                let _ = outcome.response_tx.send(XdpEngineResponse {
                    sequence: outcome.response_sequence,
                    result: Ok(outcome.outcome),
                });
            } else {
                let _ = query.response_tx.send(XdpEngineResponse {
                    sequence: query.response_sequence,
                    result: Err(ResolveError::Timeout),
                });
            }
        }
        expired
    }
}

/// Deadline after a hedge is sent: the hedged server gets a full timeout, but
/// the query as a whole never outlives its first send by more than
/// `timeout + hedge_delay`, however many hedges follow.
fn hedged_engine_deadline(
    current: Instant,
    first_sent: Instant,
    now: Instant,
    timeout: Duration,
    hedge_delay: Duration,
) -> Instant {
    current.max((now + timeout).min(first_sent + timeout + hedge_delay))
}

fn run_xdp_engine(
    mut runtime: XdpRuntime,
    template: PacketTemplate,
    receiver: Receiver<XdpEngineRequest>,
    hedge_delay: Duration,
    hedge_initial_servers: usize,
    stats: Arc<XdpEngineStats>,
    timings_enabled: bool,
) {
    let mut core = XdpEngineCore::new(template, hedge_delay, hedge_initial_servers);
    let mut completed_keys = Vec::with_capacity(DEFAULT_XDP_ENGINE_REQUEST_BATCH);
    let mut disconnected = false;
    let mut engine_requests = 0u64;
    let mut engine_completions = 0u64;
    let mut engine_expirations = 0u64;
    let mut engine_pending_high_water = 0usize;
    let mut engine_request_backlog_high_water = 0usize;
    let mut engine_loops = 0u64;
    let mut engine_polls = 0u64;
    let mut runtime_counters = EngineRuntimeCounters::default();
    let request_batch = xdp_engine_request_batch();
    let ring_poll_timeout = xdp_ring_poll_timeout();
    let defer_negative_responses = defer_negative_responses_enabled();
    let client_response_parse = client_response_parse_enabled();

    loop {
        engine_loops = engine_loops.saturating_add(1);
        engine_request_backlog_high_water = engine_request_backlog_high_water.max(receiver.len());
        if !core.accepting_requests() {
            core.retry_tx_blocked(&mut runtime.engine_io(), Instant::now());
        }
        for _ in 0..request_batch {
            if !core.accepting_requests() {
                break;
            }
            match receiver.try_recv() {
                Ok(request) => {
                    engine_requests = engine_requests.saturating_add(1);
                    let submit_started = if timings_enabled {
                        Some(Instant::now())
                    } else {
                        None
                    };
                    core.offer(&mut runtime.engine_io(), request, Instant::now());
                    if let Some(started) = submit_started {
                        record_atomic_timed_call(
                            &stats.engine_submit_nanos,
                            &stats.engine_submit_max_nanos,
                            &stats.engine_submit_calls,
                            started.elapsed(),
                        );
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }

        engine_pending_high_water = engine_pending_high_water.max(core.pending.len());
        // Returns without a syscall or kick request unless TX descriptors are
        // still unconsumed and no kick is already queued.
        let _ = runtime.sockets[0].socket.flush_nonblocking();
        let drain_started = if timings_enabled {
            Some(Instant::now())
        } else {
            None
        };
        engine_completions = engine_completions.saturating_add(drain_engine_responses(
            &mut runtime.rx,
            &mut runtime.sockets,
            &mut core.pending,
            &mut completed_keys,
            &stats,
            &mut runtime_counters,
            defer_negative_responses,
            client_response_parse,
            timings_enabled,
        ));
        if let Some(started) = drain_started {
            record_atomic_timed_call(
                &stats.engine_drain_nanos,
                &stats.engine_drain_max_nanos,
                &stats.engine_drain_calls,
                started.elapsed(),
            );
        }
        let expire_started = if timings_enabled {
            Some(Instant::now())
        } else {
            None
        };
        engine_expirations = engine_expirations.saturating_add(core.expire(
            &mut runtime.engine_io(),
            Instant::now(),
            &mut runtime_counters,
        ));
        if let Some(started) = expire_started {
            record_atomic_timed_call(
                &stats.engine_expire_nanos,
                &stats.engine_expire_max_nanos,
                &stats.engine_expire_calls,
                started.elapsed(),
            );
        }
        if !core.hedges.is_empty()
            && core.send_due_hedges(&mut runtime.engine_io(), Instant::now()) > 0
        {
            let _ = runtime.sockets[0].socket.flush_nonblocking();
        }
        engine_pending_high_water = engine_pending_high_water.max(core.pending.len());

        if disconnected && core.is_idle() {
            break;
        }
        if core.is_idle() {
            match receiver.recv_timeout(Duration::from_micros(250)) {
                Ok(request) => {
                    engine_requests = engine_requests.saturating_add(1);
                    let submit_started = if timings_enabled {
                        Some(Instant::now())
                    } else {
                        None
                    };
                    core.offer(&mut runtime.engine_io(), request, Instant::now());
                    if let Some(started) = submit_started {
                        record_atomic_timed_call(
                            &stats.engine_submit_nanos,
                            &stats.engine_submit_max_nanos,
                            &stats.engine_submit_calls,
                            started.elapsed(),
                        );
                    }
                    engine_pending_high_water = engine_pending_high_water.max(core.pending.len());
                }
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => disconnected = true,
            }
        } else {
            engine_polls = engine_polls.saturating_add(1);
            if xdp_ring_poll_enabled(ring_poll_timeout) {
                runtime.rx.poll(&runtime.sockets, ring_poll_timeout);
            } else {
                std::hint::spin_loop();
            }
        }
    }
    stats
        .ring_drops
        .store(runtime.rx.ring_drops(&runtime.sockets), Ordering::Relaxed);
    stats
        .filtered_responses
        .store(runtime.rx.filtered_responses(), Ordering::Relaxed);
    runtime_counters.publish(&stats);
    stats
        .engine_requests
        .store(engine_requests, Ordering::Relaxed);
    stats
        .engine_completions
        .store(engine_completions, Ordering::Relaxed);
    stats
        .engine_expirations
        .store(engine_expirations, Ordering::Relaxed);
    stats
        .engine_tx_drops
        .store(core.tx.drops, Ordering::Relaxed);
    stats
        .engine_tx_stalls
        .store(core.tx.stalls, Ordering::Relaxed);
    stats
        .engine_tx_wait_failures
        .store(core.tx.wait_failures, Ordering::Relaxed);
    stats
        .engine_pending_high_water
        .store(engine_pending_high_water as u64, Ordering::Relaxed);
    stats
        .engine_request_backlog_high_water
        .store(engine_request_backlog_high_water as u64, Ordering::Relaxed);
    stats
        .engine_request_batch
        .store(request_batch as u64, Ordering::Relaxed);
    stats.engine_loops.store(engine_loops, Ordering::Relaxed);
    stats.engine_polls.store(engine_polls, Ordering::Relaxed);
}

fn xdp_engine_request_batch() -> usize {
    std::env::var("PUGDNS_XDP_ENGINE_REQUEST_BATCH")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .map(|value| value.min(4096))
        .unwrap_or(DEFAULT_XDP_ENGINE_REQUEST_BATCH)
}

fn xdp_ring_poll_timeout() -> Duration {
    parse_xdp_ring_poll_timeout(std::env::var("PUGDNS_XDP_RING_POLL_US").ok().as_deref())
        .unwrap_or(DEFAULT_XDP_ENGINE_RING_POLL_TIMEOUT)
}

fn parse_xdp_ring_poll_timeout(value: Option<&str>) -> Option<Duration> {
    value?
        .parse::<u64>()
        .ok()
        .map(|micros| Duration::from_micros(micros.min(1_000)))
}

fn xdp_ring_poll_enabled(timeout: Duration) -> bool {
    timeout > Duration::ZERO
}

fn defer_negative_responses_enabled() -> bool {
    match std::env::var("PUGDNS_DEFER_NEGATIVE_RESPONSES") {
        Ok(value) => !matches!(value.as_str(), "0" | "false" | "FALSE" | "no" | "off"),
        Err(_) => true,
    }
}

fn client_response_parse_enabled() -> bool {
    parse_client_response_parse_enabled(std::env::var("PUGDNS_XDP_CLIENT_PARSE").ok().as_deref())
}

fn parse_client_response_parse_enabled(value: Option<&str>) -> bool {
    !matches!(value, Some("0" | "false" | "FALSE" | "no" | "off"))
}

#[expect(clippy::too_many_arguments)]
fn send_xdp_engine_query(
    io: &mut impl EngineIo,
    template: &PacketTemplate,
    payload: &mut [u8],
    frame: &mut [u8],
    qname: &str,
    server: Ipv4Addr,
    dns_id: u16,
    source_port: u16,
    next_ip_id: &mut u16,
    qtype: u16,
    recursion_desired: bool,
    edns_enabled: bool,
) -> Result<Option<usize>, XdpScanError> {
    let frame_len = write_xdp_query_frame(
        template,
        payload,
        frame,
        qname,
        server,
        dns_id,
        source_port,
        *next_ip_id,
        qtype,
        recursion_desired,
        edns_enabled,
        None,
    )?;
    *next_ip_id = (*next_ip_id).wrapping_add(1);
    match io.send_frame(&frame[..frame_len]) {
        Ok(true) => Ok(Some(frame_len)),
        Ok(false) => Ok(None),
        Err(source) => Err(XdpScanError::Xdp(source.to_string())),
    }
}

fn send_xdp_engine_frame(
    socket: &mut netring::XdpSocket,
    frame: &[u8],
) -> Result<bool, netring::Error> {
    if socket.send(frame)? {
        return Ok(true);
    }
    socket.flush()?;
    socket.send(frame)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireQuestionMatch {
    Match,
    Mismatch,
    Undecidable,
}

fn wire_question_match(payload: &[u8], qname: &str, qtype: RecordType) -> WireQuestionMatch {
    wire_question_match_codes(payload, qname, qtype_to_code(qtype), DNS_QCLASS_IN, false)
}

fn recursive_wire_question_match(
    payload: &[u8],
    qname: &str,
    query_type: QueryType,
    query_class: u16,
) -> WireQuestionMatch {
    wire_question_match_codes(payload, qname, query_type.code(), query_class, true)
}

fn wire_question_match_codes(
    payload: &[u8],
    qname: &str,
    query_type: u16,
    query_class: u16,
    require_echoed_question: bool,
) -> WireQuestionMatch {
    if payload.len() < 12 {
        return WireQuestionMatch::Undecidable;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return if require_echoed_question {
            WireQuestionMatch::Mismatch
        } else {
            WireQuestionMatch::Match
        };
    }
    if require_echoed_question && qdcount != 1 {
        return WireQuestionMatch::Mismatch;
    }

    let mut packet_offset = 12usize;
    let mut name_offset = 0usize;
    let name = qname.as_bytes();
    loop {
        let Some(&label_len) = payload.get(packet_offset) else {
            return WireQuestionMatch::Undecidable;
        };
        if label_len & 0xc0 != 0 {
            return WireQuestionMatch::Undecidable;
        }
        packet_offset += 1;
        if label_len == 0 {
            if !wire_name_consumed(name, name_offset) {
                return WireQuestionMatch::Mismatch;
            }
            break;
        }

        let label_len = label_len as usize;
        let Some(label_end) = next_label_end(name, name_offset) else {
            return WireQuestionMatch::Mismatch;
        };
        if label_end - name_offset != label_len {
            return WireQuestionMatch::Mismatch;
        }
        let packet_end = packet_offset + label_len;
        let Some(packet_label) = payload.get(packet_offset..packet_end) else {
            return WireQuestionMatch::Undecidable;
        };
        if !packet_label.eq_ignore_ascii_case(&name[name_offset..label_end]) {
            return WireQuestionMatch::Mismatch;
        }
        packet_offset = packet_end;
        name_offset = label_end.saturating_add(1);
    }

    let Some(question_tail) = payload.get(packet_offset..packet_offset + 4) else {
        return WireQuestionMatch::Undecidable;
    };
    let response_query_type = u16::from_be_bytes([question_tail[0], question_tail[1]]);
    let response_query_class = u16::from_be_bytes([question_tail[2], question_tail[3]]);
    if response_query_type == query_type && response_query_class == query_class {
        WireQuestionMatch::Match
    } else {
        WireQuestionMatch::Mismatch
    }
}

fn wire_name_consumed(name: &[u8], offset: usize) -> bool {
    offset >= name.len() || (offset + 1 == name.len() && name[offset] == b'.')
}

fn next_label_end(name: &[u8], offset: usize) -> Option<usize> {
    if offset >= name.len() {
        return None;
    }
    name[offset..]
        .iter()
        .position(|byte| *byte == b'.')
        .map(|index| offset + index)
        .or(Some(name.len()))
}

fn wire_response_is_deferred_negative(payload: &[u8]) -> bool {
    payload
        .get(3)
        .is_some_and(|flags| matches!(flags & 0x0f, 2 | 5))
}

fn drain_engine_responses(
    rx: &mut DnsRingProgram,
    sockets: &mut [QueuedXdpSocket],
    pending: &mut EnginePendingMap,
    completed_keys: &mut Vec<EngineQueryKey>,
    stats: &XdpEngineStats,
    runtime_counters: &mut EngineRuntimeCounters,
    defer_negative_responses: bool,
    client_response_parse: bool,
    timings_enabled: bool,
) -> u64 {
    let deactivate_completed = rx.active_filter_mode != ActiveFilterMode::None;
    completed_keys.clear();
    let mut completed = 0u64;
    rx.drain_events(sockets, |event| {
        let Some(event) = event else {
            runtime_counters.malformed_records += 1;
            return;
        };
        runtime_counters.ring_records += 1;
        let payload = event.payload;
        if payload.len() < 2 {
            runtime_counters.malformed_records += 1;
            return;
        }
        let dns_id = u16::from_be_bytes([payload[0], payload[1]]);
        let key = active_query_key(event.dest_port, dns_id);
        let Some(query) = pending.get(&key) else {
            runtime_counters.stale_responses += 1;
            return;
        };
        let Some(server_index) = query
            .servers
            .iter()
            .position(|server| *server == event.source_ip)
        else {
            runtime_counters.source_mismatches += 1;
            return;
        };

        if client_response_parse {
            let question_match = wire_question_match(payload, &query.qname, query.qtype);
            match question_match {
                WireQuestionMatch::Match => {}
                WireQuestionMatch::Mismatch => {
                    runtime_counters.question_mismatches += 1;
                    return;
                }
                WireQuestionMatch::Undecidable => {}
            }

            if question_match == WireQuestionMatch::Match {
                if defer_negative_responses && wire_response_is_deferred_negative(payload) {
                    let mut complete_negative = false;
                    if let Some(query) = pending.get_mut(&key) {
                        query.network.rx_packets += 1;
                        query.network.rx_bytes += payload.len() as u64;
                        if mark_negative_server(query, server_index) {
                            runtime_counters.deferred_negative_responses += 1;
                            query.last_negative = Some(DeferredNegativeResponse {
                                message: DeferredNegativeMessage::Raw(payload.to_vec()),
                                responder: event.source_ip,
                                rtt: query.sent_at.elapsed(),
                            });
                        }
                        complete_negative = query_negative_complete(query);
                    }
                    if complete_negative
                        && let Some(pending_query) = pending.remove(&key)
                        && let Some(outcome) = negative_response_outcome(pending_query)
                    {
                        if deactivate_completed {
                            completed_keys.push(key);
                        }
                        runtime_counters.returned_negative_responses += 1;
                        completed += 1;
                        let _ = outcome.response_tx.send(XdpEngineResponse {
                            sequence: outcome.response_sequence,
                            result: Ok(outcome.outcome),
                        });
                    }
                    return;
                }

                let Some(mut pending_query) = pending.remove(&key) else {
                    return;
                };
                if deactivate_completed {
                    completed_keys.push(key);
                }
                pending_query.network.rx_packets += 1;
                pending_query.network.rx_bytes += payload.len() as u64;
                completed += 1;
                let _ = pending_query.response_tx.send(XdpEngineResponse {
                    sequence: pending_query.response_sequence,
                    result: Ok(EngineOutcome::Raw(RawEngineOutcome {
                        payload: payload.to_vec(),
                        network: pending_query.network,
                        responder: Some(event.source_ip),
                        rtt: Some(pending_query.sent_at.elapsed()),
                    })),
                });
                return;
            }
        }

        let parse_started = if timings_enabled {
            Some(Instant::now())
        } else {
            None
        };
        let parsed_message = parse_message(payload);
        if let Some(started) = parse_started {
            record_atomic_timed_call(
                &stats.engine_parse_nanos,
                &stats.engine_parse_max_nanos,
                &stats.engine_parse_calls,
                started.elapsed(),
            );
        }
        let message = match parsed_message {
            Ok(message) => message,
            Err(source) => {
                let Some(mut pending_query) = pending.remove(&key) else {
                    return;
                };
                if deactivate_completed {
                    completed_keys.push(key);
                }
                pending_query.network.rx_packets += 1;
                pending_query.network.rx_bytes += payload.len() as u64;
                completed += 1;
                let _ = pending_query.response_tx.send(XdpEngineResponse {
                    sequence: pending_query.response_sequence,
                    result: Err(ResolveError::from(source)),
                });
                return;
            }
        };

        if !message_matches_query(&message, &query.qname, query.qtype) {
            runtime_counters.question_mismatches += 1;
            return;
        }

        if defer_negative_responses && should_defer_negative_response(&message) {
            let mut complete_negative = false;
            if let Some(query) = pending.get_mut(&key) {
                query.network.rx_packets += 1;
                query.network.rx_bytes += payload.len() as u64;
                if mark_negative_server(query, server_index) {
                    runtime_counters.deferred_negative_responses += 1;
                    query.last_negative = Some(DeferredNegativeResponse {
                        message: DeferredNegativeMessage::Parsed(message),
                        responder: event.source_ip,
                        rtt: query.sent_at.elapsed(),
                    });
                }
                complete_negative = query_negative_complete(query);
            }
            if complete_negative
                && let Some(pending_query) = pending.remove(&key)
                && let Some(outcome) = negative_response_outcome(pending_query)
            {
                if deactivate_completed {
                    completed_keys.push(key);
                }
                runtime_counters.returned_negative_responses += 1;
                completed += 1;
                let _ = outcome.response_tx.send(XdpEngineResponse {
                    sequence: outcome.response_sequence,
                    result: Ok(outcome.outcome),
                });
            }
            return;
        }

        let Some(mut pending_query) = pending.remove(&key) else {
            return;
        };
        if deactivate_completed {
            completed_keys.push(key);
        }
        pending_query.network.rx_packets += 1;
        pending_query.network.rx_bytes += payload.len() as u64;
        completed += 1;
        let _ = pending_query.response_tx.send(XdpEngineResponse {
            sequence: pending_query.response_sequence,
            result: Ok(EngineOutcome::Parsed(ResolveOutcome {
                message,
                network: pending_query.network,
                responder: Some(event.source_ip),
                rtt: Some(pending_query.sent_at.elapsed()),
            })),
        });
    });
    if deactivate_completed {
        for key in completed_keys.drain(..) {
            rx.deactivate_query(engine_key_source_port(key), engine_key_dns_id(key));
        }
    }
    completed
}

fn message_matches_query(
    message: &hickory_proto::op::Message,
    qname: &str,
    qtype: RecordType,
) -> bool {
    message.queries.first().is_none_or(|query| {
        hickory_name_matches(query.name(), qname) && query.query_type() == qtype
    })
}

fn should_defer_negative_response(message: &Message) -> bool {
    matches!(
        message.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused
    )
}

fn mark_negative_server(query: &mut PendingXdpQuery, server_index: usize) -> bool {
    let Some(bit) = 1u64.checked_shl(server_index as u32) else {
        return true;
    };
    if query.negative_server_mask & bit != 0 {
        return false;
    }
    query.negative_server_mask |= bit;
    true
}

fn query_negative_complete(query: &PendingXdpQuery) -> bool {
    if query.next_server_index == 0 || query.next_server_index > u64::BITS as usize {
        return false;
    }
    if query.next_server_index < query.servers.len() {
        return false;
    }
    query.negative_server_mask.count_ones() as usize >= query.next_server_index
}

struct CompletedNegativeResponse {
    response_tx: Sender<XdpEngineResponse>,
    response_sequence: u64,
    outcome: EngineOutcome,
}

fn negative_response_outcome(query: PendingXdpQuery) -> Option<CompletedNegativeResponse> {
    let negative = query.last_negative?;
    let outcome = match negative.message {
        DeferredNegativeMessage::Parsed(message) => EngineOutcome::Parsed(ResolveOutcome {
            message,
            network: query.network,
            responder: Some(negative.responder),
            rtt: Some(negative.rtt),
        }),
        DeferredNegativeMessage::Raw(payload) => EngineOutcome::Raw(RawEngineOutcome {
            payload,
            network: query.network,
            responder: Some(negative.responder),
            rtt: Some(negative.rtt),
        }),
    };
    Some(CompletedNegativeResponse {
        response_tx: query.response_tx,
        response_sequence: query.response_sequence,
        outcome,
    })
}

fn next_available_engine_key(
    pending: &EnginePendingMap,
    next_dns_id: &mut u16,
    next_source_port: &mut u16,
) -> EngineQueryKey {
    loop {
        let dns_id = *next_dns_id;
        *next_dns_id = next_dns_id.wrapping_add(1);
        if *next_dns_id == 0 {
            *next_dns_id = 1;
        }

        let source_port = *next_source_port;
        *next_source_port = next_dns_source_port(source_port);

        let key = active_query_key(source_port, dns_id);
        if dns_id != 0 && !pending.contains_key(&key) {
            return key;
        }
    }
}

fn engine_key_source_port(key: EngineQueryKey) -> u16 {
    (key >> 16) as u16
}

fn engine_key_dns_id(key: EngineQueryKey) -> u16 {
    key as u16
}

fn qtype_to_code(qtype: RecordType) -> u16 {
    qtype.into()
}

#[derive(Debug, Clone)]
struct NetworkIdentity {
    src_ip: Ipv4Addr,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
}

impl NetworkIdentity {
    fn discover(config: &Config, target_ip: Ipv4Addr) -> Result<Self, XdpScanError> {
        if config.nic.is_empty() {
            return Err(XdpScanError::Network(
                "AF_XDP requires -interface".to_owned(),
            ));
        }
        let src_ip = if config.src_ip.is_empty() {
            discover_interface_ipv4(&config.nic)?
        } else {
            config.src_ip.parse::<Ipv4Addr>().map_err(|_| {
                XdpScanError::Network(format!("invalid source IPv4 {}", config.src_ip))
            })?
        };
        let src_mac = if config.src_mac.is_empty() {
            read_interface_mac(&config.nic)?
        } else {
            parse_mac(&config.src_mac)?
        };
        let dst_mac = if config.dst_mac.is_empty() {
            resolve_destination_mac(target_ip)?
        } else {
            parse_mac(&config.dst_mac)?
        };
        Ok(Self {
            src_ip,
            src_mac,
            dst_mac,
        })
    }
}

fn discover_interface_ipv4(interface: &str) -> Result<Ipv4Addr, XdpScanError> {
    let output = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", interface])
        .output()
        .map_err(|source| XdpScanError::Network(format!("running ip command: {source}")))?;
    if !output.status.success() {
        return Err(XdpScanError::Network(format!(
            "could not discover IPv4 address for {interface}"
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for field in stdout.split_whitespace() {
        if let Some((addr, _prefix)) = field.split_once('/')
            && let Ok(ip) = addr.parse::<Ipv4Addr>()
        {
            return Ok(ip);
        }
    }
    Err(XdpScanError::Network(format!(
        "interface {interface} has no IPv4 address"
    )))
}

fn read_interface_mac(interface: &str) -> Result<[u8; 6], XdpScanError> {
    let path = Path::new("/sys/class/net").join(interface).join("address");
    let text = fs::read_to_string(&path)
        .map_err(|source| XdpScanError::Network(format!("reading {}: {source}", path.display())))?;
    parse_mac(text.trim())
}

fn parse_mac(value: &str) -> Result<[u8; 6], XdpScanError> {
    let parts = value.split(':').collect::<Vec<&str>>();
    if parts.len() != 6 {
        return Err(XdpScanError::Network(format!(
            "invalid MAC address {value}"
        )));
    }
    let mut out = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        out[index] = u8::from_str_radix(part, 16)
            .map_err(|_| XdpScanError::Network(format!("invalid MAC address {value}")))?;
    }
    Ok(out)
}

fn resolve_destination_mac(target_ip: Ipv4Addr) -> Result<[u8; 6], XdpScanError> {
    if let Some(mac) = lookup_arp(target_ip)? {
        return Ok(mac);
    }
    if let Some(gateway) = default_gateway()? {
        if let Some(mac) = lookup_arp(gateway)? {
            return Ok(mac);
        }
        return Err(XdpScanError::Network(format!(
            "gateway {gateway} is not present in /proc/net/arp; ping it or pass -dstmac"
        )));
    }
    Err(XdpScanError::Network(format!(
        "could not resolve destination MAC for {target_ip}; pass -dstmac"
    )))
}

fn lookup_arp(ip: Ipv4Addr) -> Result<Option<[u8; 6]>, XdpScanError> {
    let text = fs::read_to_string("/proc/net/arp")
        .map_err(|source| XdpScanError::Network(format!("reading /proc/net/arp: {source}")))?;
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<&str>>();
        if fields.len() >= 4 && fields[0] == ip.to_string() {
            return parse_mac(fields[3]).map(Some);
        }
    }
    Ok(None)
}

fn default_gateway() -> Result<Option<Ipv4Addr>, XdpScanError> {
    let text = fs::read_to_string("/proc/net/route")
        .map_err(|source| XdpScanError::Network(format!("reading /proc/net/route: {source}")))?;
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<&str>>();
        if fields.len() < 3 || fields[1] != "00000000" {
            continue;
        }
        let raw = u32::from_str_radix(fields[2], 16)
            .map_err(|_| XdpScanError::Network("invalid gateway in /proc/net/route".to_owned()))?;
        let bytes = raw.to_le_bytes();
        return Ok(Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::Name;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[derive(Default)]
    struct FakeEngineIo {
        tx_room: usize,
        sent_frames: usize,
        active: HashSet<u32>,
    }

    impl EngineIo for FakeEngineIo {
        fn activate_query(&mut self, source_port: u16, dns_id: u16) -> Result<(), XdpScanError> {
            self.active.insert(active_query_key(source_port, dns_id));
            Ok(())
        }

        fn deactivate_query(&mut self, source_port: u16, dns_id: u16) {
            self.active.remove(&active_query_key(source_port, dns_id));
        }

        fn tx_ready(&mut self) -> bool {
            self.tx_room > 0
        }

        fn send_frame(&mut self, _frame: &[u8]) -> Result<bool, netring::Error> {
            if self.tx_room == 0 {
                return Ok(false);
            }
            self.tx_room -= 1;
            self.sent_frames += 1;
            Ok(true)
        }
    }

    fn engine_test_core(hedge_delay: Duration) -> XdpEngineCore {
        XdpEngineCore::new(
            PacketTemplate::new([192, 0, 2, 1], [2; 6], [4; 6]),
            hedge_delay,
            1,
        )
    }

    fn engine_test_request(
        server_count: u8,
        timeout: Duration,
        sequence: u64,
    ) -> (XdpEngineRequest, Receiver<XdpEngineResponse>) {
        let (response_tx, response_rx) = unbounded();
        (
            XdpEngineRequest {
                servers: (0..server_count)
                    .map(|index| Ipv4Addr::new(192, 0, 2, 10 + index))
                    .collect(),
                qname: "example.com".to_owned(),
                qtype: RecordType::A,
                recursion_desired: false,
                edns_enabled: false,
                timeout,
                response_sequence: sequence,
                response_tx,
            },
            response_rx,
        )
    }

    #[test]
    fn engine_holds_request_while_tx_is_full_and_sends_it_once_tx_frees() {
        let mut core = engine_test_core(Duration::ZERO);
        let mut io = FakeEngineIo::default();
        let started = Instant::now();
        let (request, responses) = engine_test_request(1, Duration::from_millis(250), 7);

        core.offer(&mut io, request, started);
        assert!(!core.accepting_requests());
        assert!(core.pending.is_empty());
        assert!(io.active.is_empty());
        assert!(responses.try_recv().is_err());

        core.retry_tx_blocked(&mut io, started + Duration::from_millis(100));
        assert!(!core.accepting_requests());
        assert!(responses.try_recv().is_err());

        io.tx_room = 1;
        let sent_at = started + Duration::from_millis(200);
        core.retry_tx_blocked(&mut io, sent_at);
        assert!(core.accepting_requests());
        assert_eq!(io.sent_frames, 1);
        assert_eq!(io.active.len(), 1);
        let query = core.pending.values().next().expect("request should be pending");
        assert_eq!(query.response_sequence, 7);
        assert_eq!(query.deadline, sent_at + Duration::from_millis(250));
        assert_eq!(core.tx.stalls, 1);
        assert_eq!(core.tx.wait_failures, 0);
        assert!(responses.try_recv().is_err());
    }

    #[test]
    fn engine_fails_held_request_as_transport_only_after_its_timeout() {
        let mut core = engine_test_core(Duration::ZERO);
        let mut io = FakeEngineIo::default();
        let started = Instant::now();
        let (request, responses) = engine_test_request(1, Duration::from_millis(250), 9);

        core.offer(&mut io, request, started);
        core.retry_tx_blocked(&mut io, started + Duration::from_millis(249));
        assert!(!core.accepting_requests());
        assert!(responses.try_recv().is_err());

        core.retry_tx_blocked(&mut io, started + Duration::from_millis(250));
        assert!(core.accepting_requests());
        let response = responses.try_recv().expect("held request should fail");
        assert_eq!(response.sequence, 9);
        assert!(matches!(response.result, Err(ResolveError::Transport(_))));
        assert_eq!(core.tx.wait_failures, 1);
        assert!(core.pending.is_empty());
        assert!(io.active.is_empty());
    }

    #[test]
    fn engine_expires_short_timeout_queued_behind_long_timeout() {
        let mut core = engine_test_core(Duration::ZERO);
        let mut io = FakeEngineIo {
            tx_room: 8,
            ..FakeEngineIo::default()
        };
        let mut counters = EngineRuntimeCounters::default();
        let started = Instant::now();
        let (long, long_responses) = engine_test_request(1, Duration::from_millis(1_500), 1);
        let (short, short_responses) = engine_test_request(1, Duration::from_millis(250), 2);
        core.offer(&mut io, long, started);
        core.offer(&mut io, short, started);

        assert_eq!(
            core.expire(&mut io, started + Duration::from_millis(249), &mut counters),
            0
        );
        assert_eq!(
            core.expire(&mut io, started + Duration::from_millis(300), &mut counters),
            1
        );
        let response = short_responses
            .try_recv()
            .expect("short query should expire first");
        assert_eq!(response.sequence, 2);
        assert!(matches!(response.result, Err(ResolveError::Timeout)));
        assert!(long_responses.try_recv().is_err());
        assert_eq!(core.pending.len(), 1);
        assert_eq!(io.active.len(), 1);

        assert_eq!(
            core.expire(&mut io, started + Duration::from_millis(1_500), &mut counters),
            1
        );
        assert!(matches!(
            long_responses.try_recv().map(|response| response.result),
            Ok(Err(ResolveError::Timeout))
        ));
        assert!(io.active.is_empty());
    }

    #[test]
    fn engine_hedges_extend_deadline_by_at_most_one_hedge_delay() {
        let hedge_delay = Duration::from_millis(30);
        let timeout = Duration::from_millis(1_000);
        let mut core = engine_test_core(hedge_delay);
        let mut io = FakeEngineIo {
            tx_room: 8,
            ..FakeEngineIo::default()
        };
        let mut counters = EngineRuntimeCounters::default();
        let started = Instant::now();
        let (request, responses) = engine_test_request(4, timeout, 3);
        core.offer(&mut io, request, started);
        let deadline = |core: &XdpEngineCore| core.pending.values().next().unwrap().deadline;
        assert_eq!(deadline(&core), started + timeout);

        assert_eq!(core.send_due_hedges(&mut io, started + hedge_delay), 1);
        assert_eq!(deadline(&core), started + timeout + hedge_delay);
        assert_eq!(core.send_due_hedges(&mut io, started + hedge_delay * 2), 1);
        assert_eq!(core.send_due_hedges(&mut io, started + hedge_delay * 3), 1);
        assert_eq!(io.sent_frames, 4);
        assert_eq!(deadline(&core), started + timeout + hedge_delay);

        let cap = started + timeout + hedge_delay;
        assert_eq!(
            core.expire(&mut io, cap - Duration::from_millis(1), &mut counters),
            0
        );
        assert_eq!(core.expire(&mut io, cap, &mut counters), 1);
        assert!(matches!(
            responses.try_recv().map(|response| response.result),
            Ok(Err(ResolveError::Timeout))
        ));
    }

    #[test]
    fn engine_keeps_due_hedge_queued_while_tx_is_full() {
        let hedge_delay = Duration::from_millis(30);
        let mut core = engine_test_core(hedge_delay);
        let mut io = FakeEngineIo {
            tx_room: 1,
            ..FakeEngineIo::default()
        };
        let started = Instant::now();
        let (request, _responses) = engine_test_request(3, Duration::from_millis(1_000), 5);
        core.offer(&mut io, request, started);
        let next_server =
            |core: &XdpEngineCore| core.pending.values().next().unwrap().next_server_index;

        assert_eq!(core.send_due_hedges(&mut io, started + hedge_delay), 0);
        assert_eq!(next_server(&core), 1);
        assert_eq!(core.tx.stalls, 1);

        io.tx_room = 1;
        assert_eq!(
            core.send_due_hedges(&mut io, started + hedge_delay + Duration::from_millis(1)),
            1
        );
        assert_eq!(next_server(&core), 2);
        assert_eq!(io.sent_frames, 2);
    }

    fn evented_test_client() -> (XdpDnsClient, Receiver<XdpEngineRequest>) {
        let (sender, receiver) = bounded(8);
        let (event_response_tx, event_response_rx) = unbounded();
        (
            XdpDnsClient {
                sender,
                timeout: Duration::from_millis(250),
                stats: Arc::new(XdpEngineStats::default()),
                timings_enabled: false,
                client_spin: Duration::ZERO,
                event_response_tx,
                event_response_rx,
                next_event_sequence: Arc::new(AtomicU64::new(1)),
            },
            receiver,
        )
    }

    fn test_servers() -> ServerBatch {
        let mut servers = ServerBatch::new();
        servers.push(Ipv4Addr::new(192, 0, 2, 53));
        servers
    }

    const TEST_ETHERNET_HEADER_LEN: usize = 14;
    const TEST_IPV4_MIN_HEADER_LEN: usize = 20;
    const TEST_UDP_HEADER_LEN: usize = 8;
    const TEST_SOURCE_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 53);

    fn set_test_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn test_ipv4_checksum(header: &[u8]) -> u16 {
        let mut sum = header.chunks_exact(2).fold(0u32, |sum, word| {
            sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
        });
        while sum > u32::from(u16::MAX) {
            sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn test_dns_payload(size: usize) -> Vec<u8> {
        (0..size)
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(17))
            .collect()
    }

    fn test_dns_xdp_frame(payload: &[u8], dest_port: u16, ip_options: &[u8]) -> Vec<u8> {
        assert_eq!(ip_options.len() % 4, 0);
        assert!(ip_options.len() <= 40);

        let ip_header_len = TEST_IPV4_MIN_HEADER_LEN + ip_options.len();
        let udp_len = TEST_UDP_HEADER_LEN + payload.len();
        let ip_len = ip_header_len + udp_len;
        let unpadded_frame_len = TEST_ETHERNET_HEADER_LEN + ip_len;
        let mut frame = vec![0u8; unpadded_frame_len.max(60)];

        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);

        let ip_offset = TEST_ETHERNET_HEADER_LEN;
        frame[ip_offset] = (4 << 4) | u8::try_from(ip_header_len / 4).expect("valid test IHL");
        set_test_u16(
            &mut frame,
            ip_offset + 2,
            u16::try_from(ip_len).expect("test IPv4 packet length should fit"),
        );
        frame[ip_offset + 8] = 64;
        frame[ip_offset + 9] = libc::IPPROTO_UDP as u8;
        frame[ip_offset + 12..ip_offset + 16].copy_from_slice(&TEST_SOURCE_IP.octets());
        frame[ip_offset + 16..ip_offset + 20].copy_from_slice(&[198, 51, 100, 7]);
        frame[ip_offset + TEST_IPV4_MIN_HEADER_LEN..ip_offset + ip_header_len]
            .copy_from_slice(ip_options);
        let checksum = test_ipv4_checksum(&frame[ip_offset..ip_offset + ip_header_len]);
        set_test_u16(&mut frame, ip_offset + 10, checksum);

        let udp_offset = ip_offset + ip_header_len;
        set_test_u16(&mut frame, udp_offset, 53);
        set_test_u16(&mut frame, udp_offset + 2, dest_port);
        set_test_u16(
            &mut frame,
            udp_offset + 4,
            u16::try_from(udp_len).expect("test UDP datagram length should fit"),
        );
        frame[udp_offset + TEST_UDP_HEADER_LEN..unpadded_frame_len].copy_from_slice(payload);
        frame
    }

    fn test_udp_offset(frame: &[u8]) -> usize {
        TEST_ETHERNET_HEADER_LEN + usize::from(frame[TEST_ETHERNET_HEADER_LEN] & 0x0f) * 4
    }

    #[test]
    fn blocking_response_channel_is_bounded() {
        let channel = new_blocking_response_channel();
        for sequence in 0..BLOCKING_RESPONSE_CHANNEL_CAPACITY {
            channel
                .sender
                .try_send(XdpEngineResponse {
                    sequence: sequence as u64,
                    result: Err(ResolveError::Timeout),
                })
                .expect("channel should accept entries within capacity");
        }

        assert!(
            channel
                .sender
                .try_send(XdpEngineResponse {
                    sequence: BLOCKING_RESPONSE_CHANNEL_CAPACITY as u64,
                    result: Err(ResolveError::Timeout),
                })
                .is_err()
        );
    }

    #[test]
    fn engine_runtime_counters_publish_response_stats() {
        let mut runtime = EngineRuntimeCounters::default();
        runtime.ring_records = 11;
        runtime.malformed_records = 2;
        runtime.stale_responses = 3;
        runtime.source_mismatches = 5;
        runtime.question_mismatches = 7;
        runtime.deferred_negative_responses = 13;
        runtime.returned_negative_responses = 17;
        let stats = XdpEngineStats::default();

        runtime.publish(&stats);
        let snapshot = stats.snapshot();

        assert_eq!(snapshot.ring_records, 11);
        assert_eq!(snapshot.malformed_records, 2);
        assert_eq!(snapshot.stale_responses, 3);
        assert_eq!(snapshot.source_mismatches, 5);
        assert_eq!(snapshot.question_mismatches, 7);
        assert_eq!(snapshot.deferred_negative_responses, 13);
        assert_eq!(snapshot.returned_negative_responses, 17);
    }

    #[test]
    fn recursive_hot_path_defaults_match_same_apex_profile() {
        let _guard = ENV_LOCK.lock().expect("env lock poisoned");
        unsafe {
            env::remove_var(XDP_FRAME_COUNT_ENV);
            env::remove_var(RECURSIVE_DEDUPE_ENV);
            env::remove_var(RECURSIVE_RD_ENV);
            env::remove_var(RECURSIVE_EDNS_ENV);
            env::remove_var(RECURSIVE_FINAL_RETRY_ROUNDS_ENV);
        }

        assert_eq!(xdp_frame_count(), 8192);
        assert!(!recursive_dedupe_enabled());
        assert!(!recursive_rd_enabled());
        assert!(!recursive_edns_enabled());
        assert_eq!(recursive_final_retry_rounds(), 1);
    }

    #[test]
    fn iterative_filter_defaults_to_no_active_query_map() {
        let config = Config {
            resolve_mode: "iterative".to_owned(),
            ..Config::default()
        };

        assert_eq!(active_filter_mode(&config), ActiveFilterMode::None);
    }

    #[test]
    fn iterative_engine_selection_defaults_to_fused_with_rollbacks() {
        let mut config = Config {
            resolve_mode: "iterative".to_owned(),
            ..Config::default()
        };
        assert_eq!(iterative_engine(&config), "fused");

        config.iterative_engine = "evented".to_owned();
        assert_eq!(iterative_engine(&config), "evented");

        config.iterative_engine = "legacy".to_owned();
        assert_eq!(iterative_engine(&config), "legacy");
    }

    #[test]
    fn xdp_ring_poll_timeout_accepts_zero_for_nonblocking_poll() {
        assert_eq!(DEFAULT_XDP_ENGINE_RING_POLL_TIMEOUT, Duration::ZERO);
        assert_eq!(parse_xdp_ring_poll_timeout(Some("0")), Some(Duration::ZERO));
        assert_eq!(
            parse_xdp_ring_poll_timeout(Some("250")),
            Some(Duration::from_micros(250))
        );
        assert_eq!(parse_xdp_ring_poll_timeout(Some("bad")), None);
        assert!(!xdp_ring_poll_enabled(Duration::ZERO));
        assert!(xdp_ring_poll_enabled(Duration::from_micros(1)));
    }

    #[test]
    fn selective_dns_bpf_redirects_matches_to_the_current_queue_xsk() {
        let source = include_str!("bpf/selective_dns_xdp.c");

        assert!(source.contains("__uint(type, BPF_MAP_TYPE_XSKMAP);"));
        assert!(source.contains("static long (*bpf_redirect_map)"));
        assert!(source.contains("(void *)51;"));
        assert!(source.contains("bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS)"));
        assert!(source.contains("return XDP_PASS;"));
        assert!(!source.contains("BPF_MAP_TYPE_RINGBUF"));
        assert!(!source.contains("bpf_ringbuf_"));
        assert!(!source.contains("bpf_probe_read"));
    }

    #[test]
    fn dns_event_from_xdp_frame_preserves_payload_and_metadata_across_sizes() {
        let cases = [
            (1, PUGDNS_MIN_DNS_SOURCE_PORT),
            (128, PUGDNS_MAX_DNS_SOURCE_PORT),
            (129, PUGDNS_MIN_DNS_SOURCE_PORT),
            (256, PUGDNS_MAX_DNS_SOURCE_PORT),
            (257, PUGDNS_MIN_DNS_SOURCE_PORT),
            (512, PUGDNS_MAX_DNS_SOURCE_PORT),
            (513, PUGDNS_MIN_DNS_SOURCE_PORT),
            (1232, PUGDNS_MAX_DNS_SOURCE_PORT),
            (1499, PUGDNS_MIN_DNS_SOURCE_PORT),
            (1500, PUGDNS_MAX_DNS_SOURCE_PORT),
        ];

        for (payload_size, dest_port) in cases {
            let payload = test_dns_payload(payload_size);
            let frame = test_dns_xdp_frame(&payload, dest_port, &[]);
            let event = dns_event_from_xdp_frame(&frame)
                .unwrap_or_else(|| panic!("valid {payload_size}-byte DNS payload should parse"));

            assert_eq!(
                event.source_ip, TEST_SOURCE_IP,
                "payload size {payload_size}"
            );
            assert_eq!(event.dest_port, dest_port, "payload size {payload_size}");
            assert_eq!(
                event.payload,
                payload.as_slice(),
                "payload size {payload_size}"
            );
        }
    }

    #[test]
    fn dns_event_from_xdp_frame_honors_ipv4_options_when_locating_udp() {
        let payload = test_dns_payload(257);
        let ip_options = [1, 1, 1, 0, 0, 0, 0, 0];
        let frame = test_dns_xdp_frame(&payload, 62_345, &ip_options);

        let event = dns_event_from_xdp_frame(&frame).expect("IPv4 options frame should parse");

        assert_eq!(event.source_ip, TEST_SOURCE_IP);
        assert_eq!(event.dest_port, 62_345);
        assert_eq!(event.payload, payload.as_slice());
    }

    #[test]
    fn dns_event_from_xdp_frame_rejects_truncated_protocol_layers() {
        let payload = test_dns_payload(16);
        let frame = test_dns_xdp_frame(&payload, 61_000, &[]);
        let options = [1, 1, 1, 0, 0, 0, 0, 0];
        let options_frame = test_dns_xdp_frame(&payload, 61_000, &options);
        let cases = [
            (
                "ethernet header",
                frame[..TEST_ETHERNET_HEADER_LEN - 1].to_vec(),
            ),
            (
                "minimum IPv4 header",
                frame[..TEST_ETHERNET_HEADER_LEN + TEST_IPV4_MIN_HEADER_LEN - 1].to_vec(),
            ),
            (
                "IPv4 options",
                options_frame
                    [..TEST_ETHERNET_HEADER_LEN + TEST_IPV4_MIN_HEADER_LEN + options.len() - 1]
                    .to_vec(),
            ),
            (
                "UDP header",
                frame[..TEST_ETHERNET_HEADER_LEN + TEST_IPV4_MIN_HEADER_LEN + TEST_UDP_HEADER_LEN
                    - 1]
                    .to_vec(),
            ),
            (
                "UDP payload",
                frame[..TEST_ETHERNET_HEADER_LEN
                    + TEST_IPV4_MIN_HEADER_LEN
                    + TEST_UDP_HEADER_LEN
                    + payload.len()
                    - 1]
                    .to_vec(),
            ),
        ];

        for (layer, truncated) in cases {
            assert!(
                dns_event_from_xdp_frame(&truncated).is_none(),
                "truncated {layer} should be rejected"
            );
        }
    }

    #[test]
    fn dns_event_from_xdp_frame_rejects_non_dns_ipv4_udp_headers() {
        let payload = test_dns_payload(32);
        let valid = test_dns_xdp_frame(&payload, 61_000, &[]);
        let udp_offset = test_udp_offset(&valid);

        let mut wrong_ethertype = valid.clone();
        wrong_ethertype[12..14].copy_from_slice(&[0x86, 0xdd]);
        let mut wrong_version = valid.clone();
        wrong_version[TEST_ETHERNET_HEADER_LEN] = (6 << 4) | 5;
        let mut short_ihl = valid.clone();
        short_ihl[TEST_ETHERNET_HEADER_LEN] = (4 << 4) | 4;
        let mut wrong_protocol = valid.clone();
        wrong_protocol[TEST_ETHERNET_HEADER_LEN + 9] = libc::IPPROTO_TCP as u8;
        let mut wrong_source_port = valid.clone();
        set_test_u16(&mut wrong_source_port, udp_offset, 54);
        let mut dest_below_range = valid;
        set_test_u16(
            &mut dest_below_range,
            udp_offset + 2,
            PUGDNS_MIN_DNS_SOURCE_PORT - 1,
        );

        for (case, frame) in [
            ("non-IPv4 EtherType", wrong_ethertype),
            ("IPv6 version", wrong_version),
            ("IHL below five words", short_ihl),
            ("non-UDP protocol", wrong_protocol),
            ("non-DNS source port", wrong_source_port),
            ("destination below scanner range", dest_below_range),
        ] {
            assert!(
                dns_event_from_xdp_frame(&frame).is_none(),
                "{case} should be rejected"
            );
        }
    }

    #[test]
    fn dns_event_from_xdp_frame_rejects_udp_length_and_payload_boundaries() {
        let one_byte_payload = test_dns_payload(1);
        let mut length_under_header =
            test_dns_xdp_frame(&one_byte_payload, PUGDNS_MIN_DNS_SOURCE_PORT, &[]);
        let udp_offset = test_udp_offset(&length_under_header);
        set_test_u16(
            &mut length_under_header,
            udp_offset + 4,
            (TEST_UDP_HEADER_LEN - 1) as u16,
        );

        let zero_payload = test_dns_xdp_frame(&[], PUGDNS_MIN_DNS_SOURCE_PORT, &[]);

        let payload = test_dns_payload(128);
        let mut length_beyond_frame = test_dns_xdp_frame(&payload, PUGDNS_MIN_DNS_SOURCE_PORT, &[]);
        let udp_offset = test_udp_offset(&length_beyond_frame);
        set_test_u16(
            &mut length_beyond_frame,
            udp_offset + 4,
            u16::try_from(TEST_UDP_HEADER_LEN + payload.len() + 1)
                .expect("test UDP length should fit"),
        );

        let oversized_payload = test_dns_payload(1501);
        let oversized = test_dns_xdp_frame(&oversized_payload, PUGDNS_MAX_DNS_SOURCE_PORT, &[]);

        for (case, frame) in [
            ("UDP length under its header", length_under_header),
            (
                "zero payload and UDP length equal to its header",
                zero_payload,
            ),
            ("UDP length beyond the frame", length_beyond_frame),
            ("1501-byte payload", oversized),
        ] {
            assert!(
                dns_event_from_xdp_frame(&frame).is_none(),
                "{case} should be rejected"
            );
        }
    }

    #[test]
    fn client_response_parse_defaults_on_with_boolean_escape_hatch() {
        assert!(parse_client_response_parse_enabled(None));
        assert!(parse_client_response_parse_enabled(Some("1")));
        assert!(parse_client_response_parse_enabled(Some("true")));
        assert!(parse_client_response_parse_enabled(Some("yes")));

        assert!(!parse_client_response_parse_enabled(Some("0")));
        assert!(!parse_client_response_parse_enabled(Some("false")));
        assert!(!parse_client_response_parse_enabled(Some("off")));
    }

    #[test]
    fn raw_engine_outcome_parses_payload_and_preserves_metadata() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("example.com.").expect("test name should parse"),
            RecordType::A,
        ));
        let payload = message.to_vec().expect("test message should encode");
        let mut network = NetworkCounters::default();
        network.tx_packets = 3;

        let outcome = parse_engine_outcome(EngineOutcome::Raw(RawEngineOutcome {
            payload,
            network,
            responder: Some(Ipv4Addr::new(192, 0, 2, 53)),
            rtt: Some(Duration::from_millis(2)),
        }))
        .expect("raw response should parse");

        assert_eq!(outcome.network.tx_packets, 3);
        assert_eq!(outcome.responder, Some(Ipv4Addr::new(192, 0, 2, 53)));
        assert_eq!(outcome.rtt, Some(Duration::from_millis(2)));
        assert!(message_matches_query(
            &outcome.message,
            "example.com.",
            RecordType::A
        ));
    }

    #[test]
    fn wire_question_match_rejects_stale_reused_dns_id_payload() {
        let mut payload = [0u8; 128];
        let len = write_query_payload(
            &mut payload,
            "old.example.",
            QueryOptions::new(7, DNS_QTYPE_A, false, 1232),
        )
        .expect("query payload should encode");

        assert_eq!(
            wire_question_match(&payload[..len], "old.example.", RecordType::A),
            WireQuestionMatch::Match
        );
        assert_eq!(
            wire_question_match(&payload[..len], "new.example.", RecordType::A),
            WireQuestionMatch::Mismatch
        );
    }

    #[test]
    fn recursive_question_match_requires_echoed_aaaa_name_type_and_class() {
        let mut payload = [0u8; 128];
        let len = write_query_payload(
            &mut payload,
            "host.example.",
            QueryOptions::without_edns(7, QueryType::Aaaa.code(), true),
        )
        .expect("AAAA query payload should encode");

        assert_eq!(
            recursive_wire_question_match(
                &payload[..len],
                "host.example.",
                QueryType::Aaaa,
                DNS_QCLASS_IN,
            ),
            WireQuestionMatch::Match
        );
        assert_eq!(
            recursive_wire_question_match(
                &payload[..len],
                "host.example.",
                QueryType::A,
                DNS_QCLASS_IN,
            ),
            WireQuestionMatch::Mismatch
        );

        payload[len - 2..len].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(
            recursive_wire_question_match(
                &payload[..len],
                "host.example.",
                QueryType::Aaaa,
                DNS_QCLASS_IN,
            ),
            WireQuestionMatch::Mismatch
        );
        payload[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            recursive_wire_question_match(
                &payload[..len],
                "host.example.",
                QueryType::Aaaa,
                DNS_QCLASS_IN,
            ),
            WireQuestionMatch::Mismatch
        );
    }

    #[test]
    fn recursive_reply_classification_never_finalizes_truncated_or_questionless_replies() {
        const QR: u8 = 0x80;
        const TC: u8 = DNS_FLAGS_HIGH_TRUNCATED;
        let encoder = SameApexQueryEncoder::new("example.com.").expect("suffix should encode");
        let mut query = recursive_test_query(0, 0);
        query.domain = "api.example.com.".to_owned();
        let reply = |qname: &str, flags_high: u8, qdcount: u16| {
            let mut payload = [0u8; 128];
            let len = write_query_payload(
                &mut payload,
                qname,
                QueryOptions::without_edns(7, DNS_QTYPE_A, false),
            )
            .expect("reply question should encode");
            payload[2] |= flags_high;
            payload[4..6].copy_from_slice(&qdcount.to_be_bytes());
            // A question-less reply is the 12-byte header alone.
            let len = if qdcount == 0 { 12 } else { len };
            payload[..len].to_vec()
        };
        let cases = [
            ("answer", reply("api.example.com.", QR, 1), RecursiveReplyVerdict::Answer),
            (
                "truncated answer",
                reply("api.example.com.", QR | TC, 1),
                RecursiveReplyVerdict::Truncated,
            ),
            (
                "question-less RRL slip",
                reply("api.example.com.", QR | TC, 0),
                RecursiveReplyVerdict::Foreign,
            ),
            (
                "question-less reply",
                reply("api.example.com.", QR, 0),
                RecursiveReplyVerdict::Foreign,
            ),
            (
                "stale reply for another name",
                reply("www.example.com.", QR, 1),
                RecursiveReplyVerdict::Foreign,
            ),
            (
                "stale truncated reply for another name",
                reply("www.example.com.", QR | TC, 1),
                RecursiveReplyVerdict::Foreign,
            ),
            (
                "extra question",
                reply("api.example.com.", QR, 2),
                RecursiveReplyVerdict::Foreign,
            ),
        ];

        for (name, payload, expected) in cases {
            for encoder in [Some(&encoder), None] {
                assert_eq!(
                    classify_recursive_reply(&payload, &query, encoder),
                    expected,
                    "{name} (same-apex encoder: {})",
                    encoder.is_some()
                );
            }
        }
    }

    #[test]
    fn recursive_response_source_matches_current_or_immediate_previous_attempt() {
        let now = Instant::now();
        let query = PendingQuery {
            domain: "host.example.".to_owned(),
            query_type: QueryType::Aaaa,
            query_class: DNS_QCLASS_IN,
            server_index: 1,
            attempts: 1,
            due: now,
            sent_at: now,
            timeout_recorded: false,
            edns_retry: false,
        };
        let nameservers = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(9, 9, 9, 9),
        ];
        let previous = PreviousAttempt {
            server_index: 0,
            sent_at: now,
        };

        assert!(recursive_response_source_matches(
            &query,
            None,
            nameservers[1],
            &nameservers,
        ));
        assert!(recursive_response_source_matches(
            &query,
            Some(&previous),
            nameservers[0],
            &nameservers,
        ));
        assert!(!recursive_response_source_matches(
            &query,
            Some(&previous),
            nameservers[2],
            &nameservers,
        ));
    }

    #[test]
    fn evented_submit_queues_edns_request_and_drains_completion() {
        let (client, engine_rx) = evented_test_client();
        let servers = test_servers();
        let timeout = Duration::from_millis(123);
        let submitted = client
            .submit_many_normalized_owned_with_timeout(
                servers.clone(),
                "example.com.",
                RecordType::A,
                false,
                timeout,
            )
            .expect("evented submit should queue");

        assert_eq!(submitted.sequence(), 1);
        assert_eq!(submitted.timeout(), timeout);
        assert!(submitted.submitted_at().elapsed() < Duration::from_secs(1));

        let request = engine_rx
            .try_recv()
            .expect("engine request should be queued");
        assert_eq!(request.servers.as_slice(), servers.as_slice());
        assert_eq!(request.qname, "example.com.");
        assert_eq!(request.qtype, RecordType::A);
        assert!(!request.recursion_desired);
        assert!(request.edns_enabled);
        assert_eq!(request.response_sequence, submitted.sequence());

        request
            .response_tx
            .send(XdpEngineResponse {
                sequence: submitted.sequence(),
                result: Ok(EngineOutcome::Parsed(ResolveOutcome {
                    message: Message::new(7, MessageType::Response, OpCode::Query),
                    network: NetworkCounters::default(),
                    responder: Some(Ipv4Addr::new(192, 0, 2, 53)),
                    rtt: Some(Duration::from_millis(1)),
                })),
            })
            .expect("evented completion should send");

        let completion = client
            .try_recv_evented()
            .expect("evented completion should be ready");
        assert_eq!(completion.sequence, submitted.sequence());
        assert!(completion.result.is_ok());
        assert!(client.try_recv_evented().is_none());
    }

    #[test]
    fn evented_plain_submit_and_batch_drain_preserve_sequences() {
        let (client, engine_rx) = evented_test_client();
        let first = client
            .submit_many_normalized_owned_plain_with_timeout(
                test_servers(),
                "example.net.",
                RecordType::A,
                false,
                Duration::from_millis(50),
            )
            .expect("first evented submit should queue");
        let second = client
            .submit_many_normalized_owned_plain_with_timeout(
                test_servers(),
                "example.org.",
                RecordType::A,
                false,
                Duration::from_millis(50),
            )
            .expect("second evented submit should queue");
        assert_eq!(first.sequence(), 1);
        assert_eq!(second.sequence(), 2);

        let first_request = engine_rx
            .try_recv()
            .expect("first request should be queued");
        let second_request = engine_rx
            .try_recv()
            .expect("second request should be queued");
        assert!(!first_request.edns_enabled);
        assert!(!second_request.edns_enabled);

        first_request
            .response_tx
            .send(XdpEngineResponse {
                sequence: first.sequence(),
                result: Err(ResolveError::Timeout),
            })
            .expect("first completion should send");
        second_request
            .response_tx
            .send(XdpEngineResponse {
                sequence: second.sequence(),
                result: Err(ResolveError::Timeout),
            })
            .expect("second completion should send");

        let mut completions = Vec::with_capacity(2);
        assert_eq!(client.drain_evented(&mut completions, 16), 2);
        assert_eq!(completions[0].sequence, first.sequence());
        assert!(matches!(completions[0].result, Err(ResolveError::Timeout)));
        assert_eq!(completions[1].sequence, second.sequence());
        assert!(matches!(completions[1].result, Err(ResolveError::Timeout)));
        assert_eq!(client.drain_evented(&mut completions, 16), 0);
    }

    #[test]
    fn evented_dns_trait_maps_xdp_submit_and_completion_sequences() {
        let (client, engine_rx) = evented_test_client();
        let timeout = Duration::from_millis(75);
        let handle = EventedDnsQueryClient::submit_many_normalized_owned_with_timeout(
            &client,
            test_servers(),
            "example.edu.",
            RecordType::A,
            false,
            timeout,
        )
        .expect("trait submit should queue");

        assert_eq!(handle.sequence(), 1);
        let request = engine_rx
            .try_recv()
            .expect("engine request should be queued");
        assert_eq!(request.response_sequence, handle.sequence());
        assert!(request.edns_enabled);

        request
            .response_tx
            .send(XdpEngineResponse {
                sequence: handle.sequence(),
                result: Err(ResolveError::Timeout),
            })
            .expect("completion should send");

        let completion = EventedDnsQueryClient::try_recv_evented(&client)
            .expect("trait completion should be ready");
        assert_eq!(completion.sequence, handle.sequence());
        assert!(matches!(completion.result, Err(ResolveError::Timeout)));
    }
    fn recursive_test_query(server_index: usize, attempts: usize) -> PendingQuery {
        let now = Instant::now();
        PendingQuery {
            domain: "example.com.".to_owned(),
            query_type: QueryType::A,
            query_class: DNS_QCLASS_IN,
            server_index,
            attempts,
            due: now,
            sent_at: now,
            timeout_recorded: false,
            edns_retry: false,
        }
    }

    #[test]
    fn recursive_worker_cpu_mapping_uses_sparse_allowed_mask() {
        let mut cpuset = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
        unsafe {
            libc::CPU_ZERO(&mut cpuset);
            libc::CPU_SET(2, &mut cpuset);
            libc::CPU_SET(5, &mut cpuset);
            libc::CPU_SET(7, &mut cpuset);
        }
        let cpu_ids = cpu_ids_from_affinity_set(&cpuset);
        assert_eq!(cpu_ids, vec![2, 5, 7]);
        assert_eq!(recursive_tx_worker_cpu(&cpu_ids, 0).unwrap(), 2);
        assert_eq!(recursive_tx_worker_cpu(&cpu_ids, 1).unwrap(), 5);
        assert_eq!(recursive_tx_worker_cpu(&cpu_ids, 2).unwrap(), 7);
        assert_eq!(recursive_tx_worker_cpu(&cpu_ids, 3).unwrap(), 2);
    }

    #[test]
    fn recursive_worker_cpu_mapping_rejects_empty_mask() {
        let cpuset = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
        assert!(cpu_ids_from_affinity_set(&cpuset).is_empty());
        assert!(recursive_tx_worker_cpu(&[], 0).is_err());
    }

    #[test]
    fn recursive_pending_table_validates_full_key_and_balances_length() {
        let key = active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT, 42);
        let stale_key = active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT + 1, 42);
        let mut pending = RecursivePendingMap::new();

        assert!(pending.insert(key, recursive_test_query(0, 0)).is_none());
        assert_eq!(pending.len(), 1);
        pending.get_mut(&key).expect("exact key").attempts = 2;
        assert!(pending.get_mut(&stale_key).is_none());
        assert!(pending.remove(&stale_key).is_none());
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending
                .iter()
                .map(|(stored_key, query)| (*stored_key, query.attempts))
                .collect::<Vec<_>>(),
            vec![(key, 2)]
        );
        assert_eq!(pending.values().count(), 1);

        let replaced = pending
            .insert(key, recursive_test_query(1, 1))
            .expect("identical full key may replace its query");
        assert_eq!(replaced.attempts, 2);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending.remove(&key).expect("exact removal").server_index, 1);
        assert!(pending.is_empty());
    }

    #[test]
    #[should_panic(expected = "recursive pending DNS ID collision")]
    fn recursive_pending_table_rejects_same_dns_id_collision() {
        let mut pending = RecursivePendingMap::new();
        pending.insert(
            active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT, 7),
            recursive_test_query(0, 0),
        );
        pending.insert(
            active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT + 1, 7),
            recursive_test_query(1, 0),
        );
    }

    #[test]
    #[should_panic(expected = "recursive pending DNS ID zero is invalid")]
    fn recursive_pending_table_rejects_dns_id_zero() {
        let mut pending = RecursivePendingMap::new();
        pending.insert(
            active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT, 0),
            recursive_test_query(0, 0),
        );
    }

    #[test]
    fn recursive_pending_table_iterates_and_clears_live_queries() {
        let mut pending = RecursivePendingMap::new();
        pending.insert(
            active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT, 10),
            recursive_test_query(0, 0),
        );
        pending.insert(
            active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT + 1, 11),
            recursive_test_query(1, 0),
        );

        assert_eq!(pending.iter().count(), 2);
        assert_eq!(pending.values().count(), 2);
        pending.clear();
        assert_eq!(pending.len(), 0);
        assert!(pending.is_empty());
        assert_eq!(pending.iter().count(), 0);
    }

    #[test]
    fn recursive_key_allocator_wraps_ids_without_advancing_skipped_ports() {
        let mut pending = RecursivePendingMap::new();
        let max_key = active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT, u16::MAX);
        let one_key = active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT + 1, 1);
        pending.insert(max_key, recursive_test_query(0, 0));
        pending.insert(one_key, recursive_test_query(1, 0));
        let mut next_dns_id = u16::MAX;
        let mut next_source_port = PUGDNS_MIN_DNS_SOURCE_PORT;

        let allocated =
            next_available_recursive_key(&pending, &mut next_dns_id, &mut next_source_port);
        assert_eq!(engine_key_dns_id(allocated), 2);
        assert_eq!(
            engine_key_source_port(allocated),
            PUGDNS_MIN_DNS_SOURCE_PORT
        );
        assert_eq!(next_dns_id, 3);
        assert_eq!(next_source_port, PUGDNS_MIN_DNS_SOURCE_PORT + 1);

        pending.remove(&max_key);
        next_dns_id = u16::MAX;
        let reused =
            next_available_recursive_key(&pending, &mut next_dns_id, &mut next_source_port);
        assert_eq!(engine_key_dns_id(reused), u16::MAX);
        assert_eq!(
            engine_key_source_port(reused),
            PUGDNS_MIN_DNS_SOURCE_PORT + 1
        );
        assert_eq!(next_dns_id, 1);
        assert_eq!(next_source_port, PUGDNS_MIN_DNS_SOURCE_PORT + 2);
    }

    fn recursive_controller_config() -> Config {
        Config {
            inflight_limit: 4_096,
            inflight_limit_is_explicit: false,
            adaptive_traffic: true,
            adaptive_min_inflight: 1_024,
            adaptive_start_inflight: 0,
            adaptive_max_inflight: 16_384,
            adaptive_increase_step: 8_192,
            adaptive_decrease: 0.5,
            adaptive_interval: Duration::from_millis(50),
            adaptive_queue_high: 0.85,
            adaptive_retry_high: 0.8,
            adaptive_answer_low: 0.25,
            ..Config::default()
        }
    }

    #[test]
    fn recursive_inflight_controller_keeps_explicit_nonadaptive_limit_fixed() {
        let now = Instant::now();
        let config = Config {
            inflight_limit: usize::MAX,
            inflight_limit_is_explicit: true,
            adaptive_traffic: false,
            ..recursive_controller_config()
        };
        let mut controller = RecursiveInflightController::new(&config, now);

        assert_eq!(recursive_inflight_limit(&config), MAX_PENDING_DNS_IDS);
        assert_eq!(controller.window(), MAX_PENDING_DNS_IDS);
        assert_eq!(controller.min_window, MAX_PENDING_DNS_IDS);
        assert_eq!(controller.max_window, MAX_PENDING_DNS_IDS);

        controller.evaluate(
            now + config.adaptive_interval,
            MAX_PENDING_DNS_IDS,
            0,
            u64::MAX,
            u64::MAX,
            &config,
        );
        assert_eq!(controller.window(), MAX_PENDING_DNS_IDS);
    }

    #[test]
    fn recursive_inflight_controller_keeps_production_default_fixed() {
        let now = Instant::now();
        let mut config = Config::default();
        config.validate().expect("default config should validate");
        assert!(!config.inflight_limit_is_explicit);
        assert!(!config.adaptive_traffic);

        let mut controller = RecursiveInflightController::new(&config, now);
        assert_eq!(controller.min_window, 16_384);
        assert_eq!(controller.window(), 16_384);
        assert_eq!(controller.max_window, 16_384);

        controller.evaluate(now + config.adaptive_interval, 16_384, 0, 1, 0, &config);
        assert_eq!(controller.window(), 16_384);
        controller.evaluate(now + config.adaptive_interval * 2, 11_468, 0, 2, 0, &config);
        assert_eq!(controller.window(), 16_384);
    }

    #[test]
    fn recursive_inflight_controller_observes_cadence_and_holds_without_evidence() {
        let now = Instant::now();
        let config = recursive_controller_config();
        let mut controller = RecursiveInflightController::new(&config, now);

        controller.evaluate(
            now + config.adaptive_interval - Duration::from_nanos(1),
            controller.window(),
            0,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 4_096);

        controller.evaluate(
            now + config.adaptive_interval,
            controller.window(),
            0,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 4_096);

        controller.evaluate(
            now + (config.adaptive_interval * 2) - Duration::from_nanos(1),
            controller.window(),
            100,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 4_096);
        controller.evaluate(
            now + config.adaptive_interval * 2,
            controller.window(),
            100,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 12_288);
    }

    #[test]
    fn recursive_inflight_controller_grows_healthy_implicit_window_to_automatic_ceiling() {
        let now = Instant::now();
        let mut config = recursive_controller_config();
        config.adaptive_min_inflight = 4_096;
        let mut controller = RecursiveInflightController::new(&config, now);
        assert_eq!(controller.window(), 4_096);
        assert_eq!(controller.max_window, RECURSIVE_AUTO_MAX_INFLIGHT);

        controller.evaluate(now + config.adaptive_interval, 4_096, 100, 0, 0, &config);
        assert_eq!(controller.window(), 12_288);
        controller.evaluate(
            now + config.adaptive_interval * 2,
            12_288,
            200,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 16_384);
        controller.evaluate(
            now + config.adaptive_interval * 3,
            16_384,
            300,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 16_384);
    }

    #[test]
    fn recursive_inflight_controller_ignores_ring_drop_backpressure() {
        let now = Instant::now();
        let config = recursive_controller_config();
        let mut controller = RecursiveInflightController::new(&config, now);

        controller.evaluate(now + config.adaptive_interval, 4_096, 100, 0, 1, &config);
        assert_eq!(controller.window(), 12_288);
        controller.evaluate(
            now + config.adaptive_interval * 2,
            12_288,
            200,
            0,
            1,
            &config,
        );
        assert_eq!(controller.window(), 16_384);
    }

    #[test]
    fn recursive_inflight_controller_applies_timeout_and_answer_thresholds() {
        let now = Instant::now();
        let mut retry_config = recursive_controller_config();
        retry_config.adaptive_retry_high = 0.5;
        retry_config.adaptive_answer_low = 0.0;
        retry_config.adaptive_increase_step = 500;
        let mut retry_controller = RecursiveInflightController::new(&retry_config, now);
        retry_controller.evaluate(
            now + retry_config.adaptive_interval,
            4_096,
            5,
            5,
            0,
            &retry_config,
        );
        assert_eq!(retry_controller.window(), 2_048);

        let mut answer_config = retry_config;
        answer_config.adaptive_retry_high = 1.0;
        answer_config.adaptive_answer_low = 0.5;
        let mut answer_controller = RecursiveInflightController::new(&answer_config, now);
        answer_controller.evaluate(
            now + answer_config.adaptive_interval,
            4_096,
            1,
            3,
            0,
            &answer_config,
        );
        assert_eq!(answer_controller.window(), 2_048);

        answer_config.adaptive_answer_low = 0.25;
        let mut equal_controller = RecursiveInflightController::new(&answer_config, now);
        equal_controller.evaluate(
            now + answer_config.adaptive_interval,
            4_096,
            1,
            3,
            0,
            &answer_config,
        );
        assert_eq!(equal_controller.window(), 4_596);
    }

    #[test]
    fn recursive_inflight_controller_clamps_floor_and_all_ceilings() {
        let now = Instant::now();
        let mut floor_config = recursive_controller_config();
        floor_config.inflight_limit_is_explicit = true;
        floor_config.adaptive_traffic = true;
        floor_config.inflight_limit = 100;
        floor_config.adaptive_min_inflight = 60;
        floor_config.adaptive_start_inflight = 100;
        floor_config.adaptive_max_inflight = 100;
        let mut floor_controller = RecursiveInflightController::new(&floor_config, now);
        floor_controller.evaluate(
            now + floor_config.adaptive_interval,
            100,
            0,
            1,
            0,
            &floor_config,
        );
        assert_eq!(floor_controller.window(), 60);

        let explicit_zero = Config {
            inflight_limit: 0,
            inflight_limit_is_explicit: true,
            adaptive_traffic: false,
            ..recursive_controller_config()
        };
        assert_eq!(
            RecursiveInflightController::new(&explicit_zero, now).window(),
            1
        );

        let implicit_large = Config {
            inflight_limit: usize::MAX,
            adaptive_min_inflight: usize::MAX,
            ..recursive_controller_config()
        };
        let implicit_controller = RecursiveInflightController::new(&implicit_large, now);
        assert_eq!(implicit_controller.min_window, RECURSIVE_AUTO_MAX_INFLIGHT);
        assert_eq!(implicit_controller.window(), RECURSIVE_AUTO_MAX_INFLIGHT);
        assert_eq!(implicit_controller.max_window, RECURSIVE_AUTO_MAX_INFLIGHT);
    }

    #[test]
    fn recursive_inflight_controller_uses_saturating_counter_deltas() {
        let now = Instant::now();
        let config = recursive_controller_config();
        let mut controller = RecursiveInflightController::new(&config, now);
        controller.previous_successful = u64::MAX;
        controller.previous_timeouts = u64::MAX;
        controller.previous_tx_drops = u64::MAX;

        controller.evaluate(
            now + config.adaptive_interval,
            controller.window(),
            0,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 4_096);
        assert_eq!(controller.previous_successful, 0);
        assert_eq!(controller.previous_timeouts, 0);
        assert_eq!(controller.previous_tx_drops, 0);

        controller.evaluate(
            now + config.adaptive_interval * 2,
            controller.window(),
            1,
            0,
            0,
            &config,
        );
        assert_eq!(controller.window(), 12_288);
    }

    #[test]
    fn recursive_inflight_controller_caps_explicit_adaptive_range() {
        let now = Instant::now();
        let mut config = recursive_controller_config();
        config.inflight_limit = 6_000;
        config.inflight_limit_is_explicit = true;
        config.adaptive_traffic = true;
        config.adaptive_min_inflight = 4_000;
        config.adaptive_start_inflight = 10_000;
        config.adaptive_max_inflight = 20_000;

        let controller = RecursiveInflightController::new(&config, now);
        assert_eq!(controller.min_window, 4_000);
        assert_eq!(controller.window(), 6_000);
        assert_eq!(controller.max_window, 6_000);

        config.adaptive_start_inflight = 0;
        let controller = RecursiveInflightController::new(&config, now);
        assert_eq!(controller.window(), 4_000);
    }

    #[test]
    fn recursive_inflight_decrease_leaves_pending_ownership_unchanged() {
        let now = Instant::now();
        let mut config = recursive_controller_config();
        config.inflight_limit = 100;
        config.inflight_limit_is_explicit = true;
        config.adaptive_traffic = true;
        config.adaptive_min_inflight = 10;
        config.adaptive_start_inflight = 100;
        config.adaptive_max_inflight = 100;
        let mut controller = RecursiveInflightController::new(&config, now);
        let first_key = active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT, 31);
        let second_key = active_query_key(PUGDNS_MIN_DNS_SOURCE_PORT + 1, 32);
        let mut first = recursive_test_query(0, 0);
        first.domain = "first.example.".to_owned();
        let mut second = recursive_test_query(1, 1);
        second.domain = "second.example.".to_owned();
        let mut pending = RecursivePendingMap::new();
        pending.insert(first_key, first);
        pending.insert(second_key, second);

        controller.evaluate(
            now + config.adaptive_interval,
            pending.len(),
            0,
            1,
            0,
            &config,
        );

        assert_eq!(controller.window(), 50);
        assert_eq!(pending.len(), 2);
        assert_eq!(
            pending
                .iter()
                .find(|(key, _)| **key == first_key)
                .map(|(_, query)| (query.domain.as_str(), query.server_index, query.attempts)),
            Some(("first.example.", 0, 0))
        );
        assert_eq!(
            pending
                .iter()
                .find(|(key, _)| **key == second_key)
                .map(|(_, query)| (query.domain.as_str(), query.server_index, query.attempts)),
            Some(("second.example.", 1, 1))
        );
    }

    #[test]
    fn recursive_nonadaptive_first_success_balances_inflight_without_rtt_sample() {
        let nameservers = [Ipv4Addr::new(192, 0, 2, 53)];
        let resolver_lookup = HashMap::from([(nameservers[0], 0)]);
        let key = 13;
        let mut query = recursive_test_query(0, 0);
        query.sent_at = Instant::now() - Duration::from_secs(60);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(query.server_index);
        {
            let state = &mut resolver_pool.states[0];
            state.rtt_variance_nanos = 123.0;
            state.ewma_success = 0.25;
            state.consecutive_timeouts = 4;
            state.dead_until = Some(Instant::now() + Duration::from_secs(1));
        }
        let mut counters = RunCounters::default();
        let mut completed_keys = Vec::new();

        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[0],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            false,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        let state = resolver_pool.state(0).expect("resolver state");
        assert_eq!(state.sent, 1);
        assert_eq!(state.answers, 1);
        assert_eq!(state.in_flight, 0);
        assert_eq!(resolver_pool.total_in_flight, 0);
        assert_eq!(state.consecutive_timeouts, 0);
        assert_eq!(state.dead_until, None);
        assert_eq!(state.srtt, None);
        assert_eq!(state.rtt_variance_nanos, 123.0);
        assert_eq!(state.ewma_success, 0.25);
        assert!(retry_history.is_empty());
        assert_eq!(counters.successful, 1);
        assert_eq!(counters.processed, 1);
        assert!(completed_keys.is_empty());
    }

    #[test]
    fn recursive_nonadaptive_retry_success_attributes_current_source() {
        let nameservers = [
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        let resolver_lookup = HashMap::from([(nameservers[0], 0), (nameservers[1], 1)]);
        let key = 17;
        let query = recursive_test_query(1, 1);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        retry_history.insert(
            key,
            PreviousAttempt {
                server_index: 0,
                sent_at: Instant::now() - Duration::from_millis(50),
            },
        );
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(0);
        resolver_pool.record_timeout(0, Instant::now(), 0.5);
        resolver_pool.record_sent(1);
        let mut counters = RunCounters::default();
        let mut completed_keys = Vec::new();

        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[1],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            false,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        let previous = resolver_pool.state(0).expect("previous resolver state");
        let current = resolver_pool.state(1).expect("current resolver state");
        assert_eq!(previous.sent, 1);
        assert_eq!(previous.answers, 0);
        assert_eq!(previous.timeouts, 1);
        assert_eq!(previous.in_flight, 0);
        assert_eq!(current.sent, 1);
        assert_eq!(current.answers, 1);
        assert_eq!(current.timeouts, 0);
        assert_eq!(current.in_flight, 0);
        assert_eq!(current.srtt, None);
        assert_eq!(current.ewma_success, 0.5);
        assert_eq!(resolver_pool.total_in_flight, 0);
        assert_eq!(resolver_pool.total_timeouts, 1);
        assert!(retry_history.is_empty());
    }

    #[test]
    fn recursive_nonadaptive_retry_success_attributes_previous_source_and_abandons_current() {
        let nameservers = [
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        let resolver_lookup = HashMap::from([(nameservers[0], 0), (nameservers[1], 1)]);
        let key = 19;
        let query = recursive_test_query(1, 1);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        retry_history.insert(
            key,
            PreviousAttempt {
                server_index: 0,
                sent_at: Instant::now() - Duration::from_millis(50),
            },
        );
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(0);
        resolver_pool.record_timeout(0, Instant::now(), 0.5);
        resolver_pool.record_sent(1);
        let mut counters = RunCounters::default();
        let mut completed_keys = Vec::new();

        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[0],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            false,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        let previous = resolver_pool.state(0).expect("previous resolver state");
        let current = resolver_pool.state(1).expect("current resolver state");
        assert_eq!(previous.sent, 1);
        assert_eq!(previous.answers, 1);
        assert_eq!(previous.timeouts, 1);
        assert_eq!(previous.in_flight, 0);
        assert_eq!(previous.srtt, None);
        assert_eq!(previous.ewma_success, 0.25);
        assert_eq!(current.sent, 1);
        assert_eq!(current.answers, 0);
        assert_eq!(current.in_flight, 0);
        assert_eq!(resolver_pool.total_in_flight, 0);
        assert!(retry_history.is_empty());
    }

    #[test]
    fn recursive_adaptive_success_still_updates_rtt_ewma_and_dynamic_timeout() {
        let nameservers = [Ipv4Addr::new(192, 0, 2, 53)];
        let resolver_lookup = HashMap::from([(nameservers[0], 0)]);
        let key = 23;
        let mut query = recursive_test_query(0, 0);
        query.sent_at = Instant::now() - Duration::from_millis(20);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(query.server_index);
        let config = Config {
            retry_timeout: Duration::from_millis(300),
            adaptive_traffic: true,
            adaptive_dynamic_retry: true,
            adaptive_retry_variance: false,
            adaptive_min_retry: Duration::from_millis(1),
            adaptive_max_retry: Duration::from_millis(100),
            adaptive_retry_rtt_scale: 2.0,
            ..Config::default()
        };
        assert_eq!(
            resolver_pool.retry_timeout(&config, query.server_index),
            config.retry_timeout
        );
        let mut counters = RunCounters::default();
        let mut completed_keys = Vec::new();

        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[0],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            true,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        let state = resolver_pool.state(0).expect("resolver state");
        assert!(state.srtt.is_some());
        assert_eq!(state.ewma_success, 0.75);
        assert_eq!(state.answers, 1);
        assert_eq!(state.in_flight, 0);
        assert_eq!(resolver_pool.total_in_flight, 0);
        let dynamic_timeout = resolver_pool.retry_timeout(&config, query.server_index);
        assert_ne!(dynamic_timeout, config.retry_timeout);
        assert!(dynamic_timeout >= config.adaptive_min_retry);
        assert!(dynamic_timeout <= config.adaptive_max_retry);
    }

    #[test]
    fn recursive_nonadaptive_timeout_ignores_seeded_resolver_rtt() {
        let mut resolver_pool = RecursiveResolverPool::new(1);
        {
            let state = &mut resolver_pool.states[0];
            state.srtt = Some(Duration::from_millis(2));
            state.rtt_variance_nanos = duration_nanos_f64(Duration::from_millis(50)).powi(2);
        }
        let mut config = Config {
            retry_timeout: Duration::from_millis(300),
            adaptive_traffic: false,
            adaptive_dynamic_retry: true,
            adaptive_retry_variance: true,
            adaptive_min_retry: Duration::from_millis(1),
            adaptive_max_retry: Duration::from_millis(100),
            adaptive_retry_rtt_scale: 2.0,
            ..Config::default()
        };

        assert_eq!(
            resolver_pool.retry_timeout(&config, 0),
            config.retry_timeout
        );

        config.adaptive_traffic = true;
        config.adaptive_dynamic_retry = false;
        assert_eq!(
            resolver_pool.retry_timeout(&config, 0),
            config.retry_timeout
        );
    }

    #[test]
    fn recursive_nonadaptive_final_retry_starts_with_balanced_pool() {
        let nameservers = [
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        let resolver_lookup = HashMap::from([(nameservers[0], 0), (nameservers[1], 1)]);
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(0);
        resolver_pool.record_timeout(0, Instant::now(), 0.5);
        assert_eq!(resolver_pool.total_in_flight, 0);
        assert_eq!(resolver_pool.state(0).map(|state| state.in_flight), Some(0));

        let key = 29;
        let domain = "example.com.".to_owned();
        let mut terminal_query = recursive_test_query(0, 1);
        terminal_query.domain = domain.clone();
        let mut pending = RecursivePendingMap::new();
        pending.insert(key, terminal_query);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        retry_history.insert(
            key,
            PreviousAttempt {
                server_index: 0,
                sent_at: Instant::now(),
            },
        );
        let terminal_query = pending.remove(&key).expect("terminal query should exist");
        retry_history.remove(&key);
        let mut queue = vec![domain.clone()];
        let mut queue_head = 1;
        let mut counters = RunCounters::default();
        counters.unique = 1;
        counters.failed = 1;
        counters.failed_timeout = 1;
        counters.processed = 1;
        let mut final_retry_domains = vec![terminal_query.domain];
        assert!(pending.is_empty());
        assert!(retry_history.is_empty());
        requeue_recursive_final_retries(
            &mut queue,
            &mut queue_head,
            &mut None,
            &mut counters,
            &mut final_retry_domains,
            Duration::ZERO,
        );
        assert_eq!(queue, [domain]);
        assert_eq!(queue_head, 0);
        assert_eq!(counters.unique, 0);
        assert_eq!(counters.failed, 0);
        assert_eq!(counters.failed_timeout, 0);
        assert_eq!(counters.processed, 0);

        let query = recursive_test_query(1, 0);
        resolver_pool.record_sent(query.server_index);
        counters.unique += 1;
        let mut completed_keys = Vec::new();
        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[1],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            false,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        let terminal = resolver_pool.state(0).expect("terminal resolver state");
        let final_round = resolver_pool.state(1).expect("final resolver state");
        assert_eq!(terminal.sent, 1);
        assert_eq!(terminal.timeouts, 1);
        assert_eq!(terminal.in_flight, 0);
        assert_eq!(final_round.sent, 1);
        assert_eq!(final_round.answers, 1);
        assert_eq!(final_round.in_flight, 0);
        assert_eq!(resolver_pool.total_in_flight, 0);
        assert_eq!(resolver_pool.total_selections, 2);
        assert_eq!(counters.unique, 1);
        assert_eq!(counters.successful, 1);
        assert_eq!(counters.failed, 0);
        assert_eq!(counters.processed, 1);
    }

    #[test]
    fn recursive_retry_history_prefers_current_attempt_source() {
        let shared_source = Ipv4Addr::new(192, 0, 2, 53);
        let nameservers = [shared_source, shared_source];
        let resolver_lookup = HashMap::from([(shared_source, 0)]);
        let query = recursive_test_query(1, 1);
        let previous = PreviousAttempt {
            server_index: 0,
            sent_at: Instant::now(),
        };

        let resolver_index = recursive_response_resolver_index(
            &query,
            Some(&previous),
            shared_source,
            &nameservers,
            &resolver_lookup,
        );

        assert_eq!(resolver_index, 1);
    }

    #[test]
    fn recursive_retry_history_attributes_immediate_previous_attempt() {
        let nameservers = [
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        let resolver_lookup = HashMap::from([(nameservers[0], 0), (nameservers[1], 1)]);
        let key = 7;
        let query = recursive_test_query(1, 1);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        retry_history.insert(
            key,
            PreviousAttempt {
                server_index: 0,
                sent_at: Instant::now(),
            },
        );
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(query.server_index);
        let mut counters = RunCounters::default();
        let mut completed_keys = Vec::new();

        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[0],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            true,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        assert!(!retry_history.contains_key(&key));
        assert_eq!(resolver_pool.state(0).map(|state| state.answers), Some(1));
        assert_eq!(resolver_pool.state(1).map(|state| state.answers), Some(0));
        assert_eq!(resolver_pool.state(1).map(|state| state.in_flight), Some(0));
    }

    #[test]
    fn recursive_retry_history_unknown_source_falls_back_to_current_attempt() {
        let nameservers = [
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        let resolver_lookup = HashMap::from([(nameservers[0], 0), (nameservers[1], 1)]);
        let query = recursive_test_query(1, 1);
        let previous = PreviousAttempt {
            server_index: 0,
            sent_at: Instant::now(),
        };

        let resolver_index = recursive_response_resolver_index(
            &query,
            Some(&previous),
            Ipv4Addr::new(203, 0, 113, 53),
            &nameservers,
            &resolver_lookup,
        );

        assert_eq!(resolver_index, query.server_index);
    }

    #[test]
    fn recursive_retry_history_fresh_success_attributes_current_attempt() {
        let nameservers = [
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        let resolver_lookup = HashMap::from([(nameservers[0], 0), (nameservers[1], 1)]);
        let key = 11;
        let query = recursive_test_query(1, 0);
        let mut retry_history = RecursiveRetryHistory::with_hasher(BuildIdentityHasher);
        let mut resolver_pool = RecursiveResolverPool::new(nameservers.len());
        resolver_pool.record_sent(query.server_index);
        let mut counters = RunCounters::default();
        let mut completed_keys = Vec::new();

        record_recursive_success(
            &query,
            key,
            &mut retry_history,
            nameservers[1],
            &resolver_lookup,
            &nameservers,
            &mut resolver_pool,
            true,
            &mut counters,
            0.5,
            false,
            &mut completed_keys,
        );

        assert_eq!(resolver_pool.state(0).map(|state| state.answers), Some(0));
        assert_eq!(resolver_pool.state(1).map(|state| state.answers), Some(1));
        assert_eq!(resolver_pool.state(1).map(|state| state.in_flight), Some(0));
    }

    #[test]
    fn recursive_retry_deadline_gate_waits_for_earliest_due() {
        let now = Instant::now();
        let earlier = now + Duration::from_millis(10);
        let earliest = now + Duration::from_millis(20);
        let later = now + Duration::from_millis(30);
        let mut next_retry_due = None;

        assert!(recursive_retry_scan_due(next_retry_due, now));
        include_recursive_retry_due(&mut next_retry_due, earliest);
        assert!(!recursive_retry_scan_due(next_retry_due, now));
        assert!(recursive_retry_scan_due(next_retry_due, earliest));
        include_recursive_retry_due(&mut next_retry_due, later);
        assert_eq!(next_retry_due, Some(earliest));
        include_recursive_retry_due(&mut next_retry_due, earlier);
        assert_eq!(next_retry_due, Some(earlier));
    }

    #[test]
    fn recursive_retry_deadline_refresh_repairs_removed_earliest() {
        let now = Instant::now();
        let earliest = now + Duration::from_millis(10);
        let later = now + Duration::from_millis(20);
        let mut pending = RecursivePendingMap::new();
        let mut first = recursive_test_query(0, 0);
        first.due = earliest;
        let mut second = recursive_test_query(0, 0);
        second.due = later;
        pending.insert(1, first);
        pending.insert(2, second);
        let mut next_retry_due = None;
        include_recursive_retry_due(&mut next_retry_due, earliest);
        include_recursive_retry_due(&mut next_retry_due, later);

        pending.remove(&1);
        assert!(recursive_retry_scan_due(next_retry_due, earliest));
        refresh_recursive_retry_due(&mut next_retry_due, &pending);

        assert_eq!(next_retry_due, Some(later));
        assert!(!recursive_retry_scan_due(next_retry_due, earliest));
    }

    #[test]
    fn recursive_retry_deadline_refresh_tracks_reschedules_and_final_rounds() {
        let now = Instant::now();
        let normal_retry_due = now + Duration::from_millis(300);
        let retry_limit_due = now + Duration::from_millis(25);
        let tx_backpressure_due = now + DEFAULT_DNS_RING_POLL_TIMEOUT;
        let final_round_due = now + Duration::from_millis(400);
        let mut pending = RecursivePendingMap::new();
        let mut query = recursive_test_query(0, 0);
        query.due = normal_retry_due;
        pending.insert(1, query);
        let mut next_retry_due = None;

        refresh_recursive_retry_due(&mut next_retry_due, &pending);
        assert_eq!(next_retry_due, Some(normal_retry_due));

        pending.get_mut(&1).expect("pending query").due = retry_limit_due;
        refresh_recursive_retry_due(&mut next_retry_due, &pending);
        assert_eq!(next_retry_due, Some(retry_limit_due));

        pending.get_mut(&1).expect("pending query").due = tx_backpressure_due;
        refresh_recursive_retry_due(&mut next_retry_due, &pending);
        assert_eq!(next_retry_due, Some(tx_backpressure_due));

        pending.clear();
        refresh_recursive_retry_due(&mut next_retry_due, &pending);
        assert_eq!(next_retry_due, None);

        let mut final_round_query = recursive_test_query(0, 0);
        final_round_query.due = final_round_due;
        include_recursive_retry_due(&mut next_retry_due, final_round_due);
        pending.insert(2, final_round_query);
        assert_eq!(next_retry_due, Some(final_round_due));
    }

    #[derive(Default)]
    struct FakeRecursiveTxQueue {
        send_results: VecDeque<bool>,
        attempted_frames: Vec<Vec<u8>>,
        nonblocking_flushes: std::cell::Cell<usize>,
        synchronous_flushes: std::cell::Cell<usize>,
        events: RefCell<Vec<&'static str>>,
    }

    impl RecursiveTxQueue for FakeRecursiveTxQueue {
        fn try_send_recursive(&mut self, frame: &[u8]) -> Result<bool, XdpScanError> {
            self.events.borrow_mut().push("send");
            self.attempted_frames.push(frame.to_vec());
            Ok(self.send_results.pop_front().unwrap_or(true))
        }

        fn request_recursive_flush(&self) -> Result<(), XdpScanError> {
            self.events.borrow_mut().push("request_flush");
            self.nonblocking_flushes
                .set(self.nonblocking_flushes.get() + 1);
            Ok(())
        }

        fn flush_recursive_and_wait(&self) -> Result<(), XdpScanError> {
            self.events.borrow_mut().push("wait_for_flush");
            self.synchronous_flushes
                .set(self.synchronous_flushes.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn recursive_tx_pool_round_robins_across_active_queues() {
        let mut queues = std::array::from_fn::<_, 4, _>(|_| FakeRecursiveTxQueue::default());
        let mut next_queue = 0;
        let mut touched = [false; 4];

        for frame_id in 0u8..8 {
            assert!(
                submit_recursive_frame(&mut queues, &mut next_queue, &mut touched, &[frame_id],)
                    .expect("frame should queue")
            );
        }

        assert_eq!(queues[0].attempted_frames, [vec![0], vec![4]]);
        assert_eq!(queues[1].attempted_frames, [vec![1], vec![5]]);
        assert_eq!(queues[2].attempted_frames, [vec![2], vec![6]]);
        assert_eq!(queues[3].attempted_frames, [vec![3], vec![7]]);
        assert_eq!(next_queue, 0);
        assert_eq!(touched, [true; 4]);
    }

    #[test]
    fn recursive_tx_pool_flushes_only_touched_queues() {
        let queues = std::array::from_fn::<_, 4, _>(|_| FakeRecursiveTxQueue::default());
        let mut touched = [true, false, true, false];

        flush_touched_recursive_queues(&queues, &mut touched)
            .expect("touched queues should request a flush");

        assert_eq!(
            queues.map(|queue| queue.nonblocking_flushes.get()),
            [1, 0, 1, 0]
        );
        assert_eq!(touched, [false; 4]);
    }

    #[test]
    fn recursive_tx_full_waits_then_retries_frame_once() {
        let mut queues = [FakeRecursiveTxQueue {
            send_results: VecDeque::from([false, false, true]),
            ..FakeRecursiveTxQueue::default()
        }];
        let mut next_queue = 0;
        let mut touched = [false];
        let frame = [0x5a, 0xa5];

        let queued = submit_recursive_frame(&mut queues, &mut next_queue, &mut touched, &frame)
            .expect("ring-full retry should not error");

        assert!(!queued);
        assert_eq!(queues[0].attempted_frames, [frame.to_vec(), frame.to_vec()]);
        assert_eq!(queues[0].synchronous_flushes.get(), 1);
        assert_eq!(
            queues[0].events.borrow().as_slice(),
            ["send", "wait_for_flush", "send"]
        );
        assert_eq!(queues[0].send_results, VecDeque::from([true]));
        assert!(!touched[0]);
    }

    #[test]
    fn recursive_response_from_any_queue_completes_pending_once() {
        let source_port = PUGDNS_MIN_DNS_SOURCE_PORT + 17;
        let dns_id = 0x1234;
        let key = active_query_key(source_port, dns_id);
        let mut pending = RecursivePendingMap::new();
        pending.insert(key, recursive_test_query(0, 0));
        let payload = dns_id.to_be_bytes();
        let response = test_dns_xdp_frame(&payload, source_port, &[]);
        let mut response_queues = [
            Vec::<Vec<u8>>::new(),
            Vec::new(),
            vec![response.clone()],
            vec![response],
        ];
        let mut completed = 0;

        for_each_recursive_queue(&mut response_queues, |queue| {
            for frame in queue.drain(..) {
                let Some(event) = dns_event_from_xdp_frame(&frame) else {
                    continue;
                };
                let Some(response_key) = recursive_event_key(&event) else {
                    continue;
                };
                if pending.remove(&response_key).is_some() {
                    completed += 1;
                }
            }
        });

        assert_eq!(completed, 1);
        assert!(pending.is_empty());
    }
}
