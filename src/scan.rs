use std::collections::{HashMap, VecDeque};
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded, unbounded};
use hickory_proto::rr::RecordType;
use thiserror::Error;

use crate::config::Config;
use crate::dnsmsg::normalize_dns_name;
use crate::input::{DomainSource, InputError};
use crate::output::{OutputError, ResultWriter, ResultWriterSender, WriterResult, WriterStats};
use crate::report::{NetworkCounters, RunCounters};
use crate::resolver::{
    EventedBlockingContinuation, EventedDnsQueryClient, EventedDomainScheduler,
    EventedDomainSchedulerAction, EventedDomainState, EventedQueryCompletion, FastHashSet,
    IterativeResolver, IterativeSnapshot, ResolveError, ResolveOutcome,
};

const JOB_QUEUE_CAPACITY: usize = 8192;
const WORKER_STACK_SIZE: usize = 256 * 1024;
const BLOCKING_ITERATIVE_WORKERS_PER_CPU: usize = 512;
const MAX_BLOCKING_ITERATIVE_WORKERS: usize = 8192;
const EVENTED_COMPLETION_DRAIN_LIMIT: usize = 4096;
const EVENTED_EMPTY_POLLS_BEFORE_YIELD: usize = 64;
const EVENTED_EMPTY_POLLS_BEFORE_SLEEP: usize = 1024;
const EVENTED_IDLE_SLEEP: Duration = Duration::from_micros(50);
const MAX_EVENTED_INFLIGHT_LIMIT: usize = 65_536;
const EVENTED_FALLBACK_WORKERS_PER_CPU: usize = 256;
const MAX_EVENTED_FALLBACK_WORKERS: usize = 4096;

/// Scan result returned by a pugdns run.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// Domain counters.
    pub counters: RunCounters,
    /// Network counters.
    pub network: NetworkCounters,
    /// Output writer counters.
    pub writer: WriterStats,
    /// Iterative resolver counters.
    pub iterative: IterativeSnapshot,
}

/// Scanner errors.
#[derive(Debug, Error)]
pub enum ScanError {
    /// Domain input failed.
    #[error("{0}")]
    Input(#[from] InputError),
    /// Output writer failed.
    #[error("{0}")]
    Output(#[from] OutputError),
    /// Worker thread panicked.
    #[error("worker thread panicked")]
    WorkerPanic,
    /// Worker thread could not be spawned.
    #[error("spawning worker thread: {0}")]
    WorkerSpawn(String),
}

/// Run iterative scanning with the AF_XDP-backed resolver.
///
/// # Arguments
///
/// * `config` - Runtime configuration.
/// * `source` - Domain source.
/// * `total_domains` - Input domain count for metrics.
/// * `resolver` - Iterative resolver configured with the AF_XDP query engine.
///
/// # Returns
///
/// Scan counters and writer stats.
///
/// # Errors
///
/// Returns `ScanError` for input, output, or worker failures.
pub fn run_iterative_scan_with_resolver(
    config: &mut Config,
    source: DomainSource,
    total_domains: usize,
    resolver: Arc<IterativeResolver>,
) -> Result<ScanResult, ScanError> {
    let output_disabled = config.output_file.is_empty() && config.skip_codes.is_empty();
    let writer = if output_disabled {
        None
    } else {
        Some(ResultWriter::start(config)?)
    };
    let writer_sender = writer.as_ref().and_then(ResultWriter::sender);
    let (job_tx, job_rx) = bounded::<String>(JOB_QUEUE_CAPACITY);
    let worker_count = effective_worker_count(config);
    let visited_capacity = config.iterative_max_depth.saturating_add(16);

    let mut handles = Vec::with_capacity(worker_count);
    for worker_index in 0..worker_count {
        let job_rx = job_rx.clone();
        let writer_sender = writer_sender.clone();
        let resolver = Arc::clone(&resolver);
        let handle = thread::Builder::new()
            .name(format!("pugdns-iterative-{worker_index}"))
            .stack_size(WORKER_STACK_SIZE)
            .spawn(move || {
                let mut stats = BlockingWorkerStats::default();
                let mut visited = fast_hashset_with_capacity(visited_capacity);
                for fqdn in job_rx {
                    let result = resolver.resolve_normalized_with_fast_visited(
                        &fqdn,
                        RecordType::A,
                        &mut visited,
                    );
                    match result {
                        Ok(outcome) => {
                            let outcome_network = outcome.network;
                            let mut writer_failed = false;
                            if let Some(writer_sender) = &writer_sender {
                                if writer_sender
                                    .send(WriterResult::new(fqdn, outcome.message))
                                    .is_err()
                                {
                                    writer_failed = true;
                                }
                            }
                            stats.record_success_network(outcome_network, writer_failed);
                        }
                        Err(error) => {
                            stats.record_failure(&error);
                        }
                    }
                }
                stats
            })
            .map_err(|source| ScanError::WorkerSpawn(source.to_string()))?;
        handles.push(handle);
    }
    drop(job_rx);

    let mut unique = 0u64;
    let feed_result = if blocking_suffix_round_robin_enabled() {
        match collect_unique_domains(source, total_domains) {
            Ok(domains) => {
                unique = domains.len() as u64;
                let ordered = round_robin_by_scheduling_suffix(domains);
                feed_domains(ordered, &job_tx)
            }
            Err(source) => Err(source),
        }
    } else {
        let mut seen = fast_hashset_with_capacity(total_domains.min(1_000_000));
        source.for_each(|domain| {
            let fqdn = normalize_dns_name(&domain);
            if fqdn == "." || !seen.insert(fqdn.clone()) {
                return Ok(());
            }
            unique = unique.saturating_add(1);
            job_tx.send(fqdn).map_err(|_| worker_stopped_error())
        })
    };
    drop(job_tx);

    let mut counters = RunCounters {
        input: total_domains,
        unique,
        ..RunCounters::default()
    };
    let mut network = NetworkCounters::default();
    for handle in handles {
        let stats = handle.join().map_err(|_| ScanError::WorkerPanic)?;
        stats.merge_into(&mut counters, &mut network);
    }
    resolver.stop_background_address_workers();
    write_discovered_ns_records(&resolver, &writer_sender);
    drop(writer_sender);
    let writer_stats = if let Some(writer) = writer {
        writer.finish()?
    } else {
        WriterStats {
            saved: counters.successful,
            ns_saved: 0,
            skipped: 0,
            errors: 0,
        }
    };
    feed_result?;

    Ok(ScanResult {
        counters,
        network,
        writer: writer_stats,
        iterative: resolver.snapshot(),
    })
}

/// Run iterative scanning with an evented DNS transport and scheduler.
///
/// # Arguments
///
/// * `config` - Runtime configuration.
/// * `source` - Domain source.
/// * `total_domains` - Input domain count for metrics.
/// * `resolver` - Iterative resolver used for cache state and blocking fallback.
/// * `client` - Evented DNS transport drained by the scanner.
///
/// # Returns
///
/// Scan counters and writer stats.
///
/// # Errors
///
/// Returns `ScanError` for input, output, or resolver failures.
pub fn run_evented_iterative_scan_with_resolver<C>(
    config: &mut Config,
    source: DomainSource,
    total_domains: usize,
    resolver: Arc<IterativeResolver>,
    client: &C,
) -> Result<ScanResult, ScanError>
where
    C: EventedDnsQueryClient + ?Sized,
{
    let mut queue = VecDeque::with_capacity(total_domains.min(1_000_000));
    let mut seen = fast_hashset_with_capacity(total_domains.min(1_000_000));
    let feed_result = source.for_each(|domain| {
        let fqdn = normalize_dns_name(&domain);
        if fqdn != "." && seen.insert(fqdn.clone()) {
            queue.push_back(fqdn);
        }
        Ok(())
    });
    if let Err(source) = feed_result {
        resolver.stop_background_address_workers();
        return Err(ScanError::Input(source));
    }

    let output_disabled = config.output_file.is_empty() && config.skip_codes.is_empty();
    let writer = if output_disabled {
        None
    } else {
        match ResultWriter::start(config) {
            Ok(writer) => Some(writer),
            Err(source) => {
                resolver.stop_background_address_workers();
                return Err(ScanError::Output(source));
            }
        }
    };
    let writer_sender = writer.as_ref().and_then(ResultWriter::sender);
    let (fallback_tx, fallback_rx) = unbounded::<BlockingFallbackJob>();
    let (fallback_result_tx, fallback_result_rx) = unbounded::<BlockingFallbackResult>();
    let fallback_handles = match start_blocking_fallback_workers(
        Arc::clone(&resolver),
        evented_fallback_worker_count(config),
        config.iterative_max_depth.saturating_add(16),
        fallback_rx,
        fallback_result_tx,
    ) {
        Ok(handles) => handles,
        Err(source) => {
            resolver.stop_background_address_workers();
            return Err(source);
        }
    };
    let counters = AtomicCounters::default();
    counters.unique.store(queue.len() as u64, Ordering::Relaxed);
    let mut network = NetworkCounters::default();
    let window = evented_inflight_limit(config);
    let mut scheduler = EventedDomainScheduler::with_capacity(window);
    let mut domains =
        HashMap::<u64, String, ahash::RandomState>::with_capacity_and_hasher(
            window,
            ahash::RandomState::new(),
        );
    let mut completions = Vec::with_capacity(EVENTED_COMPLETION_DRAIN_LIMIT);
    let mut empty_polls = 0usize;
    let mut pending_fallbacks = 0usize;

    while !queue.is_empty() || !scheduler.is_empty() || pending_fallbacks > 0 {
        drain_blocking_fallback_results(
            &fallback_result_rx,
            &writer_sender,
            &counters,
            &mut network,
            &mut pending_fallbacks,
        );

        while scheduler.len() < window {
            let Some(fqdn) = queue.pop_front() else {
                break;
            };
            submit_evented_domain(
                &resolver,
                client,
                &mut scheduler,
                &mut domains,
                &counters,
                fqdn,
            );
        }

        completions.clear();
        client.drain_evented(&mut completions, EVENTED_COMPLETION_DRAIN_LIMIT);
        if completions.is_empty() {
            let expired = expire_evented_domains(
                &resolver,
                &mut scheduler,
                &mut domains,
                &fallback_tx,
                &writer_sender,
                &counters,
                &mut network,
                &mut pending_fallbacks,
            );
            if expired == 0 && (!scheduler.is_empty() || pending_fallbacks > 0) {
                wait_for_evented_completion(&mut empty_polls);
            }
            continue;
        }
        empty_polls = 0;

        for completion in completions.drain(..) {
            complete_evented_domain(
                &resolver,
                client,
                &mut scheduler,
                &mut domains,
                &fallback_tx,
                &writer_sender,
                &counters,
                &mut network,
                &mut pending_fallbacks,
                completion,
            );
        }
        expire_evented_domains(
            &resolver,
            &mut scheduler,
            &mut domains,
            &fallback_tx,
            &writer_sender,
            &counters,
            &mut network,
            &mut pending_fallbacks,
        );
    }

    resolver.stop_background_address_workers();
    drop(fallback_tx);
    for handle in fallback_handles {
        handle.join().map_err(|_| ScanError::WorkerPanic)?;
    }
    write_discovered_ns_records(&resolver, &writer_sender);
    drop(writer_sender);
    let writer_stats = if let Some(writer) = writer {
        writer.finish()?
    } else {
        WriterStats {
            saved: counters.successful.load(Ordering::Relaxed),
            ns_saved: 0,
            skipped: 0,
            errors: 0,
        }
    };

    Ok(ScanResult {
        counters: counters.snapshot(total_domains),
        network,
        writer: writer_stats,
        iterative: resolver.snapshot(),
    })
}

fn write_discovered_ns_records(
    resolver: &IterativeResolver,
    writer_sender: &Option<ResultWriterSender>,
) {
    let Some(writer_sender) = writer_sender else {
        return;
    };
    for record in resolver.discovered_ns_records() {
        let _ = writer_sender.send_discovered_ns(record);
    }
}

fn submit_evented_domain<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    counters: &AtomicCounters,
    fqdn: String,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let state = match EventedDomainState::start(resolver, &fqdn, RecordType::A) {
        Ok(state) => state,
        Err(source) => {
            record_failure(counters, &source);
            return;
        }
    };
    match scheduler.submit(resolver, client, state) {
        Ok(handle) => {
            domains.insert(handle.sequence(), fqdn);
        }
        Err(source) => {
            record_failure(counters, &source);
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn complete_evented_domain<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    fallback_tx: &Sender<BlockingFallbackJob>,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
    completion: EventedQueryCompletion,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let sequence = completion.sequence;
    let Some(action) = scheduler.complete(resolver, client, completion) else {
        return;
    };
    handle_evented_scheduler_action(
        fallback_tx,
        domains,
        writer_sender,
        counters,
        network,
        pending_fallbacks,
        sequence,
        action,
    );
}

#[expect(clippy::too_many_arguments)]
fn handle_evented_scheduler_action(
    fallback_tx: &Sender<BlockingFallbackJob>,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
    sequence: u64,
    action: Result<EventedDomainSchedulerAction, ResolveError>,
) {
    let Some(fqdn) = domains.remove(&sequence) else {
        return;
    };
    match action {
        Ok(EventedDomainSchedulerAction::Complete(outcome)) => {
            record_success(counters, network, writer_sender, fqdn, outcome);
        }
        Ok(EventedDomainSchedulerAction::Pending(handle)) => {
            domains.insert(handle.sequence(), fqdn);
        }
        Ok(EventedDomainSchedulerAction::NeedsBlockingResolver(continuation)) => {
            queue_blocking_continuation(
                fallback_tx,
                counters,
                network,
                pending_fallbacks,
                fqdn,
                continuation,
            );
        }
        Err(_source) => {
            queue_blocking_fallback(
                fallback_tx,
                counters,
                network,
                pending_fallbacks,
                fqdn,
                NetworkCounters::default(),
            );
        }
    }
}

fn expire_evented_domains(
    resolver: &IterativeResolver,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    fallback_tx: &Sender<BlockingFallbackJob>,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
) -> usize {
    let mut expired = 0usize;
    let now = Instant::now();
    while let Some((sequence, action)) = scheduler.expire_due(resolver, now) {
        expired = expired.saturating_add(1);
        handle_evented_scheduler_action(
            fallback_tx,
            domains,
            writer_sender,
            counters,
            network,
            pending_fallbacks,
            sequence,
            action,
        );
    }
    expired
}

fn queue_blocking_fallback(
    fallback_tx: &Sender<BlockingFallbackJob>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
    fqdn: String,
    base_network: NetworkCounters,
) {
    let job = BlockingFallbackJob {
        fqdn,
        work: BlockingFallbackWork::Restart { base_network },
    };
    if fallback_tx.send(job).is_ok() {
        *pending_fallbacks = pending_fallbacks.saturating_add(1);
        return;
    }
    let error = ResolveError::Transport("blocking fallback workers stopped".to_owned());
    add_network(network, base_network);
    record_failure(counters, &error);
}

fn queue_blocking_continuation(
    fallback_tx: &Sender<BlockingFallbackJob>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
    fqdn: String,
    continuation: EventedBlockingContinuation,
) {
    let completed_network = continuation.network();
    let job = BlockingFallbackJob {
        fqdn,
        work: BlockingFallbackWork::Resume(continuation),
    };
    if fallback_tx.send(job).is_ok() {
        *pending_fallbacks = pending_fallbacks.saturating_add(1);
        return;
    }
    let error = ResolveError::Transport("blocking fallback workers stopped".to_owned());
    add_network(network, completed_network);
    record_failure(counters, &error);
}

fn drain_blocking_fallback_results(
    fallback_result_rx: &Receiver<BlockingFallbackResult>,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
) -> usize {
    let mut drained = 0usize;
    loop {
        let result = match fallback_result_rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => return drained,
        };
        *pending_fallbacks = pending_fallbacks.saturating_sub(1);
        drained = drained.saturating_add(1);
        match result.result {
            Ok(mut outcome) => {
                add_network(&mut outcome.network, result.base_network);
                record_success(counters, network, writer_sender, result.fqdn, outcome);
            }
            Err(source) => {
                add_network(network, result.base_network);
                record_failure(counters, &source);
            }
        }
    }
}

fn record_success(
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    writer_sender: &Option<ResultWriterSender>,
    fqdn: String,
    outcome: ResolveOutcome,
) {
    add_network(network, outcome.network);
    counters.successful.fetch_add(1, Ordering::Relaxed);
    if let Some(writer_sender) = writer_sender
        && writer_sender
            .send(WriterResult::new(fqdn, outcome.message))
            .is_err()
    {
        counters.failed.fetch_add(1, Ordering::Relaxed);
    }
    counters.processed.fetch_add(1, Ordering::Relaxed);
}

fn record_failure(counters: &AtomicCounters, error: &ResolveError) {
    counters.record_failure(error);
    counters.processed.fetch_add(1, Ordering::Relaxed);
}

fn effective_worker_count(config: &Config) -> usize {
    let requested = config.iterative_workers;
    let parallelism = thread::available_parallelism().map_or(1, usize::from);
    requested.clamp(
        1,
        parallelism
            .saturating_mul(BLOCKING_ITERATIVE_WORKERS_PER_CPU)
            .clamp(128, MAX_BLOCKING_ITERATIVE_WORKERS),
    )
}

fn evented_inflight_limit(config: &Config) -> usize {
    let configured = if config.inflight_limit == 0 {
        config.max_batch_size
    } else {
        config.inflight_limit
    };
    configured.max(1).min(MAX_EVENTED_INFLIGHT_LIMIT)
}

fn evented_fallback_worker_count(config: &Config) -> usize {
    let parallelism = thread::available_parallelism().map_or(1, usize::from);
    let ceiling = parallelism
        .saturating_mul(EVENTED_FALLBACK_WORKERS_PER_CPU)
        .clamp(1, MAX_EVENTED_FALLBACK_WORKERS);
    config.iterative_workers.max(1).min(ceiling)
}

fn fast_hashset_with_capacity<T>(capacity: usize) -> FastHashSet<T>
where
    T: Eq + std::hash::Hash,
{
    FastHashSet::with_capacity_and_hasher(capacity, ahash::RandomState::new())
}

fn collect_unique_domains(
    source: DomainSource,
    total_domains: usize,
) -> Result<Vec<String>, InputError> {
    let mut seen = fast_hashset_with_capacity(total_domains.min(1_000_000));
    let mut domains = Vec::with_capacity(total_domains.min(1_000_000));
    source.for_each(|domain| {
        let fqdn = normalize_dns_name(&domain);
        if fqdn != "." && seen.insert(fqdn.clone()) {
            domains.push(fqdn);
        }
        Ok(())
    })?;
    Ok(domains)
}

fn feed_domains(domains: Vec<String>, job_tx: &Sender<String>) -> Result<(), InputError> {
    for fqdn in domains {
        job_tx.send(fqdn).map_err(|_| worker_stopped_error())?;
    }
    Ok(())
}

fn round_robin_by_scheduling_suffix(domains: Vec<String>) -> Vec<String> {
    let mut group_indexes =
        HashMap::<String, usize, ahash::RandomState>::with_capacity_and_hasher(
            domains.len().min(1_000_000),
            ahash::RandomState::new(),
        );
    let mut groups = Vec::<VecDeque<String>>::new();
    let mut active = Vec::new();
    for domain in domains {
        let key = scheduling_suffix_key(&domain).to_owned();
        match group_indexes.entry(key) {
            Entry::Occupied(entry) => {
                groups[*entry.get()].push_back(domain);
            }
            Entry::Vacant(entry) => {
                let index = groups.len();
                active.push(index);
                groups.push(VecDeque::from([domain]));
                entry.insert(index);
            }
        }
    }

    let mut ordered = Vec::with_capacity(groups.iter().map(VecDeque::len).sum());
    let mut head = 0usize;
    while head < active.len() {
        let index = active[head];
        head += 1;
        let Some(group) = groups.get_mut(index) else {
            continue;
        };
        let Some(domain) = group.pop_front() else {
            continue;
        };
        ordered.push(domain);
        if !group.is_empty() {
            active.push(index);
        }
    }
    ordered
}

fn scheduling_suffix_key(fqdn: &str) -> &str {
    let trimmed = fqdn.trim_end_matches('.');
    let Some(last_dot) = trimmed.rfind('.') else {
        return fqdn;
    };
    let start = trimmed[..last_dot]
        .rfind('.')
        .map_or(0, |index| index + 1);
    &fqdn[start..]
}

fn blocking_suffix_round_robin_enabled() -> bool {
    parse_blocking_suffix_round_robin_enabled(
        std::env::var("PUGDNS_BLOCKING_SUFFIX_ROUND_ROBIN")
            .ok()
            .as_deref(),
    )
}

fn parse_blocking_suffix_round_robin_enabled(value: Option<&str>) -> bool {
    match value {
        Some("0" | "false" | "FALSE" | "no" | "off") => false,
        Some("1" | "true" | "TRUE" | "yes" | "on") | None => true,
        Some(_) => true,
    }
}

fn worker_stopped_error() -> InputError {
    InputError::ReadFile {
        path: "domain source".to_owned(),
        source: std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "scanner workers stopped",
        ),
    }
}

fn add_network(target: &mut NetworkCounters, source: NetworkCounters) {
    target.tx_packets = target.tx_packets.saturating_add(source.tx_packets);
    target.rx_packets = target.rx_packets.saturating_add(source.rx_packets);
    target.tx_bytes = target.tx_bytes.saturating_add(source.tx_bytes);
    target.rx_bytes = target.rx_bytes.saturating_add(source.rx_bytes);
    target.tx_drops = target.tx_drops.saturating_add(source.tx_drops);
}

fn add_run_counters(target: &mut RunCounters, source: RunCounters) {
    target.input = target.input.saturating_add(source.input);
    target.unique = target.unique.saturating_add(source.unique);
    target.processed = target.processed.saturating_add(source.processed);
    target.successful = target.successful.saturating_add(source.successful);
    target.failed = target.failed.saturating_add(source.failed);
    target.failed_timeout = target
        .failed_timeout
        .saturating_add(source.failed_timeout);
    target.failed_no_authorities = target
        .failed_no_authorities
        .saturating_add(source.failed_no_authorities);
    target.failed_empty_referral = target
        .failed_empty_referral
        .saturating_add(source.failed_empty_referral);
    target.failed_depth_exceeded = target
        .failed_depth_exceeded
        .saturating_add(source.failed_depth_exceeded);
    target.failed_transport = target
        .failed_transport
        .saturating_add(source.failed_transport);
    target.failed_message = target
        .failed_message
        .saturating_add(source.failed_message);
}

fn record_run_failure(counters: &mut RunCounters, error: &ResolveError) {
    counters.failed = counters.failed.saturating_add(1);
    match error {
        ResolveError::Timeout => {
            counters.failed_timeout = counters.failed_timeout.saturating_add(1);
        }
        ResolveError::NoAuthorities(_) => {
            counters.failed_no_authorities =
                counters.failed_no_authorities.saturating_add(1);
        }
        ResolveError::EmptyReferral(_) => {
            counters.failed_empty_referral =
                counters.failed_empty_referral.saturating_add(1);
        }
        ResolveError::DepthExceeded(_) => {
            counters.failed_depth_exceeded =
                counters.failed_depth_exceeded.saturating_add(1);
        }
        ResolveError::Transport(_) => {
            counters.failed_transport = counters.failed_transport.saturating_add(1);
        }
        ResolveError::Message(_) => {
            counters.failed_message = counters.failed_message.saturating_add(1);
        }
    }
}

fn wait_for_evented_completion(empty_polls: &mut usize) {
    *empty_polls = empty_polls.saturating_add(1);
    if *empty_polls >= EVENTED_EMPTY_POLLS_BEFORE_SLEEP {
        thread::sleep(EVENTED_IDLE_SLEEP);
        *empty_polls = 0;
    } else if *empty_polls >= EVENTED_EMPTY_POLLS_BEFORE_YIELD {
        thread::yield_now();
    } else {
        std::hint::spin_loop();
    }
}

#[derive(Debug, Default)]
struct BlockingWorkerStats {
    counters: RunCounters,
    network: NetworkCounters,
}

impl BlockingWorkerStats {
    fn record_success_network(&mut self, network: NetworkCounters, writer_failed: bool) {
        add_network(&mut self.network, network);
        self.counters.successful = self.counters.successful.saturating_add(1);
        if writer_failed {
            self.counters.failed = self.counters.failed.saturating_add(1);
        }
        self.counters.processed = self.counters.processed.saturating_add(1);
    }

    fn record_failure(&mut self, error: &ResolveError) {
        record_run_failure(&mut self.counters, error);
        self.counters.processed = self.counters.processed.saturating_add(1);
    }

    fn merge_into(self, counters: &mut RunCounters, network: &mut NetworkCounters) {
        add_run_counters(counters, self.counters);
        add_network(network, self.network);
    }
}

#[derive(Debug)]
struct BlockingFallbackJob {
    fqdn: String,
    work: BlockingFallbackWork,
}

#[derive(Debug)]
enum BlockingFallbackWork {
    Restart { base_network: NetworkCounters },
    Resume(EventedBlockingContinuation),
}

#[derive(Debug)]
struct BlockingFallbackResult {
    fqdn: String,
    base_network: NetworkCounters,
    result: Result<ResolveOutcome, ResolveError>,
}

fn start_blocking_fallback_workers(
    resolver: Arc<IterativeResolver>,
    worker_count: usize,
    visited_capacity: usize,
    receiver: Receiver<BlockingFallbackJob>,
    sender: Sender<BlockingFallbackResult>,
) -> Result<Vec<thread::JoinHandle<()>>, ScanError> {
    let mut handles = Vec::with_capacity(worker_count);
    for worker_index in 0..worker_count {
        let resolver = Arc::clone(&resolver);
        let receiver = receiver.clone();
        let sender = sender.clone();
        let handle = thread::Builder::new()
            .name(format!("pugdns-evented-fallback-{worker_index}"))
            .stack_size(WORKER_STACK_SIZE)
            .spawn(move || {
                let mut visited = fast_hashset_with_capacity(visited_capacity);
                for job in receiver {
                    let (base_network, result) = match job.work {
                        BlockingFallbackWork::Restart { base_network } => (
                            base_network,
                            resolver.resolve_with_fast_visited(
                                &job.fqdn,
                                RecordType::A,
                                &mut visited,
                            ),
                        ),
                        BlockingFallbackWork::Resume(continuation) => (
                            NetworkCounters::default(),
                            resolver
                                .resolve_evented_blocking_continuation(continuation, &mut visited),
                        ),
                    };
                    if sender
                        .send(BlockingFallbackResult {
                            fqdn: job.fqdn,
                            base_network,
                            result,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .map_err(|source| ScanError::WorkerSpawn(source.to_string()))?;
        handles.push(handle);
    }
    Ok(handles)
}

#[derive(Debug, Default)]
struct AtomicCounters {
    unique: AtomicU64,
    processed: AtomicU64,
    successful: AtomicU64,
    failed: AtomicU64,
    failed_timeout: AtomicU64,
    failed_no_authorities: AtomicU64,
    failed_empty_referral: AtomicU64,
    failed_depth_exceeded: AtomicU64,
    failed_transport: AtomicU64,
    failed_message: AtomicU64,
}

impl AtomicCounters {
    fn record_failure(&self, error: &ResolveError) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        match error {
            ResolveError::Timeout => {
                self.failed_timeout.fetch_add(1, Ordering::Relaxed);
            }
            ResolveError::NoAuthorities(_) => {
                self.failed_no_authorities.fetch_add(1, Ordering::Relaxed);
            }
            ResolveError::EmptyReferral(_) => {
                self.failed_empty_referral.fetch_add(1, Ordering::Relaxed);
            }
            ResolveError::DepthExceeded(_) => {
                self.failed_depth_exceeded.fetch_add(1, Ordering::Relaxed);
            }
            ResolveError::Transport(_) => {
                self.failed_transport.fetch_add(1, Ordering::Relaxed);
            }
            ResolveError::Message(_) => {
                self.failed_message.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self, input: usize) -> RunCounters {
        RunCounters {
            input,
            unique: self.unique.load(Ordering::Relaxed),
            processed: self.processed.load(Ordering::Relaxed),
            successful: self.successful.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            failed_timeout: self.failed_timeout.load(Ordering::Relaxed),
            failed_no_authorities: self.failed_no_authorities.load(Ordering::Relaxed),
            failed_empty_referral: self.failed_empty_referral.load(Ordering::Relaxed),
            failed_depth_exceeded: self.failed_depth_exceeded.load(Ordering::Relaxed),
            failed_transport: self.failed_transport.load(Ordering::Relaxed),
            failed_message: self.failed_message.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{A, NS};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;
    use crate::resolver::{
        DnsQueryClient, EventedAuthorityHandle, EventedDnsQueryClient, EventedQueryCompletion,
        ResolveOutcome, ServerBatch,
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

    #[test]
    fn blocking_worker_stats_merge_local_results() {
        let mut stats = BlockingWorkerStats::default();
        stats.record_success_network(
            NetworkCounters {
                tx_packets: 2,
                rx_packets: 1,
                tx_bytes: 120,
                rx_bytes: 80,
                tx_drops: 0,
            },
            false,
        );
        stats.record_success_network(
            NetworkCounters {
                tx_packets: 3,
                rx_packets: 1,
                tx_bytes: 180,
                rx_bytes: 90,
                tx_drops: 1,
            },
            true,
        );
        stats.record_failure(&ResolveError::Timeout);

        let mut counters = RunCounters {
            input: 3,
            unique: 3,
            ..RunCounters::default()
        };
        let mut network = NetworkCounters::default();
        stats.merge_into(&mut counters, &mut network);

        assert_eq!(counters.input, 3);
        assert_eq!(counters.unique, 3);
        assert_eq!(counters.processed, 3);
        assert_eq!(counters.successful, 2);
        assert_eq!(counters.failed, 2);
        assert_eq!(counters.failed_timeout, 1);
        assert_eq!(network.tx_packets, 5);
        assert_eq!(network.rx_packets, 2);
        assert_eq!(network.tx_bytes, 300);
        assert_eq!(network.rx_bytes, 170);
        assert_eq!(network.tx_drops, 1);
    }

    #[test]
    fn suffix_round_robin_interleaves_duplicate_second_level_domains() {
        let input = vec![
            "a.one.example.".to_owned(),
            "b.one.example.".to_owned(),
            "c.one.example.".to_owned(),
            "a.two.example.".to_owned(),
            "b.two.example.".to_owned(),
            "a.other.test.".to_owned(),
        ];

        let ordered = round_robin_by_scheduling_suffix(input);

        assert_eq!(
            ordered,
            vec![
                "a.one.example.",
                "a.two.example.",
                "a.other.test.",
                "b.one.example.",
                "b.two.example.",
                "c.one.example.",
            ]
        );
    }

    #[test]
    fn suffix_round_robin_is_enabled_unless_explicitly_disabled() {
        assert!(parse_blocking_suffix_round_robin_enabled(None));
        assert!(parse_blocking_suffix_round_robin_enabled(Some("1")));
        assert!(parse_blocking_suffix_round_robin_enabled(Some("true")));
        assert!(!parse_blocking_suffix_round_robin_enabled(Some("0")));
        assert!(!parse_blocking_suffix_round_robin_enabled(Some("false")));
        assert!(!parse_blocking_suffix_round_robin_enabled(Some("off")));
    }

    #[derive(Debug, Default)]
    struct ImmediateEventedClient {
        next_sequence: AtomicU64,
        completions: Mutex<VecDeque<EventedQueryCompletion>>,
        submissions: AtomicU64,
    }

    impl EventedDnsQueryClient for ImmediateEventedClient {
        fn submit_many_normalized_owned_with_timeout(
            &self,
            _servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit(qname, qtype)
        }

        fn submit_many_normalized_owned_plain_with_timeout(
            &self,
            _servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit(qname, qtype)
        }

        fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .pop_front()
        }
    }

    impl ImmediateEventedClient {
        fn submit(
            &self,
            qname: &str,
            qtype: RecordType,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            self.submissions.fetch_add(1, Ordering::Relaxed);
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .push_back(EventedQueryCompletion {
                    sequence,
                    result: Ok(answer_outcome(qname, qtype)),
                });
            Ok(EventedAuthorityHandle::new(sequence))
        }

        fn submissions(&self) -> u64 {
            self.submissions.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn evented_iterative_scan_completes_domains_without_blocking_workers() {
        let mut config = Config {
            resolve_mode: "iterative".to_owned(),
            output_file: String::new(),
            iterative_qname_minimize: false,
            iterative_workers: 2,
            inflight_limit: 2,
            max_batch_size: 2,
            ..Config::default()
        };
        let resolver = Arc::new(IterativeResolver::with_client(
            &config,
            Arc::new(TimeoutClient),
        ));
        let client = ImmediateEventedClient::default();
        let source = DomainSource::inline(vec![
            "www.example.com".to_owned(),
            "www.example.com.".to_owned(),
            "api.example.com".to_owned(),
        ]);

        let result = run_evented_iterative_scan_with_resolver(
            &mut config,
            source,
            3,
            resolver,
            &client,
        )
        .expect("evented scan should complete");

        assert_eq!(client.submissions(), 2);
        assert_eq!(result.counters.input, 3);
        assert_eq!(result.counters.unique, 2);
        assert_eq!(result.counters.processed, 2);
        assert_eq!(result.counters.successful, 2);
        assert_eq!(result.counters.failed, 0);
        assert_eq!(result.network.tx_bytes, 64);
        assert_eq!(result.network.rx_bytes, 128);
        assert_eq!(result.writer.saved, 2);
    }

    #[test]
    fn evented_iterative_scan_drains_while_blocking_fallback_runs() {
        let second_drained = Arc::new(AtomicBool::new(false));
        let mut config = Config {
            resolve_mode: "iterative".to_owned(),
            output_file: String::new(),
            iterative_qname_minimize: false,
            iterative_workers: 2,
            inflight_limit: 2,
            max_batch_size: 2,
            ..Config::default()
        };
        let resolver = Arc::new(IterativeResolver::with_client(
            &config,
            Arc::new(GatedFallbackClient {
                second_drained: Arc::clone(&second_drained),
            }),
        ));
        let client = OneAtATimeEventedClient::new(second_drained);
        let source = DomainSource::inline(vec![
            "fallback.example.com".to_owned(),
            "ok.example.com".to_owned(),
        ]);

        let result = run_evented_iterative_scan_with_resolver(
            &mut config,
            source,
            2,
            resolver,
            &client,
        )
        .expect("evented scan should complete");

        assert_eq!(result.counters.processed, 2);
        assert_eq!(result.counters.successful, 2);
        assert_eq!(result.counters.failed, 0);
        assert_eq!(result.network.tx_bytes, 51);
        assert_eq!(result.network.rx_bytes, 102);
    }

    #[test]
    fn evented_iterative_scan_resumes_no_glue_fallback_without_restarting_domain() {
        let mut config = Config {
            resolve_mode: "iterative".to_owned(),
            output_file: String::new(),
            iterative_qname_minimize: false,
            iterative_workers: 1,
            inflight_limit: 1,
            max_batch_size: 1,
            ..Config::default()
        };
        let resolver = Arc::new(IterativeResolver::with_client(
            &config,
            Arc::new(ResumeOnlyFallbackClient),
        ));
        let client = NoGlueReferralEventedClient::default();
        let source = DomainSource::inline(vec!["www.child.example".to_owned()]);

        let result = run_evented_iterative_scan_with_resolver(
            &mut config,
            source,
            1,
            resolver,
            &client,
        )
        .expect("evented scan should complete");

        assert_eq!(result.counters.processed, 1);
        assert_eq!(result.counters.successful, 1);
        assert_eq!(result.counters.failed, 0);
        assert_eq!(result.writer.saved, 1);
    }

    #[test]
    fn evented_inflight_limit_preserves_network_concurrency() {
        let config = Config {
            iterative_workers: 128,
            max_batch_size: 524_288,
            inflight_limit: 524_288,
            ..Config::default()
        };

        assert_eq!(evented_inflight_limit(&config), MAX_EVENTED_INFLIGHT_LIMIT);
    }

    #[test]
    fn evented_inflight_limit_honors_smaller_configured_limit() {
        let config = Config {
            max_batch_size: 524_288,
            inflight_limit: 512,
            ..Config::default()
        };

        assert_eq!(evented_inflight_limit(&config), 512);
    }

    fn answer_outcome(qname: &str, qtype: RecordType) -> ResolveOutcome {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name(qname), qtype));
        message.metadata.authoritative = true;
        message.add_answer(Record::from_rdata(
            test_name(qname),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        ResolveOutcome {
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
        }
    }

    fn referral_outcome(qname: &str, qtype: RecordType) -> ResolveOutcome {
        let mut message = Message::new(2, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name(qname), qtype));
        message.add_authority(Record::from_rdata(
            test_name("example.com."),
            300,
            RData::NS(NS(test_name("ns1.example.com."))),
        ));
        ResolveOutcome {
            message,
            network: NetworkCounters {
                tx_packets: 1,
                rx_packets: 1,
                tx_bytes: 11,
                rx_bytes: 22,
                tx_drops: 0,
            },
            responder: Some(Ipv4Addr::new(192, 0, 2, 53)),
            rtt: Some(Duration::from_millis(1)),
        }
    }

    #[derive(Debug)]
    struct GatedFallbackClient {
        second_drained: Arc<AtomicBool>,
    }

    impl DnsQueryClient for GatedFallbackClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            let started = Instant::now();
            while !self.second_drained.load(Ordering::Relaxed) {
                if started.elapsed() >= Duration::from_millis(50) {
                    return Err(ResolveError::Timeout);
                }
                thread::yield_now();
            }
            let mut outcome = answer_outcome(qname, qtype);
            outcome.network = NetworkCounters {
                tx_packets: 1,
                rx_packets: 1,
                tx_bytes: 8,
                rx_bytes: 16,
                tx_drops: 0,
            };
            Ok(outcome)
        }
    }

    #[derive(Debug)]
    struct ResumeOnlyFallbackClient;

    impl DnsQueryClient for ResumeOnlyFallbackClient {
        fn query_many(
            &self,
            servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            if qname == "ns1.child.example." && qtype == RecordType::A {
                return Ok(answer_outcome(qname, qtype));
            }
            if qname == "www.child.example."
                && qtype == RecordType::A
                && servers == [Ipv4Addr::new(192, 0, 2, 53)]
            {
                return Ok(answer_outcome(qname, qtype));
            }
            Err(ResolveError::Timeout)
        }
    }

    #[derive(Debug, Default)]
    struct NoGlueReferralEventedClient {
        next_sequence: AtomicU64,
        completions: Mutex<VecDeque<EventedQueryCompletion>>,
    }

    impl NoGlueReferralEventedClient {
        fn submit(
            &self,
            qname: &str,
            qtype: RecordType,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .push_back(EventedQueryCompletion {
                    sequence,
                    result: Ok(no_glue_referral_outcome(qname, qtype)),
                });
            Ok(EventedAuthorityHandle::new(sequence))
        }
    }

    impl EventedDnsQueryClient for NoGlueReferralEventedClient {
        fn submit_many_normalized_owned_with_timeout(
            &self,
            _servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit(qname, qtype)
        }

        fn submit_many_normalized_owned_plain_with_timeout(
            &self,
            _servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit(qname, qtype)
        }

        fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .pop_front()
        }
    }

    fn no_glue_referral_outcome(qname: &str, qtype: RecordType) -> ResolveOutcome {
        let mut message = Message::new(3, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name(qname), qtype));
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            300,
            RData::NS(NS(test_name("ns1.child.example."))),
        ));
        ResolveOutcome {
            message,
            network: NetworkCounters {
                tx_packets: 1,
                rx_packets: 1,
                tx_bytes: 13,
                rx_bytes: 26,
                tx_drops: 0,
            },
            responder: Some(Ipv4Addr::new(198, 41, 0, 4)),
            rtt: Some(Duration::from_millis(1)),
        }
    }

    #[derive(Debug)]
    struct QueuedCompletion {
        completion: EventedQueryCompletion,
        mark_second_drained: bool,
    }

    #[derive(Debug)]
    struct OneAtATimeEventedClient {
        next_sequence: AtomicU64,
        completions: Mutex<VecDeque<QueuedCompletion>>,
        second_drained: Arc<AtomicBool>,
    }

    impl OneAtATimeEventedClient {
        fn new(second_drained: Arc<AtomicBool>) -> Self {
            Self {
                next_sequence: AtomicU64::new(0),
                completions: Mutex::new(VecDeque::new()),
                second_drained,
            }
        }

        fn submit(
            &self,
            qname: &str,
            qtype: RecordType,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            let is_fallback = qname == "fallback.example.com.";
            let result = if is_fallback {
                referral_outcome(qname, qtype)
            } else {
                answer_outcome(qname, qtype)
            };
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .push_back(QueuedCompletion {
                    completion: EventedQueryCompletion {
                        sequence,
                        result: Ok(result),
                    },
                    mark_second_drained: !is_fallback,
                });
            Ok(EventedAuthorityHandle::new(sequence))
        }
    }

    impl EventedDnsQueryClient for OneAtATimeEventedClient {
        fn submit_many_normalized_owned_with_timeout(
            &self,
            _servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit(qname, qtype)
        }

        fn submit_many_normalized_owned_plain_with_timeout(
            &self,
            _servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit(qname, qtype)
        }

        fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
            let queued = self
                .completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .pop_front()?;
            if queued.mark_second_drained {
                self.second_drained.store(true, Ordering::Relaxed);
            }
            Some(queued.completion)
        }

        fn drain_evented(
            &self,
            output: &mut Vec<EventedQueryCompletion>,
            _limit: usize,
        ) -> usize {
            let Some(completion) = self.try_recv_evented() else {
                return 0;
            };
            output.push(completion);
            1
        }
    }

    fn test_name(value: &str) -> Name {
        Name::from_ascii(value).expect("test DNS name should parse")
    }
}
