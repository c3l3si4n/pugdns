use std::cmp::Ordering as CmpOrdering;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded, unbounded};
use hickory_proto::rr::RecordType;
use thiserror::Error;

#[cfg(test)]
use std::sync::Mutex;

use crate::authority_budget::{
    AuthorityBudgetConfig, AuthorityBudgetMetrics, AuthorityBudgetSet, BudgetDecision,
};
use crate::config::Config;
use crate::dnsmsg::normalize_dns_name;
use crate::input::{DomainSource, InputError};
use crate::output::{OutputError, ResultWriter, ResultWriterSender, WriterResult, WriterStats};
use crate::report::{NetworkCounters, RunCounters};
#[cfg(test)]
use crate::resolver::EventedAuthorityHandle;
use crate::resolver::{
    EventedAuthorityRequest, EventedBlockingContinuation, EventedDnsQueryClient,
    EventedDomainDeferredAction, EventedDomainScheduler, EventedDomainSchedulerAction,
    EventedDomainState, EventedQueryCompletion, FastHashSet, IterativeResolver, IterativeSnapshot,
    ResolveError, ResolveOutcome, ServerBatch,
};

const JOB_QUEUE_CAPACITY: usize = 8192;
const WORKER_STACK_SIZE: usize = 256 * 1024;
const BLOCKING_ITERATIVE_WORKERS_PER_CPU: usize = 512;
const MAX_BLOCKING_ITERATIVE_WORKERS: usize = 8192;
const EVENTED_COMPLETION_DRAIN_LIMIT: usize = 4096;
const EVENTED_EMPTY_POLLS_BEFORE_YIELD: usize = 64;
const EVENTED_EMPTY_POLLS_BEFORE_SLEEP: usize = 1024;
const EVENTED_IDLE_SLEEP: Duration = Duration::from_micros(50);
const FUSED_TAIL_STALL_TIMEOUT: Duration = Duration::from_secs(2);
const FUSED_BLOCKING_FALLBACK_STALL_TIMEOUT: Duration = Duration::from_secs(60);
const FUSED_BUDGET_DELAY_BACKLOG_MULTIPLIER: usize = 8;
const MAX_EVENTED_INFLIGHT_LIMIT: usize = 65_536;
const EVENTED_FALLBACK_WORKERS_PER_CPU: usize = 32;
const MAX_EVENTED_FALLBACK_WORKERS: usize = 512;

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
    /// Blocking fallback jobs stopped making progress.
    #[error("{0} blocking fallback jobs stalled")]
    BlockingFallbackStalled(usize),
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
    resolver.start_background_address_workers();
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
    let query_type = RecordType::from(config.query_type);

    let mut handles = Vec::with_capacity(worker_count);
    let mut progress = ProgressReporter::start(
        config,
        total_domains,
        "iterative-legacy",
        worker_count as u64,
    );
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
                        query_type,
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
    progress.tick(ProgressSnapshot {
        processed: 0,
        successful: 0,
        failed: 0,
        queued: 0,
        active: JOB_QUEUE_CAPACITY as u64,
        fallback: 0,
        budget_waiting: 0,
        tx_packets: 0,
        rx_packets: 0,
    });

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
    progress.finish(ProgressSnapshot::from_run_counters(
        &counters, &network, 0, 0, 0, 0,
    ));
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
    resolver.start_background_address_workers();
    let query_type = RecordType::from(config.query_type);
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
        query_type,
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
    let mut progress =
        ProgressReporter::start(config, total_domains, "iterative-evented", window as u64);
    let mut scheduler = EventedDomainScheduler::with_capacity(window);
    let mut domains = HashMap::<u64, String, ahash::RandomState>::with_capacity_and_hasher(
        window,
        ahash::RandomState::new(),
    );
    let mut completions = Vec::with_capacity(EVENTED_COMPLETION_DRAIN_LIMIT);
    let mut empty_polls = 0usize;
    let mut pending_fallbacks = 0usize;

    while !queue.is_empty() || !scheduler.is_empty() || pending_fallbacks > 0 {
        progress.tick(ProgressSnapshot::from_atomic(
            &counters,
            &network,
            queue.len() as u64,
            scheduler.len() as u64,
            pending_fallbacks as u64,
            0,
        ));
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
            if let Some(outcome) = resolver.cached_nxdomain(&fqdn, query_type) {
                record_success(&counters, &mut network, &writer_sender, fqdn, outcome);
                continue;
            }
            submit_evented_domain(
                &resolver,
                client,
                &mut scheduler,
                &mut domains,
                &counters,
                query_type,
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
    progress.finish(ProgressSnapshot::from_atomic(
        &counters,
        &network,
        queue.len() as u64,
        scheduler.len() as u64,
        pending_fallbacks as u64,
        0,
    ));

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

/// Run iterative scanning with a fused coordinator-style event loop.
///
/// This path keeps evented AF_XDP completions, domain scheduling, and inline
/// continuation fallback in the scanner thread. It does not spawn the blocking
/// fallback worker pool used by the rollback evented engine.
///
/// # Arguments
///
/// * `config` - Runtime configuration.
/// * `source` - Domain source.
/// * `total_domains` - Input domain count for metrics.
/// * `resolver` - Iterative resolver used for cache state and inline fallback.
/// * `client` - Evented DNS transport drained by the scanner.
///
/// # Returns
///
/// Scan counters and writer stats.
///
/// # Errors
///
/// Returns `ScanError` for input, output, or resolver failures.
pub fn run_fused_iterative_scan_with_resolver<C>(
    config: &mut Config,
    source: DomainSource,
    total_domains: usize,
    resolver: Arc<IterativeResolver>,
    client: &C,
) -> Result<ScanResult, ScanError>
where
    C: EventedDnsQueryClient + ?Sized,
{
    resolver.start_background_address_workers();
    let query_type = RecordType::from(config.query_type);
    let domains = collect_unique_domains(source, total_domains)?;
    let domains = if fused_suffix_round_robin_enabled() {
        round_robin_by_scheduling_suffix(domains)
    } else {
        domains
    };
    let mut queue = VecDeque::from(domains);

    let output_disabled = config.output_file.is_empty() && config.skip_codes.is_empty();
    let writer = if output_disabled {
        None
    } else {
        Some(ResultWriter::start(config)?)
    };
    let writer_sender = writer.as_ref().and_then(ResultWriter::sender);
    let (fallback_tx, fallback_rx) = unbounded::<BlockingFallbackJob>();
    let (fallback_result_tx, fallback_result_rx) = unbounded::<BlockingFallbackResult>();
    let fallback_handles = start_blocking_fallback_workers(
        Arc::clone(&resolver),
        evented_fallback_worker_count(config),
        config.iterative_max_depth.saturating_add(16),
        query_type,
        fallback_rx,
        fallback_result_tx,
    )?;
    let counters = AtomicCounters::default();
    counters.unique.store(queue.len() as u64, Ordering::Relaxed);
    let mut network = NetworkCounters::default();
    let window = fused_domain_window(config);
    let mut progress =
        ProgressReporter::start(config, total_domains, "iterative-fused", window as u64);
    let mut scheduler = EventedDomainScheduler::with_capacity(window);
    let mut domains = HashMap::<u64, String, ahash::RandomState>::with_capacity_and_hasher(
        window,
        ahash::RandomState::new(),
    );
    let mut authority_budgets = FusedAuthorityBudgets::new(config);
    let max_budget_delays = fused_budget_delay_backlog(window);
    let mut budget_delays = BinaryHeap::<FusedBudgetDelay>::with_capacity(max_budget_delays);
    let mut budget_delay_order = 0u64;
    let mut completions = Vec::with_capacity(EVENTED_COMPLETION_DRAIN_LIMIT);
    let mut empty_polls = 0usize;
    let mut pending_fallbacks = 0usize;
    let mut loops = 0u64;
    let mut admitted = 0u64;
    let mut blocking_resumes = 0u64;
    let inline_restarts = 0u64;
    let mut last_processed = 0u64;
    let mut last_processed_at = Instant::now();

    while !queue.is_empty()
        || !scheduler.is_empty()
        || !budget_delays.is_empty()
        || pending_fallbacks > 0
    {
        loops = loops.saturating_add(1);
        drain_blocking_fallback_results(
            &fallback_result_rx,
            &writer_sender,
            &counters,
            &mut network,
            &mut pending_fallbacks,
        );
        let processed = counters.processed.load(Ordering::Relaxed);
        if processed != last_processed {
            last_processed = processed;
            last_processed_at = Instant::now();
        }
        if fused_blocking_fallbacks_stalled(
            queue.is_empty(),
            scheduler.is_empty(),
            budget_delays.is_empty(),
            pending_fallbacks,
            last_processed_at.elapsed(),
        ) {
            return Err(ScanError::BlockingFallbackStalled(pending_fallbacks));
        }
        submit_ready_fused_budget_delays(
            &resolver,
            client,
            &mut scheduler,
            &mut domains,
            &mut authority_budgets,
            &mut budget_delays,
            &mut budget_delay_order,
            &writer_sender,
            &counters,
            &mut network,
            window,
        );
        while scheduler.len() < window && budget_delays.len() < max_budget_delays {
            let Some(fqdn) = queue.pop_front() else {
                break;
            };
            if let Some(outcome) = resolver.cached_nxdomain(&fqdn, query_type) {
                record_success(&counters, &mut network, &writer_sender, fqdn, outcome);
                continue;
            }
            submit_fused_domain(
                &resolver,
                client,
                &mut scheduler,
                &mut domains,
                &mut authority_budgets,
                &mut budget_delays,
                &mut budget_delay_order,
                &counters,
                query_type,
                fqdn,
            );
            admitted = admitted.saturating_add(1);
        }
        progress.tick(ProgressSnapshot::from_atomic(
            &counters,
            &network,
            queue.len() as u64,
            scheduler.len() as u64,
            pending_fallbacks as u64,
            budget_delays.len() as u64,
        ));

        completions.clear();
        drain_evented_client(client, &mut completions, EVENTED_COMPLETION_DRAIN_LIMIT);
        if completions.is_empty() {
            let expired = expire_fused_domains(
                &resolver,
                client,
                &mut scheduler,
                &mut domains,
                &mut authority_budgets,
                &mut budget_delays,
                &mut budget_delay_order,
                &writer_sender,
                &counters,
                &mut network,
                &fallback_tx,
                &mut pending_fallbacks,
                &mut blocking_resumes,
            );
            if expired == 0
                && queue.is_empty()
                && pending_fallbacks == 0
                && !scheduler.is_empty()
                && last_processed_at.elapsed() >= FUSED_TAIL_STALL_TIMEOUT
            {
                force_timeout_fused_tail(
                    &resolver,
                    &mut scheduler,
                    &mut domains,
                    &mut authority_budgets,
                    &counters,
                    &mut last_processed,
                    &mut last_processed_at,
                );
            } else if expired == 0 && scheduler.is_empty() && pending_fallbacks == 0 {
                wait_for_fused_budget_delay(&budget_delays);
            } else if expired == 0 && (!scheduler.is_empty() || pending_fallbacks > 0) {
                wait_for_evented_completion(&mut empty_polls);
            }
            continue;
        }
        empty_polls = 0;

        for completion in completions.drain(..) {
            complete_fused_domain(
                &resolver,
                client,
                &mut scheduler,
                &mut domains,
                &mut authority_budgets,
                &mut budget_delays,
                &mut budget_delay_order,
                &writer_sender,
                &counters,
                &mut network,
                &fallback_tx,
                &mut pending_fallbacks,
                &mut blocking_resumes,
                completion,
            );
        }
        expire_fused_domains(
            &resolver,
            client,
            &mut scheduler,
            &mut domains,
            &mut authority_budgets,
            &mut budget_delays,
            &mut budget_delay_order,
            &writer_sender,
            &counters,
            &mut network,
            &fallback_tx,
            &mut pending_fallbacks,
            &mut blocking_resumes,
        );
    }
    progress.finish(ProgressSnapshot::from_atomic(
        &counters,
        &network,
        queue.len() as u64,
        scheduler.len() as u64,
        pending_fallbacks as u64,
        budget_delays.len() as u64,
    ));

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
    let mut iterative = resolver.snapshot();
    iterative.fused_loop_iterations = loops;
    iterative.fused_domains_admitted = admitted;
    iterative.fused_blocking_resumes = blocking_resumes;
    iterative.fused_inline_restarts = inline_restarts;
    let budget_metrics = authority_budgets.metrics();
    iterative.authority_budget_admitted = budget_metrics.admitted;
    iterative.authority_budget_delayed = budget_metrics.delayed;
    iterative.authority_budget_denied = budget_metrics.denied;
    iterative.authority_budget_ip_in_flight_high_water = budget_metrics.ip_in_flight_high_water;
    iterative.authority_budget_prefix_in_flight_high_water =
        budget_metrics.prefix_in_flight_high_water;
    iterative.authority_budget_zone_in_flight_high_water = budget_metrics.zone_in_flight_high_water;

    Ok(ScanResult {
        counters: counters.snapshot(total_domains),
        network,
        writer: writer_stats,
        iterative,
    })
}

struct ProgressReporter {
    enabled: bool,
    verbose: bool,
    label: &'static str,
    total: u64,
    window: u64,
    started: Instant,
    interval: Duration,
    next_due: Instant,
    last_at: Instant,
    last_processed: u64,
    last_changed_at: Instant,
}

#[derive(Debug, Clone, Copy, Default)]
struct ProgressSnapshot {
    processed: u64,
    successful: u64,
    failed: u64,
    queued: u64,
    active: u64,
    fallback: u64,
    budget_waiting: u64,
    tx_packets: u64,
    rx_packets: u64,
}

impl ProgressSnapshot {
    fn from_atomic(
        counters: &AtomicCounters,
        network: &NetworkCounters,
        queued: u64,
        active: u64,
        fallback: u64,
        budget_waiting: u64,
    ) -> Self {
        Self {
            processed: counters.processed.load(Ordering::Relaxed),
            successful: counters.successful.load(Ordering::Relaxed),
            failed: counters.failed.load(Ordering::Relaxed),
            queued,
            active,
            fallback,
            budget_waiting,
            tx_packets: network.tx_packets,
            rx_packets: network.rx_packets,
        }
    }

    fn from_run_counters(
        counters: &RunCounters,
        network: &NetworkCounters,
        queued: u64,
        active: u64,
        fallback: u64,
        budget_waiting: u64,
    ) -> Self {
        Self {
            processed: counters.processed,
            successful: counters.successful,
            failed: counters.failed,
            queued,
            active,
            fallback,
            budget_waiting,
            tx_packets: network.tx_packets,
            rx_packets: network.rx_packets,
        }
    }
}

impl ProgressReporter {
    fn start(config: &Config, total_domains: usize, label: &'static str, window: u64) -> Self {
        let enabled = !config.quiet && config.progress != "none";
        let interval = progress_interval(&config.stats_interval);
        let now = Instant::now();
        let reporter = Self {
            enabled,
            verbose: config.verbose,
            label,
            total: total_domains as u64,
            window,
            started: now,
            interval,
            next_due: now + interval,
            last_at: now,
            last_processed: 0,
            last_changed_at: now,
        };
        if reporter.enabled {
            eprintln!("Scanning {total_domains} domains using {label} mode...");
            if reporter.verbose {
                eprintln!(
                    "Progress details: window={} interval={}",
                    window,
                    HumanDuration(interval),
                );
            }
        }
        reporter
    }

    fn tick(&mut self, snapshot: ProgressSnapshot) {
        if !self.enabled || Instant::now() < self.next_due {
            return;
        }
        let now = Instant::now();
        self.emit("progress", snapshot, now);
        self.next_due = now + self.interval;
        self.last_at = now;
        if snapshot.processed != self.last_processed {
            self.last_changed_at = now;
        }
        self.last_processed = snapshot.processed;
    }

    fn finish(&mut self, snapshot: ProgressSnapshot) {
        if self.enabled {
            let now = Instant::now();
            self.emit("complete", snapshot, now);
            self.next_due = now + self.interval;
            self.last_at = now;
            if snapshot.processed != self.last_processed {
                self.last_changed_at = now;
            }
            self.last_processed = snapshot.processed;
        }
    }

    fn emit(&self, phase: &'static str, snapshot: ProgressSnapshot, now: Instant) {
        let elapsed = now.duration_since(self.started).as_secs_f64().max(0.001);
        let recent_elapsed = now.duration_since(self.last_at).as_secs_f64().max(0.001);
        let recent_processed = snapshot.processed.saturating_sub(self.last_processed);
        let total_rate = snapshot.processed as f64 / elapsed;
        let recent_rate = recent_processed as f64 / recent_elapsed;
        let pending = snapshot
            .active
            .saturating_add(snapshot.fallback)
            .saturating_add(snapshot.budget_waiting);
        let idle_for = if recent_processed == 0 && pending > 0 {
            now.duration_since(self.last_changed_at)
        } else {
            Duration::ZERO
        };
        let percent = if self.total == 0 {
            100.0
        } else {
            (snapshot.processed as f64 * 100.0 / self.total as f64).min(100.0)
        };
        eprintln!(
            "{}: {}/{} ({:.1}%) · {:.0}/s · ok {} · failed {} · elapsed {}",
            if phase == "complete" {
                "Complete"
            } else {
                "Progress"
            },
            snapshot.processed,
            self.total,
            percent,
            total_rate,
            snapshot.successful,
            snapshot.failed,
            HumanDuration(now.duration_since(self.started)),
        );
        if self.verbose {
            eprintln!(
                "Details: engine={} recent={:.0}/s queued={} pending={} active={} fallback={} budget_waiting={} window={} tx={} rx={} idle_for={}",
                self.label,
                recent_rate,
                snapshot.queued,
                pending,
                snapshot.active,
                snapshot.fallback,
                snapshot.budget_waiting,
                self.window,
                snapshot.tx_packets,
                snapshot.rx_packets,
                HumanDuration(idle_for),
            );
        }
    }
}

fn progress_interval(value: &str) -> Duration {
    humantime::parse_duration(value)
        .ok()
        .filter(|duration| *duration > Duration::ZERO)
        .unwrap_or_else(|| Duration::from_secs(2))
}

struct HumanDuration(Duration);

impl fmt::Display for HumanDuration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        humantime::format_duration(self.0).fmt(formatter)
    }
}

#[derive(Debug, Clone)]
struct BudgetLease {
    servers: ServerBatch,
    zone: String,
}

#[derive(Debug)]
struct FusedAuthorityBudgets {
    budgets: AuthorityBudgetSet,
    leases: HashMap<u64, BudgetLease, ahash::RandomState>,
}

#[derive(Debug)]
enum FusedBudgetAdmission {
    Admitted(BudgetLease),
    Delayed(Duration),
    Denied,
}

impl FusedAuthorityBudgets {
    fn new(config: &Config) -> Self {
        Self {
            budgets: AuthorityBudgetSet::new(
                AuthorityBudgetConfig::from_config(config),
                Instant::now(),
            ),
            leases: HashMap::with_hasher(ahash::RandomState::new()),
        }
    }

    fn admit(&mut self, request: &EventedAuthorityRequest, now: Instant) -> FusedBudgetAdmission {
        let zone = request.cut_name();
        let requested = request.authority_servers().len();
        let minimum_partial = requested.min(2);
        let mut admitted = ServerBatch::new();
        let mut delay = Duration::ZERO;
        let mut denied = 0usize;
        for server in request.authority_servers() {
            match self.budgets.admit(*server, zone, now) {
                BudgetDecision::Admitted => admitted.push(*server),
                BudgetDecision::Denied => {
                    denied = denied.saturating_add(1);
                }
                BudgetDecision::Delayed(next_delay) => {
                    delay = delay.max(next_delay);
                }
            }
        }
        if !admitted.is_empty() && (delay == Duration::ZERO || admitted.len() >= minimum_partial) {
            return FusedBudgetAdmission::Admitted(BudgetLease {
                servers: admitted,
                zone: zone.to_owned(),
            });
        }
        if delay > Duration::ZERO {
            self.cancel_servers(&admitted, zone);
            return FusedBudgetAdmission::Delayed(delay);
        }
        if !admitted.is_empty() {
            return FusedBudgetAdmission::Admitted(BudgetLease {
                servers: admitted,
                zone: zone.to_owned(),
            });
        }
        if denied > 0 {
            return FusedBudgetAdmission::Denied;
        }
        FusedBudgetAdmission::Admitted(BudgetLease {
            servers: admitted,
            zone: zone.to_owned(),
        })
    }

    fn track(&mut self, sequence: u64, lease: BudgetLease) {
        self.leases.insert(sequence, lease);
    }

    fn release_sequence(&mut self, sequence: u64) {
        if let Some(lease) = self.leases.remove(&sequence) {
            self.release_lease(&lease);
        }
    }

    fn release_lease(&mut self, lease: &BudgetLease) {
        self.release_servers(&lease.servers, &lease.zone);
    }

    fn cancel_lease(&mut self, lease: &BudgetLease) {
        self.cancel_servers(&lease.servers, &lease.zone);
    }

    fn metrics(&self) -> AuthorityBudgetMetrics {
        self.budgets.metrics()
    }

    fn release_servers(&mut self, servers: &ServerBatch, zone: &str) {
        for server in servers {
            self.budgets.release(*server, zone);
        }
    }

    fn cancel_servers(&mut self, servers: &ServerBatch, zone: &str) {
        for server in servers {
            self.budgets.cancel(*server, zone);
        }
    }
}

#[derive(Debug)]
struct FusedBudgetDelay {
    fqdn: String,
    state: EventedDomainState,
    ready_at: Instant,
    order: u64,
    origin: FusedSubmitOrigin,
}

impl PartialEq for FusedBudgetDelay {
    fn eq(&self, other: &Self) -> bool {
        self.ready_at == other.ready_at && self.order == other.order
    }
}

impl Eq for FusedBudgetDelay {}

impl PartialOrd for FusedBudgetDelay {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for FusedBudgetDelay {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .ready_at
            .cmp(&self.ready_at)
            .then_with(|| other.order.cmp(&self.order))
    }
}

#[derive(Debug, Clone, Copy)]
enum FusedSubmitOrigin {
    Initial,
    Continuation,
}

#[cfg(test)]
struct BudgetedEventedClient<'a, C>
where
    C: EventedDnsQueryClient + ?Sized,
{
    inner: &'a C,
    budgets: Mutex<AuthorityBudgetSet>,
    pending: Mutex<HashMap<u64, BudgetLease, ahash::RandomState>>,
    ready: Mutex<VecDeque<EventedQueryCompletion>>,
}

#[cfg(test)]
impl<'a, C> BudgetedEventedClient<'a, C>
where
    C: EventedDnsQueryClient + ?Sized,
{
    fn new(inner: &'a C, config: AuthorityBudgetConfig) -> Self {
        Self {
            inner,
            budgets: Mutex::new(AuthorityBudgetSet::new(config, Instant::now())),
            pending: Mutex::new(HashMap::with_hasher(ahash::RandomState::new())),
            ready: Mutex::new(VecDeque::new()),
        }
    }

    fn submit_budgeted(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
        edns_enabled: bool,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        self.admit_servers(&servers, qname)?;
        let result = if edns_enabled {
            self.inner.submit_many_normalized_owned_with_timeout(
                servers.clone(),
                qname,
                qtype,
                recursion_desired,
                timeout,
            )
        } else {
            self.inner.submit_many_normalized_owned_plain_with_timeout(
                servers.clone(),
                qname,
                qtype,
                recursion_desired,
                timeout,
            )
        };
        match result {
            Ok(handle) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(
                        handle.sequence(),
                        BudgetLease {
                            servers,
                            zone: qname.to_owned(),
                        },
                    );
                Ok(handle)
            }
            Err(source) => {
                self.cancel_servers(&servers, qname);
                Err(source)
            }
        }
    }

    fn admit_servers(&self, servers: &ServerBatch, zone: &str) -> Result<(), ResolveError> {
        if servers.is_empty() {
            return Ok(());
        }
        let mut admitted = ServerBatch::new();
        let mut next_index = 0usize;
        loop {
            let mut delay = Duration::ZERO;
            {
                let mut budgets = self
                    .budgets
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let now = Instant::now();
                for server in servers.iter().skip(next_index) {
                    match budgets.admit(*server, zone, now) {
                        BudgetDecision::Admitted => {
                            admitted.push(*server);
                            next_index = next_index.saturating_add(1);
                        }
                        BudgetDecision::Denied => {
                            for released in &admitted {
                                budgets.cancel(*released, zone);
                            }
                            return Err(ResolveError::NoAuthorities(zone.to_owned()));
                        }
                        BudgetDecision::Delayed(next_delay) => {
                            delay = delay.max(next_delay);
                            break;
                        }
                    }
                }
                if next_index == servers.len() {
                    return Ok(());
                }
            }
            if self.drain_inner_completions(EVENTED_COMPLETION_DRAIN_LIMIT) == 0 {
                thread::sleep(delay.min(Duration::from_millis(1)));
            } else {
                thread::yield_now();
            }
        }
    }

    fn release_servers(&self, servers: &ServerBatch, zone: &str) {
        let mut budgets = self
            .budgets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for server in servers {
            budgets.release(*server, zone);
        }
    }

    fn cancel_servers(&self, servers: &ServerBatch, zone: &str) {
        let mut budgets = self
            .budgets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for server in servers {
            budgets.cancel(*server, zone);
        }
    }

    fn release_sequence(&self, sequence: u64) {
        let lease = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&sequence);
        if let Some(lease) = lease {
            self.release_servers(&lease.servers, &lease.zone);
        }
    }

    fn drain_inner_completions(&self, limit: usize) -> usize {
        let mut ready = self
            .ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let start_len = ready.len();
        for _ in 0..limit {
            let Some(completion) = self.inner.try_recv_evented() else {
                break;
            };
            self.release_sequence(completion.sequence);
            ready.push_back(completion);
        }
        ready.len() - start_len
    }
}

#[cfg(test)]
impl<C> EventedDnsQueryClient for BudgetedEventedClient<'_, C>
where
    C: EventedDnsQueryClient + ?Sized,
{
    fn submit_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        self.submit_budgeted(servers, qname, qtype, recursion_desired, timeout, true)
    }

    fn submit_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        self.submit_budgeted(servers, qname, qtype, recursion_desired, timeout, false)
    }

    fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
        if let Some(completion) = self
            .ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
        {
            return Some(completion);
        }
        let completion = self.inner.try_recv_evented()?;
        self.release_sequence(completion.sequence);
        Some(completion)
    }
}

fn drain_evented_client<C>(
    client: &C,
    completions: &mut Vec<EventedQueryCompletion>,
    limit: usize,
) -> usize
where
    C: EventedDnsQueryClient + ?Sized,
{
    let start_len = completions.len();
    for _ in 0..limit {
        let Some(completion) = client.try_recv_evented() else {
            break;
        };
        completions.push(completion);
    }
    completions.len() - start_len
}

#[expect(clippy::too_many_arguments)]
fn submit_ready_fused_budget_delays<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    budget_delays: &mut BinaryHeap<FusedBudgetDelay>,
    budget_delay_order: &mut u64,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    window: usize,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let now = Instant::now();
    while scheduler.len() < window {
        if budget_delays
            .peek()
            .is_none_or(|delayed| delayed.ready_at > now)
        {
            break;
        }
        let mut delayed = budget_delays
            .pop()
            .expect("budget delay was present after peek");
        // A sibling's registry probe may have proven this name nonexistent
        // while it waited for authority budget.
        if let Some(outcome) = delayed.state.cached_nxdomain(resolver) {
            record_success(counters, network, writer_sender, delayed.fqdn, outcome);
            continue;
        }
        if let Err(source) = delayed.state.refresh_current_request(resolver) {
            handle_fused_submit_error(counters, delayed.origin, &source);
            continue;
        }
        submit_fused_state(
            resolver,
            client,
            scheduler,
            domains,
            authority_budgets,
            budget_delays,
            budget_delay_order,
            counters,
            delayed.fqdn,
            delayed.state,
            delayed.origin,
        );
    }
}

#[expect(clippy::too_many_arguments)]
fn submit_fused_domain<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    budget_delays: &mut BinaryHeap<FusedBudgetDelay>,
    budget_delay_order: &mut u64,
    counters: &AtomicCounters,
    query_type: RecordType,
    fqdn: String,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let state = match EventedDomainState::start(resolver, &fqdn, query_type) {
        Ok(state) => state,
        Err(source) => {
            record_failure(counters, &source);
            return;
        }
    };
    submit_fused_state(
        resolver,
        client,
        scheduler,
        domains,
        authority_budgets,
        budget_delays,
        budget_delay_order,
        counters,
        fqdn,
        state,
        FusedSubmitOrigin::Initial,
    );
}

#[expect(clippy::too_many_arguments)]
fn submit_fused_state<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    budget_delays: &mut BinaryHeap<FusedBudgetDelay>,
    budget_delay_order: &mut u64,
    counters: &AtomicCounters,
    fqdn: String,
    mut state: EventedDomainState,
    origin: FusedSubmitOrigin,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    if let Err(source) = state.prepare_current_request_for_submit(resolver) {
        handle_fused_submit_error(counters, origin, &source);
        return;
    }
    let request = state.current_request();
    let original_server_count = request.authority_servers().len();
    let cut_name = request.cut_name().to_owned();
    let lease = match authority_budgets.admit(request, Instant::now()) {
        FusedBudgetAdmission::Admitted(lease) => lease,
        FusedBudgetAdmission::Delayed(delay) => {
            let order = *budget_delay_order;
            *budget_delay_order = order.wrapping_add(1);
            budget_delays.push(FusedBudgetDelay {
                fqdn,
                state,
                ready_at: Instant::now() + delay.max(Duration::from_micros(1)),
                order,
                origin,
            });
            return;
        }
        FusedBudgetAdmission::Denied => {
            let source = ResolveError::NoAuthorities(cut_name);
            handle_fused_submit_error(counters, origin, &source);
            return;
        }
    };
    if lease.servers.len() != original_server_count {
        state.restrict_current_request_servers(lease.servers.clone());
    }

    match scheduler.submit(resolver, client, state) {
        Ok(handle) => {
            authority_budgets.track(handle.sequence(), lease);
            domains.insert(handle.sequence(), fqdn);
        }
        Err(source) => {
            authority_budgets.cancel_lease(&lease);
            handle_fused_submit_error(counters, origin, &source);
        }
    }
}

fn handle_fused_submit_error(
    counters: &AtomicCounters,
    origin: FusedSubmitOrigin,

    source: &ResolveError,
) {
    match origin {
        FusedSubmitOrigin::Initial => record_failure(counters, source),
        FusedSubmitOrigin::Continuation => record_failure(counters, source),
    }
}
fn fused_blocking_fallbacks_stalled(
    queue_empty: bool,
    scheduler_empty: bool,
    budget_delays_empty: bool,
    pending_fallbacks: usize,
    stalled_for: Duration,
) -> bool {
    queue_empty
        && scheduler_empty
        && budget_delays_empty
        && pending_fallbacks > 0
        && stalled_for >= FUSED_BLOCKING_FALLBACK_STALL_TIMEOUT
}

fn wait_for_fused_budget_delay(budget_delays: &BinaryHeap<FusedBudgetDelay>) {
    let Some(next_ready) = budget_delays.peek().map(|delayed| delayed.ready_at) else {
        thread::yield_now();
        return;
    };
    let wait = next_ready.saturating_duration_since(Instant::now());
    if wait == Duration::ZERO {
        thread::yield_now();
    } else {
        thread::sleep(wait.min(Duration::from_millis(1)));
    }
}

/// Emit every NS record discovered while walking iterative authorities.
///
/// The per-domain JSONL result only carries the NS records present in that
/// domain's final response. Referrals seen at the root, the TLD and any
/// intermediate zone cut are visible nowhere else, so drain the resolver's
/// deduplicated set once the scan has finished.
///
/// # Arguments
///
/// * `resolver` - Resolver whose authority walk collected the records.
/// * `writer_sender` - Result writer handle, absent when output is disabled.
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
    query_type: RecordType,
    fqdn: String,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let state = match EventedDomainState::start(resolver, &fqdn, query_type) {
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

#[expect(clippy::too_many_arguments)]
fn complete_fused_domain<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    budget_delays: &mut BinaryHeap<FusedBudgetDelay>,
    budget_delay_order: &mut u64,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    fallback_tx: &Sender<BlockingFallbackJob>,
    pending_fallbacks: &mut usize,
    blocking_resumes: &mut u64,
    completion: EventedQueryCompletion,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let sequence = completion.sequence;
    authority_budgets.release_sequence(sequence);
    let Some(action) = scheduler.complete_deferred(resolver, completion) else {
        return;
    };
    handle_fused_deferred_action(
        resolver,
        client,
        scheduler,
        fallback_tx,
        domains,
        authority_budgets,
        budget_delays,
        budget_delay_order,
        writer_sender,
        counters,
        network,
        pending_fallbacks,
        blocking_resumes,
        sequence,
        action,
    );
}

#[expect(clippy::too_many_arguments)]
fn handle_fused_deferred_action<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    fallback_tx: &Sender<BlockingFallbackJob>,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    budget_delays: &mut BinaryHeap<FusedBudgetDelay>,
    budget_delay_order: &mut u64,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    pending_fallbacks: &mut usize,
    blocking_resumes: &mut u64,
    sequence: u64,
    action: Result<EventedDomainDeferredAction, ResolveError>,
) where
    C: EventedDnsQueryClient + ?Sized,
{
    let Some(fqdn) = domains.remove(&sequence) else {
        return;
    };
    match action {
        Ok(EventedDomainDeferredAction::Complete(outcome)) => {
            record_success(counters, network, writer_sender, fqdn, outcome);
        }
        Ok(EventedDomainDeferredAction::Ready(state)) => {
            submit_fused_state(
                resolver,
                client,
                scheduler,
                domains,
                authority_budgets,
                budget_delays,
                budget_delay_order,
                counters,
                fqdn,
                state,
                FusedSubmitOrigin::Continuation,
            );
        }
        Ok(EventedDomainDeferredAction::NeedsBlockingResolver(continuation)) => {
            *blocking_resumes = blocking_resumes.saturating_add(1);
            queue_blocking_continuation(
                fallback_tx,
                counters,
                network,
                pending_fallbacks,
                fqdn,
                continuation,
            );
        }
        Err(source) => {
            record_failure(counters, &source);
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn expire_fused_domains<C>(
    resolver: &IterativeResolver,
    client: &C,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    budget_delays: &mut BinaryHeap<FusedBudgetDelay>,
    budget_delay_order: &mut u64,
    writer_sender: &Option<ResultWriterSender>,
    counters: &AtomicCounters,
    network: &mut NetworkCounters,
    fallback_tx: &Sender<BlockingFallbackJob>,
    pending_fallbacks: &mut usize,
    blocking_resumes: &mut u64,
) -> usize
where
    C: EventedDnsQueryClient + ?Sized,
{
    let mut expired = 0usize;
    let now = Instant::now();
    while let Some((sequence, action)) = scheduler.expire_due_deferred(resolver, now) {
        expired = expired.saturating_add(1);
        authority_budgets.release_sequence(sequence);
        handle_fused_deferred_action(
            resolver,
            client,
            scheduler,
            fallback_tx,
            domains,
            authority_budgets,
            budget_delays,
            budget_delay_order,
            writer_sender,
            counters,
            network,
            pending_fallbacks,
            blocking_resumes,
            sequence,
            action,
        );
    }
    expired
}

fn force_timeout_fused_tail(
    resolver: &IterativeResolver,
    scheduler: &mut EventedDomainScheduler,
    domains: &mut HashMap<u64, String, ahash::RandomState>,
    authority_budgets: &mut FusedAuthorityBudgets,
    counters: &AtomicCounters,
    last_processed: &mut u64,
    last_processed_at: &mut Instant,
) {
    let Some(sequence) = scheduler.force_timeout_one(resolver) else {
        return;
    };
    authority_budgets.release_sequence(sequence);
    domains.remove(&sequence);
    record_failure(counters, &ResolveError::Timeout);
    *last_processed = counters.processed.load(Ordering::Relaxed);
    *last_processed_at = Instant::now();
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

fn fused_domain_window(config: &Config) -> usize {
    // The drain-limit ceiling was sized to keep one coordinator loop iteration
    // short while domain deadlines were a linear scan. Deadlines are now a heap
    // (O(log n) per submit/expiry), so the window no longer drives per-loop cost;
    // the ceiling stays the default only until a `PUGDNS_FUSED_WINDOW` A/B shows
    // a larger window helps. `inflight_limit` still bounds the result.
    let ceiling = fused_window_ceiling().unwrap_or(EVENTED_COMPLETION_DRAIN_LIMIT * 2);
    evented_inflight_limit(config).min(ceiling)
}

fn fused_window_ceiling() -> Option<usize> {
    parse_fused_window_ceiling(std::env::var("PUGDNS_FUSED_WINDOW").ok().as_deref())
}

fn parse_fused_window_ceiling(value: Option<&str>) -> Option<usize> {
    value
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|parsed| *parsed > 0)
        .map(|parsed| parsed.min(MAX_EVENTED_INFLIGHT_LIMIT))
}

fn fused_budget_delay_backlog(window: usize) -> usize {
    window
        .saturating_mul(FUSED_BUDGET_DELAY_BACKLOG_MULTIPLIER)
        .max(window)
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
    if tld_suffix_round_robin_enabled() {
        return round_robin_by_tld_then_suffix(domains);
    }
    round_robin_by_two_label_suffix(domains)
}

fn round_robin_by_tld_then_suffix(domains: Vec<String>) -> Vec<String> {
    let mut tld_indexes = HashMap::<String, usize, ahash::RandomState>::with_capacity_and_hasher(
        domains.len().min(1_000_000),
        ahash::RandomState::new(),
    );
    let mut tld_groups = Vec::<Vec<String>>::new();
    for domain in domains {
        let key = scheduling_tld_key(&domain).to_owned();
        match tld_indexes.entry(key) {
            Entry::Occupied(entry) => {
                tld_groups[*entry.get()].push(domain);
            }
            Entry::Vacant(entry) => {
                let index = tld_groups.len();
                tld_groups.push(vec![domain]);
                entry.insert(index);
            }
        }
    }

    let groups = tld_groups
        .into_iter()
        .map(round_robin_by_two_label_suffix)
        .map(VecDeque::from)
        .collect::<Vec<VecDeque<String>>>();
    round_robin_domain_groups(groups)
}

fn round_robin_by_two_label_suffix(domains: Vec<String>) -> Vec<String> {
    let mut group_indexes = HashMap::<String, usize, ahash::RandomState>::with_capacity_and_hasher(
        domains.len().min(1_000_000),
        ahash::RandomState::new(),
    );
    let mut groups = Vec::<VecDeque<String>>::new();
    for domain in domains {
        let key = scheduling_suffix_key(&domain).to_owned();
        match group_indexes.entry(key) {
            Entry::Occupied(entry) => {
                groups[*entry.get()].push_back(domain);
            }
            Entry::Vacant(entry) => {
                let index = groups.len();
                groups.push(VecDeque::from([domain]));
                entry.insert(index);
            }
        }
    }
    round_robin_domain_groups(groups)
}

fn round_robin_domain_groups(mut groups: Vec<VecDeque<String>>) -> Vec<String> {
    let mut active = (0..groups.len()).collect::<Vec<usize>>();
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

fn scheduling_tld_key(fqdn: &str) -> &str {
    let trimmed = fqdn.trim_end_matches('.');
    let Some(last_dot) = trimmed.rfind('.') else {
        return fqdn;
    };
    &fqdn[last_dot + 1..]
}

fn scheduling_suffix_key(fqdn: &str) -> &str {
    let trimmed = fqdn.trim_end_matches('.');
    let Some(last_dot) = trimmed.rfind('.') else {
        return fqdn;
    };
    let start = trimmed[..last_dot].rfind('.').map_or(0, |index| index + 1);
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
    parse_suffix_round_robin_enabled(value, true)
}

fn fused_suffix_round_robin_enabled() -> bool {
    parse_fused_suffix_round_robin_enabled(
        std::env::var("PUGDNS_FUSED_SUFFIX_ROUND_ROBIN")
            .ok()
            .as_deref(),
    )
}

fn parse_fused_suffix_round_robin_enabled(value: Option<&str>) -> bool {
    parse_suffix_round_robin_enabled(value, true)
}

fn tld_suffix_round_robin_enabled() -> bool {
    parse_suffix_round_robin_enabled(
        std::env::var("PUGDNS_TLD_SUFFIX_ROUND_ROBIN")
            .ok()
            .as_deref(),
        false,
    )
}

fn parse_suffix_round_robin_enabled(value: Option<&str>, default: bool) -> bool {
    match value {
        Some("0" | "false" | "FALSE" | "no" | "off") => false,
        Some("1" | "true" | "TRUE" | "yes" | "on") => true,
        None => default,
        Some(_) => default,
    }
}

fn worker_stopped_error() -> InputError {
    InputError::ReadFile {
        path: "domain source".to_owned(),
        source: std::io::Error::new(std::io::ErrorKind::BrokenPipe, "scanner workers stopped"),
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
    target.failed_timeout = target.failed_timeout.saturating_add(source.failed_timeout);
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
    target.failed_message = target.failed_message.saturating_add(source.failed_message);
}

fn record_run_failure(counters: &mut RunCounters, error: &ResolveError) {
    counters.failed = counters.failed.saturating_add(1);
    match error {
        ResolveError::Timeout => {
            counters.failed_timeout = counters.failed_timeout.saturating_add(1);
        }
        ResolveError::NoAuthorities(_) => {
            counters.failed_no_authorities = counters.failed_no_authorities.saturating_add(1);
        }
        ResolveError::EmptyReferral(_) => {
            counters.failed_empty_referral = counters.failed_empty_referral.saturating_add(1);
        }
        ResolveError::DepthExceeded(_) => {
            counters.failed_depth_exceeded = counters.failed_depth_exceeded.saturating_add(1);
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
    query_type: RecordType,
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
                    let BlockingFallbackJob { fqdn, work } = job;
                    let (base_network, result) = match work {
                        BlockingFallbackWork::Restart { base_network } => {
                            let result =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    resolver.resolve_with_fast_visited(
                                        &fqdn,
                                        query_type,
                                        &mut visited,
                                    )
                                }))
                                .unwrap_or_else(|_| {
                                    Err(ResolveError::Transport(
                                        "blocking fallback worker panicked".to_owned(),
                                    ))
                                });
                            (base_network, result)
                        }
                        BlockingFallbackWork::Resume(continuation) => {
                            let result =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    resolver.resolve_evented_blocking_continuation(
                                        continuation,
                                        &mut visited,
                                    )
                                }))
                                .unwrap_or_else(|_| {
                                    Err(ResolveError::Transport(
                                        "blocking fallback worker panicked".to_owned(),
                                    ))
                                });
                            (NetworkCounters::default(), result)
                        }
                    };
                    if sender
                        .send(BlockingFallbackResult {
                            fqdn,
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
    use std::fs;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, CNAME, NS, SOA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;
    use crate::authority::NameServer;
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

    #[derive(Debug)]
    struct PanicClient;

    impl DnsQueryClient for PanicClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            _qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            panic!("intentional fallback transport panic")
        }
    }

    #[test]
    fn blocking_fallback_worker_reports_panics_instead_of_leaking_pending_work() {
        let resolver = Arc::new(IterativeResolver::with_client(
            &Config::default(),
            Arc::new(PanicClient),
        ));
        let (job_tx, job_rx) = unbounded();
        let (result_tx, result_rx) = unbounded();
        let handles =
            start_blocking_fallback_workers(resolver, 1, 48, RecordType::PTR, job_rx, result_tx)
                .expect("fallback worker should start");
        job_tx
            .send(BlockingFallbackJob {
                fqdn: "1.0.0.127.in-addr.arpa.".to_owned(),
                work: BlockingFallbackWork::Restart {
                    base_network: NetworkCounters::default(),
                },
            })
            .expect("fallback job should queue");

        let result = result_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("panicked fallback should still return a result");
        assert!(matches!(result.result, Err(ResolveError::Transport(_))));

        drop(job_tx);
        for handle in handles {
            handle.join().expect("fallback worker should exit cleanly");
        }
    }

    #[test]
    fn fused_tail_watchdog_only_fires_for_stalled_blocking_fallbacks() {
        assert!(!fused_blocking_fallbacks_stalled(
            true,
            true,
            true,
            1,
            Duration::from_secs(59)
        ));
        assert!(!fused_blocking_fallbacks_stalled(
            false,
            true,
            true,
            1,
            Duration::from_secs(60)
        ));
        assert!(!fused_blocking_fallbacks_stalled(
            true,
            true,
            true,
            0,
            Duration::from_secs(60)
        ));
        assert!(fused_blocking_fallbacks_stalled(
            true,
            true,
            true,
            1,
            Duration::from_secs(60)
        ));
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
    fn tld_suffix_round_robin_interleaves_tlds_before_suffixes() {
        let input = vec![
            "a.one.example.".to_owned(),
            "b.one.example.".to_owned(),
            "c.one.example.".to_owned(),
            "a.two.example.".to_owned(),
            "b.two.example.".to_owned(),
            "a.other.test.".to_owned(),
        ];

        let ordered = round_robin_by_tld_then_suffix(input);

        assert_eq!(
            ordered,
            vec![
                "a.one.example.",
                "a.other.test.",
                "a.two.example.",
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
        assert!(parse_fused_suffix_round_robin_enabled(None));
        assert!(parse_fused_suffix_round_robin_enabled(Some("1")));
        assert!(!parse_fused_suffix_round_robin_enabled(Some("0")));
    }

    #[derive(Debug, Default)]
    struct ImmediateEventedClient {
        next_sequence: AtomicU64,
        completions: Mutex<VecDeque<EventedQueryCompletion>>,
        submissions: AtomicU64,
        query_types: Mutex<Vec<RecordType>>,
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
            self.query_types
                .lock()
                .expect("test query-type lock should not be poisoned")
                .push(qtype);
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

        fn query_types(&self) -> Vec<RecordType> {
            self.query_types
                .lock()
                .expect("test query-type lock should not be poisoned")
                .clone()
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

        let result =
            run_evented_iterative_scan_with_resolver(&mut config, source, 3, resolver, &client)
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

    #[derive(Debug, Default)]
    struct ImmediateBlockingClient {
        query_types: Mutex<Vec<RecordType>>,
    }

    impl DnsQueryClient for ImmediateBlockingClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            self.query_types
                .lock()
                .expect("test query-type lock should not be poisoned")
                .push(qtype);
            Ok(answer_outcome(qname, qtype))
        }
    }

    #[test]
    fn iterative_engines_use_configured_ptr_type() {
        let base_config = Config {
            resolve_mode: "iterative".to_owned(),
            query_type: crate::config::QueryType::Ptr,
            output_file: String::new(),
            iterative_workers: 1,
            inflight_limit: 1,
            max_batch_size: 1,
            ..Config::default()
        };

        let blocking_client = Arc::new(ImmediateBlockingClient::default());
        let blocking_resolver = Arc::new(IterativeResolver::with_client(
            &base_config,
            blocking_client.clone(),
        ));
        let mut legacy_config = base_config.clone();
        let legacy = run_iterative_scan_with_resolver(
            &mut legacy_config,
            DomainSource::inline(vec!["1.0.0.127.in-addr.arpa".to_owned()]),
            1,
            blocking_resolver,
        )
        .expect("legacy PTR scan should complete");
        assert_eq!(legacy.counters.successful, 1);
        assert_eq!(
            blocking_client
                .query_types
                .lock()
                .expect("test query-type lock should not be poisoned")
                .as_slice(),
            [RecordType::PTR]
        );

        for fused in [false, true] {
            let mut config = base_config.clone();
            let resolver = Arc::new(IterativeResolver::with_client(
                &config,
                Arc::new(TimeoutClient),
            ));
            let client = ImmediateEventedClient::default();
            let source = DomainSource::inline(vec!["1.0.0.127.in-addr.arpa".to_owned()]);
            let result = if fused {
                run_fused_iterative_scan_with_resolver(&mut config, source, 1, resolver, &client)
            } else {
                run_evented_iterative_scan_with_resolver(&mut config, source, 1, resolver, &client)
            }
            .expect("evented PTR scan should complete");
            assert_eq!(result.counters.successful, 1);
            assert_eq!(client.query_types(), vec![RecordType::PTR]);
        }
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

        let result =
            run_evented_iterative_scan_with_resolver(&mut config, source, 2, resolver, &client)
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

        let result =
            run_evented_iterative_scan_with_resolver(&mut config, source, 1, resolver, &client)
                .expect("evented scan should complete");

        assert_eq!(result.counters.processed, 1);
        assert_eq!(result.counters.successful, 1);
        assert_eq!(result.counters.failed, 0);
        assert_eq!(result.writer.saved, 1);
    }

    #[test]
    fn fused_iterative_scan_resumes_no_glue_on_fallback_worker() {
        let mut config = Config {
            resolve_mode: "iterative".to_owned(),
            output_file: String::new(),
            iterative_qname_minimize: false,
            iterative_workers: 4096,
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

        let result =
            run_fused_iterative_scan_with_resolver(&mut config, source, 1, resolver, &client)
                .expect("fused scan should complete");

        assert_eq!(result.counters.processed, 1);
        assert_eq!(result.counters.successful, 1);
        assert_eq!(result.counters.failed, 0);
        assert_eq!(result.writer.saved, 1);
        assert_eq!(result.iterative.fused_blocking_resumes, 1);
    }

    #[test]
    fn fused_no_glue_budget_completes_as_terminal_no_answer() {
        let mut config = Config {
            resolve_mode: "iterative".to_owned(),
            output_file: String::new(),
            iterative_qname_minimize: false,
            iterative_workers: 1,
            inflight_limit: 1,
            max_batch_size: 1,
            iterative_timeout: Duration::from_millis(50),
            iterative_auth_timeout: Duration::from_millis(50),
            iterative_authority_fanout: 0,
            iterative_referral_address_timeout: Duration::from_millis(5),
            ..Config::default()
        };
        let resolver = Arc::new(IterativeResolver::with_client(
            &config,
            Arc::new(DeadlineTimeoutFallbackClient),
        ));
        let client = NoGlueReferralEventedClient::default();
        let source = DomainSource::inline(vec!["www.child.example".to_owned()]);

        let result =
            run_fused_iterative_scan_with_resolver(&mut config, source, 1, resolver, &client)
                .expect("bounded no-glue scan should complete");

        assert_eq!(result.counters.processed, 1);
        assert_eq!(result.counters.successful, 1);
        assert_eq!(result.counters.failed, 0);
        assert_eq!(result.iterative.fused_blocking_resumes, 1);
        assert_eq!(result.iterative.referral_address_timeout_fallbacks, 1);
    }

    fn discovered_ns_output_path(engine: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "pugdns-discovered-ns-{}-{engine}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn every_iterative_engine_writes_referral_ns_records() {
        // The per-domain result only carries NS records from the final
        // response. Referral NS seen mid-walk reach the output solely through
        // the end-of-scan flush, so assert every engine performs it.
        for engine in ["legacy", "evented", "fused"] {
            let output_file = discovered_ns_output_path(engine);
            let _ = fs::remove_file(&output_file);
            let mut config = Config {
                resolve_mode: "iterative".to_owned(),
                output_file: output_file.to_string_lossy().into_owned(),
                iterative_qname_minimize: false,
                iterative_workers: 1,
                inflight_limit: 1,
                max_batch_size: 1,
                ..Config::default()
            };
            let source = DomainSource::inline(vec!["www.child.example".to_owned()]);
            let result = match engine {
                "legacy" => {
                    let resolver = Arc::new(IterativeResolver::with_client(
                        &config,
                        Arc::new(ReferralThenAnswerBlockingClient),
                    ));
                    run_iterative_scan_with_resolver(&mut config, source, 1, resolver)
                }
                _ => {
                    let resolver = Arc::new(IterativeResolver::with_client(
                        &config,
                        Arc::new(ResumeOnlyFallbackClient),
                    ));
                    let client = NoGlueReferralEventedClient::default();
                    if engine == "fused" {
                        run_fused_iterative_scan_with_resolver(
                            &mut config,
                            source,
                            1,
                            resolver,
                            &client,
                        )
                    } else {
                        run_evented_iterative_scan_with_resolver(
                            &mut config,
                            source,
                            1,
                            resolver,
                            &client,
                        )
                    }
                }
            }
            .unwrap_or_else(|error| panic!("{engine} scan should complete: {error}"));

            let written = fs::read_to_string(&output_file)
                .unwrap_or_else(|error| panic!("{engine} output should be readable: {error}"));
            let _ = fs::remove_file(&output_file);

            assert_eq!(result.counters.successful, 1, "{engine} should resolve");
            assert_eq!(result.writer.ns_saved, 1, "{engine} should flush one NS");
            let discovered = written
                .lines()
                .filter(|line| line.contains(r#""rcode_text":"DISCOVERED""#))
                .collect::<Vec<_>>();
            assert_eq!(discovered.len(), 1, "{engine} wrote: {written}");
            assert!(
                discovered[0].contains(r#""name":"child.example.""#)
                    && discovered[0].contains(r#""data":"ns1.child.example.""#),
                "{engine} wrote: {}",
                discovered[0]
            );
        }
    }

    #[derive(Debug)]
    struct ReferralThenAnswerBlockingClient;

    impl DnsQueryClient for ReferralThenAnswerBlockingClient {
        fn query_many(
            &self,
            servers: &[Ipv4Addr],
            qname: &str,
            qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            // Referral targets resolve to 192.0.2.1, so a batch aimed there is
            // the post-referral query and gets the authoritative answer.
            if qname == "ns1.child.example." || servers == [Ipv4Addr::new(192, 0, 2, 1)] {
                return Ok(answer_outcome(qname, qtype));
            }
            Ok(no_glue_referral_outcome(qname, qtype))
        }
    }

    #[test]
    fn fused_expiration_completes_expired_domain() {
        let config = Config {
            resolve_mode: "iterative".to_owned(),
            output_file: String::new(),
            iterative_qname_minimize: false,
            iterative_timeout: Duration::from_millis(1),
            iterative_authority_fanout: 0,
            iterative_auth_authority_fanout: 0,
            authority_ip_qps: 1_000,
            authority_ip_burst: 1_000,
            authority_ip_inflight: 1,
            authority_prefix_qps: 1_000,
            authority_prefix_burst: 1_000,
            authority_prefix_inflight: 1,
            authority_zone_qps: 1_000,
            authority_zone_burst: 1_000,
            authority_zone_inflight: 1,
            ..Config::default()
        };
        let resolver = Arc::new(IterativeResolver::with_client(
            &config,
            Arc::new(TimeoutClient),
        ));
        let client = SilentEventedClient::default();
        let mut scheduler = EventedDomainScheduler::with_capacity(1);
        let mut domains = HashMap::<u64, String, ahash::RandomState>::with_capacity_and_hasher(
            1,
            ahash::RandomState::new(),
        );
        let counters = AtomicCounters::default();

        submit_evented_domain(
            &resolver,
            &client,
            &mut scheduler,
            &mut domains,
            &counters,
            RecordType::A,
            "expired.example.".to_owned(),
        );

        thread::sleep(Duration::from_millis(2));
        let mut network = NetworkCounters::default();
        let (fallback_tx, _fallback_rx) = unbounded::<BlockingFallbackJob>();
        let mut pending_fallbacks = 0usize;
        let mut blocking_resumes = 0;
        let mut authority_budgets = FusedAuthorityBudgets::new(&Config::default());
        let mut budget_delays = BinaryHeap::<FusedBudgetDelay>::new();
        let mut budget_delay_order = 0u64;
        let expired = expire_fused_domains(
            &resolver,
            &client,
            &mut scheduler,
            &mut domains,
            &mut authority_budgets,
            &mut budget_delays,
            &mut budget_delay_order,
            &None,
            &counters,
            &mut network,
            &fallback_tx,
            &mut pending_fallbacks,
            &mut blocking_resumes,
        );

        assert_eq!(expired, 1);
        assert_eq!(pending_fallbacks, 0);
        assert_eq!(counters.processed.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed.load(Ordering::Relaxed), 1);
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

    #[test]
    fn fused_window_ceiling_override_is_parsed_and_clamped() {
        assert_eq!(parse_fused_window_ceiling(None), None);
        assert_eq!(parse_fused_window_ceiling(Some("")), None);
        assert_eq!(parse_fused_window_ceiling(Some("nope")), None);
        assert_eq!(parse_fused_window_ceiling(Some("0")), None);
        assert_eq!(parse_fused_window_ceiling(Some(" 32768 ")), Some(32_768));
        assert_eq!(
            parse_fused_window_ceiling(Some("1000000")),
            Some(MAX_EVENTED_INFLIGHT_LIMIT)
        );
    }

    #[test]
    fn fused_domain_window_keeps_coordinator_responsive() {
        let config = Config {
            max_batch_size: 524_288,
            inflight_limit: 524_288,
            iterative_authority_fanout: 6,
            iterative_auth_authority_fanout: 5,
            authority_ip_inflight: 128,
            authority_prefix_inflight: 512,
            authority_zone_inflight: 256,
            ..Config::default()
        };

        assert_eq!(evented_inflight_limit(&config), MAX_EVENTED_INFLIGHT_LIMIT);
        assert_eq!(
            fused_domain_window(&config),
            EVENTED_COMPLETION_DRAIN_LIMIT * 2
        );
    }

    #[test]
    fn fused_budget_delay_backlog_keeps_delays_outside_active_window() {
        let window = EVENTED_COMPLETION_DRAIN_LIMIT * 2;

        assert_eq!(
            fused_budget_delay_backlog(window),
            window * FUSED_BUDGET_DELAY_BACKLOG_MULTIPLIER
        );
    }

    #[test]
    fn fused_authority_budget_releases_inflight_leases() {
        let config = Config {
            iterative_authority_fanout: 1,
            authority_zone_inflight: 1,
            authority_zone_qps: 1_000,
            authority_zone_burst: 1_000,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let state = EventedDomainState::start(&resolver, "example.com.", RecordType::A)
            .expect("root authority request should prepare");
        let mut budgets = FusedAuthorityBudgets::new(&config);
        let now = Instant::now();
        let first = match budgets.admit(state.current_request(), now) {
            FusedBudgetAdmission::Admitted(lease) => lease,
            other => panic!("first authority request should be admitted: {other:?}"),
        };
        budgets.track(42, first);

        assert!(matches!(
            budgets.admit(state.current_request(), now),
            FusedBudgetAdmission::Delayed(_)
        ));

        budgets.release_sequence(42);
        assert!(matches!(
            budgets.admit(state.current_request(), now),
            FusedBudgetAdmission::Admitted(_)
        ));
    }

    #[test]
    fn fused_authority_budget_admits_available_partial_fanout() {
        let config = Config {
            iterative_authority_fanout: 3,
            authority_ip_qps: 1,
            authority_ip_burst: 1,
            authority_ip_inflight: 1,
            authority_prefix_qps: 1_000,
            authority_prefix_burst: 1_000,
            authority_prefix_inflight: 1_000,
            authority_zone_qps: 1_000,
            authority_zone_burst: 1_000,
            authority_zone_inflight: 1_000,
            ..Config::default()
        };
        let resolver = IterativeResolver::with_client(&config, Arc::new(TimeoutClient));
        let state = EventedDomainState::start(&resolver, "example.com.", RecordType::A)
            .expect("root authority request should prepare");
        let servers = state.current_request().authority_servers();
        assert!(servers.len() >= 3);
        let first = servers[0];
        let second = servers[1];
        let third = servers[2];
        let mut budgets = FusedAuthorityBudgets::new(&config);
        let now = Instant::now();
        assert!(budgets.budgets.admit(third, ".", now).is_admitted());

        let lease = match budgets.admit(state.current_request(), now) {
            FusedBudgetAdmission::Admitted(lease) => lease,
            other => panic!("available authority subset should be admitted: {other:?}"),
        };
        assert_eq!(lease.servers.as_slice(), &[first, second]);

        assert!(matches!(
            budgets.budgets.admit(first, ".", now),
            crate::authority_budget::BudgetDecision::Delayed(_)
        ));
        budgets.cancel_lease(&lease);
        assert!(budgets.budgets.admit(first, ".", now).is_admitted());
    }

    #[test]
    fn budgeted_admission_drains_completions_while_waiting() {
        let config = AuthorityBudgetConfig {
            ip: crate::authority_budget::AuthorityLimit::new(1_000, 1_000, 1),
            prefix: crate::authority_budget::AuthorityLimit::new(1_000, 1_000, 1),
            zone: crate::authority_budget::AuthorityLimit::new(1_000, 1_000, 1),
            deny_ip_ranges: Vec::new(),
            deny_zones: Vec::new(),
        };
        let inner: &'static ManualCompletionEventedClient =
            Box::leak(Box::new(ManualCompletionEventedClient::default()));
        let client: &'static BudgetedEventedClient<'static, ManualCompletionEventedClient> =
            Box::leak(Box::new(BudgetedEventedClient::new(inner, config)));
        let servers = ServerBatch::from_slice(&[Ipv4Addr::new(192, 0, 2, 53)]);
        let first = client
            .submit_many_normalized_owned_with_timeout(
                servers.clone(),
                "first.example.",
                RecordType::A,
                false,
                Duration::from_secs(1),
            )
            .expect("first request should fill the budget");
        inner.push_completion(EventedQueryCompletion {
            sequence: first.sequence(),
            result: Ok(answer_outcome("first.example.", RecordType::A)),
        });

        let (sender, receiver) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let submitted = client
                .submit_many_normalized_owned_with_timeout(
                    servers,
                    "second.example.",
                    RecordType::A,
                    false,
                    Duration::from_secs(1),
                )
                .is_ok();
            let _ = sender.send(submitted);
        });

        // A non-draining admission fails via the 1 s submit timeout (Ok(false));
        // the wait only has to outlast thread scheduling under CPU load.
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(true));
        assert_eq!(
            client
                .try_recv_evented()
                .expect("drained completion should be replayed")
                .sequence,
            first.sequence()
        );
    }

    #[test]
    fn budgeted_admission_keeps_partial_batch_reservations() {
        let config = AuthorityBudgetConfig {
            ip: crate::authority_budget::AuthorityLimit::new(1_000, 1_000, 8),
            prefix: crate::authority_budget::AuthorityLimit::new(1_000, 1_000, 8),
            zone: crate::authority_budget::AuthorityLimit::new(1_000, 1, 8),
            deny_ip_ranges: Vec::new(),
            deny_zones: Vec::new(),
        };
        let inner: &'static ManualCompletionEventedClient =
            Box::leak(Box::new(ManualCompletionEventedClient::default()));
        let client: &'static BudgetedEventedClient<'static, ManualCompletionEventedClient> =
            Box::leak(Box::new(BudgetedEventedClient::new(inner, config)));
        let servers = ServerBatch::from_slice(&[
            Ipv4Addr::new(192, 0, 2, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ]);

        let (sender, receiver) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let submitted = client
                .submit_many_normalized_owned_with_timeout(
                    servers,
                    "batch.example.",
                    RecordType::A,
                    false,
                    Duration::from_secs(1),
                )
                .is_ok();
            let _ = sender.send(submitted);
        });

        assert_eq!(receiver.recv_timeout(Duration::from_millis(100)), Ok(true));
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

    #[derive(Debug)]
    struct DeadlineTimeoutFallbackClient;

    impl DnsQueryClient for DeadlineTimeoutFallbackClient {
        fn query_many(
            &self,
            _servers: &[Ipv4Addr],
            _qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
        ) -> Result<ResolveOutcome, ResolveError> {
            Err(ResolveError::Timeout)
        }

        fn query_many_with_timeout(
            &self,
            _servers: &[Ipv4Addr],
            _qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
            timeout: Duration,
        ) -> Result<ResolveOutcome, ResolveError> {
            thread::sleep(timeout);
            Err(ResolveError::Timeout)
        }
    }

    #[derive(Debug, Default)]
    struct SilentEventedClient {
        next_sequence: AtomicU64,
    }

    impl EventedDnsQueryClient for SilentEventedClient {
        fn submit_many_normalized_owned_with_timeout(
            &self,
            _servers: ServerBatch,
            _qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(EventedAuthorityHandle::new(sequence))
        }

        fn submit_many_normalized_owned_plain_with_timeout(
            &self,
            servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            recursion_desired: bool,
            timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit_many_normalized_owned_with_timeout(
                servers,
                qname,
                qtype,
                recursion_desired,
                timeout,
            )
        }

        fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
            None
        }
    }

    #[derive(Debug, Default)]
    struct ManualCompletionEventedClient {
        next_sequence: AtomicU64,
        completions: Mutex<VecDeque<EventedQueryCompletion>>,
    }

    impl ManualCompletionEventedClient {
        fn push_completion(&self, completion: EventedQueryCompletion) {
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .push_back(completion);
        }
    }

    impl EventedDnsQueryClient for ManualCompletionEventedClient {
        fn submit_many_normalized_owned_with_timeout(
            &self,
            _servers: ServerBatch,
            _qname: &str,
            _qtype: RecordType,
            _recursion_desired: bool,
            _timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(EventedAuthorityHandle::new(sequence))
        }

        fn submit_many_normalized_owned_plain_with_timeout(
            &self,
            servers: ServerBatch,
            qname: &str,
            qtype: RecordType,
            recursion_desired: bool,
            timeout: Duration,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submit_many_normalized_owned_with_timeout(
                servers,
                qname,
                qtype,
                recursion_desired,
                timeout,
            )
        }

        fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .pop_front()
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

        fn drain_evented(&self, output: &mut Vec<EventedQueryCompletion>, _limit: usize) -> usize {
            let Some(completion) = self.try_recv_evented() else {
                return 0;
            };
            output.push(completion);
            1
        }
    }

    /// Authoritative fake that answers every name directly: a CNAME for aliases,
    /// an A record for everything else.
    #[derive(Debug, Default)]
    struct CnameEventedClient {
        next_sequence: AtomicU64,
        completions: Mutex<VecDeque<EventedQueryCompletion>>,
    }

    impl CnameEventedClient {
        fn cname_target(qname: &str) -> Option<String> {
            match qname {
                "www.alias.example." => Some("edge.cdn.example.".to_owned()),
                "a.loop.example." => Some("b.loop.example.".to_owned()),
                "b.loop.example." => Some("a.loop.example.".to_owned()),
                _ => {
                    let depth = qname
                        .strip_prefix("hop")?
                        .strip_suffix(".deep.example.")?
                        .parse::<usize>()
                        .ok()?;
                    Some(format!("hop{}.deep.example.", depth + 1))
                }
            }
        }

        fn submit(
            &self,
            qname: &str,
            qtype: RecordType,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            let outcome = match Self::cname_target(qname) {
                Some(target) => {
                    let mut outcome = answer_outcome(qname, qtype);
                    outcome.message.answers = vec![Record::from_rdata(
                        test_name(qname),
                        300,
                        RData::CNAME(CNAME(test_name(&target))),
                    )];
                    outcome
                }
                None => answer_outcome(qname, qtype),
            };
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .push_back(EventedQueryCompletion {
                    sequence,
                    result: Ok(outcome),
                });
            Ok(EventedAuthorityHandle::new(sequence))
        }
    }

    impl EventedDnsQueryClient for CnameEventedClient {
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

    #[test]
    fn evented_engines_chase_cname_chains_without_blocking_workers() {
        for engine in ["evented", "fused"] {
            let output_file = std::env::temp_dir().join(format!(
                "pugdns-cname-chase-{}-{engine}.jsonl",
                std::process::id()
            ));
            let _ = fs::remove_file(&output_file);
            let mut config = Config {
                resolve_mode: "iterative".to_owned(),
                iterative_cname: "chase".to_owned(),
                output_file: output_file.to_string_lossy().into_owned(),
                iterative_qname_minimize: false,
                iterative_workers: 1,
                inflight_limit: 3,
                max_batch_size: 3,
                ..Config::default()
            };
            let source = DomainSource::inline(vec![
                "www.alias.example".to_owned(),
                "a.loop.example".to_owned(),
                "hop0.deep.example".to_owned(),
            ]);
            // Any fallback to the blocking resolver would time out here.
            let resolver = Arc::new(IterativeResolver::with_client(
                &config,
                Arc::new(TimeoutClient),
            ));
            let client = CnameEventedClient::default();
            let result = if engine == "fused" {
                run_fused_iterative_scan_with_resolver(&mut config, source, 3, resolver, &client)
            } else {
                run_evented_iterative_scan_with_resolver(&mut config, source, 3, resolver, &client)
            }
            .unwrap_or_else(|error| panic!("{engine} scan should complete: {error}"));
            let written = fs::read_to_string(&output_file)
                .unwrap_or_else(|error| panic!("{engine} output should be readable: {error}"));
            let _ = fs::remove_file(&output_file);

            let lines = written
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line)
                        .unwrap_or_else(|error| panic!("{engine} wrote bad JSON {line}: {error}"))
                })
                .map(|value| (value["name"].as_str().unwrap_or_default().to_owned(), value))
                .collect::<HashMap<_, _>>();
            let records = |name: &str| {
                lines[name]["records"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{engine} {name} has no records: {written}"))
                    .iter()
                    .map(|record| {
                        (
                            record["name"].as_str().unwrap_or_default().to_owned(),
                            record["rtype"].as_str().unwrap_or_default().to_owned(),
                            record["data"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect::<Vec<_>>()
            };

            // The line keeps the queried name and carries the chain up to the A.
            assert_eq!(
                records("www.alias.example."),
                [
                    (
                        "www.alias.example.".to_owned(),
                        "CNAME".to_owned(),
                        "edge.cdn.example.".to_owned()
                    ),
                    (
                        "edge.cdn.example.".to_owned(),
                        "A".to_owned(),
                        "192.0.2.1".to_owned()
                    ),
                ],
                "{engine}"
            );
            // A loop stops once the chain points back at a name it already holds.
            assert_eq!(records("a.loop.example.").len(), 2, "{engine}");
            // An endless chain stops at MAX_CNAME_CHAIN links.
            let deep = records("hop0.deep.example.");
            assert_eq!(deep.len(), 17, "{engine}");
            assert!(deep.iter().all(|(_, rtype, _)| rtype == "CNAME"), "{engine}");

            assert_eq!(result.iterative.fused_blocking_resumes, 0, "{engine}");
            assert_eq!(result.iterative.cname_chases, 1 + 1 + 16, "{engine}");
            assert_eq!(result.iterative.cname_stops, 2, "{engine}");
        }
    }

    /// Registry fake that proves `farm.com.` nonexistent and times out the rest.
    #[derive(Debug, Default)]
    struct RegistryNxEventedClient {
        next_sequence: AtomicU64,
        submitted: Mutex<Vec<String>>,
        completions: Mutex<VecDeque<EventedQueryCompletion>>,
    }

    impl RegistryNxEventedClient {
        fn submit(
            &self,
            qname: &str,
            qtype: RecordType,
        ) -> Result<EventedAuthorityHandle, ResolveError> {
            self.submitted
                .lock()
                .expect("test submissions lock should not be poisoned")
                .push(qname.to_owned());
            let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) + 1;
            let result = if qname == "farm.com." {
                let mut outcome = answer_outcome(qname, qtype);
                outcome.message.answers.clear();
                outcome.message.metadata.response_code = ResponseCode::NXDomain;
                outcome.message.add_authority(Record::from_rdata(
                    test_name("com."),
                    900,
                    RData::SOA(SOA::new(
                        test_name("a.gtld-servers.net."),
                        test_name("nstld.verisign-grs.com."),
                        1,
                        1_800,
                        900,
                        604_800,
                        86_400,
                    )),
                ));
                Ok(outcome)
            } else {
                Err(ResolveError::Timeout)
            };
            self.completions
                .lock()
                .expect("test completions lock should not be poisoned")
                .push_back(EventedQueryCompletion { sequence, result });
            Ok(EventedAuthorityHandle::new(sequence))
        }
    }

    impl EventedDnsQueryClient for RegistryNxEventedClient {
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

    #[test]
    fn evented_engines_answer_registry_nxdomain_siblings_from_one_probe() {
        for engine in ["evented", "fused"] {
            let output_file = std::env::temp_dir().join(format!(
                "pugdns-nxdomain-cut-{}-{engine}.jsonl",
                std::process::id()
            ));
            let _ = fs::remove_file(&output_file);
            let mut config = Config {
                resolve_mode: "iterative".to_owned(),
                output_file: output_file.to_string_lossy().into_owned(),
                iterative_qname_minimize: false,
                iterative_workers: 1,
                inflight_limit: 1,
                max_batch_size: 1,
                ..Config::default()
            };
            let names = ["a.farm.com", "b.farm.com", "c.d.farm.com", "farm.com"];
            let source = DomainSource::inline(names.iter().map(|name| (*name).to_owned()).collect());
            let resolver = Arc::new(IterativeResolver::with_client(
                &config,
                Arc::new(TimeoutClient),
            ));
            resolver.insert_test_zone_cut(
                "com.",
                vec![NameServer::new("a.gtld-servers.net.", [192, 0, 2, 30])],
            );
            let client = RegistryNxEventedClient::default();
            let result = if engine == "fused" {
                run_fused_iterative_scan_with_resolver(&mut config, source, 4, resolver, &client)
            } else {
                run_evented_iterative_scan_with_resolver(&mut config, source, 4, resolver, &client)
            }
            .unwrap_or_else(|error| panic!("{engine} scan should complete: {error}"));
            let written = fs::read_to_string(&output_file)
                .unwrap_or_else(|error| panic!("{engine} output should be readable: {error}"));
            let _ = fs::remove_file(&output_file);

            let rcodes = written
                .lines()
                .map(|line| {
                    let value = serde_json::from_str::<serde_json::Value>(line)
                        .unwrap_or_else(|error| panic!("{engine} wrote bad JSON {line}: {error}"));
                    (
                        value["name"].as_str().unwrap_or_default().to_owned(),
                        value["rcode"].as_u64().unwrap_or_default(),
                    )
                })
                .collect::<HashMap<_, _>>();
            for name in names {
                assert_eq!(rcodes.get(&format!("{name}.")), Some(&3), "{engine}: {written}");
            }
            assert_eq!(
                *client
                    .submitted
                    .lock()
                    .expect("test submissions lock should not be poisoned"),
                vec!["farm.com.".to_owned()],
                "{engine}"
            );
            assert_eq!(result.iterative.registry_probe_nxdomains, 1, "{engine}");
            assert_eq!(result.iterative.nxdomain_cut_hits, 3, "{engine}");
        }
    }

    fn test_name(value: &str) -> Name {
        Name::from_ascii(value).expect("test DNS name should parse")
    }
}
