//! Kernel-UDP DNS transport for iterative scans.
//!
//! The AF_XDP transport owns the NIC: it attaches one XDP program and redirects
//! DNS replies addressed to destination ports 61000-65535 into its AF_XDP
//! sockets. This transport sends through ordinary non-blocking UDP sockets bound
//! to kernel-chosen ephemeral ports outside that window, so the XDP program
//! passes their replies (`XDP_PASS`) to the kernel stack even while an AF_XDP run
//! is active. It needs no XDP program, NIC queue, or MAC discovery, which lets a
//! low-rate scan run concurrently with an AF_XDP scan on the same host.
//!
//! Semantics match the AF_XDP engine: one DNS ID per authority batch, paced
//! hedges to the remaining servers, deadlines that restart on each hedge,
//! deferred SERVFAIL/REFUSED responses, and replies validated by DNS ID,
//! authority source IP and port 53, and echoed question. Truncated replies are
//! returned to the resolver, which completes them over TCP as before.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TryRecvError, bounded, unbounded};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use thiserror::Error;
use tracing::{info, warn};

use crate::config::Config;
use crate::dns_wire::{QueryOptions, WireError, write_query_payload};
use crate::dnsmsg::{hickory_name_matches, normalize_dns_name, parse_message};
use crate::input::DomainSource;
use crate::report::NetworkCounters;
use crate::resolver::{
    DnsQueryClient, EventedAuthorityHandle, EventedDnsQueryClient, EventedQueryCompletion,
    IterativeResolver, ResolveError, ResolveOutcome, ServerBatch,
};
use crate::scan::{
    ScanResult, run_evented_iterative_scan_with_resolver, run_fused_iterative_scan_with_resolver,
    run_iterative_scan_with_resolver,
};
use crate::xdp_scan::{
    PUGDNS_MAX_DNS_SOURCE_PORT, PUGDNS_MIN_DNS_SOURCE_PORT, iterative_engine,
    load_iterative_health_sidecar, load_iterative_warm_cache, write_iterative_health_sidecar,
    write_iterative_warm_cache,
};

/// Default number of UDP sockets opened by the kernel-UDP transport.
pub const DEFAULT_UDP_SOCKETS: usize = 8;
/// Maximum number of UDP sockets accepted by configuration.
pub const MAX_UDP_SOCKETS: usize = 64;

const DNS_SERVER_PORT: u16 = 53;
const DNS_HEADER_LEN: usize = 12;
const DNS_FLAG_RESPONSE: u8 = 0x80;
const EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;
const QUERY_PAYLOAD_BYTES: usize = 512;
const RECV_BUFFER_BYTES: usize = 4096;
/// Ethernet, IPv4, and UDP headers, so byte counters match AF_XDP frame accounting.
const UDP_WIRE_OVERHEAD_BYTES: u64 = 42;
const SOCKET_BUFFER_BYTES: libc::c_int = 4 << 20;
/// Ports held back while searching for ports outside the AF_XDP window.
const MAX_REJECTED_BINDS: usize = 256;
const MAX_KEY_PROBES: usize = 64;
const REQUEST_BATCH: usize = 1024;
const RECV_BUDGET_PER_SOCKET: usize = 1024;
const IDLE_REQUEST_WAIT: Duration = Duration::from_millis(50);
/// Upper bound on socket waits so queued requests are picked up promptly.
const MAX_SOCKET_WAIT: Duration = Duration::from_micros(250);

thread_local! {
    static UDP_RESPONSE_CHANNEL: RefCell<Option<BlockingResponseChannel>> =
        const { RefCell::new(None) };
}

/// Kernel-UDP transport errors.
#[derive(Debug, Error)]
pub enum UdpTransportError {
    /// Config is invalid for the UDP transport.
    #[error("{0}")]
    Config(String),
    /// Socket or thread setup failed.
    #[error("UDP transport error: {0}")]
    Io(String),
    /// The iterative scan failed.
    #[error("{0}")]
    Scan(String),
}

/// Kernel-UDP transport counters, logged at shutdown and folded into the
/// `iterative.xdp_*` metrics fields with `xdp_filter_mode = "udp"`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UdpTransportSnapshot {
    /// UDP sockets used by the transport.
    pub sockets: u64,
    /// Bound ports discarded because they fell inside the AF_XDP port window.
    pub port_rebinds: u64,
    /// Authority batches accepted by the engine.
    pub requests: u64,
    /// Authority batches completed by a matching response.
    pub completions: u64,
    /// Authority batches expired by their deadline.
    pub expirations: u64,
    /// Maximum concurrent pending authority batches.
    pub pending_high_water: u64,
    /// Query datagrams accepted by the kernel.
    pub tx_packets: u64,
    /// Sends refused because the socket send buffer was full.
    pub tx_would_block: u64,
    /// Sends refused with another socket error, such as a full conntrack table.
    pub send_errors: u64,
    /// Datagrams received on the transport sockets.
    pub rx_datagrams: u64,
    /// Replies whose DNS ID matched no pending query.
    pub stale_responses: u64,
    /// Replies from an unexpected source address or port.
    pub source_mismatches: u64,
    /// Replies whose question did not match the pending query.
    pub question_mismatches: u64,
    /// Datagrams too short or without the DNS response flag.
    pub malformed_responses: u64,
    /// SERVFAIL/REFUSED responses held while waiting for a better hedged response.
    pub deferred_negative_responses: u64,
    /// Deferred SERVFAIL/REFUSED responses returned after no better response arrived.
    pub returned_negative_responses: u64,
    /// Socket receive errors other than `WouldBlock`.
    pub recv_errors: u64,
    /// Datagrams the kernel dropped because a socket receive buffer was full.
    pub rcvbuf_drops: u64,
}

/// Run iterative mode over kernel UDP sockets instead of AF_XDP.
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
/// Returns `UdpTransportError` when setup or scanning fails.
pub fn run_iterative_udp_scan(
    config: &mut Config,
    source: DomainSource,
    total_domains: usize,
) -> Result<ScanResult, UdpTransportError> {
    if config.resolve_mode != "iterative" {
        return Err(UdpTransportError::Config(
            "UDP transport requires -resolve-mode iterative".to_owned(),
        ));
    }
    let engine = UdpDnsEngine::start(config)?;
    info!(
        sockets = engine.local_ports().len(),
        ports = ?engine.local_ports(),
        "kernel UDP DNS transport ready"
    );
    let client = engine.client();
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
    .map_err(|source| UdpTransportError::Scan(source.to_string()));
    let warm_cache_written = if result.is_ok() {
        write_iterative_warm_cache(config, &resolver)
    } else {
        0
    };
    let health_sidecar_written = write_iterative_health_sidecar(config, &resolver);
    drop(resolver);
    drop(client);
    let stats = engine.shutdown();
    info!(?stats, "kernel UDP DNS transport stopped");
    if let Ok(scan) = &mut result {
        scan.iterative.xdp_filter_mode = "udp";
        scan.iterative.xdp_ring_records = stats.rx_datagrams;
        scan.iterative.xdp_malformed_records = stats.malformed_responses;
        scan.iterative.xdp_ring_drops = stats.rcvbuf_drops;
        scan.iterative.xdp_stale_responses = stats.stale_responses;
        scan.iterative.xdp_source_mismatches = stats.source_mismatches;
        scan.iterative.xdp_question_mismatches = stats.question_mismatches;
        scan.iterative.xdp_deferred_negative_responses = stats.deferred_negative_responses;
        scan.iterative.xdp_returned_negative_responses = stats.returned_negative_responses;
        scan.iterative.xdp_engine_requests = stats.requests;
        scan.iterative.xdp_engine_completions = stats.completions;
        scan.iterative.xdp_engine_expirations = stats.expirations;
        scan.iterative.xdp_engine_tx_drops = stats.tx_would_block + stats.send_errors;
        scan.iterative.xdp_engine_pending_high_water = stats.pending_high_water as usize;
        scan.iterative.warm_cache_loaded = warm_cache_loaded;
        scan.iterative.warm_cache_written = warm_cache_written;
        scan.iterative.warm_cache_skipped = warm_cache_skipped;
        scan.iterative.health_sidecar_loaded = health_sidecar_loaded;
        scan.iterative.health_sidecar_written = health_sidecar_written;
    }
    result
}

/// Engine settings derived from `Config`.
#[derive(Debug, Clone)]
struct UdpEngineOptions {
    sockets: usize,
    bind_ip: Ipv4Addr,
    server_port: u16,
    timeout: Duration,
    hedge_delay: Duration,
    hedge_initial_servers: usize,
    request_capacity: usize,
    defer_negative_responses: bool,
}

impl UdpEngineOptions {
    fn from_config(config: &Config) -> Result<Self, UdpTransportError> {
        let bind_ip = if config.src_ip.trim().is_empty() {
            Ipv4Addr::UNSPECIFIED
        } else {
            config.src_ip.trim().parse::<Ipv4Addr>().map_err(|_| {
                UdpTransportError::Config(format!("invalid source IPv4 {}", config.src_ip))
            })?
        };
        let request_capacity = if config.inflight_limit == 0 {
            config.max_batch_size
        } else {
            config.inflight_limit
        }
        .clamp(1024, 65_536);
        Ok(Self {
            sockets: config.udp_sockets.clamp(1, MAX_UDP_SOCKETS),
            bind_ip,
            server_port: DNS_SERVER_PORT,
            timeout: config.iterative_timeout,
            hedge_delay: config.iterative_hedge_delay,
            hedge_initial_servers: config.iterative_hedge_initial_servers.max(1),
            request_capacity,
            defer_negative_responses: defer_negative_responses_enabled(),
        })
    }
}

/// Same switch as the AF_XDP engine, so both transports defer identically.
fn defer_negative_responses_enabled() -> bool {
    match std::env::var("PUGDNS_DEFER_NEGATIVE_RESPONSES") {
        Ok(value) => !matches!(value.as_str(), "0" | "false" | "FALSE" | "no" | "off"),
        Err(_) => true,
    }
}

/// Background kernel-UDP DNS query engine.
pub struct UdpDnsEngine {
    sender: Sender<UdpEngineRequest>,
    handle: JoinHandle<UdpTransportSnapshot>,
    timeout: Duration,
    local_ports: Vec<u16>,
}

impl UdpDnsEngine {
    /// Bind the transport sockets and start the engine thread.
    ///
    /// # Arguments
    ///
    /// * `config` - Runtime config.
    ///
    /// # Returns
    ///
    /// Running engine with a cloneable client handle.
    ///
    /// # Errors
    ///
    /// Returns `UdpTransportError` if sockets cannot be bound outside the AF_XDP
    /// port window or the engine thread cannot start.
    pub fn start(config: &Config) -> Result<Self, UdpTransportError> {
        Self::start_with_options(UdpEngineOptions::from_config(config)?)
    }

    fn start_with_options(options: UdpEngineOptions) -> Result<Self, UdpTransportError> {
        let (sockets, port_rebinds) = bind_sockets(options.bind_ip, options.sockets)?;
        if port_rebinds > 0 {
            warn!(
                port_rebinds,
                "discarded UDP ports inside the AF_XDP window {PUGDNS_MIN_DNS_SOURCE_PORT}-{PUGDNS_MAX_DNS_SOURCE_PORT}; check net.ipv4.ip_local_port_range"
            );
        }
        let local_ports = sockets.iter().map(|socket| socket.port).collect();
        let (sender, receiver) = bounded::<UdpEngineRequest>(options.request_capacity);
        let timeout = options.timeout;
        let engine = UdpEngine::new(sockets, options, port_rebinds);
        let handle = thread::Builder::new()
            .name("pugdns-udp".to_owned())
            .spawn(move || engine.run(receiver))
            .map_err(|source| {
                UdpTransportError::Io(format!("spawning UDP engine thread: {source}"))
            })?;
        Ok(Self {
            sender,
            handle,
            timeout,
            local_ports,
        })
    }

    /// Return a cloneable DNS client handle.
    ///
    /// # Returns
    ///
    /// Kernel-UDP DNS client.
    pub fn client(&self) -> UdpDnsClient {
        let (event_response_tx, event_response_rx) = unbounded();
        UdpDnsClient {
            sender: self.sender.clone(),
            timeout: self.timeout,
            event_response_tx,
            event_response_rx,
            next_event_sequence: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Return the local ports of the transport sockets.
    ///
    /// # Returns
    ///
    /// One kernel-assigned port per socket, all outside the AF_XDP window.
    pub fn local_ports(&self) -> &[u16] {
        &self.local_ports
    }

    /// Stop the engine once every client is dropped and return its counters.
    ///
    /// # Returns
    ///
    /// Final transport counters.
    pub fn shutdown(self) -> UdpTransportSnapshot {
        let Self { sender, handle, .. } = self;
        drop(sender);
        handle.join().unwrap_or_default()
    }
}

struct BoundSocket {
    socket: UdpSocket,
    port: u16,
}

/// Whether `port` is inside the destination-port window the AF_XDP program redirects.
fn port_in_xdp_window(port: u16) -> bool {
    (PUGDNS_MIN_DNS_SOURCE_PORT..=PUGDNS_MAX_DNS_SOURCE_PORT).contains(&port)
}

/// Bind `count` non-blocking sockets on kernel-chosen ports outside the AF_XDP window.
///
/// Rejected sockets stay open until binding finishes so the kernel cannot hand
/// the same port back.
fn bind_sockets(
    bind_ip: Ipv4Addr,
    count: usize,
) -> Result<(Vec<BoundSocket>, u64), UdpTransportError> {
    let mut sockets = Vec::with_capacity(count);
    let mut rejected = Vec::new();
    while sockets.len() < count {
        if rejected.len() >= MAX_REJECTED_BINDS {
            return Err(UdpTransportError::Io(format!(
                "could not bind UDP sockets outside the AF_XDP port window {PUGDNS_MIN_DNS_SOURCE_PORT}-{PUGDNS_MAX_DNS_SOURCE_PORT} after {MAX_REJECTED_BINDS} attempts; check net.ipv4.ip_local_port_range"
            )));
        }
        let socket = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0))
            .map_err(|source| UdpTransportError::Io(format!("binding {bind_ip}:0: {source}")))?;
        let port = socket
            .local_addr()
            .map_err(|source| UdpTransportError::Io(format!("reading local address: {source}")))?
            .port();
        if port_in_xdp_window(port) {
            rejected.push(socket);
            continue;
        }
        socket
            .set_nonblocking(true)
            .map_err(|source| UdpTransportError::Io(format!("setting O_NONBLOCK: {source}")))?;
        // Best effort: the kernel caps both at net.core.{r,w}mem_max.
        set_socket_buffer(&socket, libc::SO_RCVBUF);
        set_socket_buffer(&socket, libc::SO_SNDBUF);
        sockets.push(BoundSocket { socket, port });
    }
    Ok((sockets, rejected.len() as u64))
}

fn set_socket_buffer(socket: &UdpSocket, option: libc::c_int) {
    let value = SOCKET_BUFFER_BYTES;
    // SAFETY: the fd is owned by `socket`, and the option value is a live c_int
    // whose size is passed alongside it.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Kernel receive-buffer drops for one socket, from `SO_MEMINFO`.
fn socket_rcvbuf_drops(socket: &UdpSocket) -> u64 {
    let mut meminfo = [0u32; libc::SK_MEMINFO_DROPS as usize + 1];
    let mut len = size_of_val(&meminfo) as libc::socklen_t;
    // SAFETY: the fd is owned by `socket`; `meminfo` and `len` describe a live,
    // writable buffer, and the kernel writes at most `len` bytes.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            meminfo.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if result != 0 || (len as usize) < size_of_val(&meminfo) {
        return 0;
    }
    u64::from(meminfo[libc::SK_MEMINFO_DROPS as usize])
}

struct UdpEngineRequest {
    servers: ServerBatch,
    qname: String,
    qtype: RecordType,
    recursion_desired: bool,
    edns_enabled: bool,
    timeout: Duration,
    response_sequence: u64,
    response_tx: Sender<UdpEngineResponse>,
}

struct UdpEngineResponse {
    sequence: u64,
    result: Result<ResolveOutcome, ResolveError>,
}

struct PendingUdpQuery {
    response_tx: Sender<UdpEngineResponse>,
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
    last_negative: Option<DeferredNegative>,
    next_server_index: usize,
    next_hedge_at: Option<Instant>,
}

struct DeferredNegative {
    message: Message,
    responder: Ipv4Addr,
    rtt: Duration,
}

impl PendingUdpQuery {
    fn respond(self, result: Result<ResolveOutcome, ResolveError>) {
        let _ = self.response_tx.send(UdpEngineResponse {
            sequence: self.response_sequence,
            result,
        });
    }

    /// Record one SERVFAIL/REFUSED server; returns false for a repeat.
    fn mark_negative_server(&mut self, server_index: usize) -> bool {
        let Some(bit) = 1u64.checked_shl(server_index as u32) else {
            return true;
        };
        if self.negative_server_mask & bit != 0 {
            return false;
        }
        self.negative_server_mask |= bit;
        true
    }

    /// Whether every server has been sent and answered SERVFAIL/REFUSED.
    fn negative_complete(&self) -> bool {
        if self.next_server_index == 0 || self.next_server_index > u64::BITS as usize {
            return false;
        }
        if self.next_server_index < self.servers.len() {
            return false;
        }
        self.negative_server_mask.count_ones() as usize >= self.next_server_index
    }

    fn respond_negative(self) {
        let Some(negative) = self.last_negative else {
            return;
        };
        let _ = self.response_tx.send(UdpEngineResponse {
            sequence: self.response_sequence,
            result: Ok(ResolveOutcome {
                message: negative.message,
                network: self.network,
                responder: Some(negative.responder),
                rtt: Some(negative.rtt),
            }),
        });
    }
}

/// Pending-query key: socket index in the high half, DNS ID in the low half.
type QueryKey = u32;
type DeadlineHeap = BinaryHeap<Reverse<(Instant, QueryKey)>>;

fn query_key(socket_index: usize, dns_id: u16) -> QueryKey {
    ((socket_index as u32) << 16) | u32::from(dns_id)
}

fn key_socket_index(key: QueryKey) -> usize {
    (key >> 16) as usize
}

fn key_dns_id(key: QueryKey) -> u16 {
    key as u16
}

enum SendOutcome {
    Sent(usize),
    Refused(io::Error),
}

#[expect(clippy::too_many_arguments)]
fn send_query(
    socket: &UdpSocket,
    payload: &mut [u8],
    qname: &str,
    server: Ipv4Addr,
    server_port: u16,
    dns_id: u16,
    qtype: RecordType,
    recursion_desired: bool,
    edns_enabled: bool,
) -> Result<SendOutcome, WireError> {
    let qtype = u16::from(qtype);
    let options = if edns_enabled {
        QueryOptions::new(dns_id, qtype, recursion_desired, EDNS_UDP_PAYLOAD_SIZE)
    } else {
        QueryOptions::without_edns(dns_id, qtype, recursion_desired)
    };
    let len = write_query_payload(payload, qname, options)?;
    let target = SocketAddrV4::new(server, server_port);
    loop {
        match socket.send_to(&payload[..len], target) {
            Ok(_) => return Ok(SendOutcome::Sent(len)),
            Err(source) if source.kind() == ErrorKind::Interrupted => {}
            Err(source) => return Ok(SendOutcome::Refused(source)),
        }
    }
}

struct UdpEngine {
    sockets: Vec<BoundSocket>,
    options: UdpEngineOptions,
    pending: HashMap<QueryKey, PendingUdpQuery>,
    expirations: DeadlineHeap,
    hedges: DeadlineHeap,
    next_socket: usize,
    payload: [u8; QUERY_PAYLOAD_BYTES],
    recv_buffer: Vec<u8>,
    poll_fds: Vec<libc::pollfd>,
    stats: UdpTransportSnapshot,
}

impl UdpEngine {
    fn new(sockets: Vec<BoundSocket>, options: UdpEngineOptions, port_rebinds: u64) -> Self {
        let poll_fds = sockets
            .iter()
            .map(|socket| libc::pollfd {
                fd: socket.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let stats = UdpTransportSnapshot {
            sockets: sockets.len() as u64,
            port_rebinds,
            ..UdpTransportSnapshot::default()
        };
        Self {
            sockets,
            options,
            pending: HashMap::new(),
            expirations: BinaryHeap::new(),
            hedges: BinaryHeap::new(),
            next_socket: 0,
            payload: [0; QUERY_PAYLOAD_BYTES],
            recv_buffer: vec![0; RECV_BUFFER_BYTES],
            poll_fds,
            stats,
        }
    }

    fn run(mut self, receiver: Receiver<UdpEngineRequest>) -> UdpTransportSnapshot {
        let mut disconnected = false;
        loop {
            for _ in 0..REQUEST_BATCH {
                match receiver.try_recv() {
                    Ok(request) => self.submit(request),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            self.drain_sockets();
            let now = Instant::now();
            self.expire(now);
            self.send_due_hedges(now);
            self.stats.pending_high_water =
                self.stats.pending_high_water.max(self.pending.len() as u64);

            if disconnected && self.pending.is_empty() {
                break;
            }
            if self.pending.is_empty() {
                match receiver.recv_timeout(IDLE_REQUEST_WAIT) {
                    Ok(request) => self.submit(request),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => disconnected = true,
                }
            } else if receiver.is_empty() {
                self.wait_for_sockets();
            }
        }
        self.stats.rcvbuf_drops = self
            .sockets
            .iter()
            .map(|socket| socket_rcvbuf_drops(&socket.socket))
            .sum();
        self.stats
    }

    fn submit(&mut self, request: UdpEngineRequest) {
        self.stats.requests += 1;
        if request.servers.is_empty() {
            let _ = request.response_tx.send(UdpEngineResponse {
                sequence: request.response_sequence,
                result: Err(ResolveError::NoAuthorities(request.qname)),
            });
            return;
        }
        let Some(key) = self.allocate_key() else {
            let _ = request.response_tx.send(UdpEngineResponse {
                sequence: request.response_sequence,
                result: Err(ResolveError::Transport(
                    "UDP transport has no free DNS transaction IDs".to_owned(),
                )),
            });
            return;
        };
        let socket = &self.sockets[key_socket_index(key)].socket;
        let server_count = request.servers.len();
        let initial_servers = if self.options.hedge_delay > Duration::ZERO {
            self.options
                .hedge_initial_servers
                .min(server_count)
                .max(1)
        } else {
            server_count
        };
        let mut network = NetworkCounters::default();
        let mut last_refusal = None;
        for server in request.servers.iter().take(initial_servers) {
            match send_query(
                socket,
                &mut self.payload,
                &request.qname,
                *server,
                self.options.server_port,
                key_dns_id(key),
                request.qtype,
                request.recursion_desired,
                request.edns_enabled,
            ) {
                Ok(SendOutcome::Sent(len)) => {
                    self.stats.tx_packets += 1;
                    network.tx_packets += 1;
                    network.tx_bytes += len as u64 + UDP_WIRE_OVERHEAD_BYTES;
                }
                Ok(SendOutcome::Refused(source)) => {
                    count_refused_send(&mut self.stats, &source);
                    network.tx_drops += 1;
                    last_refusal = Some(source);
                }
                Err(source) => {
                    let _ = request.response_tx.send(UdpEngineResponse {
                        sequence: request.response_sequence,
                        result: Err(ResolveError::Transport(source.to_string())),
                    });
                    return;
                }
            }
        }
        if network.tx_packets == 0 {
            let reason = last_refusal.map_or_else(|| "no query sent".to_owned(), |e| e.to_string());
            let _ = request.response_tx.send(UdpEngineResponse {
                sequence: request.response_sequence,
                result: Err(ResolveError::Transport(format!("UDP send failed: {reason}"))),
            });
            return;
        }
        let sent_at = Instant::now();
        let deadline = sent_at + request.timeout;
        let next_hedge_at = (self.options.hedge_delay > Duration::ZERO
            && initial_servers < server_count)
            .then(|| sent_at + self.options.hedge_delay);
        self.pending.insert(
            key,
            PendingUdpQuery {
                response_tx: request.response_tx,
                response_sequence: request.response_sequence,
                timeout: request.timeout,
                deadline,
                sent_at,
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
        self.expirations.push(Reverse((deadline, key)));
        if let Some(due) = next_hedge_at {
            self.hedges.push(Reverse((due, key)));
        }
    }

    /// Pick a socket round-robin and a random DNS ID not already pending on it.
    fn allocate_key(&mut self) -> Option<QueryKey> {
        for _ in 0..MAX_KEY_PROBES {
            let socket_index = self.next_socket;
            self.next_socket = (self.next_socket + 1) % self.sockets.len();
            let key = query_key(socket_index, rand::random::<u16>());
            if !self.pending.contains_key(&key) {
                return Some(key);
            }
        }
        None
    }

    fn drain_sockets(&mut self) {
        let mut buffer = std::mem::take(&mut self.recv_buffer);
        for socket_index in 0..self.sockets.len() {
            for _ in 0..RECV_BUDGET_PER_SOCKET {
                match self.sockets[socket_index].socket.recv_from(&mut buffer) {
                    Ok((len, source)) => {
                        self.handle_datagram(socket_index, &buffer[..len], source);
                    }
                    Err(source) if source.kind() == ErrorKind::WouldBlock => break,
                    Err(source) if source.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        self.stats.recv_errors += 1;
                        break;
                    }
                }
            }
        }
        self.recv_buffer = buffer;
    }

    fn handle_datagram(&mut self, socket_index: usize, payload: &[u8], source: SocketAddr) {
        self.stats.rx_datagrams += 1;
        let SocketAddr::V4(source) = source else {
            self.stats.source_mismatches += 1;
            return;
        };
        if source.port() != self.options.server_port {
            self.stats.source_mismatches += 1;
            return;
        }
        if payload.len() < DNS_HEADER_LEN || payload[2] & DNS_FLAG_RESPONSE == 0 {
            self.stats.malformed_responses += 1;
            return;
        }
        let key = query_key(socket_index, u16::from_be_bytes([payload[0], payload[1]]));
        let Some(query) = self.pending.get_mut(&key) else {
            self.stats.stale_responses += 1;
            return;
        };
        let responder = *source.ip();
        let Some(server_index) = query.servers.iter().position(|server| *server == responder)
        else {
            self.stats.source_mismatches += 1;
            return;
        };
        let message = match parse_message(payload) {
            Ok(message) => message,
            Err(source) => {
                if let Some(mut query) = self.pending.remove(&key) {
                    query.network.rx_packets += 1;
                    query.network.rx_bytes += payload.len() as u64;
                    self.stats.completions += 1;
                    query.respond(Err(ResolveError::from(source)));
                }
                return;
            }
        };
        if !message_matches_query(&message, &query.qname, query.qtype) {
            self.stats.question_mismatches += 1;
            return;
        }
        query.network.rx_packets += 1;
        query.network.rx_bytes += payload.len() as u64;
        let rtt = query.sent_at.elapsed();

        if self.options.defer_negative_responses && should_defer_negative_response(&message) {
            if query.mark_negative_server(server_index) {
                self.stats.deferred_negative_responses += 1;
                query.last_negative = Some(DeferredNegative {
                    message,
                    responder,
                    rtt,
                });
            }
            if query.negative_complete()
                && let Some(query) = self.pending.remove(&key)
            {
                self.stats.returned_negative_responses += 1;
                self.stats.completions += 1;
                query.respond_negative();
            }
            return;
        }

        if let Some(query) = self.pending.remove(&key) {
            self.stats.completions += 1;
            let network = query.network;
            query.respond(Ok(ResolveOutcome {
                message,
                network,
                responder: Some(responder),
                rtt: Some(rtt),
            }));
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&Reverse((deadline, key))) = self.expirations.peek() {
            if deadline > now {
                break;
            }
            self.expirations.pop();
            if !self
                .pending
                .get(&key)
                .is_some_and(|query| query.deadline == deadline)
            {
                continue;
            }
            let Some(query) = self.pending.remove(&key) else {
                continue;
            };
            self.stats.expirations += 1;
            if query.last_negative.is_some() {
                self.stats.returned_negative_responses += 1;
                query.respond_negative();
            } else {
                query.respond(Err(ResolveError::Timeout));
            }
        }
    }

    fn send_due_hedges(&mut self, now: Instant) {
        let hedge_delay = self.options.hedge_delay;
        if hedge_delay.is_zero() {
            return;
        }
        let mut failures = Vec::new();
        while let Some(&Reverse((due, key))) = self.hedges.peek() {
            if due > now {
                break;
            }
            self.hedges.pop();
            let Some(query) = self.pending.get_mut(&key) else {
                continue;
            };
            if query.next_hedge_at != Some(due) {
                continue;
            }
            if query.next_server_index >= query.servers.len() {
                query.next_hedge_at = None;
                continue;
            }
            let server = query.servers[query.next_server_index];
            match send_query(
                &self.sockets[key_socket_index(key)].socket,
                &mut self.payload,
                &query.qname,
                server,
                self.options.server_port,
                key_dns_id(key),
                query.qtype,
                query.recursion_desired,
                query.edns_enabled,
            ) {
                Ok(SendOutcome::Sent(len)) => {
                    self.stats.tx_packets += 1;
                    query.network.tx_packets += 1;
                    query.network.tx_bytes += len as u64 + UDP_WIRE_OVERHEAD_BYTES;
                    query.deadline = now + query.timeout;
                    self.expirations.push(Reverse((query.deadline, key)));
                }
                Ok(SendOutcome::Refused(source)) => {
                    count_refused_send(&mut self.stats, &source);
                    query.network.tx_drops += 1;
                }
                Err(source) => failures.push((key, source.to_string())),
            }
            query.next_server_index += 1;
            query.next_hedge_at =
                (query.next_server_index < query.servers.len()).then(|| now + hedge_delay);
            if let Some(next) = query.next_hedge_at {
                self.hedges.push(Reverse((next, key)));
            }
        }
        for (key, message) in failures {
            if let Some(query) = self.pending.remove(&key) {
                query.respond(Err(ResolveError::Transport(message)));
            }
        }
    }

    /// Sleep until a socket is readable, a deadline or hedge is due, or the
    /// request-pickup bound elapses.
    fn wait_for_sockets(&mut self) {
        let now = Instant::now();
        let mut wait = MAX_SOCKET_WAIT;
        for heap in [&self.expirations, &self.hedges] {
            if let Some(Reverse((due, _))) = heap.peek() {
                wait = wait.min(due.saturating_duration_since(now));
            }
        }
        if wait.is_zero() {
            return;
        }
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: wait.as_nanos() as libc::c_long,
        };
        // SAFETY: `poll_fds` holds valid pollfd entries for sockets owned by
        // `self.sockets`, and `timeout` outlives the call.
        unsafe {
            libc::ppoll(
                self.poll_fds.as_mut_ptr(),
                self.poll_fds.len() as libc::nfds_t,
                &raw const timeout,
                std::ptr::null(),
            );
        }
    }
}

fn count_refused_send(stats: &mut UdpTransportSnapshot, source: &io::Error) {
    if source.kind() == ErrorKind::WouldBlock {
        stats.tx_would_block += 1;
    } else {
        stats.send_errors += 1;
    }
}

fn message_matches_query(message: &Message, qname: &str, qtype: RecordType) -> bool {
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

struct BlockingResponseChannel {
    sender: Sender<UdpEngineResponse>,
    receiver: Receiver<UdpEngineResponse>,
    next_sequence: u64,
}

impl BlockingResponseChannel {
    fn new() -> Self {
        // Unbounded so a late answer to an abandoned wait can never block the engine.
        let (sender, receiver) = unbounded();
        Self {
            sender,
            receiver,
            next_sequence: 1,
        }
    }
}

/// Cloneable kernel-UDP DNS client used by the iterative resolver.
#[derive(Clone)]
pub struct UdpDnsClient {
    sender: Sender<UdpEngineRequest>,
    timeout: Duration,
    event_response_tx: Sender<UdpEngineResponse>,
    event_response_rx: Receiver<UdpEngineResponse>,
    next_event_sequence: Arc<AtomicU64>,
}

impl UdpDnsClient {
    fn submit(
        &self,
        servers: ServerBatch,
        qname: String,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
        edns_enabled: bool,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        let sequence = self.next_event_sequence.fetch_add(1, Ordering::Relaxed);
        self.sender
            .send(UdpEngineRequest {
                servers,
                qname,
                qtype,
                recursion_desired,
                edns_enabled,
                timeout,
                response_sequence: sequence,
                response_tx: self.event_response_tx.clone(),
            })
            .map_err(|_| ResolveError::Transport("UDP DNS engine is stopped".to_owned()))?;
        Ok(EventedAuthorityHandle::new(sequence))
    }

    fn query_blocking(
        &self,
        servers: ServerBatch,
        qname: String,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
        edns_enabled: bool,
    ) -> Result<ResolveOutcome, ResolveError> {
        UDP_RESPONSE_CHANNEL.with(|slot| {
            let mut slot = slot.borrow_mut();
            let channel = slot.get_or_insert_with(BlockingResponseChannel::new);
            let sequence = channel.next_sequence;
            channel.next_sequence = channel.next_sequence.wrapping_add(1).max(1);
            self.sender
                .send(UdpEngineRequest {
                    servers,
                    qname,
                    qtype,
                    recursion_desired,
                    edns_enabled,
                    timeout,
                    response_sequence: sequence,
                    response_tx: channel.sender.clone(),
                })
                .map_err(|_| ResolveError::Transport("UDP DNS engine is stopped".to_owned()))?;
            // The engine always answers by the deadline; the extra second only
            // guards against a stalled engine thread.
            let wait = timeout + Duration::from_secs(1);
            let started = Instant::now();
            loop {
                let Some(remaining) = wait.checked_sub(started.elapsed()) else {
                    return Err(ResolveError::Timeout);
                };
                match channel.receiver.recv_timeout(remaining) {
                    Ok(response) if response.sequence == sequence => return response.result,
                    // Late answer to an earlier wait on this thread that gave up.
                    Ok(_) => {}
                    Err(_) => return Err(ResolveError::Timeout),
                }
            }
        })
    }
}

impl DnsQueryClient for UdpDnsClient {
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
        self.query_blocking(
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
        self.query_blocking(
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
        self.query_blocking(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            false,
        )
    }
}

impl EventedDnsQueryClient for UdpDnsClient {
    fn submit_many_normalized_owned_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        self.submit(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            true,
        )
    }

    fn submit_many_normalized_owned_plain_with_timeout(
        &self,
        servers: ServerBatch,
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        timeout: Duration,
    ) -> Result<EventedAuthorityHandle, ResolveError> {
        self.submit(
            servers,
            qname.to_owned(),
            qtype,
            recursion_desired,
            timeout,
            false,
        )
    }

    fn try_recv_evented(&self) -> Option<EventedQueryCompletion> {
        self.event_response_rx
            .try_recv()
            .ok()
            .map(|response| EventedQueryCompletion {
                sequence: response.sequence,
                result: response.result,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record};
    use smallvec::smallvec;

    const LOOPBACK_B: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
    const LOOPBACK_SPOOF: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

    fn test_engine(server_port: u16, timeout: Duration, hedge_delay: Duration) -> UdpDnsEngine {
        UdpDnsEngine::start_with_options(UdpEngineOptions {
            sockets: 2,
            bind_ip: Ipv4Addr::UNSPECIFIED,
            server_port,
            timeout,
            hedge_delay,
            hedge_initial_servers: 1,
            request_capacity: 1024,
            defer_negative_responses: true,
        })
        .expect("test UDP engine should start")
    }

    fn bind_server(ip: Ipv4Addr, port: u16) -> UdpSocket {
        let socket = UdpSocket::bind(SocketAddrV4::new(ip, port)).expect("fake server should bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("fake server read timeout should set");
        socket
    }

    fn server_port(socket: &UdpSocket) -> u16 {
        socket.local_addr().expect("fake server address").port()
    }

    fn recv_query(socket: &UdpSocket) -> (Message, SocketAddr) {
        let mut buffer = [0u8; 1500];
        let (len, peer) = socket.recv_from(&mut buffer).expect("fake server should get a query");
        (parse_message(&buffer[..len]).expect("query should decode"), peer)
    }

    fn response(query: &Message, id: u16, qname: &str, rcode: ResponseCode, answer: bool) -> Vec<u8> {
        let name = Name::from_ascii(qname).expect("test name should parse");
        let mut message = Message::new(id, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), query.queries[0].query_type()));
        message.metadata.response_code = rcode;
        message.metadata.authoritative = true;
        if answer {
            message.add_answer(Record::from_rdata(
                name,
                300,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
            ));
        }
        message.to_vec().expect("response should encode")
    }

    #[test]
    fn xdp_window_boundaries_are_rejected() {
        assert!(!port_in_xdp_window(PUGDNS_MIN_DNS_SOURCE_PORT - 1));
        assert!(port_in_xdp_window(PUGDNS_MIN_DNS_SOURCE_PORT));
        assert!(port_in_xdp_window(PUGDNS_MAX_DNS_SOURCE_PORT));
    }

    #[test]
    fn query_resolves_through_fake_server() {
        let server = bind_server(Ipv4Addr::LOCALHOST, 0);
        let engine = test_engine(server_port(&server), Duration::from_secs(1), Duration::ZERO);
        assert_eq!(engine.local_ports().len(), 2);
        assert!(engine.local_ports().iter().all(|port| !port_in_xdp_window(*port)));
        let client = engine.client();
        let fake = thread::spawn(move || {
            let (query, peer) = recv_query(&server);
            assert!(hickory_name_matches(query.queries[0].name(), "www.example.com."));
            assert!(!query.metadata.recursion_desired);
            let reply = response(
                &query,
                query.metadata.id,
                "www.example.com.",
                ResponseCode::NoError,
                true,
            );
            server.send_to(&reply, peer).expect("reply should send");
        });

        let outcome = client
            .query_many(&[Ipv4Addr::LOCALHOST], "WWW.Example.com", RecordType::A, false)
            .expect("query should resolve");

        fake.join().expect("fake server should finish");
        assert_eq!(outcome.message.answers.len(), 1);
        assert_eq!(outcome.responder, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(outcome.network.tx_packets, 1);
        assert_eq!(outcome.network.rx_packets, 1);
        drop(client);
        let stats = engine.shutdown();
        assert_eq!(stats.requests, 1);
        assert_eq!(stats.completions, 1);
    }

    #[test]
    fn wrong_txid_source_and_question_replies_are_ignored() {
        let server = bind_server(Ipv4Addr::LOCALHOST, 0);
        let port = server_port(&server);
        let spoof_ip = bind_server(LOOPBACK_SPOOF, port);
        let spoof_port = bind_server(Ipv4Addr::LOCALHOST, 0);
        let engine = test_engine(port, Duration::from_secs(2), Duration::ZERO);
        let client = engine.client();
        let qname = "decoy.example.";
        let fake = thread::spawn(move || {
            let (query, peer) = recv_query(&server);
            let id = query.metadata.id;
            let decoy = |id| response(&query, id, qname, ResponseCode::NXDomain, false);
            server.send_to(&decoy(id.wrapping_add(1)), peer).expect("wrong txid");
            spoof_ip.send_to(&decoy(id), peer).expect("wrong source IP");
            spoof_port.send_to(&decoy(id), peer).expect("wrong source port");
            let other = response(&query, id, "other.example.", ResponseCode::NXDomain, false);
            server.send_to(&other, peer).expect("wrong question");
            // Let every decoy land before the genuine answer completes the query.
            thread::sleep(Duration::from_millis(50));
            let reply = response(&query, id, qname, ResponseCode::NoError, true);
            server.send_to(&reply, peer).expect("genuine reply");
        });

        let outcome = client
            .query_many(&[Ipv4Addr::LOCALHOST], qname, RecordType::A, false)
            .expect("genuine reply should complete the query");

        fake.join().expect("fake server should finish");
        assert_eq!(outcome.message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(outcome.message.answers.len(), 1);
        assert_eq!(outcome.network.rx_packets, 1);
        drop(client);
        let stats = engine.shutdown();
        assert_eq!(stats.stale_responses, 1);
        assert_eq!(stats.source_mismatches, 2);
        assert_eq!(stats.question_mismatches, 1);
        assert_eq!(stats.completions, 1);
    }

    #[test]
    fn silent_server_times_out_through_evented_client() {
        let server = bind_server(Ipv4Addr::LOCALHOST, 0);
        let engine = test_engine(server_port(&server), Duration::from_secs(5), Duration::ZERO);
        let client = engine.client();
        let timeout = Duration::from_millis(100);
        let started = Instant::now();
        let handle = client
            .submit_many_normalized_owned_with_timeout(
                smallvec![Ipv4Addr::LOCALHOST],
                "silent.example.",
                RecordType::A,
                false,
                timeout,
            )
            .expect("submit should succeed");

        let completion = loop {
            if let Some(completion) = client.try_recv_evented() {
                break completion;
            }
            assert!(started.elapsed() < Duration::from_secs(3), "timeout never fired");
            thread::sleep(Duration::from_millis(1));
        };

        assert!(started.elapsed() >= timeout);
        assert_eq!(completion.sequence, handle.sequence());
        assert!(matches!(completion.result, Err(ResolveError::Timeout)));
        let (query, _) = recv_query(&server);
        assert!(hickory_name_matches(query.queries[0].name(), "silent.example."));
        drop(client);
        let stats = engine.shutdown();
        assert_eq!(stats.expirations, 1);
        assert_eq!(stats.completions, 0);
    }

    #[test]
    fn servfail_from_sole_server_returns_before_timeout() {
        let server = bind_server(Ipv4Addr::LOCALHOST, 0);
        let engine = test_engine(server_port(&server), Duration::from_secs(5), Duration::ZERO);
        let client = engine.client();
        let fake = thread::spawn(move || {
            let (query, peer) = recv_query(&server);
            let reply = response(
                &query,
                query.metadata.id,
                "fail.example.",
                ResponseCode::ServFail,
                false,
            );
            server.send_to(&reply, peer).expect("reply should send");
        });
        let started = Instant::now();

        let outcome = client
            .query_many(&[Ipv4Addr::LOCALHOST], "fail.example.", RecordType::A, false)
            .expect("SERVFAIL should be returned, not dropped");

        fake.join().expect("fake server should finish");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(outcome.message.metadata.response_code, ResponseCode::ServFail);
        drop(client);
        let stats = engine.shutdown();
        assert_eq!(stats.deferred_negative_responses, 1);
        assert_eq!(stats.returned_negative_responses, 1);
    }

    #[test]
    fn hedge_to_second_server_wins_over_deferred_servfail() {
        let first = bind_server(Ipv4Addr::LOCALHOST, 0);
        let port = server_port(&first);
        let second = bind_server(LOOPBACK_B, port);
        let hedge_delay = Duration::from_millis(30);
        let engine = test_engine(port, Duration::from_secs(2), hedge_delay);
        let client = engine.client();
        let qname = "hedge.example.";
        let first_server = thread::spawn(move || {
            let (query, peer) = recv_query(&first);
            let reply = response(&query, query.metadata.id, qname, ResponseCode::ServFail, false);
            first.send_to(&reply, peer).expect("SERVFAIL should send");
            Instant::now()
        });
        let second_server = thread::spawn(move || {
            let (query, peer) = recv_query(&second);
            let arrived = Instant::now();
            let reply = response(&query, query.metadata.id, qname, ResponseCode::NoError, true);
            second.send_to(&reply, peer).expect("answer should send");
            arrived
        });

        let outcome = client
            .query_many(&[Ipv4Addr::LOCALHOST, LOOPBACK_B], qname, RecordType::A, false)
            .expect("hedged query should resolve");

        let first_arrived = first_server.join().expect("first server should finish");
        let second_arrived = second_server.join().expect("second server should finish");
        assert!(second_arrived.duration_since(first_arrived) >= hedge_delay / 2);
        assert_eq!(outcome.responder, Some(LOOPBACK_B));
        assert_eq!(outcome.message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(outcome.message.answers.len(), 1);
        assert_eq!(outcome.network.tx_packets, 2);
        assert_eq!(outcome.network.rx_packets, 2);
        drop(client);
        let stats = engine.shutdown();
        assert_eq!(stats.deferred_negative_responses, 1);
        assert_eq!(stats.returned_negative_responses, 0);
        assert_eq!(stats.completions, 1);
    }
}
