//! AF_XDP backend for kernel-bypass packet I/O.
//!
//! Provides high-throughput packet I/O via XDP sockets with shared UMEM memory.
//! Uses direct `libc` syscalls (same pure Rust approach as AF_PACKET — no C
//! library dependencies beyond libc).
//!
//! # Ring model
//!
//! AF_XDP uses 4 shared rings over a UMEM region:
//! - **Fill ring**: userspace gives empty frame addrs to kernel for RX
//! - **RX ring**: kernel delivers received packet descriptors to userspace
//! - **TX ring**: userspace submits packet descriptors for transmission
//! - **Completion ring**: kernel returns transmitted frame addrs to userspace
//!
//! # Requirements
//!
//! - Linux 5.4+
//! - `CAP_NET_RAW` (or root) for socket creation
//! - XDP-capable NIC driver for zero-copy mode
//! - An external XDP BPF program (e.g. via `aya`) for RX — not needed for TX-only
//!
//! # Standalone API
//!
//! AF_XDP uses different ring semantics than AF_PACKET (block-based mmap).
//! This module provides a standalone API that does **not** implement
//! [`PacketSource`](crate::traits::PacketSource). A unified trait-based API
//! is planned for a future version using GATs.
//!
//! # Feature gate
//!
//! Requires the `af-xdp` feature. Without it, only the builder types are
//! available (for downstream crates to compile against).

#[cfg(feature = "af-xdp")]
mod batch;
pub(crate) mod ffi;
#[cfg(feature = "af-xdp")]
mod ring;
#[cfg(feature = "af-xdp")]
mod socket;
mod stats;
#[cfg(feature = "af-xdp")]
mod umem;

#[cfg(feature = "xdp-loader")]
pub mod loader;

#[cfg(feature = "af-xdp")]
pub use batch::{XdpBatch, XdpBatchIter, XdpPacket};
pub use stats::XdpStats;

#[cfg(feature = "xdp-loader")]
pub use loader::{XdpAttachment, XdpFlags, XdpProgram, default_program};

use std::os::fd::{AsFd, AsRawFd};
#[cfg(feature = "af-xdp")]
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::thread::JoinHandleExt;
#[cfg(feature = "af-xdp")]
use std::sync::atomic::{AtomicBool, Ordering, fence};
#[cfg(feature = "af-xdp")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(feature = "af-xdp")]
use std::thread::{self, JoinHandle};
#[cfg(feature = "af-xdp")]
use std::time::Duration;

#[cfg(feature = "af-xdp")]
use ring::{CompletionRing, FillRing, RxRing, TxRing, TxWakeupObserver};
#[cfg(feature = "af-xdp")]
use umem::Umem;

use crate::error::Error;
#[cfg(feature = "af-xdp")]
use crate::packet::{OwnedPacket, Timestamp};

#[cfg(feature = "af-xdp")]
/// Descriptors claimed per RX peek, and the cap on frames returned to the fill
/// ring per batch. Each batch costs a peek, a release, and a fill-ring
/// reservation regardless of size, so a larger claim amortizes that fixed cost
/// over more packets when responses arrive in bursts.
const RX_BATCH_SIZE: u32 = 512;

// ── XdpMode ──────────────────────────────────────────────────────────────

/// Operating mode for an AF_XDP socket.
///
/// Controls how UMEM frames are partitioned between the fill ring (for kernel
/// RX) and the free list (available for TX allocation). The wrong split breaks
/// either RX (kernel can't enqueue packets — `rx_dropped` counter rises) or TX
/// (`send()` can never allocate a frame).
///
/// Pick the mode that matches your traffic direction. For asymmetric splits or
/// shared-UMEM setups, use [`XdpMode::Custom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XdpMode {
    /// Receive only. All UMEM frames are pre-staged to the fill ring; `send()`
    /// will always return `Ok(false)` because no frames are reachable from the
    /// free list.
    Rx,
    /// Transmit only. No prefill — every UMEM frame stays in the free list and
    /// is available for `send()` allocation. RX descriptors will not arrive
    /// (the fill ring is empty) but stats are unaffected.
    Tx,
    /// Bidirectional. Half the frames prefilled to the fill ring (RX), half
    /// retained in the free list (TX). For uneven traffic patterns prefer
    /// [`XdpMode::Custom`] to control the split explicitly.
    #[default]
    RxTx,
    /// Custom prefill: pre-stage exactly `prefill` frames in the fill ring; the
    /// remaining `frame_count - prefill` stay in the free list for TX.
    ///
    /// `prefill` is clamped to `min(frame_count, ring_size)`. Use `0` to skip
    /// prefill entirely (equivalent to [`XdpMode::Tx`]); use `frame_count` to
    /// prefill everything (equivalent to [`XdpMode::Rx`]).
    Custom {
        /// Number of frames to pre-stage in the fill ring at construction.
        prefill: u32,
    },
}

// ── XdpSocketBuilder ─────────────────────────────────────────────────────

/// Builder for AF_XDP sockets.
///
/// For TX-only workloads, set [`XdpMode::Tx`] — by default the builder
/// pre-stages half the UMEM into the fill ring (RxTx mode), which leaves only
/// half available for `send()`.
///
/// # Examples
///
/// ```no_run,ignore
/// use netring::afxdp::{XdpSocketBuilder, XdpMode};
///
/// let mut xdp = XdpSocketBuilder::default()
///     .interface("eth0")
///     .queue_id(0)
///     .mode(XdpMode::Tx)  // skip RX prefill so send() can allocate frames
///     .build()
///     .unwrap();
///
/// xdp.send(&[0xff; 64]).unwrap();
/// xdp.flush().unwrap();
/// ```
#[derive(Debug)]
#[must_use]
pub struct XdpSocketBuilder {
    interface: Option<String>,
    queue_id: u32,
    frame_size: usize,
    frame_count: usize,
    need_wakeup: bool,
    mode: XdpMode,
    /// Raw fd of an already-bound XDP socket whose UMEM we want to share.
    /// `0` means "no sharing". When non-zero, build() skips
    /// `XDP_UMEM_REG` and sets `XDP_SHARED_UMEM` in the bind flags.
    shared_umem_fd: u32,
    busy_poll_us: Option<u32>,
    prefer_busy_poll: Option<bool>,
    busy_poll_budget: Option<u16>,
    tx_kick_worker_cpu: Option<usize>,
    #[cfg(feature = "xdp-loader")]
    attach_default: bool,
    #[cfg(feature = "xdp-loader")]
    attach_flags: loader::XdpFlags,
    #[cfg(feature = "xdp-loader")]
    force_replace: bool,
    /// Caller-supplied XDP program to register + attach during `build()`.
    /// Mutually exclusive with `attach_default`.
    #[cfg(feature = "xdp-loader")]
    program: Option<loader::XdpProgram>,
}

impl Default for XdpSocketBuilder {
    fn default() -> Self {
        Self {
            interface: None,
            queue_id: 0,
            frame_size: 4096,
            frame_count: 4096,
            need_wakeup: true,
            mode: XdpMode::default(),
            shared_umem_fd: 0,
            busy_poll_us: None,
            prefer_busy_poll: None,
            busy_poll_budget: None,
            tx_kick_worker_cpu: None,
            #[cfg(feature = "xdp-loader")]
            attach_default: false,
            #[cfg(feature = "xdp-loader")]
            attach_flags: loader::XdpFlags::SKB_MODE, // safest default; works on lo
            #[cfg(feature = "xdp-loader")]
            force_replace: false,
            #[cfg(feature = "xdp-loader")]
            program: None,
        }
    }
}

impl XdpSocketBuilder {
    /// Set the network interface name (required).
    pub fn interface(mut self, name: &str) -> Self {
        self.interface = Some(name.to_string());
        self
    }

    /// Set the NIC queue ID to bind to. Default: 0.
    pub fn queue_id(mut self, id: u32) -> Self {
        self.queue_id = id;
        self
    }

    /// UMEM frame size. Default: 4096.
    pub fn frame_size(mut self, size: usize) -> Self {
        self.frame_size = size;
        self
    }

    /// Number of UMEM frames. Default: 4096.
    pub fn frame_count(mut self, count: usize) -> Self {
        self.frame_count = count;
        self
    }

    /// Operating mode (RX/TX/RxTx/Custom prefill split). Default: [`XdpMode::RxTx`].
    ///
    /// For TX-only workloads — most importantly the [`xdp_send`] example pattern —
    /// you **must** set this to [`XdpMode::Tx`], or every `send()` call will
    /// silently fail because all UMEM frames are pre-staged to the fill ring.
    ///
    /// [`xdp_send`]: https://github.com/p13marc/netring/blob/master/examples/xdp_send.rs
    pub fn mode(mut self, mode: XdpMode) -> Self {
        self.mode = mode;
        self
    }

    /// Enable `XDP_USE_NEED_WAKEUP` optimization. Default: true.
    pub fn need_wakeup(mut self, enable: bool) -> Self {
        self.need_wakeup = enable;
        self
    }

    /// Enable `SO_BUSY_POLL` with the given microsecond timeout. Kernel ≥ 4.5.
    ///
    /// For low-latency AF_XDP capture, pair with [`prefer_busy_poll`](Self::prefer_busy_poll)
    /// and [`busy_poll_budget`](Self::busy_poll_budget). See
    /// <https://docs.kernel.org/networking/af_xdp.html>.
    pub fn busy_poll_us(mut self, us: u32) -> Self {
        self.busy_poll_us = Some(us);
        self
    }

    /// Enable `SO_PREFER_BUSY_POLL`. Kernel ≥ 5.11.
    ///
    /// Tells the kernel to prefer the busy-polling path over softirq for
    /// this socket. Has no effect without [`busy_poll_us`](Self::busy_poll_us)
    /// also set.
    pub fn prefer_busy_poll(mut self, enable: bool) -> Self {
        self.prefer_busy_poll = Some(enable);
        self
    }

    /// Set `SO_BUSY_POLL_BUDGET` (per-poll packet cap). Kernel ≥ 5.11.
    ///
    /// Default kernel budget is 8 in 6.x; 64 is a common production value
    /// for AF_XDP. Values above `/proc/sys/net/core/busy_poll_budget_max`
    /// (typically 64) require `CAP_NET_ADMIN`; otherwise the kernel returns
    /// `EPERM`.
    pub fn busy_poll_budget(mut self, budget: u16) -> Self {
        self.busy_poll_budget = Some(budget);
        self
    }

    /// Pin the persistent TX-kick worker to one Linux CPU.
    pub fn tx_kick_worker_cpu(mut self, cpu_id: usize) -> Self {
        self.tx_kick_worker_cpu = Some(cpu_id);
        self
    }

    /// Load and attach the built-in redirect-all XDP program, then
    /// register this socket on its embedded XSKMAP. Available with
    /// the `xdp-loader` feature.
    ///
    /// On `Drop` of the resulting `XdpSocket`, the program is
    /// detached from the interface and the map fd is closed.
    ///
    /// Default attach mode is `SKB_MODE` (works on every interface
    /// including `lo`). Override with [`xdp_attach_flags`](Self::xdp_attach_flags)
    /// for `DRV_MODE` on supported NICs.
    ///
    /// If a program is already attached to the interface, `build()`
    /// fails with an error suggesting [`force_replace`](Self::force_replace).
    #[cfg(feature = "xdp-loader")]
    pub fn with_default_program(mut self) -> Self {
        self.attach_default = true;
        self
    }

    /// Use a caller-loaded XDP program. Like
    /// [`with_default_program`](Self::with_default_program) but for
    /// programs you've compiled and loaded yourself (e.g. via
    /// `aya-bpf` + `bpf-linker`). The program must contain a
    /// `BPF_MAP_TYPE_XSKMAP` and call
    /// `bpf_redirect_map(&xsks_map, ctx->rx_queue_index, ...)`.
    ///
    /// On `build()`, netring registers this socket on the program's
    /// XSKMAP at the configured `queue_id`, then attaches the program
    /// to the interface using `xdp_attach_flags` /
    /// `force_replace`. The attachment lives as long as the
    /// returned `XdpSocket` (RAII detach on drop).
    ///
    /// Mutually exclusive with [`with_default_program`](Self::with_default_program);
    /// `build()` returns an error if both are set.
    ///
    /// For the multi-queue case (one program serving many sockets),
    /// don't use this method — instead manage [`XdpProgram::attach`]
    /// and [`XdpProgram::register`] manually so the attachment lives
    /// across socket lifetimes.
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "af-xdp", feature = "xdp-loader"))]
    /// # fn main() -> Result<(), netring::Error> {
    /// use aya::Ebpf;
    /// use netring::xdp::{XdpFlags, XdpProgram};
    /// use netring::XdpSocket;
    ///
    /// let bytecode: &[u8] = b""; // your compiled program
    /// let bpf = Ebpf::load(bytecode).unwrap();
    /// let prog = XdpProgram::from_aya(bpf, "xdp_sock_prog", "xsks_map");
    ///
    /// let xsk = XdpSocket::builder()
    ///     .interface("eth0")
    ///     .queue_id(0)
    ///     .with_program(prog)
    ///     .xdp_attach_flags(XdpFlags::DRV_MODE)
    ///     .build()?;
    /// # Ok(()) }
    /// # #[cfg(not(all(feature = "af-xdp", feature = "xdp-loader")))]
    /// # fn main() {}
    /// ```
    #[cfg(feature = "xdp-loader")]
    pub fn with_program(mut self, prog: loader::XdpProgram) -> Self {
        self.program = Some(prog);
        self
    }

    /// Set the XDP attach flags used by [`with_default_program`](Self::with_default_program).
    /// Default: `SKB_MODE`.
    #[cfg(feature = "xdp-loader")]
    pub fn xdp_attach_flags(mut self, flags: loader::XdpFlags) -> Self {
        self.attach_flags = flags;
        self
    }

    /// If `true`, attach with `XDP_FLAGS_REPLACE` so an existing
    /// program on the interface is replaced. Default: false (build
    /// fails with `EBUSY` if a program is already attached).
    #[cfg(feature = "xdp-loader")]
    pub fn force_replace(mut self, force: bool) -> Self {
        self.force_replace = force;
        self
    }

    /// Bind this socket as a secondary that **shares the UMEM** of an
    /// existing AF_XDP socket.
    ///
    /// Pass an `AsFd` for an already-bound `XdpSocket` that owns the
    /// UMEM you want to reuse. The kernel skips per-socket UMEM
    /// registration and threads packets through *this* socket's RX/TX
    /// rings while addressing the same shared frame pool.
    ///
    /// # Manual partitioning
    ///
    /// netring does **not** synchronize allocation between the primary
    /// and secondary sockets. Each socket's allocator hands out frame
    /// addresses independently — if both pick the same address, the
    /// kernel will overwrite one with the other's data. You're
    /// responsible for partitioning the UMEM range across sockets.
    /// The simplest scheme is: primary uses the first half, secondary
    /// uses the second half; configure each via `frame_count` and
    /// arrange for them to land at disjoint frame indices.
    ///
    /// For the canonical multi-queue capture pattern (one socket per
    /// NIC queue, one process), this is fine: each socket's fill ring
    /// only ever contains its own addresses, and the kernel dispatches
    /// inbound packets to the correct queue's RX ring via the BPF
    /// program's `bpf_redirect_map(&xskmap, queue_id, 0)` call.
    ///
    /// A higher-level `SharedUmem` helper that automates partitioning
    /// is planned for a future release.
    pub fn shared_umem<F: AsFd>(mut self, primary: F) -> Self {
        self.shared_umem_fd = primary.as_fd().as_raw_fd() as u32;
        self
    }

    /// Validate the builder configuration.
    ///
    /// Returns the interface name if valid.
    pub fn validate(&self) -> Result<&str, Error> {
        let iface = self
            .interface
            .as_deref()
            .ok_or_else(|| Error::Config("interface is required".into()))?;
        if self.frame_size == 0 {
            return Err(Error::Config("frame_size must be > 0".into()));
        }
        if self.frame_count == 0 {
            return Err(Error::Config("frame_count must be > 0".into()));
        }
        Ok(iface)
    }

    /// Build the XDP socket.
    ///
    /// # Errors
    ///
    /// - [`Error::Config`] if configuration is invalid
    /// - [`Error::PermissionDenied`] if missing `CAP_NET_RAW`
    /// - [`Error::Socket`], [`Error::SockOpt`], [`Error::Mmap`], [`Error::Bind`]
    ///   for the respective syscall failures
    #[cfg(feature = "af-xdp")]
    pub fn build(mut self) -> Result<XdpSocket, Error> {
        let iface = self.validate()?;
        let ifindex = crate::afpacket::socket::resolve_interface(iface)? as u32;

        // 1. Allocate UMEM (MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE)
        let mut umem = Umem::new(self.frame_size, self.frame_count)?;

        // 2. Create AF_XDP socket
        let fd = socket::create_xdp_socket()?;

        // 2a. Apply busy-poll trio if requested. These are SOL_SOCKET options
        //     and work identically on AF_XDP and AF_PACKET sockets, so we reuse
        //     the AF_PACKET helpers.
        if let Some(us) = self.busy_poll_us {
            crate::afpacket::socket::set_busy_poll(fd.as_fd(), us)?;
        }
        if let Some(prefer) = self.prefer_busy_poll {
            crate::afpacket::socket::set_prefer_busy_poll(fd.as_fd(), prefer)?;
        }
        if let Some(budget) = self.busy_poll_budget {
            crate::afpacket::socket::set_busy_poll_budget(fd.as_fd(), budget)?;
        }

        // 3. Register UMEM with kernel.
        //    Skipped when this socket is binding as a XDP_SHARED_UMEM secondary —
        //    the kernel inherits the UMEM from the primary socket fd.
        if self.shared_umem_fd == 0 {
            socket::register_umem(fd.as_fd(), &umem.as_reg())?;
        }

        // 4. Configure ring sizes (each power of 2, independent)
        let ring_size = (self.frame_count as u32).next_power_of_two();
        socket::set_ring_size(
            fd.as_fd(),
            ffi::XDP_UMEM_FILL_RING,
            ring_size,
            "XDP_UMEM_FILL_RING",
        )?;
        socket::set_ring_size(
            fd.as_fd(),
            ffi::XDP_UMEM_COMPLETION_RING,
            ring_size,
            "XDP_UMEM_COMPLETION_RING",
        )?;
        socket::set_ring_size(fd.as_fd(), ffi::XDP_RX_RING, ring_size, "XDP_RX_RING")?;
        socket::set_ring_size(fd.as_fd(), ffi::XDP_TX_RING, ring_size, "XDP_TX_RING")?;

        // 5. Get mmap offsets from kernel
        let offsets = socket::get_mmap_offsets(fd.as_fd())?;

        // 6. mmap all 4 rings
        // NOTE: offsets.fr = fill ring, offsets.cr = completion ring (NOT .fill/.completion)
        let mut fill = unsafe {
            FillRing::mmap(
                fd.as_fd(),
                ring_size,
                &offsets.fr,
                ffi::XDP_UMEM_PGOFF_FILL_RING as libc::off_t,
            )?
        };
        let comp = unsafe {
            CompletionRing::mmap(
                fd.as_fd(),
                ring_size,
                &offsets.cr,
                ffi::XDP_UMEM_PGOFF_COMPLETION_RING as libc::off_t,
            )?
        };
        let rx = unsafe {
            RxRing::mmap(
                fd.as_fd(),
                ring_size,
                &offsets.rx,
                ffi::XDP_PGOFF_RX_RING as libc::off_t,
            )?
        };
        let tx = unsafe {
            TxRing::mmap(
                fd.as_fd(),
                ring_size,
                &offsets.tx,
                ffi::XDP_PGOFF_TX_RING as libc::off_t,
            )?
        };

        // 7. Pre-fill the fill ring with frame addrs for kernel RX. The amount
        //    to prefill depends on the operating mode:
        //      - Rx: every frame goes to the fill ring (TX disabled).
        //      - Tx: nothing prefilled (free list keeps all frames for TX).
        //      - RxTx: half of frames prefilled, half retained for TX.
        //      - Custom: caller-specified count, clamped to [0, min(avail, ring)].
        let cap_avail = umem.available().min(ring_size as usize);
        let prefill = match self.mode {
            XdpMode::Rx => cap_avail,
            XdpMode::Tx => 0,
            XdpMode::RxTx => cap_avail / 2,
            XdpMode::Custom { prefill } => (prefill as usize).min(cap_avail),
        } as u32;

        if prefill > 0 {
            if let Some(tok) = fill.producer_reserve(prefill) {
                let mut written = 0u32;
                for i in 0..prefill {
                    match umem.alloc_frame() {
                        Some(addr) => {
                            fill.write_at(tok, i, addr);
                            written += 1;
                        }
                        None => break,
                    }
                }
                // Even if we wrote fewer than reserved, the producer index
                // was advanced by `n` in reserve — submit the original token.
                // Unwritten descriptors carry stale data, which is fine as
                // long as the kernel reads only `written` of them. In our
                // case alloc_frame can't fail mid-loop because we capped
                // prefill to umem.available() up front.
                debug_assert_eq!(written, tok.n);
                if written > 0 {
                    fill.producer_submit(tok);
                }
            }
        }

        // 8. Bind to interface + queue
        // flags=0: auto-negotiate (kernel tries zero-copy, falls back to copy)
        // XDP_USE_NEED_WAKEUP enables wakeup optimization
        // XDP_SHARED_UMEM tells the kernel to attach this socket to the
        //   UMEM owned by `shared_umem_fd` instead of the one we registered.
        let mut bind_flags: u16 = 0;
        if self.need_wakeup {
            bind_flags |= ffi::XDP_USE_NEED_WAKEUP;
        }
        if self.shared_umem_fd != 0 {
            bind_flags |= ffi::XDP_SHARED_UMEM;
        }
        socket::bind_xdp(
            fd.as_fd(),
            ifindex,
            self.queue_id,
            bind_flags,
            self.shared_umem_fd,
        )?;

        // SAFETY: `XdpSocket::drop` stops and joins the kick worker before its
        // TX ring is dropped, including every builder error after construction.
        let tx_wakeup = unsafe { tx.wakeup_observer() };
        let tx_kick = TxKickWorker::spawn(
            fd.try_clone().map_err(Error::Io)?,
            tx_wakeup,
            self.need_wakeup,
            self.tx_kick_worker_cpu,
        )?;

        #[cfg_attr(not(feature = "xdp-loader"), allow(unused_mut))]
        let mut socket = XdpSocket {
            tx_kick: Some(tx_kick),
            fd,
            umem,
            fill,
            rx,
            tx,
            comp,
            need_wakeup_enabled: self.need_wakeup,
            #[cfg(feature = "xdp-loader")]
            _xdp_attachment: None,
        };

        // Optionally load + attach an XDP program (built-in or
        // caller-supplied) and register this socket on its XSKMAP.
        #[cfg(feature = "xdp-loader")]
        {
            loader::check_program_conflict(self.attach_default, self.program.is_some())?;
            let prog: Option<loader::XdpProgram> = if let Some(p) = self.program.take() {
                Some(p)
            } else if self.attach_default {
                Some(loader::default_program(/* max_queues */ 256)?)
            } else {
                None
            };
            if let Some(mut prog) = prog {
                let iface = self.interface.as_deref().unwrap_or("");
                let flags = if self.force_replace {
                    self.attach_flags | loader::XdpFlags::REPLACE
                } else {
                    self.attach_flags
                };
                // Register *before* attach: the kernel program reads
                // map[queue_id] on the very first packet, so any race
                // in the other order risks dropping the first batch.
                prog.register(self.queue_id, &socket)?;
                let attachment = prog.attach(iface, flags)?;
                socket._xdp_attachment = Some(attachment);
            }
        }

        Ok(socket)
    }

    /// Build the XDP socket (stub without `af-xdp` feature).
    #[cfg(not(feature = "af-xdp"))]
    pub fn build(self) -> Result<XdpSocket, Error> {
        Err(Error::Config(
            "AF_XDP requires the 'af-xdp' feature flag".into(),
        ))
    }
}

#[cfg(feature = "af-xdp")]
#[derive(Debug, Clone, Copy)]
struct TxKickFailure {
    kind: std::io::ErrorKind,
    raw_os_error: Option<i32>,
}

#[cfg(feature = "af-xdp")]
impl TxKickFailure {
    fn from_io(error: &std::io::Error) -> Self {
        Self {
            kind: error.kind(),
            raw_os_error: error.raw_os_error(),
        }
    }

    fn to_io(self) -> std::io::Error {
        self.raw_os_error.map_or_else(
            || std::io::Error::new(self.kind, "AF_XDP TX kick failed"),
            std::io::Error::from_raw_os_error,
        )
    }
}

#[cfg(feature = "af-xdp")]
#[derive(Debug, Default)]
struct TxKickState {
    next_generation: u64,
    pending_generation: Option<u64>,
    in_flight_generation: Option<u64>,
    completed_generation: u64,
    stopping: bool,
    failure: Option<TxKickFailure>,
}

#[cfg(feature = "af-xdp")]
#[derive(Debug, Default)]
struct TxKickShared {
    state: Mutex<TxKickState>,
    requested: Condvar,
    completed: Condvar,
    /// Mirrors `state.pending_generation.is_some()`. Written only while the
    /// state mutex is held, read lock-free by `request_nonblocking` so a hot
    /// producer loop does not take the mutex for a kick that is already queued.
    kick_pending: AtomicBool,
}

#[cfg(feature = "af-xdp")]
#[derive(Debug, Clone)]
struct TxKickHandle {
    shared: Arc<TxKickShared>,
}

#[cfg(feature = "af-xdp")]
impl TxKickHandle {
    fn new() -> Self {
        Self {
            shared: Arc::new(TxKickShared::default()),
        }
    }

    fn request(&self) -> Result<u64, Error> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(failure) = state.failure {
            return Err(Error::Io(failure.to_io()));
        }
        if state.stopping {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "AF_XDP TX kick worker is stopping",
            )));
        }
        if let Some(generation) = state.pending_generation {
            return Ok(generation);
        }
        let generation = state.next_generation.checked_add(1).ok_or_else(|| {
            Error::Io(std::io::Error::other("AF_XDP TX kick generation exhausted"))
        })?;
        state.next_generation = generation;
        state.pending_generation = Some(generation);
        self.shared.kick_pending.store(true, Ordering::SeqCst);
        self.shared.requested.notify_one();
        Ok(generation)
    }

    /// Queue a kick unless one is already queued and not yet started.
    ///
    /// A queued kick has not issued its syscall yet, so it will observe every
    /// descriptor published before this call. The fence orders that
    /// publication before the flag load; the worker clears the flag and
    /// fences before its syscall. Failures and shutdown clear the flag, so
    /// they still surface through the locked path.
    fn request_nonblocking(&self) -> Result<(), Error> {
        fence(Ordering::SeqCst);
        if self.shared.kick_pending.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.request().map(|_| ())
    }

    fn clear_pending(&self, state: &mut TxKickState) -> Option<u64> {
        self.shared.kick_pending.store(false, Ordering::SeqCst);
        state.pending_generation.take()
    }

    fn wait(&self, generation: u64) -> Result<(), Error> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(failure) = state.failure {
                return Err(Error::Io(failure.to_io()));
            }
            if state.completed_generation >= generation {
                return Ok(());
            }
            state = self
                .shared
                .completed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
    fn outstanding_generation(&self) -> Result<Option<u64>, Error> {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(failure) = state.failure {
            return Err(Error::Io(failure.to_io()));
        }
        Ok(state.pending_generation.or(state.in_flight_generation))
    }

    fn stop(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.stopping = true;
        self.shared.requested.notify_one();
    }
}

#[cfg(feature = "af-xdp")]
fn set_thread_cpu_affinity(thread: &JoinHandle<()>, cpu_id: usize) -> std::io::Result<()> {
    let max_cpus = std::mem::size_of::<libc::cpu_set_t>() * 8;
    if cpu_id >= max_cpus {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("CPU {cpu_id} exceeds cpu_set_t capacity {max_cpus}"),
        ));
    }
    let mut cpuset = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    unsafe {
        libc::CPU_ZERO(&mut cpuset);
        libc::CPU_SET(cpu_id, &mut cpuset);
    }
    let result = unsafe {
        libc::pthread_setaffinity_np(
            thread.as_pthread_t(),
            std::mem::size_of::<libc::cpu_set_t>(),
            &cpuset,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(result))
    }
}

#[cfg(feature = "af-xdp")]
struct TxKickWorker {
    kick: TxKickHandle,
    thread: Option<JoinHandle<()>>,
}

#[cfg(feature = "af-xdp")]
impl TxKickWorker {
    fn spawn(
        fd: OwnedFd,
        wakeup: TxWakeupObserver,
        need_wakeup_enabled: bool,
        tx_kick_worker_cpu: Option<usize>,
    ) -> Result<Self, Error> {
        let kick = TxKickHandle::new();
        Self::spawn_with_handle(
            kick,
            move || crate::syscall::sendto_kick_eintr_safe(fd.as_raw_fd(), libc::MSG_DONTWAIT),
            move || !need_wakeup_enabled || wakeup.needs_wakeup(),
            tx_kick_worker_cpu,
        )
        .map_err(Error::Io)
    }

    fn spawn_with_handle<F, W>(
        kick: TxKickHandle,
        mut perform_kick: F,
        mut needs_wakeup: W,
        tx_kick_worker_cpu: Option<usize>,
    ) -> std::io::Result<Self>
    where
        F: FnMut() -> Result<(), std::io::Error> + Send + 'static,
        W: FnMut() -> bool + Send + 'static,
    {
        let worker_kick = kick.clone();
        let thread = thread::Builder::new()
            .name("netring-xdp-tx-kick".to_owned())
            .spawn(move || {
                'worker: loop {
                    let mut generation = {
                        let mut state = worker_kick
                            .shared
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        while state.pending_generation.is_none() && !state.stopping {
                            state = worker_kick
                                .shared
                                .requested
                                .wait(state)
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                        }
                        match worker_kick.clear_pending(&mut state) {
                            Some(generation) => {
                                state.in_flight_generation = Some(generation);
                                generation
                            }
                            None => break,
                        }
                    };

                    loop {
                        // Pairs with the fence in `request_nonblocking`: the
                        // pending flag was cleared before this kick, so a
                        // producer that still saw it set published first.
                        fence(Ordering::SeqCst);
                        let result = perform_kick();
                        let mut state = worker_kick
                            .shared
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());

                        if let Err(error) = result {
                            let covered_generation =
                                worker_kick.clear_pending(&mut state).unwrap_or(generation);
                            state.completed_generation = covered_generation;
                            state.in_flight_generation = None;
                            state
                                .failure
                                .get_or_insert_with(|| TxKickFailure::from_io(&error));
                            worker_kick.shared.completed.notify_all();
                            break 'worker;
                        }

                        let Some(follow_up_generation) = state.pending_generation else {
                            state.completed_generation = generation;
                            state.in_flight_generation = None;
                            worker_kick.shared.completed.notify_all();
                            break;
                        };

                        // Reacquiring this mutex observes descriptor publication
                        // sequenced before the follow-up request. Only a fresh
                        // kernel flag read may cover that later generation.
                        if !needs_wakeup() {
                            let _ = worker_kick.clear_pending(&mut state);
                            state.completed_generation = follow_up_generation;
                            state.in_flight_generation = None;
                            worker_kick.shared.completed.notify_all();
                            break;
                        }

                        let _ = worker_kick.clear_pending(&mut state);
                        state.completed_generation = generation;
                        state.in_flight_generation = Some(follow_up_generation);
                        worker_kick.shared.completed.notify_all();
                        generation = follow_up_generation;
                    }
                }
            })?;
        if let Some(cpu_id) = tx_kick_worker_cpu
            && let Err(error) = set_thread_cpu_affinity(&thread, cpu_id)
        {
            kick.stop();
            let _ = thread.join();
            return Err(error);
        }
        Ok(Self {
            kick,
            thread: Some(thread),
        })
    }

    fn request(&self) -> Result<u64, Error> {
        self.kick.request()
    }

    fn request_nonblocking(&self) -> Result<(), Error> {
        self.kick.request_nonblocking()
    }

    fn wait(&self, generation: u64) -> Result<(), Error> {
        self.kick.wait(generation)
    }

    fn outstanding_generation(&self) -> Result<Option<u64>, Error> {
        self.kick.outstanding_generation()
    }

    fn shutdown(&mut self) {
        self.kick.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(feature = "af-xdp")]
impl std::fmt::Debug for TxKickWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxKickWorker").finish_non_exhaustive()
    }
}

// ── XdpSocket ────────────────────────────────────────────────────────────

/// AF_XDP socket handle.
///
/// Provides non-blocking `recv` / `send` / `flush` operations over a UMEM
/// region and 4 XDP rings (fill, RX, TX, completion).
///
/// Requires the `af-xdp` feature to construct via [`XdpSocketBuilder::build`].
///
/// `XdpSocket` is `Send` but **not** `Sync`. Pass it across threads if you
/// like, but only one thread at a time may call any method on it.
///
/// ```compile_fail
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<netring::XdpSocket>();
/// ```
pub struct XdpSocket {
    #[cfg(feature = "af-xdp")]
    tx_kick: Option<TxKickWorker>,
    #[cfg(feature = "af-xdp")]
    fd: OwnedFd,
    #[cfg(feature = "af-xdp")]
    umem: Umem,
    #[cfg(feature = "af-xdp")]
    fill: FillRing,
    #[cfg(feature = "af-xdp")]
    rx: RxRing,
    #[cfg(feature = "af-xdp")]
    tx: TxRing,
    #[cfg(feature = "af-xdp")]
    comp: CompletionRing,
    /// Set when the socket was bound with `XDP_USE_NEED_WAKEUP`. Determines
    /// whether `flush()` honors `tx.needs_wakeup()` or always kicks.
    #[cfg(feature = "af-xdp")]
    need_wakeup_enabled: bool,
    /// RAII guard for an attached XDP program (if the socket was built
    /// with `with_default_program()`). Drops before the socket fd, so
    /// the program is detached from the interface before AF_XDP shuts
    /// down.
    #[cfg(feature = "xdp-loader")]
    _xdp_attachment: Option<loader::XdpAttachment>,
    // Without the feature, keep a private field so the struct is unconstructable.
    // `PhantomData<*const ()>` mirrors the with-feature `!Sync` property so
    // the `compile_fail` doctest that asserts `!Sync` works regardless of
    // which features the test run uses.
    #[cfg(not(feature = "af-xdp"))]
    _private: std::marker::PhantomData<*const ()>,
}

impl XdpSocket {
    /// Open an XDP socket on `interface` with default settings.
    ///
    /// Equivalent to `XdpSocketBuilder::default().interface(interface).build()`.
    /// Default mode is [`XdpMode::RxTx`] — for TX-only workloads use
    /// [`XdpSocketBuilder`] with [`XdpMode::Tx`].
    #[cfg(feature = "af-xdp")]
    pub fn open(interface: &str) -> Result<Self, Error> {
        XdpSocketBuilder::default().interface(interface).build()
    }

    /// Start building a configured XDP socket.
    #[cfg(feature = "af-xdp")]
    pub fn builder() -> XdpSocketBuilder {
        XdpSocketBuilder::default()
    }

    /// Take the next batch of packets as a zero-copy view (non-blocking).
    ///
    /// Returns `Some(batch)` borrowing from the UMEM region, or `None` if
    /// no packets are available right now. Pairs with
    /// [`Capture::next_batch`](crate::Capture) on the AF_PACKET side —
    /// same name, same semantics, same `Send`/`Sync` rules.
    ///
    /// The batch holds `&mut self`; only one batch can be live at a time.
    /// Dropping it returns its frames to the free list, releases the RX
    /// descriptors, and refills the fill ring.
    ///
    /// # Soundness — only one batch live at a time
    ///
    /// The batch's `&mut self` borrow is enforced by the compiler:
    ///
    /// ```compile_fail
    /// # fn _ex(mut s: netring::XdpSocket) {
    /// let b1 = s.next_batch();
    /// let b2 = s.next_batch();  // ERROR: two mutable borrows
    /// drop(b1);
    /// drop(b2);
    /// # }
    /// ```
    #[cfg(feature = "af-xdp")]
    pub fn next_batch(&mut self) -> Option<XdpBatch<'_>> {
        // Completions are reaped from `send` when the free list runs dry, so
        // this path no longer touches the kernel-shared completion indices. A
        // receive loop that polls an idle ring would otherwise pay that load on
        // every pass, which for a busy-waiting caller is most of its passes.
        self.rx
            .consumer_peek(RX_BATCH_SIZE)
            .map(|tok| XdpBatch::new(self, tok))
    }

    /// Block until a batch is available, or `timeout` elapses.
    ///
    /// Mirrors [`PacketSource::next_batch_blocking`](crate::PacketSource)
    /// for the AF_XDP backend. Internally polls `POLLIN` (EINTR-safe) and
    /// retries [`next_batch`](Self::next_batch).
    #[cfg(feature = "af-xdp")]
    pub fn next_batch_blocking(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<XdpBatch<'_>>, Error> {
        // Fast path: try non-blocking first. If a batch is already there
        // we skip the syscall entirely.
        //
        // We can't actually return early with `Some(batch)` without
        // re-entering the borrow checker — `self.next_batch()` borrows
        // `&mut self` for the lifetime of the returned XdpBatch, and we
        // can't both return that and fall through to poll if it was None.
        // Standard NLL workaround: separate paths.
        if !self.rx_is_empty() {
            return Ok(self.next_batch());
        }

        // No batch ready — poll.
        let mut pfds = [nix::poll::PollFd::new(
            self.fd.as_fd(),
            nix::poll::PollFlags::POLLIN,
        )];
        crate::syscall::poll_eintr_safe(&mut pfds, timeout).map_err(Error::Io)?;

        Ok(self.next_batch())
    }

    /// Internal: probe whether the RX ring has anything we could peek.
    /// Uses the cached producer index (no kernel sync) — false positives
    /// are fine (we'll just loop), false negatives just mean we go through
    /// poll() once unnecessarily on a fresh batch.
    #[cfg(feature = "af-xdp")]
    fn rx_is_empty(&self) -> bool {
        self.rx.cached_count() == 0
    }

    /// Receive packets (non-blocking) as owned copies.
    ///
    /// Returns owned copies of received packets — convenient but allocates
    /// a `Vec<u8>` per packet plus the outer `Vec`. For zero-copy access
    /// use [`next_batch()`](Self::next_batch) instead.
    ///
    /// Returns an empty `Vec` if no packets are available.
    #[cfg(feature = "af-xdp")]
    pub fn recv(&mut self) -> Result<Vec<OwnedPacket>, Error> {
        // 1. Recycle completed TX frames
        self.recycle_completed();

        // 2. Peek RX ring
        let tok = match self.rx.consumer_peek(64) {
            Some(t) => t,
            None => return Ok(Vec::new()),
        };

        let mut packets = Vec::with_capacity(tok.n as usize);

        for i in 0..tok.n {
            let desc: libc::xdp_desc = self.rx.read_at(tok, i);
            match self.umem.data_checked(desc.addr, desc.len as usize) {
                Some(data) => packets.push(OwnedPacket {
                    data: data.to_vec(),
                    timestamp: Timestamp::default(),
                    original_len: desc.len as usize,
                    // AF_XDP doesn't surface AF_PACKET-style metadata; the
                    // RX metadata BPF extension would, but is not yet wired.
                    status: crate::packet::PacketStatus::default(),
                    direction: crate::packet::PacketDirection::Unknown(0),
                    rxhash: 0,
                    vlan_tci: 0,
                    vlan_tpid: 0,
                    ll_protocol: 0,
                    source_ll_addr: [0u8; 8],
                    source_ll_addr_len: 0,
                }),
                None => {
                    // Defense in depth: a kernel that's misbehaving (or a
                    // shared-UMEM peer that wrote a corrupt desc) shouldn't
                    // panic the consumer.
                    tracing::warn!(
                        addr = desc.addr,
                        len = desc.len,
                        "AF_XDP: malformed RX descriptor; skipping"
                    );
                }
            }
            // Return frame to free list (will be refilled below) regardless.
            self.umem.free_frame(desc.addr);
        }

        // 3. Release consumed RX descriptors
        self.rx.consumer_release(tok);

        // 4. Refill fill ring with recycled frames
        self.refill(tok.n);

        Ok(packets)
    }

    /// Send a raw packet (non-blocking).
    ///
    /// Copies `data` into a UMEM frame and submits a TX descriptor.
    /// Returns `Ok(true)` on success, `Ok(false)` if the TX ring or UMEM is full.
    ///
    /// Call [`flush`](Self::flush) after one or more `send` calls to kick the kernel.
    #[cfg(feature = "af-xdp")]
    pub fn send(&mut self, data: &[u8]) -> Result<bool, Error> {
        if data.len() > self.umem.frame_size() {
            return Err(Error::Config(format!(
                "packet {} bytes exceeds frame size {}",
                data.len(),
                self.umem.frame_size()
            )));
        }

        // Frames return to the free list only through the completion ring, so
        // reaping is deferred until the free list is actually empty. The common
        // path then leaves the kernel-shared completion indices untouched
        // instead of loading and releasing them once per packet.
        let addr = match self.umem.alloc_frame() {
            Some(a) => a,
            None => {
                self.recycle_completed();
                match self.umem.alloc_frame() {
                    Some(a) => a,
                    None => return Ok(false),
                }
            }
        };

        // Copy data into UMEM frame.
        // The frame_size check at the top of send() ensures data.len() fits;
        // expect() here is for an internal invariant that should never fail.
        let buf = self
            .umem
            .data_mut_checked(addr, data.len())
            .expect("send: frame_size pre-check guarantees fit");
        buf.copy_from_slice(data);

        // Submit TX descriptor
        let tok = match self.tx.producer_reserve(1) {
            Some(t) => t,
            None => {
                self.umem.free_frame(addr);
                return Ok(false);
            }
        };
        self.tx.write_at(
            tok,
            0,
            libc::xdp_desc {
                addr,
                len: data.len() as u32,
                options: 0,
            },
        );
        // The descriptor is left unpublished: `flush`/`flush_nonblocking`
        // publishes the whole batch with one Release store, so a fill pass of N
        // packets writes the kernel-shared producer index once instead of N
        // times. Both flush paths publish before looking at the wakeup flag.
        Ok(true)
    }

    /// Request a non-blocking TX flush.
    ///
    /// The persistent per-socket worker coalesces requests that have not
    /// started yet. Descriptor publication in [`send`](Self::send) happens
    /// before this request is made, and the worker observes the request
    /// through a mutex handoff before issuing the kick syscall.
    ///
    /// No kick is requested when the kernel has already consumed every TX
    /// descriptor, or when a queued kick has not started yet (it will cover
    /// the new descriptors). Calling this on every loop of a busy producer
    /// therefore costs a few loads unless there is TX work outstanding. In
    /// copy mode the kernel transmits a bounded batch per kick, so callers
    /// keep calling this while [`tx_pending`](Self::tx_pending) is non-zero.
    #[cfg(feature = "af-xdp")]
    pub fn flush_nonblocking(&self) -> Result<(), Error> {
        self.tx.producer_publish();
        if self.tx.producer_outstanding() == 0 {
            return Ok(());
        }
        if self.need_wakeup_enabled && !self.tx.needs_wakeup() {
            return Ok(());
        }
        self.tx_kick
            .as_ref()
            .expect("live AF_XDP socket has a TX kick worker")
            .request_nonblocking()
    }

    /// TX descriptors produced that the kernel has not consumed yet.
    #[cfg(feature = "af-xdp")]
    pub fn tx_pending(&self) -> u32 {
        self.tx.producer_outstanding()
    }

    /// Whether a [`send`](Self::send) can currently succeed.
    ///
    /// Reaps the completion ring when the UMEM free list is empty, then
    /// reports whether a free frame and a free TX slot are both available.
    /// Use it to decide when to retry a send that returned `Ok(false)`
    /// without burning a failed attempt on every loop.
    #[cfg(feature = "af-xdp")]
    pub fn tx_ready(&mut self) -> bool {
        if self.umem.available() == 0 {
            self.recycle_completed();
        }
        self.umem.available() > 0 && self.tx.producer_has_space()
    }

    /// Flush pending TX frames and wait for the kick to finish.
    ///
    /// Use this synchronous form for TX-ring backpressure. Normal fill passes
    /// should use [`flush_nonblocking`](Self::flush_nonblocking) so encoding
    /// and RX draining can overlap the generic AF_XDP transmit syscall.
    #[cfg(feature = "af-xdp")]
    pub fn flush(&self) -> Result<(), Error> {
        self.tx.producer_publish();
        let worker = self
            .tx_kick
            .as_ref()
            .expect("live AF_XDP socket has a TX kick worker");
        if let Some(generation) = worker.outstanding_generation()? {
            return worker.wait(generation);
        }
        if self.need_wakeup_enabled && !self.tx.needs_wakeup() {
            return Ok(());
        }
        let generation = worker.request()?;
        worker.wait(generation)
    }

    /// Poll for readability (incoming packets) with a timeout.
    ///
    /// Returns `true` if packets may be available. EINTR is handled internally.
    #[cfg(feature = "af-xdp")]
    pub fn poll(&self, timeout: Duration) -> Result<bool, Error> {
        // SAFETY: BorrowedFd is valid for the call; we only use it within the
        // duration of poll_eintr_safe.
        let fd = self.fd.as_fd();
        let mut pfds = [nix::poll::PollFd::new(fd, nix::poll::PollFlags::POLLIN)];
        let n = crate::syscall::poll_eintr_safe(&mut pfds, timeout).map_err(Error::Io)?;
        Ok(n > 0)
    }

    /// Get XDP socket statistics from the kernel.
    ///
    /// Counters are monotonically non-decreasing for the socket's lifetime
    /// (no destructive-read semantics).
    #[cfg(feature = "af-xdp")]
    pub fn statistics(&self) -> Result<XdpStats, Error> {
        socket::get_statistics(self.fd.as_fd()).map(XdpStats::from)
    }

    // ── Internal helpers ─────────────────────────────────────────────────

    /// Recycle frames from the completion ring back to the UMEM free list.
    #[cfg(feature = "af-xdp")]
    fn recycle_completed(&mut self) {
        const REAP_BATCH: usize = 256;

        let tok = match self.comp.consumer_peek(REAP_BATCH as u32) {
            Some(t) => t,
            None => return,
        };
        let mut addrs = [0u64; REAP_BATCH];
        for i in 0..tok.n {
            addrs[i as usize] = self.comp.read_at(tok, i);
        }
        self.umem.free_frames(&addrs[..tok.n as usize]);
        self.comp.consumer_release(tok);
    }

    /// Refill at most the number of UMEM frames returned by this RX batch.
    #[cfg(feature = "af-xdp")]
    fn refill(&mut self, returned_rx: u32) {
        let want = self
            .umem
            .available()
            .min(returned_rx as usize)
            .min(RX_BATCH_SIZE as usize) as u32;
        if want == 0 {
            return;
        }
        if let Some(tok) = self.fill.producer_reserve(want) {
            let mut filled = 0u32;
            for i in 0..tok.n {
                if let Some(addr) = self.umem.alloc_frame() {
                    self.fill.write_at(tok, i, addr);
                    filled += 1;
                }
            }
            // `want` was bounded by umem.available() so all reservations get
            // filled; the assertion documents the invariant.
            debug_assert_eq!(filled, tok.n);
            if filled > 0 {
                self.fill.producer_submit(tok);
            }
        }
    }
}

#[cfg(feature = "af-xdp")]
impl Drop for XdpSocket {
    fn drop(&mut self) {
        let should_kick = !self.need_wakeup_enabled || self.tx.needs_wakeup();
        if let Some(worker) = self.tx_kick.as_ref()
            && should_kick
        {
            let _ = worker.request();
        }
        if let Some(mut worker) = self.tx_kick.take() {
            worker.shutdown();
        }
    }
}

#[cfg(feature = "af-xdp")]
impl AsFd for XdpSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(feature = "af-xdp")]
impl AsRawFd for XdpSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

// SAFETY: All fields (OwnedFd, Umem, XdpRing) are Send. Access is mediated
// by &mut self on all operations.
#[cfg(feature = "af-xdp")]
unsafe impl Send for XdpSocket {}

impl std::fmt::Debug for XdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("XdpSocket");
        #[cfg(feature = "af-xdp")]
        {
            d.field("frame_size", &self.umem.frame_size());
            d.field("umem_available", &self.umem.available());
        }
        d.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "af-xdp")]
    struct MockXdpSocket {
        socket: Option<XdpSocket>,
        _ring_memory: [ring::MockRingMemory; 4],
    }

    #[cfg(feature = "af-xdp")]
    impl MockXdpSocket {
        fn new(frame_count: usize) -> Self {
            Self::with_ring_sizes(frame_count, 2, 8)
        }

        fn with_ring_sizes(frame_count: usize, fill_size: u32, rx_size: u32) -> Self {
            use std::os::unix::net::UnixStream;

            let (fd, peer) = UnixStream::pair().unwrap();
            drop(peer);
            let fd: OwnedFd = fd.into();
            let (fill, fill_memory) = FillRing::mock(fill_size);
            let (rx, rx_memory) = RxRing::mock(rx_size);
            let (tx, tx_memory) = TxRing::mock(16);
            let (comp, comp_memory) = CompletionRing::mock(8);
            // SAFETY: `MockXdpSocket::drop` destroys the socket and joins its
            // worker before releasing the mock ring backing allocations.
            let tx_wakeup = unsafe { tx.wakeup_observer() };
            let tx_kick =
                TxKickWorker::spawn(fd.try_clone().unwrap(), tx_wakeup, false, None).unwrap();
            let socket = XdpSocket {
                tx_kick: Some(tx_kick),
                fd,
                umem: Umem::new(2048, frame_count).unwrap(),
                fill,
                rx,
                tx,
                comp,
                need_wakeup_enabled: false,
                #[cfg(feature = "xdp-loader")]
                _xdp_attachment: None,
            };
            Self {
                socket: Some(socket),
                _ring_memory: [fill_memory, rx_memory, tx_memory, comp_memory],
            }
        }

        fn socket(&mut self) -> &mut XdpSocket {
            self.socket.as_mut().unwrap()
        }
    }

    #[cfg(feature = "af-xdp")]
    impl Drop for MockXdpSocket {
        fn drop(&mut self) {
            // The rings borrow their heap-backed memory, so destroy the socket
            // and its rings before the backing allocations are released.
            drop(self.socket.take());
        }
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn refill_returned_rx_preserves_tx_capacity_across_cycles() {
        let mut mock = MockXdpSocket::new(12);
        let socket = mock.socket();

        let rx_frames = [
            socket.umem.alloc_frame().unwrap(),
            socket.umem.alloc_frame().unwrap(),
            socket.umem.alloc_frame().unwrap(),
            socket.umem.alloc_frame().unwrap(),
        ];
        let completed_tx = [
            socket.umem.alloc_frame().unwrap(),
            socket.umem.alloc_frame().unwrap(),
        ];
        assert_eq!(socket.umem.available(), 6);

        for cycle in 0..2 {
            socket
                .comp
                .mock_kernel_produce(&completed_tx[cycle..=cycle]);
            let first = cycle * 2;
            socket.rx.mock_kernel_produce(&[
                libc::xdp_desc {
                    addr: rx_frames[first],
                    len: 1,
                    options: 0,
                },
                libc::xdp_desc {
                    addr: rx_frames[first + 1],
                    len: 1,
                    options: 0,
                },
            ]);

            let batch = socket
                .next_batch()
                .expect("RX descriptors should be visible");
            assert_eq!(batch.len(), 2);
            drop(batch);

            assert_eq!(socket.fill.mock_producer_index(), ((cycle + 1) * 2) as u32);
            // Receiving no longer drains the completion ring: those frames come
            // back on demand in `send`, which the send loop below exercises.
            assert_eq!(socket.umem.available(), 6);
            socket.fill.mock_kernel_consume(2);
        }

        // Six frames were unrelated to RX and both completed TX frames were
        // returned. Refilling two RX descriptors per cycle must not drain that
        // TX capacity into FILL.
        for _ in 0..8 {
            assert!(socket.send(&[0x53]).unwrap());
        }
        assert!(!socket.send(&[0x53]).unwrap());
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn next_batch_releases_and_refills_full_rx_batch_without_consuming_tx_reserve() {
        // Model one full RX batch while one unrelated frame remains available for TX.
        let ring_size = RX_BATCH_SIZE;
        let mut mock = MockXdpSocket::with_ring_sizes(ring_size as usize + 1, ring_size, ring_size);
        let socket = mock.socket();
        let mut descriptors = Vec::with_capacity(RX_BATCH_SIZE as usize);

        for expected in 0..RX_BATCH_SIZE {
            let addr = socket
                .umem
                .alloc_frame()
                .expect("RX frame should be available");
            socket.umem.data_mut_checked(addr, 1).unwrap()[0] = expected as u8;
            descriptors.push(libc::xdp_desc {
                addr,
                len: 1,
                options: 0,
            });
        }
        socket.rx.mock_kernel_produce(&descriptors);

        let batch = socket
            .next_batch()
            .expect("full RX batch should be visible in one peek");
        assert_eq!(batch.len(), RX_BATCH_SIZE as usize);
        let mut iterated = 0;
        for (expected, packet) in batch.iter().enumerate() {
            assert_eq!(packet.data(), &[expected as u8]);
            iterated += 1;
        }
        assert_eq!(iterated, RX_BATCH_SIZE as usize);
        drop(batch);

        assert_eq!(socket.rx.mock_consumer_index(), RX_BATCH_SIZE);
        assert_eq!(socket.fill.mock_producer_index(), RX_BATCH_SIZE);
        assert_eq!(socket.umem.available(), 1);
        assert!(socket.send(&[0x54]).unwrap());
        assert!(!socket.send(&[0x54]).unwrap());
    }

    #[test]
    fn builder_rejects_missing_interface() {
        let err = XdpSocketBuilder::default().build().unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn builder_defaults() {
        let b = XdpSocketBuilder::default();
        // Verify defaults via validate (fields are private)
        assert!(b.validate().is_err()); // no interface
        let b = b.interface("lo");
        assert!(b.validate().is_ok());
    }

    #[test]
    fn builder_validate_ok() {
        let b = XdpSocketBuilder::default().interface("lo");
        assert!(b.validate().is_ok());
    }

    #[test]
    fn builder_validate_zero_frame_size() {
        let b = XdpSocketBuilder::default().interface("lo").frame_size(0);
        assert!(b.validate().is_err());
    }

    #[test]
    fn builder_validate_zero_frame_count() {
        let b = XdpSocketBuilder::default().interface("lo").frame_count(0);
        assert!(b.validate().is_err());
    }

    #[test]
    fn builder_chaining() {
        let b = XdpSocketBuilder::default()
            .interface("eth0")
            .queue_id(3)
            .frame_size(2048)
            .frame_count(1024)
            .need_wakeup(false);
        assert_eq!(b.validate().unwrap(), "eth0");
    }

    #[test]
    fn builder_default_mode_is_rxtx() {
        let b = XdpSocketBuilder::default();
        assert_eq!(b.mode, XdpMode::RxTx);
    }

    #[test]
    fn builder_busy_poll_trio_chain() {
        let b = XdpSocketBuilder::default()
            .interface("lo")
            .queue_id(0)
            .busy_poll_us(50)
            .prefer_busy_poll(true)
            .busy_poll_budget(64);
        assert_eq!(b.busy_poll_us, Some(50));
        assert_eq!(b.prefer_busy_poll, Some(true));
        assert_eq!(b.busy_poll_budget, Some(64));
    }

    #[test]
    fn builder_busy_poll_default_unset() {
        let b = XdpSocketBuilder::default();
        assert_eq!(b.busy_poll_us, None);
        assert_eq!(b.prefer_busy_poll, None);
        assert_eq!(b.busy_poll_budget, None);
    }

    #[test]
    fn builder_tx_kick_worker_cpu_is_opt_in() {
        let default = XdpSocketBuilder::default();
        assert_eq!(default.tx_kick_worker_cpu, None);

        let configured = XdpSocketBuilder::default().tx_kick_worker_cpu(3);
        assert_eq!(configured.tx_kick_worker_cpu, Some(3));
    }

    #[test]
    fn builder_mode_setter() {
        let b = XdpSocketBuilder::default().mode(XdpMode::Tx);
        assert_eq!(b.mode, XdpMode::Tx);

        let b = XdpSocketBuilder::default().mode(XdpMode::Custom { prefill: 256 });
        assert_eq!(b.mode, XdpMode::Custom { prefill: 256 });
    }

    #[cfg(feature = "xdp-loader")]
    #[test]
    fn check_program_conflict_helper() {
        use loader::check_program_conflict;
        // Default state — neither set — is fine.
        assert!(check_program_conflict(false, false).is_ok());
        // Either set alone is fine.
        assert!(check_program_conflict(true, false).is_ok());
        assert!(check_program_conflict(false, true).is_ok());
        // Both set is the only conflict.
        let err = check_program_conflict(true, true).unwrap_err();
        assert!(format!("{err}").contains("conflicts"));
    }

    #[cfg(feature = "xdp-loader")]
    #[test]
    fn builder_with_default_program_chains() {
        let b = XdpSocketBuilder::default()
            .interface("lo")
            .with_default_program();
        assert!(b.attach_default);
        assert!(b.program.is_none());
    }

    /// Compute the prefill count the same way `build()` does, in isolation,
    /// so we can unit-test the policy without a live AF_XDP socket.
    fn compute_prefill(mode: XdpMode, available: usize, ring_size: usize) -> u32 {
        let cap_avail = available.min(ring_size);
        let n = match mode {
            XdpMode::Rx => cap_avail,
            XdpMode::Tx => 0,
            XdpMode::RxTx => cap_avail / 2,
            XdpMode::Custom { prefill } => (prefill as usize).min(cap_avail),
        };
        n as u32
    }

    #[test]
    fn prefill_tx_keeps_all_frames_in_free_list() {
        // The bug being fixed: prefill must not consume all frames in TX mode.
        assert_eq!(compute_prefill(XdpMode::Tx, 4096, 4096), 0);
    }

    #[test]
    fn prefill_rx_consumes_all_frames() {
        assert_eq!(compute_prefill(XdpMode::Rx, 4096, 4096), 4096);
    }

    #[test]
    fn prefill_rxtx_splits_in_half() {
        assert_eq!(compute_prefill(XdpMode::RxTx, 4096, 4096), 2048);
    }

    #[test]
    fn prefill_custom_clamped() {
        assert_eq!(
            compute_prefill(XdpMode::Custom { prefill: 100 }, 4096, 4096),
            100
        );
        // Clamps to ring_size when caller asks for too much.
        assert_eq!(
            compute_prefill(XdpMode::Custom { prefill: 8192 }, 4096, 4096),
            4096
        );
        // Clamps to available when caller asks for too much.
        assert_eq!(
            compute_prefill(XdpMode::Custom { prefill: 1000 }, 64, 4096),
            64
        );
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_applies_requested_cpu_affinity() {
        let mut allowed = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
        assert_eq!(
            unsafe {
                libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut allowed)
            },
            0
        );
        let max_cpus = std::mem::size_of::<libc::cpu_set_t>() * 8;
        let cpu_id = (0..max_cpus)
            .find(|cpu_id| unsafe { libc::CPU_ISSET(*cpu_id, &allowed) })
            .expect("test process should have an allowed CPU");
        let kick = TxKickHandle::new();
        let mut worker = TxKickWorker::spawn_with_handle(kick, || Ok(()), || false, Some(cpu_id))
            .expect("affinity worker should start");
        let mut actual = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
        let result = unsafe {
            libc::pthread_getaffinity_np(
                worker
                    .thread
                    .as_ref()
                    .expect("worker thread")
                    .as_pthread_t(),
                std::mem::size_of::<libc::cpu_set_t>(),
                &mut actual,
            )
        };
        assert_eq!(result, 0);
        let actual_cpus = (0..max_cpus)
            .filter(|cpu_id| unsafe { libc::CPU_ISSET(*cpu_id, &actual) })
            .collect::<Vec<_>>();
        assert_eq!(actual_cpus, vec![cpu_id]);
        worker.shutdown();
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_joins_after_affinity_error() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct DropSignal(Arc<AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let signal = DropSignal(Arc::clone(&dropped));
        let kick = TxKickHandle::new();
        let result = TxKickWorker::spawn_with_handle(
            kick,
            move || {
                let _ = &signal;
                Ok(())
            },
            || false,
            Some(std::mem::size_of::<libc::cpu_set_t>() * 8),
        );
        let error = result.expect_err("out-of-range affinity should fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_coalesces_requests() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let kicks = Arc::new(AtomicUsize::new(0));
        let worker_kicks = Arc::clone(&kicks);
        let kick = TxKickHandle::new();
        let first = kick.request().expect("first kick should queue");
        let second = kick.request().expect("second kick should coalesce");
        let third = kick.request().expect("third kick should coalesce");
        assert_eq!(first, second);
        assert_eq!(second, third);

        let mut worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                worker_kicks.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || false,
            None,
        )
        .expect("worker should start");
        kick.wait(first).expect("coalesced kick should finish");

        assert_eq!(kicks.load(Ordering::SeqCst), 1);
        worker.shutdown();
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_drains_before_shutdown() {
        use std::sync::mpsc;

        let kick = TxKickHandle::new();
        let generation = kick.request().expect("kick should queue");
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                started_tx.send(()).expect("test should observe kick start");
                release_rx.recv().expect("test should release kick");
                Ok(())
            },
            || false,
            None,
        )
        .expect("worker should start");
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("queued kick should start");

        let (shutdown_tx, shutdown_rx) = mpsc::sync_channel(0);
        let shutdown_thread = thread::spawn(move || {
            let mut worker = worker;
            worker.shutdown();
            shutdown_tx.send(()).expect("test should observe shutdown");
        });
        let mut state = kick
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.stopping {
            state = kick
                .shared
                .requested
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        drop(state);
        assert!(matches!(
            shutdown_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        release_tx.send(()).expect("kick should be released");
        shutdown_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("shutdown should wait for the queued kick");
        shutdown_thread.join().expect("shutdown thread should join");
        kick.wait(generation)
            .expect("queued kick should complete before shutdown");
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_covers_inflight_request_when_need_wakeup_clears() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let kick = TxKickHandle::new();
        let first = kick.request().expect("first kick should queue");
        let kicks = Arc::new(AtomicUsize::new(0));
        let worker_kicks = Arc::clone(&kicks);
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let mut worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                let call = worker_kicks.fetch_add(1, Ordering::SeqCst) + 1;
                if call == 1 {
                    started_tx.send(()).expect("test should observe first kick");
                    release_rx.recv().expect("test should release first kick");
                }
                Ok(())
            },
            || false,
            None,
        )
        .expect("worker should start");

        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first kick should start");
        let follow_up = kick
            .request()
            .expect("in-flight request should get a later generation");
        assert!(follow_up > first);
        release_tx.send(()).expect("first kick should be released");

        kick.wait(follow_up)
            .expect("clear NEED_WAKEUP should cover both generations");
        assert_eq!(kicks.load(Ordering::SeqCst), 1);
        assert_eq!(kick.outstanding_generation().unwrap(), None);
        worker.shutdown();
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_rekicks_inflight_request_when_need_wakeup_remains_set() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let kick = TxKickHandle::new();
        let first = kick.request().expect("first kick should queue");
        let kicks = Arc::new(AtomicUsize::new(0));
        let worker_kicks = Arc::clone(&kicks);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let mut worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                let call = worker_kicks.fetch_add(1, Ordering::SeqCst) + 1;
                started_tx
                    .send(call)
                    .expect("test should observe every kick");
                if call == 1 {
                    release_rx.recv().expect("test should release first kick");
                }
                Ok(())
            },
            || true,
            None,
        )
        .expect("worker should start");

        assert_eq!(
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("first kick should start"),
            1
        );
        let follow_up = kick
            .request()
            .expect("in-flight request should get a later generation");
        assert!(follow_up > first);
        release_tx.send(()).expect("first kick should be released");
        assert_eq!(
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("set NEED_WAKEUP should start a second kick"),
            2
        );

        kick.wait(follow_up)
            .expect("second kick should complete the later generation");
        assert_eq!(kicks.load(Ordering::SeqCst), 2);
        worker.shutdown();
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_observes_publication_before_kick_and_wakeup_decision() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let kick = TxKickHandle::new();
        let published = Arc::new(AtomicUsize::new(1));
        let syscall_seen = Arc::new(AtomicUsize::new(0));
        let decision_seen = Arc::new(AtomicUsize::new(0));
        let syscalls = Arc::new(AtomicUsize::new(0));
        let worker_published = Arc::clone(&published);
        let worker_syscall_seen = Arc::clone(&syscall_seen);
        let observer_published = Arc::clone(&published);
        let observer_decision_seen = Arc::clone(&decision_seen);
        let worker_syscalls = Arc::clone(&syscalls);
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);

        let first = kick.request().expect("published descriptor should queue");
        let mut worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                let call = worker_syscalls.fetch_add(1, Ordering::Relaxed) + 1;
                if call == 1 {
                    worker_syscall_seen
                        .store(worker_published.load(Ordering::Relaxed), Ordering::Relaxed);
                    started_tx.send(()).expect("test should observe first kick");
                    release_rx.recv().expect("test should release first kick");
                }
                Ok(())
            },
            move || {
                observer_decision_seen.store(
                    observer_published.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                false
            },
            None,
        )
        .expect("worker should start");

        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first kick should start");
        published.store(2, Ordering::Relaxed);
        let follow_up = kick
            .request()
            .expect("second published descriptor should queue");
        assert!(follow_up > first);
        release_tx.send(()).expect("first kick should be released");

        kick.wait(follow_up)
            .expect("post-kick observation should cover the follow-up");
        assert_eq!(syscalls.load(Ordering::Relaxed), 1);
        assert_eq!(syscall_seen.load(Ordering::Relaxed), 1);
        assert_eq!(decision_seen.load(Ordering::Relaxed), 2);
        worker.shutdown();
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_propagates_error_to_all_covered_generations() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let kick = TxKickHandle::new();
        let first = kick.request().expect("first kick should queue");
        let observations = Arc::new(AtomicUsize::new(0));
        let worker_observations = Arc::clone(&observations);
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let mut worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                started_tx
                    .send(())
                    .expect("test should observe failed kick");
                release_rx.recv().expect("test should release failed kick");
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            },
            move || {
                worker_observations.fetch_add(1, Ordering::SeqCst);
                false
            },
            None,
        )
        .expect("worker should start");

        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("failed kick should start");
        let follow_up = kick
            .request()
            .expect("in-flight request should get a later generation");
        assert!(follow_up > first);

        let (result_tx, result_rx) = mpsc::channel();
        let first_waiter = {
            let waiter = kick.clone();
            let result_tx = result_tx.clone();
            thread::spawn(move || {
                let raw_error = match waiter.wait(first) {
                    Err(Error::Io(error)) => error.raw_os_error(),
                    other => panic!("first generation should fail, got {other:?}"),
                };
                result_tx
                    .send((first, raw_error))
                    .expect("test should receive first result");
            })
        };
        let follow_up_waiter = {
            let waiter = kick.clone();
            thread::spawn(move || {
                let raw_error = match waiter.wait(follow_up) {
                    Err(Error::Io(error)) => error.raw_os_error(),
                    other => panic!("follow-up generation should fail, got {other:?}"),
                };
                result_tx
                    .send((follow_up, raw_error))
                    .expect("test should receive follow-up result");
            })
        };

        release_tx.send(()).expect("failed kick should be released");
        let mut results = [
            result_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("first covered waiter should be released"),
            result_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("second covered waiter should be released"),
        ];
        results.sort_unstable_by_key(|result| result.0);
        assert_eq!(
            results,
            [(first, Some(libc::EIO)), (follow_up, Some(libc::EIO))]
        );
        first_waiter.join().expect("first waiter should join");
        follow_up_waiter
            .join()
            .expect("follow-up waiter should join");
        assert_eq!(observations.load(Ordering::SeqCst), 0);
        worker.shutdown();
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_kick_worker_drains_inflight_followup_before_shutdown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let kick = TxKickHandle::new();
        let first = kick.request().expect("first kick should queue");
        let kicks = Arc::new(AtomicUsize::new(0));
        let worker_kicks = Arc::clone(&kicks);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = TxKickWorker::spawn_with_handle(
            kick.clone(),
            move || {
                let call = worker_kicks.fetch_add(1, Ordering::SeqCst) + 1;
                started_tx
                    .send(call)
                    .expect("test should observe every kick");
                release_rx.recv().expect("test should release every kick");
                Ok(())
            },
            || true,
            None,
        )
        .expect("worker should start");

        assert_eq!(
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("first kick should start"),
            1
        );
        let follow_up = kick
            .request()
            .expect("in-flight request should get a later generation");
        assert!(follow_up > first);

        let (shutdown_tx, shutdown_rx) = mpsc::sync_channel(0);
        let shutdown_thread = thread::spawn(move || {
            let mut worker = worker;
            worker.shutdown();
            shutdown_tx.send(()).expect("test should observe shutdown");
        });
        let mut state = kick
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.stopping {
            state = kick
                .shared
                .requested
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        drop(state);
        assert!(matches!(
            shutdown_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        release_tx
            .send(())
            .expect("shutdown should allow the first kick to finish");
        assert_eq!(
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("shutdown should drain the follow-up kick"),
            2
        );
        assert!(matches!(
            shutdown_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        release_tx
            .send(())
            .expect("shutdown should allow the follow-up kick to finish");
        shutdown_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("shutdown should join only after the follow-up");
        shutdown_thread.join().expect("shutdown thread should join");

        kick.wait(follow_up)
            .expect("follow-up should complete before shutdown");
        assert_eq!(kicks.load(Ordering::SeqCst), 2);
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn request_nonblocking_does_not_requeue_a_pending_kick() {
        let kick = TxKickHandle::new();
        let first = kick.request().expect("first kick should queue");
        kick.request_nonblocking()
            .expect("pending kick should cover the new descriptors");
        let state = kick
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(state.pending_generation, Some(first));
        assert_eq!(state.next_generation, first);
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn flush_nonblocking_requests_kick_only_while_tx_descriptors_are_outstanding() {
        let mut mock = MockXdpSocket::new(8);
        let socket = mock.socket();
        let kick = TxKickHandle::new();
        let worker = TxKickWorker::spawn_with_handle(kick.clone(), || Ok(()), || true, None)
            .expect("test kick worker should start");
        if let Some(mut previous) = socket.tx_kick.replace(worker) {
            previous.shutdown();
        }
        let requested = |kick: &TxKickHandle| {
            kick.shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .next_generation
        };

        socket
            .flush_nonblocking()
            .expect("empty TX ring flush should succeed");
        assert_eq!(requested(&kick), 0, "nothing produced, nothing to kick");

        assert!(socket.send(&[1u8; 64]).expect("send should not error"));
        socket
            .flush_nonblocking()
            .expect("outstanding TX flush should succeed");
        assert_eq!(requested(&kick), 1);
        kick.wait(1).expect("kick should complete");

        socket
            .flush_nonblocking()
            .expect("unconsumed descriptor flush should succeed");
        assert_eq!(
            requested(&kick),
            2,
            "copy mode needs another kick while the kernel has not consumed the descriptor"
        );
        kick.wait(2).expect("kick should complete");

        socket.tx.mock_kernel_consume(1);
        assert_eq!(socket.tx_pending(), 0);
        socket
            .flush_nonblocking()
            .expect("fully consumed TX flush should succeed");
        assert_eq!(requested(&kick), 2, "consumed ring must not be kicked again");
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_ready_reaps_completions_when_umem_is_exhausted() {
        let mut mock = MockXdpSocket::new(2);
        let socket = mock.socket();
        let first = socket.umem.alloc_frame().unwrap();
        let second = socket.umem.alloc_frame().unwrap();
        assert!(!socket.tx_ready(), "no free frame and nothing completed");

        socket.comp.mock_kernel_produce(&[first, second]);
        assert!(socket.tx_ready());
        assert_eq!(socket.umem.available(), 2);
    }

    #[cfg(feature = "af-xdp")]
    #[test]
    fn tx_ready_reports_full_tx_ring_until_kernel_consumes() {
        let mut mock = MockXdpSocket::new(32);
        let socket = mock.socket();
        for _ in 0..16 {
            assert!(socket.send(&[0u8; 64]).expect("send should not error"));
        }
        assert!(!socket.send(&[0u8; 64]).expect("full ring should not error"));
        assert!(!socket.tx_ready());

        socket.tx.mock_kernel_consume(4);
        assert!(socket.tx_ready());
        assert!(socket.send(&[0u8; 64]).expect("send should not error"));
    }
}
