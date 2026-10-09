//! Rust hot-path components for pugdns.
//!
//! This crate keeps allocation-conscious DNS wire encoding, IPv4/UDP packet
//! assembly, authority fanout selection, and AF_XDP scan orchestration on the
//! critical path.

#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub mod authority;
pub mod authority_budget;
pub mod config;
pub(crate) mod deadline_heap;
pub mod dns_fast_parse;
pub mod dns_wire;
pub mod dnsmsg;
pub mod doctor;
pub mod fused;
pub mod input;
pub mod output;
pub mod packet;
pub mod public_suffix;
pub mod report;
pub mod resolver;
pub mod scan;
pub mod tcp;
pub mod udp_transport;
pub mod warm_cache;
pub mod xdp_scan;
mod zone_breaker;
