//! Rust hot-path components for pugdns.
//!
//! This crate keeps allocation-conscious DNS wire encoding, IPv4/UDP packet
//! assembly, authority fanout selection, and AF_XDP scan orchestration on the
//! critical path.

pub mod authority;
pub mod config;
pub mod dns_wire;
pub mod dnsmsg;
pub mod doctor;
pub mod input;
pub mod output;
pub mod packet;
pub mod report;
pub mod resolver;
pub mod scan;
pub mod xdp_scan;
