//! Rust hot-path components for pugdns.
//!
//! This crate starts with allocation-conscious DNS wire encoding, IPv4/UDP
//! packet assembly, and authority fanout selection. Those are the parts of the
//! Go iterative resolver that profiling showed on the critical path.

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
