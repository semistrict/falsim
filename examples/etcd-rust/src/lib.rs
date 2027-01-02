//! Reusable etcd v3 client, reply-holding HTTP proxy, and cluster topology
//! setup for the `etcd-rust` Falsim example.
//!
//! Kept separate from `tests/etcd.rs` so the test file focuses on Falsim
//! operations, held-reply branching, disposable audits, and LTL properties.

pub mod client;
pub mod cluster;
pub mod proxy;
pub mod symbols;
