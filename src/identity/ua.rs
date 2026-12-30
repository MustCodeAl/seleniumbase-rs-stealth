//! Unified User-Agent string parser re-exported at `identity::ua`.
//!
//! The implementation lives in `identity::fingerprint::model::ua` alongside the core
//! identity types so `identity::fingerprint` and `identity::ua` form a strict one-way DAG.

pub use crate::identity::fingerprint::UserAgentInfo;
