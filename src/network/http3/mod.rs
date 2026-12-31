//! QUIC / HTTP/3 wire capture parsers and `Alt-Svc` cache helpers.
//!
//! Runtime HTTP/3 transport is unified directly inside [`WireClient`](crate::network::WireClient)
//! via `rama 0.6` (`Http3Policy`).

#[cfg(test)]
mod alt_svc;
pub mod capture;

#[cfg(test)]
mod tests;
