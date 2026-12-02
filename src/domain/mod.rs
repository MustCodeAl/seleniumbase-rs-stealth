//! Shared pure domain layer beneath `network` and `session` (zero BoringSSL, zero I/O).

#[cfg(feature = "session")]
pub(crate) mod events;
pub(crate) mod proxy;
