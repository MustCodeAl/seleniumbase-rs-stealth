//! Maps the pure wire specs onto the profile and transport types of `phantom` and `BoringSSL`.
//!
//! This module and [`wire`](super::wire) translate between the crate's pure wire specs and
//! `phantom::profile` / `phantom` types. Everything here is a plain function from a spec to a
//! profile or transport value:
//!
//! - [`tls_settings`]: a [`TlsSpec`](crate::network::spec::tls_spec::TlsSpec) to
//!   [`TlsSettings`](phantom::profile::TlsSettings) (cipher list, groups, key shares,
//!   signature schemes, delegated credentials, extension switches and order, ALPN/ALPS,
//!   certificate compression, ECH GREASE, record size limit);
//! - [`http2_settings`]: an [`H2Spec`](crate::network::spec::h2_spec::H2Spec) to
//!   [`Http2Settings`](phantom::profile::Http2Settings) (SETTINGS and their order, connection
//!   window, HEADERS priority, pseudo-header order, initial stream id);
//! - [`phantom_headers`] and [`request_template`]: rendered header lists to ordered
//!   [`RequestHeader`](phantom::RequestHeader) vectors or a
//!   [`RequestTemplate`](phantom::profile::RequestTemplate) with exact wire spelling and
//!   sensitivity.
//!
//! [`check_emittable`] holds the rules that `TlsSpec::check_reproducible` cannot know because
//! they belong to this client stack: which extensions `BoringSSL` sends whatever it is told, which
//! it sends only for some protocol versions, and which ALPN names this stack can announce.
//!
//! Nothing here reads a clock, a file or the network.

mod error;
mod http;
mod tables;
mod tls;

pub use error::ConvertError;
#[cfg(test)]
pub(crate) use http::proxy_scheme;
pub(crate) use http::{
    HTTP2_FORBIDDEN_HEADERS, SENSITIVE_HEADERS, cookie_placement_from_headers,
    phantom_route_from_parts,
};
pub use http::{HeaderCasing, http2_settings, phantom_headers, request_template};
#[cfg(test)]
use tables::{
    CERT_COMPRESSION_BROTLI, CERT_COMPRESSION_ZLIB, CERT_COMPRESSION_ZSTD, client_hello_extension,
};
pub use tls::{check_emittable, tls_settings};

#[cfg(test)]
mod tests;
