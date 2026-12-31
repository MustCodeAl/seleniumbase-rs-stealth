//! Maps pure wire specs (`TlsSpec`, `H2Spec`, `HeaderSpec`, `ProxyRoute`) onto `rama` types.

mod error;
mod http;
mod tls;

pub use error::ConvertError;
pub use http::proxy_scheme;
pub(crate) use http::{RamaHttp2Profile, http2_profile, rama_proxy_address, validate_wire_headers};
pub use tls::check_emittable;
pub(crate) use tls::tls_client_config;

#[cfg(test)]
mod tests;
