//! Layer 3 (`network`): wire protocol specs, proxy routing, wire capture,
//! auto-defaulting policies, and opt-in Rama + BoringSSL TLS/H1/H2/H3/MITM transport.

#[cfg(feature = "session")]
pub mod capture;
#[cfg(feature = "network")]
pub mod convert;
#[cfg(feature = "network")]
pub mod http3;
#[cfg(feature = "network")]
pub mod mitm;
#[cfg(feature = "network")]
pub mod policy;
pub mod proxy;
pub mod spec;
#[cfg(feature = "network")]
pub mod tls_server;
#[cfg(feature = "network")]
pub mod wire;

#[cfg(feature = "session")]
pub use proxy::ProxySwitch;
pub use proxy::{
    CountryCode, GeoResolver, LocaleExt, ProxyKey, ProxyPool, ProxyRoute, RedactedUrl, Secret,
    StaticGeoResolver,
};

pub use spec::{
    Akamai, AkamaiError, ClientHeaders, ClientHello, ClientHelloError, H2Spec, H2SpecError, H3Spec,
    H3SpecError, HeaderSpec, HeaderSpecError, Ja3, Ja3Error, Ja4, Ja4Error, Ja4Raw, KnownGap,
    Peetprint, PeetprintError, RequestShape, TlsSpec, TlsSpecError, TransportParam,
    WireMeasurement, WireMeasurementError,
};

#[cfg(feature = "network")]
pub use mitm::{FirefoxMitmFiles, FirefoxMitmPolicy, MitmError, MitmOptions, MitmProxy, MitmStats};
#[cfg(feature = "network")]
pub use policy::{Http3Policy, NetworkAccess, QuicMitmPolicy, StealthPreset, WireProfileSource};
#[cfg(feature = "network")]
pub use tls_server::{CaOptions, DEFAULT_HANDSHAKE_TIMEOUT, EphemeralCa, TlsServerError};
#[cfg(feature = "network")]
pub use wire::{
    WireClient, WireClientBuilder, WireClientError, WireFormat, WireFormatBuilder, WireFormatError,
    WireProtocol, WireRequest, WireResponse,
};

/// How long one request may take in all, redirects included, unless told otherwise.
#[cfg(feature = "network")]
pub const DEFAULT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(feature = "session")]
#[must_use]
pub(crate) fn first_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
