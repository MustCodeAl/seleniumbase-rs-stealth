//! Builds an impersonating, opaque [`WireClient`] from a measured or custom [`WireFormat`]
//! backed by `rama 0.6` (unified HTTP/1.1, HTTP/2, and HTTP/3 over BoringSSL).
//!
//! Zero `rama` types are exposed in the public API of this module.

mod client;
mod custom;
mod identity;

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Version};
use seleniumbase_rs::browser::config::Browser;
use thiserror::Error;

use self::identity::{DEFAULT_LOCALE_TAG, identity_for};
use super::convert::{self, ConvertError, http2_profile, tls_client_config};
use crate::identity::fingerprint::{BrowserBrand, Fingerprint, OsType};
use crate::network::proxy::geo::{Locale, LocaleExt};
use crate::network::spec::akamai::AkamaiError;
use crate::network::spec::h2_spec::{H2Spec, H2SpecError};
use crate::network::spec::header_spec::{
    ClientHeaders, HeaderSpec, HeaderSpecError, RequestShape, browser_major,
};
use crate::network::spec::ja3::{Ja3Error, PeetprintError};
use crate::network::spec::ja4::Ja4Error;
use crate::network::spec::measurement::{
    self, KnownGap, WireMeasurement as Measured, WireMeasurementError,
};
use crate::network::spec::tls_spec::{TlsSpec, TlsSpecError};

pub use self::client::{WireClient, WireClientBuilder};
pub use self::custom::WireFormatBuilder;

pub(crate) const SEC_FETCH_DEST: &str = "sec-fetch-dest";
pub(crate) const PRIORITY_HEADER: &str = "priority";
const ACCEPT_LANGUAGE: &str = "accept-language";
const COOKIE_HEADER: &str = "Cookie";

/// Why a profile or client could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum WireFormatError {
    /// A custom JA3 string is malformed.
    #[error("invalid JA3: {0}")]
    Ja3(#[from] Ja3Error),
    /// A custom `JA4_r` or `JA4_ro` string is malformed.
    #[error("invalid JA4: {0}")]
    Ja4(#[from] Ja4Error),
    /// A custom peetprint is malformed.
    #[error("invalid peetprint: {0}")]
    Peetprint(#[from] PeetprintError),
    /// A custom Akamai HTTP/2 fingerprint is malformed.
    #[error("invalid Akamai fingerprint: {0}")]
    Akamai(#[from] AkamaiError),
    /// The TLS spec cannot be reproduced.
    #[error("the TLS spec cannot be reproduced: {0}")]
    Tls(#[from] TlsSpecError),
    /// The HTTP/2 spec cannot be reproduced.
    #[error("the HTTP/2 spec cannot be reproduced: {0}")]
    Http2(#[from] H2SpecError),
    /// No measured browser table exists for the requested browser/OS pair.
    #[error(transparent)]
    Measurement(#[from] WireMeasurementError),
    /// A header spec or value is invalid.
    #[error("invalid headers: {0}")]
    Headers(#[from] HeaderSpecError),
    /// Spec conversion onto `rama` failed.
    #[error("cannot be emitted by this client stack: {0}")]
    Convert(#[from] ConvertError),
    /// Identity claims a different browser major version than the measured wire profile.
    #[error(
        "the identity claims browser {browser}, but the measured TLS and HTTP/2 are {measured}"
    )]
    VersionMismatch {
        /// Major version claimed by the User-Agent.
        browser: u32,
        /// Major version measured on the wire.
        measured: u32,
    },
    /// The measured entry lacks a required part.
    #[error("the measured entry has no {what}; run the capture tools")]
    Incomplete {
        /// What is missing.
        what: &'static str,
    },
    /// A fingerprint cannot be turned into a profile.
    #[error("the fingerprint cannot be used: {0}")]
    Fingerprint(&'static str),
    /// A header named in an order is not in the list being reordered.
    #[error("header `{0}` is not in the list being reordered")]
    UnknownHeader(String),
    /// The underlying client builder refused the configuration.
    #[error("the client could not be built: {0}")]
    Build(String),
}

/// Errors returned while executing a request with [`WireClient`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WireClientError {
    /// Spec conversion error.
    #[error(transparent)]
    Convert(#[from] ConvertError),
    /// Invalid request URL, method, or header.
    #[error("invalid request: {0}")]
    InvalidRequest(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Transport / TLS / HTTP protocol error.
    #[error("transport failure: {0}")]
    Transport(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Request exceeded configured timeout.
    #[error("request timed out after {0:?}")]
    Timeout(Duration),
    /// Response body exceeded configured cap.
    #[error("response body exceeded limit of {0} bytes")]
    BodyTooLarge(usize),
}

impl WireClientError {
    pub(crate) fn invalid_request<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self::InvalidRequest(err.into())
    }

    pub(crate) fn transport<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self::Transport(err.into())
    }
}

/// The wire protocol a request travels on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WireProtocol {
    /// HTTP/1.1.
    Http1,
    /// HTTP/2.
    Http2,
    /// HTTP/3 (QUIC).
    Http3,
}

/// Outbound HTTP request submitted to [`WireClient::send`].
#[derive(Debug, Clone)]
pub struct WireRequest {
    /// HTTP request method.
    pub method: Method,
    /// Full target URL (`http://` or `https://`).
    pub url: String,
    /// Ordered request headers preserving wire casing and order.
    pub headers: Vec<(String, String)>,
    /// Optional request body bytes.
    pub body: Option<Bytes>,
    /// Optional explicit wire protocol pin (`None` defers to ALPN / [`Http3Policy`](super::policy::Http3Policy)).
    pub protocol: Option<WireProtocol>,
}

/// Inbound HTTP response returned by [`WireClient::send`].
#[derive(Debug, Clone)]
pub struct WireResponse {
    /// HTTP response status code.
    pub status: StatusCode,
    /// Negotiated HTTP protocol version (`HTTP/1.1`, `HTTP/2`, or `HTTP/3`).
    pub version: Version,
    /// Response headers.
    pub headers: HeaderMap,
    /// Response body bytes bounded by `max_body_bytes`.
    pub body: Bytes,
}

/// A measured or custom browser wire profile (TLS + HTTP/2 + Header specs + identity).
#[derive(Debug, Clone, PartialEq)]
pub struct WireFormat {
    source: String,
    kind: Browser,
    os: OsType,
    major: u32,
    tls: TlsSpec,
    http2: H2Spec,
    dropped_settings: Vec<(u16, u32)>,
    headers: HeaderSpec,
    identity: ClientHeaders,
    known_gaps: Vec<KnownGap>,
}

impl WireFormat {
    /// The newest measured entry of `kind`.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError`] when no measurement exists or validation fails.
    pub fn measured(kind: Browser) -> Result<Self, WireFormatError> {
        let table = measurement::try_all().map_err(Clone::clone)?;
        let entry = measurement::newest(table, kind).ok_or(WireFormatError::Incomplete {
            what: "measurement for this browser",
        })?;
        Self::from_measured(entry)
    }

    /// The newest measured entry of `kind` on `os`.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError`] when `(kind, os)` is unmeasured or validation fails.
    pub fn for_system(kind: Browser, os: OsType) -> Result<Self, WireFormatError> {
        Self::from_measured(measurement::get(kind, os)?)
    }

    /// Builds a profile from one measured entry.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError`] when required capture sections are missing or invalid.
    pub fn from_measured(entry: &Measured) -> Result<Self, WireFormatError> {
        let http2 = entry.http2.as_ref().ok_or(WireFormatError::Incomplete {
            what: "HTTP/2 spec",
        })?;
        let hints = if entry.kind.is_chromium_based() {
            Some(
                entry
                    .client_hints
                    .as_ref()
                    .ok_or(WireFormatError::Incomplete {
                        what: "client hints",
                    })?,
            )
        } else {
            None
        };
        let (http2, dropped_settings) = http2.without_unsupported_settings();
        let accept_language = Locale::by_tag(DEFAULT_LOCALE_TAG).map(Locale::accept_language);
        let profile = Self {
            source: entry.file_stem(),
            kind: entry.kind,
            os: entry.os,
            major: entry.major,
            tls: entry.tls.without_known_gaps(&entry.provenance.known_gaps),
            http2,
            dropped_settings,
            headers: entry.headers.clone(),
            identity: identity_for(&entry.user_agent, accept_language.as_deref(), hints),
            known_gaps: entry.provenance.known_gaps.clone(),
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Measured wire profile for a `(BrowserBrand, OsType)` persona.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError`] when no matching measurement exists.
    pub fn for_brand(brand: BrowserBrand, os: OsType) -> Result<Self, WireFormatError> {
        let entry = measured_entry_for_brand(brand, os, None)?;
        Self::from_measured(entry)
    }

    /// Seeded random Chrome identity on a measured system.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError`] when no Chrome measurements are embedded.
    pub fn random(seed: u64) -> Result<Self, WireFormatError> {
        let table = measurement::try_all().map_err(Clone::clone)?;
        let chrome_entries: Vec<&Measured> = table
            .iter()
            .filter(|entry| entry.kind == Browser::Chrome)
            .collect();
        let count = u64::try_from(chrome_entries.len())
            .unwrap_or(u64::MAX)
            .max(1);
        let index = usize::try_from(seed % count).unwrap_or_default();
        let entry = chrome_entries
            .get(index)
            .copied()
            .ok_or(WireFormatError::Incomplete {
                what: "measurement",
            })?;
        let fingerprint = Fingerprint::randomized_with_major(entry.os, seed, entry.major);
        Self::from_fingerprint(&fingerprint)
    }

    /// Builds a profile riding the measured TLS and HTTP/2 of `fingerprint`'s OS.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError`] when the fingerprint lacks a compatible user agent or system measurement.
    pub fn from_fingerprint(fingerprint: &Fingerprint) -> Result<Self, WireFormatError> {
        let resolved = fingerprint.resolved_mimics_cow();
        let fingerprint = resolved.as_ref();
        let brand = fingerprint.browser_brand();
        let kind = browser_for_brand(brand);
        let mut identity = ClientHeaders::from_fingerprint(fingerprint)
            .ok_or(WireFormatError::Fingerprint("it has no user agent"))?;
        let claimed = browser_major(&identity.user_agent, kind).ok_or(
            WireFormatError::Fingerprint("its user agent names no matching browser version"),
        )?;
        let entry = measured_entry_for_brand(brand, fingerprint.os_type(), Some(claimed))?;
        let mut profile = Self::from_measured(entry)?;
        if identity.accept_language.is_none() {
            identity.accept_language = profile.identity.accept_language.take();
        }
        profile.identity = identity;
        Ok(profile)
    }

    /// Builder that layers custom JA3/JA4/Akamai/header inputs over a measured base.
    #[must_use]
    pub fn builder() -> WireFormatBuilder {
        WireFormatBuilder::new()
    }

    /// Validates TLS, HTTP/2, and header specs.
    ///
    /// # Errors
    ///
    /// Returns the first spec or conversion error detected.
    pub fn validate(&self) -> Result<(), WireFormatError> {
        self.tls.check_reproducible()?;
        convert::check_emittable(&self.tls)?;
        self.http2.check_reproducible()?;
        let _ = convert::http2_profile(&self.http2)?;
        self.headers.validate()?;
        Ok(())
    }

    /// Where the profile comes from, such as `chrome-155-macos`.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Browser family whose captured wire profile this format reproduces.
    #[must_use]
    pub fn kind(&self) -> Browser {
        self.kind
    }

    /// The operating system the browser was measured on.
    #[must_use]
    pub fn os(&self) -> OsType {
        self.os
    }

    /// The major version that was measured.
    #[must_use]
    pub fn major(&self) -> u32 {
        self.major
    }

    /// The TLS spec the client sends.
    #[must_use]
    pub fn tls_spec(&self) -> &TlsSpec {
        &self.tls
    }

    /// The HTTP/2 spec the client sends.
    #[must_use]
    pub fn h2_spec(&self) -> &H2Spec {
        &self.http2
    }

    /// The header lists.
    #[must_use]
    pub fn header_spec(&self) -> &HeaderSpec {
        &self.headers
    }

    /// The values of the identity placeholders.
    #[must_use]
    pub fn client_headers(&self) -> &ClientHeaders {
        &self.identity
    }

    /// Known gaps between the measured browser hello and BoringSSL emission.
    #[must_use]
    pub fn known_gaps(&self) -> &[KnownGap] {
        &self.known_gaps
    }

    /// Unsupported HTTP/2 settings dropped from the measured capture.
    #[must_use]
    pub fn dropped_settings(&self) -> &[(u16, u32)] {
        &self.dropped_settings
    }

    /// Renders headers in exact wire order with placeholders and optional cookie filled.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Headers`] if header rendering fails.
    pub fn headers_for(
        &self,
        shape: RequestShape,
        cookie: Option<&str>,
        wire: WireProtocol,
    ) -> Result<Vec<(String, String)>, WireFormatError> {
        let mut identity = self.identity.clone();
        if let Some(cookie) = cookie {
            identity = identity.cookie(cookie);
        }
        let mut list = self.headers.render(shape, &identity)?;
        if let Some(cookie) = cookie
            && !list
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(COOKIE_HEADER))
        {
            let after = list
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(ACCEPT_LANGUAGE))
                .map_or(list.len(), |index| index + 1);
            list.insert(after, (COOKIE_HEADER.to_owned(), cookie.to_owned()));
        }
        if wire == WireProtocol::Http2 || wire == WireProtocol::Http3 {
            let destination = list
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(SEC_FETCH_DEST))
                .map(|(_, value)| value.as_str());
            if let Some(priority) = destination.and_then(|dest| self.headers.priority_for(dest)) {
                list.push((PRIORITY_HEADER.to_owned(), priority.to_owned()));
            }
        }
        Ok(list)
    }

    /// Starts building an opaque [`WireClient`] for this profile.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Convert`] if the TLS or HTTP/2 spec cannot be converted.
    pub fn client_builder(&self) -> Result<WireClientBuilder, WireFormatError> {
        let tls_cfg = tls_client_config(&self.tls)?;
        let h2_cfg = http2_profile(&self.http2)?;
        Ok(WireClientBuilder::new(tls_cfg, h2_cfg))
    }

    /// Returns the measured WebSocket (`wss://`) TLS spec over HTTP/1.1 ALPN when available.
    pub(crate) fn websocket_tls_spec(&self) -> Option<TlsSpec> {
        let entry = match measurement::get(self.kind, self.os) {
            Ok(entry) => entry,
            Err(err) => {
                tracing::debug!(%err, kind = ?self.kind, os = ?self.os, "no measurement entry for WebSocket ClientHello");
                return None;
            }
        };
        let measured = entry.tls_websocket.as_ref()?;
        Some(measured.without_known_gaps(&entry.provenance.known_gaps))
    }
}
const fn browser_for_brand(brand: BrowserBrand) -> Browser {
    match brand {
        BrowserBrand::Chrome | BrowserBrand::Vivaldi => Browser::Chrome,
        BrowserBrand::Edge => Browser::Edge,
        BrowserBrand::Brave => Browser::Brave,
        BrowserBrand::Opera => Browser::Opera,
        BrowserBrand::Firefox => Browser::Firefox,
        BrowserBrand::Safari => Browser::Safari,
    }
}

fn measured_entry_for_brand(
    brand: BrowserBrand,
    os: OsType,
    claimed_major: Option<u32>,
) -> Result<&'static Measured, WireFormatError> {
    let kind = browser_for_brand(brand);
    if let Some(major) = claimed_major
        && let Ok(exact) = measurement::version(kind, os, major)
    {
        return Ok(exact);
    }
    match measurement::get(kind, os) {
        Ok(entry) => Ok(entry),
        Err(err) => {
            if !os.is_mobile()
                && kind != Browser::Safari
                && let Some(desktop) = measurement::all()
                    .iter()
                    .find(|entry| entry.kind == kind && !entry.os.is_mobile())
            {
                return Ok(desktop);
            }
            Err(err.into())
        }
    }
}

#[cfg(test)]
mod tests;
