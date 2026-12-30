//! Builds an impersonating `phantom` client from a profile, with the custom JA3 and Akamai builder.
//!
//! A [`WireFormat`] is a browser the crate has measured, as data: the TLS and HTTP/2
//! specs it was measured with (minus what `BoringSSL` and `phantom` cannot send, which stays on
//! record in [`WireFormat::known_gaps`]), its header lists, and the identity a request
//! carries (`User-Agent`, `Sec-CH-UA*`, `Accept-Language`). [`WireFormat::client_builder`] turns it into
//! a [`phantom::ClientBuilder`]; the caller adds proxies, trust roots and timeouts, then builds.
//!
//! ```no_run
//! use seleniumbase_rs_stealth::network::wire::{
//!     WireFormat, WireProtocol,
//! };
//! use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;
//! use seleniumbase_rs::browser::config::Browser;
//!
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let profile = WireFormat::measured(Browser::Chrome)?;
//! let client = profile.client_builder()?.build()?;
//! let request = client.get("https://example.com/")?;
//! let request = profile.apply(request, RequestShape::Document, None, WireProtocol::Http2)?;
//! let response = request.send().await?;
//! # drop(response);
//! # Ok(())
//! # }
//! ```
//!
//! # What is measured, and what is refused
//!
//! Only a browser and system pair with a capture exists
//! ([`NotMeasured`](WireFormatError::Measurement) otherwise); there is no fallback to another
//! system's values. [`WireFormat::builder`] layers caller-supplied inputs over a measured
//! base: a JA3, a `JA4_r` or `JA4_ro`, a peetprint, signature algorithms, an Akamai HTTP/2
//! fingerprint, header names, order and values, the `User-Agent`, `Accept-Language` and the
//! client hints. Each input is checked for what this client stack can emit; the rest is refused
//! with a named error before a client exists, and `tests/impersonate_wire.rs` proves on the wire
//! that an accepted input arrives as given.
//!
//! # Identity headers
//!
//! The identity headers (`User-Agent`, the client hints, `Accept-Language`, `Cookie`) are not part
//! of the TLS or HTTP/2 emulation. They are rendered per request with
//! [`WireFormat::apply`], in the order of the measured header list, so rotating an
//! identity never needs a new connection setup.

mod custom;
mod identity;

use phantom::profile::ClientProfile;
use phantom::{PreparedRequestTemplate, RequestBuilder};
use thiserror::Error;

use self::identity::{DEFAULT_LOCALE_TAG, identity_for};
use super::convert::{self, ConvertError};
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
use seleniumbase_rs::browser::config::Browser;

pub use self::custom::WireFormatBuilder;

/// The header the HTTP/2 priority of a request hangs on.
pub(crate) const SEC_FETCH_DEST: &str = "sec-fetch-dest";
/// The name of the HTTP/2-only priority header.
pub(crate) const PRIORITY_HEADER: &str = "priority";
/// The header the language preference travels in; a cookie follows it.
const ACCEPT_LANGUAGE: &str = "accept-language";
const COOKIE_HEADER: &str = "Cookie";

/// Why a profile or a client could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum WireFormatError {
    /// A custom JA3 is malformed.
    #[error("invalid JA3: {0}")]
    Ja3(#[from] Ja3Error),
    /// A custom `JA4_r` or `JA4_ro` is malformed.
    #[error("invalid JA4: {0}")]
    Ja4(#[from] Ja4Error),
    /// A custom peetprint is malformed.
    #[error("invalid peetprint: {0}")]
    Peetprint(#[from] PeetprintError),
    /// A custom Akamai HTTP/2 fingerprint is malformed.
    #[error("invalid Akamai fingerprint: {0}")]
    Akamai(#[from] AkamaiError),
    /// The TLS spec cannot be sent by `BoringSSL`.
    #[error("the TLS spec cannot be reproduced: {0}")]
    Tls(#[from] TlsSpecError),
    /// The HTTP/2 spec cannot be sent by `phantom`.
    #[error("the HTTP/2 spec cannot be reproduced: {0}")]
    Http2(#[from] H2SpecError),
    /// The measured tables have no entry for the browser and system, or are broken. This is the
    /// plan's `SpecError::NotMeasured`.
    #[error(transparent)]
    Measurement(#[from] WireMeasurementError),
    /// A header spec or a header value is invalid.
    #[error("invalid headers: {0}")]
    Headers(#[from] HeaderSpecError),
    /// The spec cannot be turned into `phantom` profile options.
    #[error("cannot be emitted by this client stack: {0}")]
    Convert(#[from] ConvertError),
    /// The identity claims another browser version than the one the TLS and HTTP/2 come from.
    #[error(
        "the identity claims Chrome {browser}, but the measured TLS and HTTP/2 are Chrome {measured}"
    )]
    VersionMismatch {
        /// The major version the user agent claims.
        browser: u32,
        /// The major version that was measured.
        measured: u32,
    },
    /// The measured entry lacks a part the profile needs.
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
    /// `phantom` refused to build the client.
    #[error("the client could not be built: {0}")]
    Build(String),
}

/// The protocol a request is expected to travel on.
///
/// HTTP/2 requests carry the `priority` header of the measured table; HTTP/1.1 requests do not,
/// because Chrome sends it on HTTP/2 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireProtocol {
    /// HTTP/1.1.
    Http1,
    /// HTTP/2.
    Http2,
    /// HTTP/3 (QUIC).
    Http3,
}

/// A measured browser as data: what to send on the wire and in the headers to look like it.
///
/// Build one with [`WireFormat::measured`], [`WireFormat::for_system`],
/// [`WireFormat::random`], [`WireFormat::from_fingerprint`] or
/// [`WireFormat::builder`]. `Debug` shows the specs and the identity but never a cookie:
/// a cookie is passed per request and never stored.
#[derive(Debug, Clone, PartialEq)]
pub struct WireFormat {
    /// Where the profile comes from, such as `chrome-155-macos`.
    source: String,
    kind: Browser,
    /// The operating system the browser was measured on.
    os: OsType,
    /// The major version that was measured.
    major: u32,
    /// The TLS spec to send: the measured one without its known gaps, or a custom one.
    tls: TlsSpec,
    /// The HTTP/2 spec to send.
    http2: H2Spec,
    /// The SETTINGS this client stack cannot send, dropped from the measured HTTP/2 start.
    dropped_settings: Vec<(u16, u32)>,
    /// The header lists.
    headers: HeaderSpec,
    /// The values of the identity placeholders.
    identity: ClientHeaders,
    /// What the measured hello has and `BoringSSL` cannot send.
    known_gaps: Vec<KnownGap>,
}

impl WireFormat {
    /// The newest measured entry of a browser.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Measurement`] when the embedded tables are broken or hold no
    /// entry for `kind`, and the errors of [`WireFormat::from_measured`].
    pub fn measured(kind: Browser) -> Result<Self, WireFormatError> {
        let table = measurement::try_all().map_err(Clone::clone)?;
        let entry = measurement::newest(table, kind).ok_or(WireFormatError::Incomplete {
            what: "measurement for this browser",
        })?;
        Self::from_measured(entry)
    }

    /// The newest measured entry of a browser on one operating system.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Measurement`] with `NotMeasured` when the pair has no capture,
    /// and the errors of [`WireFormat::from_measured`].
    pub fn for_system(kind: Browser, os: OsType) -> Result<Self, WireFormatError> {
        Self::from_measured(measurement::get(kind, os)?)
    }

    /// A profile from one measured entry.
    ///
    /// The TLS spec loses the entry's known gaps, and the HTTP/2 spec loses the SETTINGS `phantom`
    /// cannot send; both are checked afterwards. The `Accept-Language` is the default locale's.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Incomplete`] when the entry has no HTTP/2 spec or no client
    /// hints yet, and the error of the check that fails.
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

    /// The measured wire profile for a `(BrowserBrand, OsType)` persona.
    ///
    /// Resolves an exact `(kind, os)` measurement first; for desktop personas whose brand was
    /// measured on another desktop OS (for example Firefox on macOS/Linux using the Firefox
    /// desktop wire capture), falls back to the same browser's measured desktop entry while
    /// keeping mobile/desktop boundaries strict.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Measurement`] when no matching measured profile exists.
    pub fn for_brand(brand: BrowserBrand, os: OsType) -> Result<Self, WireFormatError> {
        let entry = measured_entry_for_brand(brand, os, None)?;
        Self::from_measured(entry)
    }

    /// A profile for a seeded random identity on a measured system.
    ///
    /// The seed picks one of the measured entries and the identity (screen, hardware, locale) of
    /// [`Fingerprint::randomized_with_major`], whose user agent claims the measured major.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Incomplete`] when nothing is measured, and the errors of
    /// [`WireFormat::from_fingerprint`].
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

    /// A profile for the identity of a fingerprint, riding the measured TLS and HTTP/2 of its
    /// operating system.
    ///
    /// The headers carry the fingerprint's identity ([`ClientHeaders::from_fingerprint`]): its
    /// user agent, its languages, and its client hints, which are its own when it sets them and
    /// otherwise the ones its Chrome major sends, as core computes them. A measured profile
    /// ([`WireFormat::measured`], [`WireFormat::for_system`]) sends the captured hints instead.
    /// To change the language, localize the fingerprint first (`LocaleExt::localize`).
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Measurement`] with `NotMeasured` for a system with no capture,
    /// [`WireFormatError::Fingerprint`] for a fingerprint that is not Chromium or has no user
    /// agent, and [`WireFormatError::VersionMismatch`] when the user agent claims a Chrome major
    /// other than the measured one: the TLS of Chrome 155 under a Chrome 153 user agent is a
    /// contradiction a detector can see.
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

    /// A builder that layers custom inputs over a measured base.
    #[must_use]
    pub fn builder() -> WireFormatBuilder {
        WireFormatBuilder::new()
    }

    /// Checks that the specs can be sent and the headers are valid.
    ///
    /// # Errors
    ///
    /// Returns the first problem found, as a named error.
    pub fn validate(&self) -> Result<(), WireFormatError> {
        self.tls.check_reproducible()?;
        convert::check_emittable(&self.tls)?;
        self.http2.check_reproducible()?;
        convert::http2_settings(&self.http2)?;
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

    /// The values of the identity placeholders (a cookie is never part of it): the `User-Agent`
    /// and `Accept-Language` a request carries, and its client hints.
    #[must_use]
    pub fn client_headers(&self) -> &ClientHeaders {
        &self.identity
    }

    /// What the measured hello has and `BoringSSL` cannot send: the difference between this
    /// client's hello and the browser's, which the wire test asserts and nothing else.
    #[must_use]
    pub fn known_gaps(&self) -> &[KnownGap] {
        &self.known_gaps
    }

    /// The SETTINGS of the measured HTTP/2 start that `phantom` cannot send and the profile dropped.
    #[must_use]
    pub fn dropped_settings(&self) -> &[(u16, u32)] {
        &self.dropped_settings
    }

    /// The headers of one request, in wire order, with the placeholders filled.
    ///
    /// `cookie` is the `Cookie` value of this request; it is not kept. When the header list has
    /// no `Cookie` slot (the measurement was made without cookies), the cookie goes right after
    /// `Accept-Language`, where Chrome writes it, or at the end when there is none. On HTTP/2 the
    /// list ends with the `priority` header of the measured table for the request's
    /// `Sec-Fetch-Dest`.
    ///
    /// # Errors
    ///
    /// Returns [`WireFormatError::Headers`] when a resolved value is not a valid header value.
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

    /// Sets the headers of one request on a `phantom` request: the rendered list in its order and
    /// spelling, in place of the client's default request template.
    ///
    /// # Errors
    ///
    /// Returns a [`WireFormatError`] when a header cannot be rendered or sent.
    pub fn apply(
        &self,
        request: RequestBuilder,
        shape: RequestShape,
        cookie: Option<&str>,
        wire: WireProtocol,
    ) -> Result<RequestBuilder, WireFormatError> {
        let http1 = self.headers_for(shape, None, WireProtocol::Http1)?;
        let http2 = match wire {
            WireProtocol::Http1 => http1.clone(),
            WireProtocol::Http2 | WireProtocol::Http3 => self.headers_for(shape, None, wire)?,
        };
        let template = convert::request_template(&http1, &http2)?;
        let prepared = PreparedRequestTemplate::new(template).map_err(ConvertError::from)?;
        let mut request = request.template(&prepared);
        if let Some(cookie_value) = cookie {
            let cookies = convert::phantom_headers(
                &[(COOKIE_HEADER.to_owned(), cookie_value.to_owned())],
                convert::HeaderCasing::Lowercase,
            )?;
            for header in cookies {
                request = request.header(header);
            }
        }
        Ok(request)
    }
}

impl WireFormat {
    /// Builds the [`phantom::profile::ClientProfile`] for this wire format.
    ///
    /// # Errors
    ///
    /// Returns a [`WireFormatError`] when a spec cannot be converted into a valid `phantom`
    /// profile.
    pub fn client_profile(&self) -> Result<ClientProfile, WireFormatError> {
        let tls = convert::tls_settings(&self.tls)?;
        let has_h2 = tls
            .alpn_protocols
            .iter()
            .any(|protocol| protocol.as_ref() == b"h2");
        let http1_doc = self.headers_for(RequestShape::Document, None, WireProtocol::Http1)?;
        let http2_doc = self.headers_for(RequestShape::Document, None, WireProtocol::Http2)?;
        let template = convert::request_template(&http1_doc, &http2_doc)?;
        let cookie_placement = convert::cookie_placement_from_headers(&http1_doc);
        let mut profile = ClientProfile::new(tls)
            .with_cookie_placement(cookie_placement)
            .with_request_template(template);
        if has_h2 {
            profile = profile.with_http2(convert::http2_settings(&self.http2)?);
        }
        Ok(profile)
    }

    /// A `phantom` client builder that sends this wire format: its TLS, HTTP/2 and default
    /// request template.
    ///
    /// The client announces `h2` and `http/1.1`, sends the `ClientHello` and HTTP/2 start of
    /// this format, and carries the navigation headers by default; use [`WireFormat::apply`]
    /// to give a request the headers of its own shape. Certificate verification stays on:
    /// trust a private root with `add_root_certificate_der`, never by turning verification off.
    /// The caller sets proxies and timeouts and builds the client.
    ///
    /// # Errors
    ///
    /// Returns a [`WireFormatError`] when a spec cannot be sent by this client stack. That is
    /// the same check a custom format passed at build time, so it only fails for a format
    /// whose specs were changed afterwards.
    pub fn client_builder(&self) -> Result<phantom::ClientBuilder, WireFormatError> {
        Ok(phantom::Client::builder(self.client_profile()?))
    }
}

/// Maps an identity [`BrowserBrand`] to core's [`Browser`] enum.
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

/// Resolves the measured entry for `(brand, os)` and an optional claimed major version.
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
