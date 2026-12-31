//! `HttpSession`: fetches over HTTP with the profile's client, following redirects and storing cookies by hand.
//!
//! A browser spends a second or more on a page; an HTTP request spends milliseconds. Once a page
//! has earned its cookies (a login, a passed check), an [`HttpSession`] carries them on in plain
//! requests that look like the same Chrome: the measured TLS `ClientHello`, the measured HTTP/2
//! start, the header names, order and values of that Chrome on that system, and the user agent,
//! client hints and `Accept-Language` of the identity. Nothing is typed by hand: every wire value
//! comes from the measurement `codec::emulation` embeds, and a browser or system that was not
//! measured is refused instead of approximated.
//!
//! ```no_run
//! use seleniumbase_rs_stealth::session::{HttpSession, HttpSessionOptions};
//! use seleniumbase_rs::sb_cdp::Page;
//!
//! # async fn demo(page: Page) -> Result<(), Box<dyn std::error::Error>> {
//! let session = HttpSession::from_page(&page, None, HttpSessionOptions::new()).await?;
//! let reply = session.get("https://example.com/api/orders").await?;
//! let orders: serde_json::Value = reply.json()?;
//! println!("{orders}");
//! session.sync_cookies_back(&page).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # What a session does for you
//!
//! - **Cookies** live in an RFC 6265 jar (`crate::session::CookieJar`) with the public suffix
//!   list. The session writes the `Cookie` header itself and reads `Set-Cookie` itself; the
//!   underlying HTTP client's own cookie store is off. A cookie set for a public suffix, for
//!   another host, or against the `Secure`, `__Host-` and `SameSite` rules is refused exactly as a
//!   browser refuses it.
//! - **Redirects** are followed by hand, up to a limit, with the cookies of each hop stored and
//!   sent per URL, `303` turned into a `GET`, and the headers the caller set dropped when a hop
//!   leaves the origin.
//! - **Limits** bound the whole request: time, body size after decompression, redirects, request
//!   body size, and requests per window per site ([`HttpSessionOptions`]).
//! - **Challenges** are detected on every reply ([`HttpResponse::detect`]) and judged by the
//!   mitigation and session policies ([`HttpSession::fetch`], [`HttpSession::assess`]), so a
//!   caller learns whether to carry on, wait, rotate, or hand the URL to a browser.
//! - **Identity**: [`HttpSession::export_identity`] puts the session's cookies back into a
//!   `Identity`, and [`HttpSession::from_identity`] refuses an identity that belongs to
//!   another egress or another Chrome version.
//!
//! # What it does not do
//!
//! A matching TLS and HTTP/2 start is one signal among many. It does not run JavaScript, solve a
//! challenge, or pass canvas, WebGL or behavioural checks, and it does not make automation
//! permitted by a site's terms. The headers `User-Agent`, `Sec-CH-UA*`, `Accept-Language`,
//! `Accept-Encoding`, `Cookie` and `priority` belong to the profile; a request cannot set them.
//!
//! By default [`HttpSessionOptions::network_access`] uses
//! [`NetworkAccess::PublicOnly`](crate::network::NetworkAccess::PublicOnly), refusing redirects
//! targeting `localhost`, loopback, or private network ranges; configure
//! [`NetworkAccess::AllowPrivate`](crate::network::NetworkAccess::AllowPrivate) or
//! [`NetworkAccess::AllowList`](crate::network::NetworkAccess::AllowList) for localhost or staging
//! targets. The first request to an origin writes the headers of HTTP/2, which nearly every site
//! speaks; if the origin answers on HTTP/1.1 the session remembers it and writes those headers from
//! then on.
//!
//! Credentials, cookies and proxy passwords never reach `Debug`, logs, events or errors: URLs are
//! redacted, a failure of the HTTP client is reduced to a word, and header values are not quoted.

mod cookies;
mod error;
mod fetch;
mod network;
mod options;
mod outcome;
mod page;
mod redirect;
mod reply;
mod request;
mod state;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

pub use http::Method;

pub use self::error::HttpError;
pub use self::options::{
    Clock, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HTTP3_COOLDOWN, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_REQUEST_BYTES, DEFAULT_TIMEOUT, HttpSessionOptions,
    MAX_BODY_LIMIT, MAX_PACED_SITES, MAX_REDIRECT_LIMIT, MAX_TIMEOUT,
};
pub use self::outcome::{HttpAttempt, HttpFetch, HttpRules, HttpVerdict};
pub use self::reply::{HttpResponse, ResponseHeaders};
pub use self::request::HttpRequest;
use self::state::{Inner, Limits};

use self::cookies::SessionJar;
#[cfg(feature = "webdriver")]
pub(crate) use self::cookies::to_webdriver_cookie;
use crate::network::proxy::route::{ProxyKey, ProxyRoute};
use crate::network::wire::{WireClient, WireFormat};
use crate::session::jar::store::CookieJar;
use crate::session::ledger::events::SessionEvent;
use crate::session::ledger::state::SiteRecord;
use crate::session::pace::SiteLimits;
use crate::session::passport::identity::{Identity, IdentityError, WireMeasurementRef};
use crate::session::passport::policy::Escalation;

/// Plain HTTP requests that continue a browser's session; see the [module](self) documentation.
///
/// Cloning gives another handle to the same session: the same cookies, client and limits.
#[derive(Clone)]
pub struct HttpSession {
    inner: Arc<Inner>,
}

impl fmt::Debug for HttpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSession")
            .field("profile", &self.inner.profile.source())
            .field("egress", &self.inner.egress)
            .field("cookies", &self.inner.jar.len())
            .field("limits", &self.inner.limits)
            .finish_non_exhaustive()
    }
}

/// Maps the mismatch of an identity's emulation to the session's version error.
fn emulation_error(error: IdentityError) -> HttpError {
    match error {
        IdentityError::WireMeasurementMismatch { identity, measured } => {
            HttpError::VersionMismatch {
                browser: identity,
                measured,
            }
        }
        other => HttpError::Identity(other),
    }
}

impl HttpSession {
    /// A session for an identity: its fingerprint becomes the user agent, client hints and
    /// languages of the requests, and its cookies fill the jar.
    ///
    /// `egress` is the exit the requests leave through, and it must be the one the identity
    /// belongs to: a clearance is bound to the address that earned it.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Identity`] when the identity is incoherent or belongs to another
    /// egress, [`HttpError::VersionMismatch`] when it claims another Chrome major than the
    /// measured one, [`HttpError::WireFormat`] for a system that was not measured, and
    /// [`HttpError::Options`] or [`HttpError::Client`] when the options or the proxy are refused.
    pub fn from_identity(
        identity: &Identity,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Result<Self, HttpError> {
        let (profile, jar) = Self::prepare_from_identity(identity, egress.as_ref(), &options)?;
        let session = Self::assemble(profile, jar, egress, options)?;
        session.inner.emit(&SessionEvent::IdentityRestored {
            cookies: session.inner.jar.len(),
        });
        Ok(session)
    }

    /// Async sibling of [`Self::from_identity`] that loads any optional root certificate file
    /// asynchronously instead of blocking an async runtime worker.
    pub(crate) async fn from_identity_async(
        identity: &Identity,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Result<Self, HttpError> {
        let (profile, jar) = Self::prepare_from_identity(identity, egress.as_ref(), &options)?;
        let session = Self::assemble_async(profile, jar, egress, options).await?;
        session.inner.emit(&SessionEvent::IdentityRestored {
            cookies: session.inner.jar.len(),
        });
        Ok(session)
    }

    fn prepare_from_identity(
        identity: &Identity,
        egress: Option<&ProxyRoute>,
        options: &HttpSessionOptions,
    ) -> Result<(WireFormat, CookieJar), HttpError> {
        options.validate()?;
        identity.validate()?;
        identity.check_proxy(egress.map(ProxyRoute::key))?;
        let profile = WireFormat::from_fingerprint(&identity.fingerprint)?;
        identity
            .check_wire_measurement(&WireMeasurementRef {
                kind: profile.kind(),
                major: profile.major(),
                os: profile.os(),
            })
            .map_err(emulation_error)?;
        let jar = identity.cookie_jar((options.clock)());
        Ok((profile, jar))
    }

    fn check_installed_major(
        profile: &WireFormat,
        options: &HttpSessionOptions,
    ) -> Result<(), HttpError> {
        if let Some(installed) = options.installed_major
            && installed != profile.major()
        {
            return Err(HttpError::VersionMismatch {
                browser: installed,
                measured: profile.major(),
            });
        }
        Ok(())
    }

    /// Builds an HTTP session directly from a custom [`WireFormat`] and cookie jar.
    pub(crate) async fn from_wire_format_async(
        profile: WireFormat,
        jar: CookieJar,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Result<Self, HttpError> {
        options.validate()?;
        profile.validate()?;
        let session = Self::assemble_async(profile, jar, egress, options).await?;
        session.inner.emit(&SessionEvent::IdentityRestored {
            cookies: session.inner.jar.len(),
        });
        Ok(session)
    }

    /// Synchronously builds an HTTP session directly from a custom [`WireFormat`] and cookie jar.
    pub(crate) fn assemble_custom(
        profile: WireFormat,
        jar: CookieJar,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Result<Self, HttpError> {
        options.validate()?;
        profile.validate()?;
        Self::assemble(profile, jar, egress, options)
    }

    fn assemble_with_client(
        client: WireClient,
        profile: WireFormat,
        jar: CookieJar,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Self {
        let limits = Limits {
            timeout: options.timeout,
            max_body_bytes: options.max_body_bytes,
            max_request_bytes: options.max_request_bytes,
            max_redirects: options.max_redirects,
            follow_redirects: options.follow_redirects,
            network_access: options.network_access,
        };
        Self {
            inner: Arc::new(Inner {
                client,
                profile,
                jar: SessionJar::new(jar),
                egress,
                limits,
                pacer: options
                    .rate_limit
                    .map(|(calls, window)| SiteLimits::new(calls, window)),
                sink: options.sink,
                clock: options.clock,
                protocols: Mutex::new(HashMap::new()),
                bypass: options.bypass,
                http3: options.http3,
            }),
        }
    }

    pub(super) fn assemble(
        profile: WireFormat,
        jar: CookieJar,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Result<Self, HttpError> {
        Self::check_installed_major(&profile, &options)?;
        let client = network::build_client(&profile, egress.as_ref(), &options)?;
        Ok(Self::assemble_with_client(
            client, profile, jar, egress, options,
        ))
    }

    pub(super) async fn assemble_async(
        profile: WireFormat,
        jar: CookieJar,
        egress: Option<ProxyRoute>,
        options: HttpSessionOptions,
    ) -> Result<Self, HttpError> {
        Self::check_installed_major(&profile, &options)?;
        let client = network::build_client_async(&profile, egress.as_ref(), &options).await?;
        Ok(Self::assemble_with_client(
            client, profile, jar, egress, options,
        ))
    }

    /// Starts a request with an explicit method.
    ///
    /// The default headers are those of a navigation for `GET` and `HEAD` and those of a script's
    /// request for every other method; [`HttpRequest::shape`] chooses.
    pub fn request(&self, method: Method, url: &str) -> HttpRequest<'_> {
        HttpRequest::new(&self.inner, method, url)
    }

    /// Sends a `GET` request.
    ///
    /// # Errors
    ///
    /// See [`HttpRequest::send`].
    pub async fn get(&self, url: &str) -> Result<HttpResponse, HttpError> {
        self.request(Method::GET, url).send().await
    }

    /// The profile the requests are made with.
    #[must_use]
    pub fn wire_format(&self) -> &WireFormat {
        &self.inner.profile
    }

    /// The exit the requests leave through; `None` for a direct connection. It carries no
    /// credentials.
    #[must_use]
    pub fn proxy_route(&self) -> Option<&ProxyKey> {
        self.inner.egress.as_ref().map(ProxyRoute::key)
    }

    /// How many cookies the jar holds.
    #[must_use]
    pub fn cookie_count(&self) -> usize {
        self.inner.jar.len()
    }

    /// Returns a snapshot of the session's current cookie jar.
    #[must_use]
    pub fn cookies(&self) -> CookieJar {
        self.inner.jar.snapshot()
    }

    /// Judges a reply: detects a challenge, asks the mitigation policy what to do, and asks the
    /// session policy whether that changes the mode. Emits `ChallengeDetected` and
    /// `ActionChosen` events.
    ///
    /// `identity` is the identity the session works for; the session is in HTTP mode, so only
    /// an escalation can come out of it.
    #[must_use]
    pub fn assess(
        &self,
        reply: &HttpResponse,
        attempt: &HttpAttempt,
        rules: &HttpRules,
        identity: &Identity,
    ) -> HttpVerdict {
        self::outcome::assess_inner(&self.inner, reply, attempt, rules, identity)
    }

    /// Fetches `url` with a `GET` and judges the reply; see [`assess`](Self::assess).
    ///
    /// # Errors
    ///
    /// The errors of [`HttpRequest::send`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn fetch(
        &self,
        url: &str,
        attempt: &HttpAttempt,
        rules: &HttpRules,
        identity: &Identity,
    ) -> Result<HttpFetch, HttpError> {
        self::outcome::fetch_inner(&self.inner, url, attempt, rules, identity).await
    }

    /// Asks, before a request to `url`, whether the session should go to the browser first
    /// because the identity's clearance for the site is about to end, is missing and required, or
    /// the site's history says plain requests do not work.
    ///
    /// The identity is first brought up to date with the cookies of this session. Emits
    /// `ClearanceExpiring` when that is the reason.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Url`] when `url` cannot be requested.
    pub fn preflight(
        &self,
        url: &str,
        identity: &Identity,
        state: Option<&SiteRecord>,
        rules: &HttpRules,
    ) -> Result<Escalation, HttpError> {
        self::outcome::preflight_inner(&self.inner, url, identity, state, rules)
    }

    /// The identity `base` with the cookies of this session in it, and the clearances found in
    /// them. Emits `IdentityExported`.
    #[must_use]
    pub fn export_identity(&self, base: &Identity) -> Identity {
        self::outcome::export_identity_inner(&self.inner, base)
    }

    /// The time now, in seconds since the Unix epoch, as the session reads it.
    fn now(&self) -> u64 {
        (self.inner.clock)()
    }

    fn inner(&self) -> &Inner {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seleniumbase_rs::browser::config::Browser;

    #[test]
    fn an_emulation_mismatch_of_an_identity_is_a_version_mismatch_and_nothing_else_is() {
        let version = emulation_error(IdentityError::WireMeasurementMismatch {
            identity: 154,
            measured: 155,
        });
        assert!(matches!(
            version,
            HttpError::VersionMismatch {
                browser: 154,
                measured: 155
            }
        ));
        let other = emulation_error(IdentityError::Schema(9));
        assert!(matches!(
            other,
            HttpError::Identity(IdentityError::Schema(9))
        ));
    }

    #[test]
    fn a_session_from_a_profile_shows_counts_and_the_egress_key_only() {
        let profile = WireFormat::measured(Browser::Chrome).expect("measured");
        let egress =
            ProxyRoute::parse("http://alice:s3cret@proxy.example:8080", None).expect("a spec");
        let session = HttpSession::assemble(
            profile,
            CookieJar::new(),
            Some(egress),
            HttpSessionOptions::new(),
        )
        .expect("a session");
        let shown = format!("{session:?}");
        assert!(
            shown.contains("proxy.example") && shown.contains("cookies: 0"),
            "{shown}"
        );
        for secret in ["s3cret", "alice"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        assert_eq!(session.proxy_route().map(|key| key.port), Some(8080));
        assert_eq!(session.cookie_count(), 0);
    }

    #[test]
    fn the_installed_chrome_must_be_the_measured_one_when_a_profile_is_used_directly() {
        let profile = WireFormat::measured(Browser::Chrome).expect("measured");
        let measured = profile.major();
        let stale = HttpSession::assemble(
            profile.clone(),
            CookieJar::new(),
            None,
            HttpSessionOptions::new().installed_chrome_major(measured + 3),
        )
        .expect_err("stale");
        assert!(
            matches!(stale, HttpError::VersionMismatch { browser, .. } if browser == measured + 3)
        );
        let fresh = HttpSession::assemble(
            profile,
            CookieJar::new(),
            None,
            HttpSessionOptions::new().installed_chrome_major(measured),
        );
        assert!(fresh.is_ok());
    }
}
