//! Progressive-disclosure front door for end-to-end stealth sessions.
//!
//! [`StealthSession`] wraps [`HybridSession`] with auto-defaulting policies across all three
//! disclosure tiers:
//!
//! - **Tier 1 (zero config):** [`StealthSession::start`] launches a balanced session with
//!   automatic HTTP/3/HTTP/2/HTTP/1.1 negotiation, automatic QUIC MITM, automatic proxy
//!   geo-alignment, and lazy browser escalation.
//! - **Tier 2 (preset builders + direct setters):** [`StealthSession::fast`],
//!   [`StealthSession::balanced`], and [`StealthSession::strict`] return an editable
//!   [`StealthSessionBuilder`] with chainable setters (`.browser`, `.proxy`, `.geo_proxy`,
//!   `.proxies`, `.geo_proxies`, `.http3`, `.quic_mitm`, `.escalation`, `.network_access`,
//!   `.timeout`, `.rate_limit`, `.headless`, `.state_file`).
//! - **Tier 3 (surgical controls):** inject components (`.with_wire_format`, `.with_fingerprint`,
//!   `.with_cookie_jar`, `.with_proxy_pool`, `.with_mitm_options`, `.with_http_options`,
//!   `.with_evasion_provider`, `.with_solver`, `.with_ledger`), mutate low-level wiring via
//!   `.advanced(|cfg| ...)`, drive live controls (`.cookies()`, `.wire_format()`,
//!   `.mitm_stats()`, `.rotate_proxy().await?`, `.swap_wire_format(...)?`, `.export_identity()`),
//!   unwrap with `.into_parts()`, or override individual requests (`.get()`, `.post()`,
//!   `.request()` -> `.via_browser()`, `.via_http()`, `.protocol()`, `.timeout()`, `.header()`,
//!   `.body()`, `.json()`, `.without_cookies()`, `.send().await?`).

mod builder;
mod request;

use http::Method;
#[cfg(feature = "webdriver")]
use seleniumbase_rs::BrowserSession;
use seleniumbase_rs::sb_cdp::Page;

pub use self::builder::{StealthAdvancedConfig, StealthSessionBuilder};
pub use self::request::StealthRequest;

use crate::network::mitm::MitmStats;
use crate::network::policy::StealthPreset;
use crate::network::proxy::geo::{CountryCode, GeoError};
use crate::network::proxy::route::ProxyKey;
use crate::network::wire::WireFormat;
use crate::session::challenge::mitigation::FetchKind;
use crate::session::http::HttpSession;
use crate::session::hybrid::{HybridError, HybridFetch, HybridSession};
use crate::session::jar::store::CookieJar;
use crate::session::passport::identity::Identity;

mod private {
    pub trait Sealed {}
    impl Sealed for crate::network::proxy::geo::CountryCode {}
    impl Sealed for &str {}
    impl Sealed for String {}
    impl Sealed for &String {}
}

/// Accepts either a validated [`CountryCode`] or an ISO 3166-1 alpha-2 string (such as `"DE"`).
pub trait IntoCountryCode: private::Sealed {
    /// Parses or returns the validated [`CountryCode`].
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCountry`] when a string input is not a two-letter country code.
    fn into_country_code(self) -> Result<CountryCode, GeoError>;
}

impl IntoCountryCode for CountryCode {
    fn into_country_code(self) -> Result<CountryCode, GeoError> {
        Ok(self)
    }
}

impl IntoCountryCode for &str {
    fn into_country_code(self) -> Result<CountryCode, GeoError> {
        CountryCode::try_new(self)
    }
}

impl IntoCountryCode for String {
    fn into_country_code(self) -> Result<CountryCode, GeoError> {
        CountryCode::try_new(&self)
    }
}

impl IntoCountryCode for &String {
    fn into_country_code(self) -> Result<CountryCode, GeoError> {
        CountryCode::try_new(self)
    }
}

/// Low-level components unwrapped from a [`StealthSession`] via [`StealthSession::into_parts`].
#[derive(Debug)]
pub struct StealthParts {
    /// Underlying dual-mode [`HybridSession`].
    pub hybrid: HybridSession,
    /// Active [`WireFormat`] at the moment the session was unwrapped.
    pub wire_format: WireFormat,
    /// Starting [`StealthPreset`] used to construct the session.
    pub preset: StealthPreset,
}

/// High-level, progressive-disclosure stealth session wrapping [`HybridSession`].
#[derive(Debug)]
pub struct StealthSession {
    pub(super) hybrid: HybridSession,
    pub(super) preset: StealthPreset,
}

impl StealthSession {
    /// Starts a zero-config [`StealthPreset::Balanced`] session (auto HTTP/3/2/1.1, auto QUIC
    /// MITM, auto geo-alignment, lazy browser escalation).
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if the host platform has no measured wire profile or the initial
    /// HTTP leg cannot be built.
    pub async fn start() -> Result<Self, HybridError> {
        Box::pin(Self::balanced().build()).await
    }

    /// Starts an editable builder initialized to [`StealthPreset::Balanced`].
    #[must_use]
    pub fn builder() -> StealthSessionBuilder {
        StealthSessionBuilder::default()
    }

    /// Returns an editable builder initialized to [`StealthPreset::Fast`] defaults.
    #[must_use]
    pub fn fast() -> StealthSessionBuilder {
        StealthSessionBuilder::new(StealthPreset::Fast)
    }

    /// Returns an editable builder initialized to [`StealthPreset::Balanced`] defaults.
    #[must_use]
    pub fn balanced() -> StealthSessionBuilder {
        StealthSessionBuilder::new(StealthPreset::Balanced)
    }

    /// Returns an editable builder initialized to [`StealthPreset::Strict`] defaults.
    #[must_use]
    pub fn strict() -> StealthSessionBuilder {
        StealthSessionBuilder::new(StealthPreset::Strict)
    }

    /// Returns an editable builder initialized from `preset`.
    #[must_use]
    pub fn from_preset(preset: StealthPreset) -> StealthSessionBuilder {
        StealthSessionBuilder::new(preset)
    }

    /// Starts a `GET` request with optional per-request transport, protocol, header, timeout, or
    /// cookie overrides.
    pub fn get(&mut self, url: impl Into<String>) -> StealthRequest<'_> {
        self.request(Method::GET, url)
    }

    /// Starts a `POST` request with optional per-request transport, protocol, header, body,
    /// timeout, or cookie overrides.
    pub fn post(&mut self, url: impl Into<String>) -> StealthRequest<'_> {
        self.request(Method::POST, url)
    }

    /// Starts a request with an explicit [`Method`] and optional per-request overrides.
    pub fn request(&mut self, method: Method, url: impl Into<String>) -> StealthRequest<'_> {
        StealthRequest::new(self, method, url.into())
    }

    /// Fetches `url` through the full challenge-mitigation loop and returns [`HybridFetch`]
    /// metadata (attempts, solved challenge kind, active fetch leg, negotiated protocol).
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] on cooldown, unsolved challenges, transport failures, or browser
    /// failures.
    pub async fn fetch(&mut self, url: &str) -> Result<HybridFetch, HybridError> {
        self.hybrid.fetch(url).await
    }

    /// Returns the starting [`StealthPreset`] chosen when this session was built.
    #[must_use]
    pub const fn preset(&self) -> StealthPreset {
        self.preset
    }

    /// Returns whether the session is currently operating on wire HTTP or a live browser leg.
    #[must_use]
    pub fn fetch_kind(&self) -> FetchKind {
        self.hybrid.fetch_kind()
    }

    /// Returns a snapshot of the session's current [`CookieJar`].
    #[must_use]
    pub fn cookies(&self) -> CookieJar {
        self.hybrid.cookies()
    }

    /// Returns the active [`WireFormat`] shared across wire HTTP and MITM traffic.
    #[must_use]
    pub fn wire_format(&self) -> &WireFormat {
        self.hybrid.wire_format()
    }

    /// Returns traffic counters from the active `MitmProxy`, or `None` before a browser leg starts.
    #[must_use]
    pub fn mitm_stats(&self) -> Option<MitmStats> {
        self.hybrid.mitm_stats()
    }

    /// Rotates to another egress in the configured proxy pool, re-localizing the persona and
    /// dropping cookies bound to the previous exit IP.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if no alternate proxy is available or re-routing fails.
    pub async fn rotate_proxy(&mut self) -> Result<(), HybridError> {
        self.hybrid.rotate_proxy().await
    }

    /// Rotates to a fresh deterministic browser fingerprint through the current egress, dropping
    /// cookies bound to the previous persona.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if persona generation or leg restart fails.
    pub async fn rotate_fingerprint(&mut self) -> Result<(), HybridError> {
        self.hybrid.rotate_fingerprint().await
    }

    /// Atomically swaps the active [`WireFormat`] on the HTTP leg and any running `MitmProxy`
    /// without dropping session cookies.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if `format` fails validation or rebuilding the active client fails.
    pub fn swap_wire_format(&mut self, format: WireFormat) -> Result<(), HybridError> {
        self.hybrid.swap_wire_format(format)
    }

    /// Exports the current [`Identity`] including live cookies and refreshed clearances.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if reading cookies from an active browser fails.
    pub async fn export_identity(&self) -> Result<Identity, HybridError> {
        self.hybrid.export_identity().await
    }

    /// Restores `identity` into the active session leg after validating its egress and wire version.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if the identity fails validation or belongs to a different egress.
    pub async fn import_identity(&mut self, identity: &Identity) -> Result<(), HybridError> {
        self.hybrid.import_identity(identity).await
    }

    /// Returns the last synced [`Identity`] snapshot without performing async browser I/O.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        self.hybrid.identity()
    }

    /// Returns the active redacted egress [`ProxyKey`], or `None` for direct egress.
    #[must_use]
    pub fn proxy_route(&self) -> Option<&ProxyKey> {
        self.hybrid.proxy_route()
    }

    /// Returns the active CDP [`Page`] when in Chromium browser mode.
    #[must_use]
    pub fn page(&self) -> Option<&Page> {
        self.hybrid.page()
    }

    /// Returns the active WebDriver/`BiDi` [`BrowserSession`] when in Firefox browser mode.
    #[cfg(feature = "webdriver")]
    #[must_use]
    pub fn browser_session(&self) -> Option<&BrowserSession> {
        self.hybrid.browser_session()
    }

    /// Returns the active [`HttpSession`] when in HTTP mode.
    #[must_use]
    pub fn http_session(&self) -> Option<&HttpSession> {
        self.hybrid.http_session()
    }

    /// Borrows the underlying [`HybridSession`].
    #[must_use]
    pub const fn hybrid(&self) -> &HybridSession {
        &self.hybrid
    }

    /// Mutably borrows the underlying [`HybridSession`].
    #[must_use]
    pub const fn hybrid_mut(&mut self) -> &mut HybridSession {
        &mut self.hybrid
    }

    /// Escalates the session to the real browser leg immediately.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if `MitmProxy` or the browser cannot start.
    pub async fn escalate(&mut self) -> Result<(), HybridError> {
        Box::pin(self.hybrid.escalate()).await
    }

    /// Demotes the session back to wire HTTP and closes any running browser.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if the HTTP leg cannot be started.
    pub async fn demote(&mut self) -> Result<(), HybridError> {
        Box::pin(self.hybrid.demote()).await
    }

    /// Gracefully closes any running browser and shuts down `MitmProxy`.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if browser teardown fails.
    pub async fn close(self) -> Result<(), HybridError> {
        Box::pin(self.hybrid.close()).await
    }

    /// Unwraps this front door into its underlying [`StealthParts`].
    #[must_use]
    pub fn into_parts(self) -> StealthParts {
        let wire_format = self.hybrid.wire_format().clone();
        StealthParts {
            hybrid: self.hybrid,
            wire_format,
            preset: self.preset,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use seleniumbase_rs::browser::config::Browser as BrowserName;

    use super::*;
    use crate::client::{EvasionContext, EvasionProvider};
    use crate::network::policy::{Http3Policy, NetworkAccess, QuicMitmPolicy};
    use crate::session::passport::policy::EscalationMode;

    struct CustomTestProvider;

    impl EvasionProvider for CustomTestProvider {
        fn name(&self) -> &'static str {
            "custom_test_provider"
        }

        fn script(&self, _ctx: &EvasionContext<'_>) -> Option<String> {
            Some("window.__sbrs_custom = true;".to_owned())
        }
    }

    fn assert_send<T: Send>(_value: T) {}

    #[test]
    fn stealth_session_and_futures_are_send() {
        fn check(mut session: StealthSession) {
            assert_send(StealthSession::start());
            assert_send(StealthSession::balanced().build());
            assert_send(session.get("https://example.com").send());
            assert_send(session.post("https://example.com").via_http().send());
            assert_send(session.rotate_proxy());
            assert_send(session.export_identity());
            assert_send(session);
        }
        let _: fn(StealthSession) = check;
    }

    #[test]
    fn presets_and_setters_build_without_exposing_proxy_secrets() {
        let builder = StealthSession::strict()
            .browser(BrowserName::Chrome)
            .geo_proxy("http://alice:s3cret@de.proxy.example:8080", "DE")
            .proxy("socks5://bob:p4ss@us.proxy.example:1080")
            .http3(Http3Policy::Prefer)
            .quic_mitm(QuicMitmPolicy::Auto)
            .escalation(EscalationMode::HttpOnly)
            .network_access(NetworkAccess::AllowPrivate)
            .timeout(Duration::from_secs(12))
            .rate_limit(10, Duration::from_secs(60))
            .headless(true)
            .with_evasion_provider(CustomTestProvider)
            .advanced(|cfg| {
                cfg.seed(42).max_challenge_attempts(5);
            });
        let shown = format!("{builder:?}");
        assert!(shown.contains("preset: Strict"), "{shown}");
        assert!(shown.contains("proxies: 2"), "{shown}");
        for secret in ["alice", "s3cret", "bob", "p4ss"] {
            assert!(!shown.contains(secret), "{secret} leaked in {shown}");
        }
    }

    #[test]
    fn country_code_inputs_accept_str_string_and_validated_codes() {
        assert_eq!("de".into_country_code().expect("valid str").as_str(), "DE");
        assert_eq!(
            String::from("jp")
                .into_country_code()
                .expect("valid String")
                .as_str(),
            "JP"
        );
        let code = CountryCode::try_new("US").expect("valid CountryCode");
        assert_eq!(code.into_country_code().expect("passthrough"), code);
        assert!("Germany".into_country_code().is_err());
    }

    #[tokio::test]
    async fn invalid_country_or_proxy_spec_fails_on_build_without_leaking_secrets() {
        let bad_country = Box::pin(
            StealthSession::fast()
                .geo_proxy("http://alice:s3cret@proxy.example:8080", "Germany")
                .build(),
        )
        .await
        .expect_err("invalid country code");
        assert!(matches!(bad_country, HybridError::Scrape(_)));

        let bad_proxy = Box::pin(
            StealthSession::balanced()
                .proxy("ftp://alice:s3cret@proxy.example:21")
                .build(),
        )
        .await
        .expect_err("unsupported proxy scheme");
        let shown = format!("{bad_proxy} | {bad_proxy:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
    }
}
