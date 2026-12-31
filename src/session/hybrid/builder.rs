//! The builder of a `HybridSession`, and how a session starts.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "webdriver")]
use super::browser::WebDriverLauncher;
use super::rotate::{check_identity, persona_fingerprint_for_brand};
use super::transition::open_leg;
use super::{Clock, Egress, HybridError, HybridSession, Wiring};
use crate::client::{EvasionProvider, StealthScriptOptions};
#[cfg(test)]
use crate::identity::fingerprint::OsType;
use crate::identity::fingerprint::{BrowserBrand, Fingerprint};
use crate::network::mitm::MitmOptions;
use crate::network::policy::{Http3Policy, NetworkAccess, QuicMitmPolicy};
use crate::network::proxy::geo::{CountryCode, GeoResolver};
use crate::network::proxy::pool::ProxyPool;
use crate::network::proxy::route::ProxyRoute;
use crate::network::spec::header_spec;
#[cfg(test)]
use crate::network::spec::measurement;
use crate::network::wire::{WireFormat, WireFormatError};
use crate::session::cdp::ProxyLocale;
use crate::session::cdp_session::{brand_for_browser, wire_browser_for_brand};
use crate::session::challenge::mitigation::{DEFAULT_MAX_CHALLENGE_ATTEMPTS, MitigationPolicy};
use crate::session::driver::{SessionDriverBuilder, SessionStart, host_os, push_geo_proxies};
use crate::session::http::{HttpRules, HttpSessionOptions};
use crate::session::jar::store::CookieJar;
use crate::session::ledger::events::EventSink;
use crate::session::ledger::state::Ledger;
use crate::session::passport::identity::{Identity, WireMeasurementRef};
use crate::session::passport::policy::{EscalationMode, EscalationPolicy};
use crate::session::solver::CaptchaPuzzleSolver;
use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::config::proxy_list::RotationStrategy;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
#[cfg(feature = "webdriver")]
use seleniumbase_rs::{BrowserConfig, BrowserSession};

/// How many loads of one URL a session fetch makes before it gives up, unless told otherwise.
///
/// One load meets a challenge over HTTP, one in the browser solves it, and one more over HTTP
/// uses the clearance. A browser-only scraper needs [`DEFAULT_MAX_CHALLENGE_ATTEMPTS`].
pub const DEFAULT_ATTEMPTS: u32 = DEFAULT_MAX_CHALLENGE_ATTEMPTS + 1;

/// How long the MITM proxy is given to finish its requests when the session is closed.
pub const MITM_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

impl Default for HybridSessionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Configures a [`HybridSession`]; see [`HybridSession::builder`].
///
/// Every setting has a default: Chrome with the platform's launch options, no proxy, a state kept
/// in memory, events written to `tracing`, HTTP as the preferred mode, [`DEFAULT_ATTEMPTS`]
/// attempts per fetch, and a profile drawn from a random seed.
pub struct HybridSessionBuilder {
    driver: SessionDriverBuilder,
    #[cfg(feature = "webdriver")]
    browser_config: BrowserConfig,
    #[cfg(feature = "webdriver")]
    webdriver_launcher: Option<WebDriverLauncher>,
    mitigation: Option<MitigationPolicy>,
    policy: EscalationPolicy,
    allow_browser_escalation: bool,
    restore: Option<Identity>,
    http: HttpSessionOptions,
    mitm: MitmOptions,
    mitm_http3_overridden: bool,
    wire_format_override: Option<WireFormat>,
    initial_cookies: Option<CookieJar>,
    proxy_pool: Option<ProxyPool>,
    script_options: Option<StealthScriptOptions>,
    evasion_providers: Vec<Arc<dyn EvasionProvider>>,
}

impl fmt::Debug for HybridSessionBuilder {
    /// Counts the proxies instead of printing them, and leaves the identity out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSessionBuilder")
            .field("browser", &self.driver.browser)
            .field("egresses", &self.driver.egresses.len())
            .field("proxy_pool", &self.proxy_pool.is_some())
            .field("rotation", &self.driver.rotation)
            .field("policy", &self.policy)
            .field("allow_browser_escalation", &self.allow_browser_escalation)
            .field("seed", &self.driver.seed)
            .field("restore", &self.restore.is_some())
            .finish_non_exhaustive()
    }
}

impl HybridSessionBuilder {
    pub(super) fn new() -> Self {
        Self {
            driver: SessionDriverBuilder::new(),
            #[cfg(feature = "webdriver")]
            browser_config: BrowserConfig::default(),
            #[cfg(feature = "webdriver")]
            webdriver_launcher: None,
            mitigation: None,
            policy: EscalationPolicy::default(),
            allow_browser_escalation: true,
            restore: None,
            http: HttpSessionOptions::new(),
            mitm: MitmOptions::default(),
            mitm_http3_overridden: false,
            wire_format_override: None,
            initial_cookies: None,
            proxy_pool: None,
            script_options: None,
            evasion_providers: Vec::new(),
        }
    }

    /// Selects which browser family to launch for the browser leg (`Chrome`, `Chromium`, `Edge`,
    /// `Brave`, `Opera`, `Vivaldi`, `Comet`, `ChromeForTesting`, `ChromeHeadlessShell`, or
    /// `Firefox` with the default `webdriver` feature) and pairs the HTTP leg with that browser's
    /// measured wire profile.
    #[must_use]
    pub fn browser(mut self, browser: BrowserName) -> Self {
        self.driver.browser = Some(browser);
        self
    }

    /// Base WebDriver/`BiDi` configuration for [`Browser::Firefox`](BrowserName::Firefox) browser
    /// legs. The session enables `BiDi`, routes through the MITM proxy, trusts its ephemeral CA,
    /// and layers the identity's fingerprint on top.
    #[cfg(feature = "webdriver")]
    #[must_use]
    pub fn browser_config(mut self, config: BrowserConfig) -> Self {
        self.browser_config = config;
        self
    }

    /// Starts a Firefox WebDriver/`BiDi` leg with `launch` instead of `BrowserSession::connect`.
    #[cfg(feature = "webdriver")]
    #[must_use]
    pub fn webdriver_launcher<F, Fut>(mut self, launch: F) -> Self
    where
        F: Fn(BrowserConfig) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<BrowserSession, SeleniumBaseError>> + Send + 'static,
    {
        self.webdriver_launcher = Some(WebDriverLauncher::new(launch));
        self
    }

    /// The launch options of the browser, as built. The session adds its fingerprint to a copy of them,
    /// so a setting made here (a user agent, say) wins over the fingerprint's. The proxy is the
    /// MITM proxy's, whatever is set here.
    #[must_use]
    pub fn launch_options(mut self, launch: LaunchOptions) -> Self {
        self.driver.launch = launch;
        self
    }

    /// Starts the browser with `launch`, a closure from the launch options to a browser (as core's
    /// `BrowserPool::with_launcher` takes), instead of core's `Browser::launch`.
    #[must_use]
    pub fn launcher<F, Fut>(mut self, launch: F) -> Self
    where
        F: Fn(LaunchOptions) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Browser, SeleniumBaseError>> + Send + 'static,
    {
        self.driver.set_launcher(launch);
        self
    }

    /// Adds proxies, each with the country it exits in. The country decides the language and the
    /// time zone the session presents while it leaves through that proxy.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] for a spec that is not `scheme://[user:password@]host:port`
    /// with a scheme of http, https, socks5 or socks5h. The error never echoes the credentials.
    pub fn geo_proxies<I, S>(mut self, proxies: I) -> Result<Self, HybridError>
    where
        I: IntoIterator<Item = (S, CountryCode)>,
        S: AsRef<str>,
    {
        push_geo_proxies(&mut self.driver.egresses, proxies)?;
        Ok(self)
    }

    /// Adds a single proxy without an explicit exit country.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] if `spec` is not a valid proxy URL.
    pub fn proxy(mut self, spec: impl AsRef<str>) -> Result<Self, HybridError> {
        self.driver
            .egresses
            .push(ProxyRoute::parse(spec.as_ref(), None)?);
        Ok(self)
    }

    /// Adds multiple proxies without explicit exit countries.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] if any entry is not a valid proxy URL.
    pub fn proxies<I, S>(mut self, proxies: I) -> Result<Self, HybridError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in proxies {
            self.driver
                .egresses
                .push(ProxyRoute::parse(spec.as_ref(), None)?);
        }
        Ok(self)
    }

    /// Adds a single geo-tagged proxy.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] if `spec` is not a valid proxy URL.
    pub fn geo_proxy(
        mut self,
        spec: impl AsRef<str>,
        country: CountryCode,
    ) -> Result<Self, HybridError> {
        self.driver
            .egresses
            .push(ProxyRoute::parse(spec.as_ref(), Some(country))?);
        Ok(self)
    }

    /// Injects a pre-built [`ProxyPool`] instead of building one from individual proxy specs.
    #[must_use]
    pub fn proxy_pool(mut self, pool: ProxyPool) -> Self {
        self.proxy_pool = Some(pool);
        self
    }

    /// Configures whether the browser leg runs headless.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] if updating launch options fails.
    pub fn headless(mut self, headless: bool) -> Result<Self, HybridError> {
        self.driver.launch = self
            .driver
            .launch
            .into_builder()
            .headless(headless)
            .build()?;
        self.set_webdriver_headless(headless);
        Ok(self)
    }

    #[cfg(feature = "webdriver")]
    fn set_webdriver_headless(&mut self, headless: bool) {
        self.browser_config.browser.headless = headless;
    }
    #[cfg(not(feature = "webdriver"))]
    fn set_webdriver_headless(&mut self, _headless: bool) {}
    /// How the pool picks a proxy when one is needed, at the start and at each rotation:
    /// core's [`RotationStrategy`], round robin unless set here.
    #[must_use]
    pub fn proxy_rotation(mut self, rotation: RotationStrategy) -> Self {
        self.driver.rotation = rotation;
        self
    }
    /// How many loads of one URL a fetch may make before it gives up. Zero is read as one.
    #[must_use]
    pub fn max_challenge_attempts(mut self, attempts: u32) -> Self {
        self.driver.attempts = Some(attempts);
        self
    }
    /// Mitigation policy (when to rotate and cool down); `max_challenge_attempts` still applies.
    #[must_use]
    pub fn mitigation(mut self, policy: MitigationPolicy) -> Self {
        self.mitigation = Some(policy);
        self
    }
    /// Controls mode escalation, clearance requirement, margin, and post-solve demotion.
    #[must_use]
    pub fn escalation_policy(mut self, policy: EscalationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Configures high-level browser escalation behavior (`Auto`, `HttpOnly`, `BrowserOnly`, or
    /// `Custom`).
    #[must_use]
    pub fn escalation_mode(mut self, mode: EscalationMode) -> Self {
        self.allow_browser_escalation = mode.allows_browser();
        self.policy = mode.into_policy();
        self
    }

    /// Injects a custom [`WireFormat`] used on both the HTTP and MITM legs.
    #[must_use]
    pub fn wire_format(mut self, format: WireFormat) -> Self {
        self.wire_format_override = Some(format);
        self
    }

    /// Pre-populates the initial session [`CookieJar`].
    #[must_use]
    pub fn cookie_jar(mut self, jar: CookieJar) -> Self {
        self.initial_cookies = Some(jar);
        self
    }

    /// Configures selective JS evasion [`StealthScriptOptions`] for browser legs.
    #[must_use]
    pub fn script_options(mut self, options: StealthScriptOptions) -> Self {
        self.script_options = Some(options);
        self
    }

    /// Registers an additional JS [`EvasionProvider`] applied on every browser document.
    #[must_use]
    pub fn evasion_provider(mut self, provider: Arc<dyn EvasionProvider>) -> Self {
        self.evasion_providers.push(provider);
        self
    }

    /// Where what is learned about each site is kept between fetches.
    #[must_use]
    pub fn ledger(mut self, store: Arc<dyn Ledger>) -> Self {
        self.driver.store = Some(store);
        self
    }

    /// Where the session reports what it does. The HTTP session and the MITM proxy report to it
    /// as well.
    #[must_use]
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.driver.sink = Some(sink);
        self
    }

    /// How the country, time zone and language of an egress are found.
    #[must_use]
    pub fn geo_resolver(mut self, geo: Arc<dyn GeoResolver>) -> Self {
        self.driver.geo = Some(geo);
        self
    }

    /// At most `calls` fetches of one site in `window`, in either mode. The limit is per site,
    /// not global.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.driver.limits = Some((calls, window));
        self
    }

    /// Registers an optional async [`CaptchaPuzzleSolver`] invoked when interactive CAPTCHAs
    /// escalate past built-in click, slider, or press-and-hold handling (such as AWS WAF,
    /// `GeeTest`, `hCaptcha`, or `reCAPTCHA` puzzles).
    #[must_use]
    pub fn puzzle_solver(mut self, solver: Arc<dyn CaptchaPuzzleSolver>) -> Self {
        self.driver.puzzle_solver = Some(solver);
        self
    }

    /// The seed of the first profile. The same seed gives the same profile, and each rotation
    /// derives the next seed from the last, so a run can be repeated.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.driver.seed = Some(seed);
        self
    }

    /// The first profile itself, instead of one drawn from the seed. It must claim the measured
    /// Chrome. A rotation replaces it with a generated profile of the same operating system.
    /// The rotations derive from [`seed`](Self::seed), not from the seed of this fingerprint.
    #[doc(alias = "profile")]
    #[must_use]
    pub fn fingerprint(mut self, fingerprint: Fingerprint) -> Self {
        self.driver.fingerprint = Some(fingerprint);
        self
    }

    /// Starts from a saved identity: its fingerprint, its cookies and its clearances. It takes
    /// the place of [`fingerprint`](Self::fingerprint) and [`seed`](Self::seed).
    ///
    /// The identity must belong to one of the proxies added, or to the direct connection when
    /// none was: [`build`](Self::build) refuses an identity of another egress.
    #[must_use]
    pub fn identity(mut self, identity: Identity) -> Self {
        self.restore = Some(identity);
        self
    }

    /// The limits and plumbing of the HTTP leg: timeouts, body size, redirects, the trust store
    /// and the resolver entries. The clock and the event sink of the session replace the ones in
    /// these options.
    #[must_use]
    pub fn http_session_options(mut self, options: HttpSessionOptions) -> Self {
        self.http = options;
        self
    }

    /// The limits and custom inputs of the MITM proxy that carries the browser leg.
    ///
    /// Without an egress the proxy refuses loopback, private and link-local destinations, so a
    /// page cannot use it to reach the machine's own services. A site on the local network, or a
    /// loopback test server, needs [`MitmOptions::network_access`] with
    /// [`NetworkAccess::AllowPrivate`] or [`NetworkAccess::AllowList`].
    #[doc(alias = "mitm")]
    #[must_use]
    pub fn mitm_options(mut self, options: MitmOptions) -> Self {
        self.mitm = options;
        self.mitm_http3_overridden = true;
        self
    }

    /// Configures the HTTP/3 policy (`Auto`, `Prefer`, `Force`, or `Disabled`) for both the HTTP
    /// session leg and the MITM proxy upstream leg.
    #[must_use]
    pub fn http3(mut self, policy: Http3Policy) -> Self {
        self.http = self.http.http3(policy);
        self.mitm = self.mitm.http3(policy);
        self.mitm_http3_overridden = true;
        self
    }

    /// Configures browser-side QUIC / HTTP/3 interception inside the MITM proxy.
    #[must_use]
    pub fn quic_mitm(mut self, policy: QuicMitmPolicy) -> Self {
        self.mitm = self.mitm.quic_mitm(policy);
        self
    }

    /// Controls allowed destination IP ranges and hosts for both HTTP redirects and the MITM proxy.
    #[must_use]
    pub fn network_access(mut self, access: NetworkAccess) -> Self {
        self.http = self.http.network_access(access.clone());
        self.mitm = self.mitm.network_access(access);
        self
    }

    /// Sets the negative HTTP/3 failure cooldown applied on the HTTP leg (default: 300s).
    #[must_use]
    pub fn http3_cooldown(mut self, cooldown: Duration) -> Self {
        self.http = self.http.http3_cooldown(cooldown);
        self
    }

    /// The clock the session reads, in seconds since the Unix epoch. The default is the system
    /// clock.
    #[must_use]
    pub fn clock(mut self, clock: Clock) -> Self {
        self.driver.clock = Some(clock);
        self
    }

    /// Alias for [`build`](Self::build): builds the session and starts its first leg.
    ///
    /// # Errors
    ///
    /// Same as [`build`](Self::build).
    pub async fn launch(self) -> Result<HybridSession, HybridError> {
        Box::pin(self.build()).await
    }

    /// Builds the session and starts its first leg: an HTTP session, or a browser behind the MITM
    /// proxy when the policy prefers the browser.
    ///
    /// # Errors
    ///
    /// - [`HybridError::WireFormat`] when this machine's system has no measured Chrome, or the
    ///   profile given claims another Chrome version than the measured one;
    /// - [`HybridError::Scrape`] when the country of an egress has no locale, a restored identity
    ///   belongs to another egress or is not valid, or no browser can be started;
    /// - [`HybridError::Http`] when the options or the egress are refused by the HTTP client;
    /// - [`HybridError::Mitm`] when the proxy cannot start.
    #[tracing::instrument(skip_all)]
    pub async fn build(self) -> Result<HybridSession, HybridError> {
        let (mut wiring, mut start) = self.into_parts();
        if let Some(custom) = &wiring.wire_format_override {
            custom.validate()?;
        }
        let selected = resolve_browser(&start, wiring.wire_format_override.as_ref());
        configure_browser(&mut wiring, selected)?;
        let now = wiring.driver.now();
        let (pool, injected_pool) = build_pool(&mut start)?;
        let current = first_egress(&start, pool.as_ref(), now)?;
        let size = pool_size(
            pool.as_ref(),
            current.as_ref(),
            injected_pool,
            start.common.egresses.len(),
            now,
        );
        let mut identity = start_identity(&wiring, &start, current.as_ref(), now).await?;
        if let Some(jar) = start.initial_cookies.take() {
            identity.replace_cookies(&jar, now);
            identity.refresh_clearances(now);
        }
        let wire_format = match &wiring.wire_format_override {
            Some(custom) => custom.clone(),
            None => WireFormat::from_fingerprint(&identity.fingerprint)?,
        };
        let mode = wiring.rules.escalation.prefer;
        let mut mitm = None;
        let leg = open_leg(&wiring, &mut mitm, mode, &identity, current.as_ref()).await?;
        let brand = identity.fingerprint.browser_brand();
        let chrome_major = if brand == BrowserBrand::Opera {
            identity.fingerprint.core_version()
        } else {
            None
        };
        Ok(HybridSession {
            persona: super::Persona {
                seed: if start.restore.is_some() {
                    identity.fingerprint.seed()
                } else {
                    start.common.seed
                },
                brand,
                major: identity.wire_measurement.major,
                chrome_major,
                os: identity.fingerprint.os_type(),
                wire_os: identity.wire_measurement.os,
            },
            wiring,
            identity,
            wire_format,
            leg,
            mitm,
            egress: Egress {
                pool,
                size,
                current,
                site: None,
            },
        })
    }

    /// Fills the defaults and splits the builder into the fixed wiring and the start settings.
    fn into_parts(self) -> (Wiring, Start) {
        let (driver, common) = self.driver.into_parts();
        let mut mitigation = self.mitigation.unwrap_or_else(|| MitigationPolicy {
            max_challenge_attempts: DEFAULT_ATTEMPTS,
            ..MitigationPolicy::default()
        });
        if let Some(attempts) = common.attempts {
            mitigation.max_challenge_attempts = attempts;
        }
        let mut mitm = self.mitm;
        if !self.mitm_http3_overridden && self.http.http3 != Http3Policy::Auto {
            mitm = mitm.http3(self.http.http3);
        }
        let http = self
            .http
            .clock(Arc::clone(&driver.clock))
            .event_sink(Arc::clone(&driver.sink));
        let wiring = Wiring {
            driver,
            #[cfg(feature = "webdriver")]
            browser_config: self.browser_config,
            #[cfg(feature = "webdriver")]
            webdriver_launcher: self.webdriver_launcher.unwrap_or_default(),
            rules: HttpRules {
                mitigation,
                escalation: self.policy,
            },
            allow_browser_escalation: self.allow_browser_escalation,
            http,
            mitm,
            wire_format_override: self.wire_format_override,
            script_options: self.script_options,
            evasion_providers: self.evasion_providers,
        };
        let start = Start {
            common,
            restore: self.restore,
            initial_cookies: self.initial_cookies,
            proxy_pool: self.proxy_pool,
        };
        (wiring, start)
    }
}

/// The settings that only matter while the session starts.
struct Start {
    common: SessionStart,
    restore: Option<Identity>,
    initial_cookies: Option<CookieJar>,
    proxy_pool: Option<ProxyPool>,
}

fn build_pool(start: &mut Start) -> Result<(Option<ProxyPool>, bool), HybridError> {
    if let Some(pool) = start.proxy_pool.take() {
        return Ok((Some(pool), true));
    }
    let pool = (!start.common.egresses.is_empty())
        .then(|| ProxyPool::from_routes(start.common.egresses.clone(), start.common.rotation))
        .transpose()?;
    Ok((pool, false))
}

fn pool_size(
    pool: Option<&ProxyPool>,
    current: Option<&ProxyRoute>,
    injected_pool: bool,
    configured_count: usize,
    now: u64,
) -> usize {
    if !injected_pool {
        return configured_count;
    }
    match (pool, current) {
        (Some(pool), Some(active)) => {
            if pool.pick_other(active.key(), None, now).is_some() {
                2
            } else {
                1
            }
        }
        (Some(pool), None) => usize::from(pool.pick(None, now).is_some()),
        (None, _) => 0,
    }
}

fn browser_for_brand_name(brand: BrowserBrand) -> BrowserName {
    match brand {
        BrowserBrand::Chrome => BrowserName::Chrome,
        BrowserBrand::Edge => BrowserName::Edge,
        BrowserBrand::Brave => BrowserName::Brave,
        BrowserBrand::Opera => BrowserName::Opera,
        BrowserBrand::Vivaldi => BrowserName::Vivaldi,
        BrowserBrand::Firefox => BrowserName::Firefox,
        BrowserBrand::Safari => BrowserName::Safari,
    }
}

fn resolve_browser(start: &Start, wire_override: Option<&WireFormat>) -> BrowserName {
    if let Some(browser) = start.common.browser {
        return browser;
    }
    if let Some(identity) = &start.restore {
        let brand = identity.fingerprint.browser_brand();
        if brand == BrowserBrand::Vivaldi {
            return BrowserName::Vivaldi;
        }
        return identity.wire_measurement.kind;
    }
    if let Some(fingerprint) = &start.common.fingerprint {
        return browser_for_brand_name(fingerprint.browser_brand());
    }
    if let Some(custom) = wire_override {
        return custom.kind();
    }
    BrowserName::Chrome
}

fn configure_browser(wiring: &mut Wiring, selected: BrowserName) -> Result<(), HybridError> {
    if selected == BrowserName::Firefox {
        #[cfg(not(feature = "webdriver"))]
        return Err(SeleniumBaseError::unsupported(
            "Firefox HybridSession requires the default `webdriver` feature",
        )
        .into());
        #[cfg(feature = "webdriver")]
        {
            wiring.driver.browser = selected;
            return Ok(());
        }
    }
    if !selected.is_chromium_based() {
        return Err(SeleniumBaseError::unsupported(format!(
            "HybridSession does not support browser `{selected}`"
        ))
        .into());
    }
    wiring.driver.launch = wiring
        .driver
        .launch
        .clone()
        .into_builder()
        .browser(selected)
        .build()?;
    wiring.driver.browser = selected;
    Ok(())
}

/// The egress the session starts through: the one a restored identity belongs to, else the pool's
/// first pick. A restored identity of another egress is refused.
fn first_egress(
    start: &Start,
    pool: Option<&ProxyPool>,
    now: u64,
) -> Result<Option<ProxyRoute>, HybridError> {
    let Some(identity) = &start.restore else {
        return Ok(pool.and_then(|pool| pool.pick(None, now)));
    };
    identity.validate()?;
    let named = identity.proxy.as_ref().and_then(|key| {
        start
            .common
            .egresses
            .iter()
            .find(|egress| egress.same_endpoint(key))
    });
    let found = named.cloned();
    // An identity that names no egress that is held is checked against the first one: it belongs
    // to the direct connection or to a proxy that is not in this pool, and the check says so.
    let against = found.as_ref().or_else(|| start.common.egresses.first());
    check_identity(identity, against.map(ProxyRoute::key))?;
    Ok(found)
}

/// The identity the session starts with: the one restored, or one made for this machine that
/// claims the measured browser, in the locale of the first egress.
async fn start_identity(
    wiring: &Wiring,
    start: &Start,
    current: Option<&ProxyRoute>,
    now: u64,
) -> Result<Identity, HybridError> {
    if let Some(identity) = &start.restore {
        let configured_kind = wire_browser_for_brand(brand_for_browser(wiring.driver.browser));
        if identity.wire_measurement.kind != configured_kind {
            let measured_ref = WireFormat::for_brand(
                brand_for_browser(wiring.driver.browser),
                identity.wire_measurement.os,
            )?;
            identity.check_wire_measurement(&WireMeasurementRef {
                kind: measured_ref.kind(),
                major: measured_ref.major(),
                os: measured_ref.os(),
            })?;
        }
        return Ok(identity.clone());
    }
    let configured_brand = brand_for_browser(wiring.driver.browser);
    let mut fingerprint = if let Some(fingerprint) = &start.common.fingerprint {
        if start.common.browser.is_some() && fingerprint.browser_brand() != configured_brand {
            return Err(WireFormatError::Fingerprint(
                "fingerprint browser brand does not match configured HybridSession browser",
            )
            .into());
        }
        fingerprint.clone()
    } else {
        let (os, profile) = if let Some(custom) = &wiring.wire_format_override {
            (custom.os(), custom.clone())
        } else {
            let os = host_os();
            (os, WireFormat::for_brand(configured_brand, os)?)
        };
        let chrome_major = if configured_brand == BrowserBrand::Opera {
            header_spec::browser_major(&profile.client_headers().user_agent, BrowserName::Chrome)
        } else {
            None
        };
        persona_fingerprint_for_brand(
            configured_brand,
            os,
            start.common.seed,
            profile.major(),
            chrome_major,
            None,
        )?
    };
    if let Some(egress) = current {
        fingerprint = ProxyLocale::resolve(&*wiring.driver.geo, egress)
            .await?
            .localize(&fingerprint)?;
    }
    let emulation = if let Some(custom) = &wiring.wire_format_override {
        WireMeasurementRef {
            kind: custom.kind(),
            major: custom.major(),
            os: custom.os(),
        }
    } else {
        let profile = WireFormat::from_fingerprint(&fingerprint)?;
        WireMeasurementRef {
            kind: profile.kind(),
            major: profile.major(),
            os: profile.os(),
        }
    };
    Ok(Identity::new(
        fingerprint,
        emulation,
        current.map(|egress| egress.key().clone()),
        now,
    )?)
}

/// The Chrome major the measured TLS and HTTP/2 of `os` belong to.
#[cfg(test)]
fn measured_major(os: OsType) -> Result<u32, HybridError> {
    Ok(measurement::get(BrowserName::Chrome, os)
        .map_err(WireFormatError::from)?
        .major)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::challenge::mitigation::FetchKind;

    #[test]
    fn a_fetch_that_needs_a_browser_gets_one_more_attempt_than_a_browser_alone() {
        assert_eq!(DEFAULT_ATTEMPTS, DEFAULT_MAX_CHALLENGE_ATTEMPTS + 1);
    }

    #[test]
    fn the_session_prefers_http_and_the_browser_is_not_started_unasked() {
        let builder = HybridSessionBuilder::new();
        assert_eq!(builder.policy.prefer, FetchKind::Http);
        assert!(builder.restore.is_none());
    }

    #[test]
    fn the_builder_shows_counts_and_no_proxy() {
        let builder = HybridSessionBuilder::new()
            .geo_proxies([(
                "http://alice:s3cret@proxy.example:8080",
                CountryCode::try_new("DE").expect("a country"),
            )])
            .expect("a proxy");
        let shown = format!("{builder:?}");
        assert!(shown.contains("egresses: 1"), "{shown}");
        for secret in ["alice", "s3cret"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }

    #[test]
    fn a_proxy_spec_that_is_not_valid_is_refused_without_echoing_it() {
        let error = HybridSessionBuilder::new()
            .geo_proxies([(
                "ftp://alice:s3cret@proxy.example:21",
                CountryCode::try_new("DE").expect("a country"),
            )])
            .expect_err("a scheme that is not a proxy");
        let shown = format!("{error} | {error:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
    }

    #[test]
    fn the_host_system_has_a_measured_chrome_or_is_refused_by_name() {
        for os in [OsType::Macos, OsType::Windows, OsType::Linux] {
            match measured_major(os) {
                Ok(major) => assert!(major > 0, "{os:?}"),
                Err(error) => panic!("{os:?} is measured on this repository: {error}"),
            }
        }
        assert!(matches!(
            measured_major(OsType::Ios),
            Err(HybridError::WireFormat(_))
        ));
    }

    #[test]
    fn configure_browser_accepts_chromium_and_firefox_and_refuses_others() {
        let builder = HybridSessionBuilder::new();
        let (mut wiring, _) = builder.into_parts();
        for chromium in [
            BrowserName::Chrome,
            BrowserName::Chromium,
            BrowserName::Edge,
            BrowserName::Brave,
            BrowserName::Opera,
            BrowserName::Vivaldi,
            BrowserName::Comet,
            BrowserName::ChromeForTesting,
            BrowserName::ChromeHeadlessShell,
        ] {
            assert!(
                configure_browser(&mut wiring, chromium).is_ok(),
                "{chromium:?}"
            );
            assert_eq!(wiring.driver.browser, chromium);
        }
        let firefox_res = configure_browser(&mut wiring, BrowserName::Firefox);
        if cfg!(feature = "webdriver") {
            assert!(firefox_res.is_ok());
            assert_eq!(wiring.driver.browser, BrowserName::Firefox);
        } else {
            assert!(matches!(
                firefox_res,
                Err(HybridError::Scrape(
                    crate::session::error::SessionError::Browser(_)
                ))
            ));
        }
        for unsupported in [
            BrowserName::Safari,
            BrowserName::InternetExplorer,
            BrowserName::Remote,
        ] {
            assert!(
                matches!(
                    configure_browser(&mut wiring, unsupported),
                    Err(HybridError::Scrape(
                        crate::session::error::SessionError::Browser(_)
                    ))
                ),
                "{unsupported:?} should be refused"
            );
        }
    }

    #[test]
    fn resolve_browser_infers_from_fingerprint_and_explicit_overrides() {
        let mut start = Start {
            common: SessionStart {
                browser: None,
                egresses: Vec::new(),
                rotation: RotationStrategy::RoundRobin,
                attempts: None,
                fingerprint: Some(Fingerprint::edge_desktop()),
                seed: 1,
            },
            restore: None,
            initial_cookies: None,
            proxy_pool: None,
        };
        assert_eq!(resolve_browser(&start, None), BrowserName::Edge);
        start.common.browser = Some(BrowserName::Vivaldi);
        assert_eq!(resolve_browser(&start, None), BrowserName::Vivaldi);
    }

    #[test]
    fn http3_and_escalation_options_forward_to_wiring() {
        let builder = HybridSessionBuilder::new()
            .http3(Http3Policy::Prefer)
            .http3_cooldown(Duration::from_secs(75))
            .quic_mitm(QuicMitmPolicy::Disabled)
            .network_access(NetworkAccess::AllowPrivate)
            .escalation_mode(EscalationMode::HttpOnly);
        let (wiring, _) = builder.into_parts();
        assert_eq!(wiring.http.http3, Http3Policy::Prefer);
        assert_eq!(wiring.http.http3_cooldown, Duration::from_secs(75));
        assert!(!wiring.allow_browser_escalation);

        let from_http_opts = HybridSessionBuilder::new().http_session_options(
            HttpSessionOptions::new()
                .http3(Http3Policy::Disabled)
                .http3_cooldown(Duration::from_secs(90)),
        );
        let (wiring2, _) = from_http_opts.into_parts();
        assert_eq!(wiring2.http.http3, Http3Policy::Disabled);
        assert_eq!(wiring2.http.http3_cooldown, Duration::from_secs(90));
        assert!(wiring2.allow_browser_escalation);
    }
}
