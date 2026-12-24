//! The builder of a `HybridSession`, and how a session starts.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "webdriver")]
use super::browser::WebDriverLauncher;
use super::rotate::{check_identity, persona_fingerprint_for_brand};
use super::transition::open_leg;
use super::{Clock, Egress, HybridError, HybridSession, Wiring};
use crate::identity::fingerprint::{BrowserBrand, Fingerprint, OsType};
use crate::network::mitm::MitmOptions;
use crate::network::proxy::geo::{CountryCode, GeoResolver, StaticGeoResolver};
use crate::network::proxy::pool::ProxyPool;
use crate::network::proxy::route::ProxyRoute;
use crate::network::spec::header_spec;
#[cfg(test)]
use crate::network::spec::measurement;
use crate::network::wire::{WireFormat, WireFormatError};
use crate::session::cdp::ProxyLocale;
use crate::session::cdp_session::{Launcher, brand_for_browser, wire_browser_for_brand};
use crate::session::challenge::mitigation::{DEFAULT_MAX_CHALLENGE_ATTEMPTS, MitigationPolicy};
use crate::session::http::{HttpRules, HttpSessionOptions};
use crate::session::io::tracing_sink::TracingEventSink;
use crate::session::ledger::events::EventSink;
use crate::session::ledger::state::{InMemoryLedger, Ledger};
use crate::session::pace::SiteLimits;
use crate::session::passport::identity::{Identity, WireMeasurementRef};
use crate::session::passport::policy::EscalationPolicy;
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
    browser: Option<BrowserName>,
    launch: LaunchOptions,
    launcher: Option<Launcher>,
    #[cfg(feature = "webdriver")]
    browser_config: BrowserConfig,
    #[cfg(feature = "webdriver")]
    webdriver_launcher: Option<WebDriverLauncher>,
    egresses: Vec<ProxyRoute>,
    rotation: RotationStrategy,
    attempts: Option<u32>,
    mitigation: Option<MitigationPolicy>,
    policy: EscalationPolicy,
    store: Option<Arc<dyn Ledger>>,
    sink: Option<Arc<dyn EventSink>>,
    geo: Option<Arc<dyn GeoResolver>>,
    limits: Option<(usize, Duration)>,
    puzzle_solver: Option<Arc<dyn CaptchaPuzzleSolver>>,
    seed: Option<u64>,
    fingerprint: Option<Fingerprint>,
    restore: Option<Identity>,
    http: HttpSessionOptions,
    mitm: MitmOptions,

    clock: Option<Clock>,
}

impl fmt::Debug for HybridSessionBuilder {
    /// Counts the proxies instead of printing them, and leaves the identity out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSessionBuilder")
            .field("browser", &self.browser)
            .field("egresses", &self.egresses.len())
            .field("rotation", &self.rotation)
            .field("policy", &self.policy)
            .field("seed", &self.seed)
            .field("restore", &self.restore.is_some())
            .finish_non_exhaustive()
    }
}

impl HybridSessionBuilder {
    pub(super) fn new() -> Self {
        Self {
            browser: None,
            launch: LaunchOptions::default(),
            launcher: None,
            #[cfg(feature = "webdriver")]
            browser_config: BrowserConfig::default(),
            #[cfg(feature = "webdriver")]
            webdriver_launcher: None,
            egresses: Vec::new(),
            rotation: RotationStrategy::RoundRobin,
            attempts: None,
            mitigation: None,
            policy: EscalationPolicy::default(),
            store: None,
            sink: None,
            geo: None,
            limits: None,
            puzzle_solver: None,
            seed: None,
            fingerprint: None,
            restore: None,
            http: HttpSessionOptions::new(),
            mitm: MitmOptions::default(),

            clock: None,
        }
    }

    /// Selects which browser family to launch for the browser leg (`Chrome`, `Chromium`, `Edge`,
    /// `Brave`, `Opera`, `Vivaldi`, `Comet`, `ChromeForTesting`, `ChromeHeadlessShell`, or
    /// `Firefox` with the default `webdriver` feature) and pairs the HTTP leg with that browser's
    /// measured wire profile.
    #[must_use]
    pub fn browser(mut self, browser: BrowserName) -> Self {
        self.browser = Some(browser);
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
        self.launch = launch;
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
        self.launcher = Some(Launcher::new(launch));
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
        crate::session::cdp_session::builder::push_geo_proxies(&mut self.egresses, proxies)?;
        Ok(self)
    }

    /// How the pool picks a proxy when one is needed, at the start and at each rotation: core's
    /// [`RotationStrategy`], round robin unless set here.
    #[must_use]
    pub fn proxy_rotation(mut self, rotation: RotationStrategy) -> Self {
        self.rotation = rotation;
        self
    }

    /// How many loads of one URL a fetch may make before it gives up. Zero is read as one.
    #[must_use]
    pub fn max_challenge_attempts(mut self, attempts: u32) -> Self {
        self.attempts = Some(attempts);
        self
    }

    /// The whole mitigation policy: when to rotate, how long to cool down. The attempts set by
    /// [`max_challenge_attempts`](Self::max_challenge_attempts) still apply on top;
    /// without either, the attempts are [`DEFAULT_ATTEMPTS`].
    #[must_use]
    pub fn mitigation(mut self, policy: MitigationPolicy) -> Self {
        self.mitigation = Some(policy);
        self
    }

    /// When the session changes mode: the mode it prefers, whether HTTP needs a clearance, how
    /// close to its end a clearance may get, and whether a solve sends the session back to HTTP.
    #[must_use]
    pub fn escalation_policy(mut self, policy: EscalationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Where what is learned about each site is kept between fetches.
    #[must_use]
    pub fn ledger(mut self, store: Arc<dyn Ledger>) -> Self {
        self.store = Some(store);
        self
    }

    /// Where the session reports what it does. The HTTP session and the MITM proxy report to it
    /// as well.
    #[must_use]
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// How the country, time zone and language of an egress are found.
    #[must_use]
    pub fn geo_resolver(mut self, geo: Arc<dyn GeoResolver>) -> Self {
        self.geo = Some(geo);
        self
    }

    /// At most `calls` fetches of one site in `window`, in either mode. The limit is per site,
    /// not global.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.limits = Some((calls, window));
        self
    }

    /// Registers an optional async [`CaptchaPuzzleSolver`] invoked when interactive CAPTCHAs
    /// escalate past built-in click, slider, or press-and-hold handling (such as AWS WAF,
    /// `GeeTest`, `hCaptcha`, or `reCAPTCHA` puzzles).
    #[must_use]
    pub fn puzzle_solver(mut self, solver: Arc<dyn CaptchaPuzzleSolver>) -> Self {
        self.puzzle_solver = Some(solver);
        self
    }

    /// The seed of the first profile. The same seed gives the same profile, and each rotation
    /// derives the next seed from the last, so a run can be repeated.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// The first profile itself, instead of one drawn from the seed. It must claim the measured
    /// Chrome. A rotation replaces it with a generated profile of the same operating system.
    /// The rotations derive from [`seed`](Self::seed), not from the seed of this fingerprint.
    #[doc(alias = "profile")]
    #[must_use]
    pub fn fingerprint(mut self, fingerprint: Fingerprint) -> Self {
        self.fingerprint = Some(fingerprint);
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
    /// loopback test server, needs
    /// [`MitmOptions::allow_private_destinations`](crate::network::mitm::MitmOptions::allow_private_destinations).
    #[doc(alias = "mitm")]
    #[must_use]
    pub fn mitm_options(mut self, options: MitmOptions) -> Self {
        self.mitm = options;
        self
    }

    /// Configures the HTTP/3 policy (`Disabled`, `AltSvc`, `PreferHttp3`, or `StrictHttp3`) for
    /// both the HTTP session leg and (when `http3` is enabled) the MITM proxy upstream leg.
    #[must_use]
    pub fn http3_mode(mut self, mode: crate::network::http3::Http3Mode) -> Self {
        self.http = self.http.http3_mode(mode);
        #[cfg(feature = "http3")]
        let mitm = self.mitm.http3_mode(mode);
        #[cfg(not(feature = "http3"))]
        let mitm = self.mitm;
        Self { mitm, ..self }
    }

    /// Enables or disables opportunistic `Alt-Svc` HTTP/3 upgrades on both legs.
    #[must_use]
    pub fn http3_alt_svc(mut self, enabled: bool) -> Self {
        self.http = self.http.http3_alt_svc(enabled);
        #[cfg(feature = "http3")]
        let mitm = self.mitm.http3_alt_svc(enabled);
        #[cfg(not(feature = "http3"))]
        let mitm = self.mitm;
        Self { mitm, ..self }
    }

    /// Sets the negative HTTP/3 failure cooldown applied across both legs (default: 300s).
    #[must_use]
    pub fn http3_cooldown(mut self, cooldown: Duration) -> Self {
        self.http = self.http.http3_cooldown(cooldown);
        #[cfg(feature = "http3")]
        let mitm = self.mitm.http3_cooldown(cooldown);
        #[cfg(not(feature = "http3"))]
        let mitm = self.mitm;
        Self { mitm, ..self }
    }

    /// Sets the `sbrs-h3d` helper executable path for both the HTTP and MITM legs.
    #[must_use]
    pub fn http3_helper(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        #[cfg(feature = "http3")]
        let mitm = self.mitm.http3_helper(path.clone());
        #[cfg(not(feature = "http3"))]
        let mitm = self.mitm;
        self.http = self.http.http3_helper(path);
        Self { mitm, ..self }
    }

    /// The clock the session reads, in seconds since the Unix epoch. The default is the system
    /// clock.
    #[must_use]
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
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
        let (mut wiring, start) = self.into_parts();
        let selected = resolve_browser(&start);
        configure_browser(&mut wiring, selected)?;
        let now = (wiring.clock)();
        let pool = (!start.egresses.is_empty())
            .then(|| ProxyPool::from_routes(start.egresses.clone(), start.rotation))
            .transpose()?;
        let current = first_egress(&start, pool.as_ref(), now)?;
        let identity = start_identity(&wiring, &start, current.as_ref(), now).await?;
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
                    start.seed
                },
                brand,
                major: identity.wire_measurement.major,
                chrome_major,
                os: identity.fingerprint.os_type(),
                wire_os: identity.wire_measurement.os,
            },
            wiring,
            identity,
            leg,
            mitm,
            egress: Egress {
                pool,
                size: start.egresses.len(),
                current,
                site: None,
            },
        })
    }

    /// Fills the defaults and splits the builder into the fixed wiring and the start settings.
    fn into_parts(self) -> (Wiring, Start) {
        let mut mitigation = self.mitigation.unwrap_or_else(|| MitigationPolicy {
            max_challenge_attempts: DEFAULT_ATTEMPTS,
            ..MitigationPolicy::default()
        });
        if let Some(attempts) = self.attempts {
            mitigation.max_challenge_attempts = attempts;
        }
        let clock = self.clock.unwrap_or_else(system_clock);
        let sink = self.sink.unwrap_or_else(|| Arc::new(TracingEventSink));
        let mut mitm = self.mitm;
        #[cfg(feature = "http3")]
        if mitm.is_http3_default()
            && (self.http.http3_mode.is_enabled() || self.http.http3_helper.is_some())
        {
            mitm = mitm
                .http3_mode(self.http.http3_mode)
                .http3_cooldown(self.http.http3_cooldown);
            if let Some(helper) = &self.http.http3_helper {
                mitm = mitm.http3_helper(helper.clone());
            }
        }
        let wiring = Wiring {
            browser: self.browser.unwrap_or(BrowserName::Chrome),
            launch: self.launch,
            launcher: self.launcher.unwrap_or_default(),
            #[cfg(feature = "webdriver")]
            browser_config: self.browser_config,
            #[cfg(feature = "webdriver")]
            webdriver_launcher: self.webdriver_launcher.unwrap_or_default(),
            store: self
                .store
                .unwrap_or_else(|| Arc::new(InMemoryLedger::new())),
            geo: self.geo.unwrap_or_else(|| Arc::new(StaticGeoResolver)),
            rules: HttpRules {
                mitigation,
                escalation: self.policy,
            },
            limits: self
                .limits
                .map(|(calls, window)| SiteLimits::new(calls, window)),
            puzzle_solver: self.puzzle_solver,
            http: self
                .http
                .clock(Arc::clone(&clock))
                .event_sink(Arc::clone(&sink)),
            mitm,

            sink,
            clock,
        };
        let start = Start {
            browser: self.browser,
            egresses: self.egresses,
            rotation: self.rotation,
            fingerprint: self.fingerprint,
            restore: self.restore,
            seed: self.seed.unwrap_or_else(random_seed),
        };
        (wiring, start)
    }
}

/// The settings that only matter while the session starts.
struct Start {
    browser: Option<BrowserName>,
    egresses: Vec<ProxyRoute>,
    rotation: RotationStrategy,
    fingerprint: Option<Fingerprint>,
    restore: Option<Identity>,
    seed: u64,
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

fn resolve_browser(start: &Start) -> BrowserName {
    if let Some(browser) = start.browser {
        return browser;
    }
    if let Some(identity) = &start.restore {
        let brand = identity.fingerprint.browser_brand();
        if brand == BrowserBrand::Vivaldi {
            return BrowserName::Vivaldi;
        }
        return identity.wire_measurement.kind;
    }
    if let Some(fingerprint) = &start.fingerprint {
        return browser_for_brand_name(fingerprint.browser_brand());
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
            wiring.browser = selected;
            return Ok(());
        }
    }
    if !selected.is_chromium_based() {
        return Err(SeleniumBaseError::unsupported(format!(
            "HybridSession does not support browser `{selected}`"
        ))
        .into());
    }
    wiring.launch = wiring
        .launch
        .clone()
        .into_builder()
        .browser(selected)
        .build()?;
    wiring.browser = selected;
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
            .egresses
            .iter()
            .find(|egress| egress.same_endpoint(key))
    });
    let found = named.cloned();
    // An identity that names no egress that is held is checked against the first one: it belongs
    // to the direct connection or to a proxy that is not in this pool, and the check says so.
    let against = found.as_ref().or_else(|| start.egresses.first());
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
        let configured_kind = wire_browser_for_brand(brand_for_browser(wiring.browser));
        if identity.wire_measurement.kind != configured_kind {
            let measured_ref = WireFormat::for_brand(
                brand_for_browser(wiring.browser),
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
    let configured_brand = brand_for_browser(wiring.browser);
    let mut fingerprint = if let Some(fingerprint) = &start.fingerprint {
        if start.browser.is_some() && fingerprint.browser_brand() != configured_brand {
            return Err(WireFormatError::Fingerprint(
                "fingerprint browser brand does not match configured HybridSession browser",
            )
            .into());
        }
        fingerprint.clone()
    } else {
        let os = host_os();
        let profile = WireFormat::for_brand(configured_brand, os)?;
        let chrome_major = if configured_brand == BrowserBrand::Opera {
            header_spec::browser_major(&profile.client_headers().user_agent, BrowserName::Chrome)
        } else {
            None
        };
        persona_fingerprint_for_brand(
            configured_brand,
            os,
            start.seed,
            profile.major(),
            chrome_major,
            None,
        )?
    };
    if let Some(egress) = current {
        fingerprint = ProxyLocale::resolve(&*wiring.geo, egress)
            .await?
            .localize(&fingerprint)?;
    }
    let profile = WireFormat::from_fingerprint(&fingerprint)?;
    let emulation = WireMeasurementRef {
        kind: profile.kind(),
        major: profile.major(),
        os: profile.os(),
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

/// The operating system this machine runs, as the persona of a real browser on it.
fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

/// The system clock, in seconds since the Unix epoch.
fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    })
}

/// A seed from the operating system's randomness.
fn random_seed() -> u64 {
    RandomState::new().build_hasher().finish()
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
            assert_eq!(wiring.browser, chromium);
        }
        let firefox_res = configure_browser(&mut wiring, BrowserName::Firefox);
        if cfg!(feature = "webdriver") {
            assert!(firefox_res.is_ok());
            assert_eq!(wiring.browser, BrowserName::Firefox);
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
            browser: None,
            egresses: Vec::new(),
            rotation: RotationStrategy::RoundRobin,
            fingerprint: Some(Fingerprint::edge_desktop()),
            restore: None,
            seed: 1,
        };
        assert_eq!(resolve_browser(&start), BrowserName::Edge);
        start.browser = Some(BrowserName::Vivaldi);
        assert_eq!(resolve_browser(&start), BrowserName::Vivaldi);
    }

    #[test]
    fn http3_options_forward_to_http_and_mitm_legs() {
        let builder = HybridSessionBuilder::new()
            .http3_mode(crate::network::http3::Http3Mode::PreferHttp3)
            .http3_cooldown(Duration::from_secs(75))
            .http3_helper("/tmp/custom-h3d");
        let (wiring, _) = builder.into_parts();
        assert_eq!(
            wiring.http.http3_mode,
            crate::network::http3::Http3Mode::PreferHttp3
        );
        assert_eq!(wiring.http.http3_cooldown, Duration::from_secs(75));
        assert_eq!(
            wiring.http.http3_helper.as_deref(),
            Some(std::path::Path::new("/tmp/custom-h3d"))
        );
        #[cfg(feature = "http3")]
        assert!(!wiring.mitm.is_http3_default());

        let from_http_opts = HybridSessionBuilder::new().http_session_options(
            HttpSessionOptions::new()
                .http3_alt_svc(true)
                .http3_cooldown(Duration::from_secs(90))
                .http3_helper("/tmp/from-http-h3d"),
        );
        let (wiring2, _) = from_http_opts.into_parts();
        assert_eq!(
            wiring2.http.http3_mode,
            crate::network::http3::Http3Mode::AltSvc
        );
        #[cfg(feature = "http3")]
        assert!(!wiring2.mitm.is_http3_default());
    }
}
