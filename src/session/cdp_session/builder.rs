//! The builder of a `CdpSession`, and how a scraper starts its browser.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::launcher::{
    Launcher, brand_for_browser, browser_version, host_os, persona_for_brand_and_version,
};
use super::{CdpSession, Current, Egress, Persona, Wiring};
use crate::client::LaunchOptionsFingerprintExt;
use crate::identity::fingerprint::{BrowserVersion, Fingerprint};
use crate::network::proxy::geo::{CountryCode, GeoResolver, StaticGeoResolver};
use crate::network::proxy::pool::ProxyPool;
use crate::network::proxy::route::ProxyRoute;
use crate::network::proxy::switch::{ContextProxySwitch, ProxySwitch};
use crate::session::cdp::ProxyLocale;
use crate::session::challenge::mitigation::MitigationPolicy;
use crate::session::error::SessionError;
use crate::session::io::tracing_sink::TracingEventSink;
use crate::session::ledger::events::EventSink;
use crate::session::ledger::state::{InMemoryLedger, Ledger};
use crate::session::pace::SiteLimits;
use crate::session::solver::CaptchaPuzzleSolver;
use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::config::proxy_list::RotationStrategy;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions, SessionStore};

/// Tells the scraper the time, in seconds since the Unix epoch. Tests replace it.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Configures a [`CdpSession`]; see [`CdpSession::builder`].
///
/// Every setting has a default: Chrome with the platform's launch options, no proxy, a state kept
/// in memory, events written to `tracing`, three attempts per fetch, and a profile drawn from a
/// random seed.
pub struct CdpSessionBuilder {
    browser: Option<BrowserName>,
    launch: LaunchOptions,
    egresses: Vec<ProxyRoute>,
    rotation: RotationStrategy,
    attempts: Option<u32>,
    policy: Box<MitigationPolicy>,
    store: Option<Arc<dyn Ledger>>,
    sink: Option<Arc<dyn EventSink>>,
    geo: Option<Arc<dyn GeoResolver>>,
    limits: Option<(usize, Duration)>,
    seed: Option<u64>,
    fingerprint: Option<Fingerprint>,
    switch: Option<Box<dyn ProxySwitch>>,
    launcher: Option<Launcher>,
    puzzle_solver: Option<Arc<dyn CaptchaPuzzleSolver>>,
    sessions: Option<SessionStore>,

    clock: Option<Clock>,
}

impl Default for CdpSessionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CdpSessionBuilder {
    /// Counts the proxies instead of printing them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdpSessionBuilder")
            .field("egresses", &self.egresses.len())
            .field("rotation", &self.rotation)
            .field("seed", &self.seed)
            .finish_non_exhaustive()
    }
}

impl CdpSessionBuilder {
    pub(super) fn new() -> Self {
        Self {
            browser: None,
            launch: LaunchOptions::default(),
            egresses: Vec::new(),
            rotation: RotationStrategy::RoundRobin,
            attempts: None,
            policy: Box::default(),
            store: None,
            sink: None,
            geo: None,
            limits: None,
            seed: None,
            fingerprint: None,
            switch: None,
            launcher: None,
            puzzle_solver: None,
            sessions: None,

            clock: None,
        }
    }

    /// Selects which Chromium-based browser binary to launch (`Chrome`, `Chromium`, `Edge`,
    /// `Brave`, `Opera`, `Vivaldi`, `Comet`, `ChromeForTesting`, `ChromeHeadlessShell`) via
    /// [`LaunchOptionsBuilder::browser`](seleniumbase_rs::sb_cdp::LaunchOptionsBuilder::browser).
    ///
    /// When no explicit [`fingerprint`](Self::fingerprint) is set, the generated persona adopts the
    /// matching browser brand and keeps it across [`CdpSession::rotate_fingerprint`].
    #[must_use]
    pub fn browser(mut self, browser: BrowserName) -> Self {
        self.browser = Some(browser);
        self
    }

    /// The launch options of the browser, as built. The scraper adds its fingerprint to a copy of them, so
    /// a setting made here (a user agent, say) wins over the fingerprint's.
    #[must_use]
    pub fn launch_options(mut self, launch: LaunchOptions) -> Self {
        self.launch = launch;
        self
    }

    /// Keep Chrome's browser profile (`IndexedDB`, cache, extensions) in `dir`
    /// instead of an ephemeral temporary folder.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] if updating launch options fails.
    pub fn user_data_dir(
        mut self,
        dir: impl Into<std::path::PathBuf>,
    ) -> Result<Self, SessionError> {
        self.launch = self.launch.into_builder().user_data_dir(dir).build()?;
        Ok(self)
    }

    /// Adds proxies, each with the country it exits in. The country decides the language and the
    /// time zone the browser presents while it leaves through that proxy.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Proxy`] for a spec that is not `scheme://[user:password@]host:port`
    /// with a scheme of http, https, socks5 or socks5h. The error never echoes the credentials.
    pub fn geo_proxies<I, S>(mut self, proxies: I) -> Result<Self, SessionError>
    where
        I: IntoIterator<Item = (S, CountryCode)>,
        S: AsRef<str>,
    {
        push_geo_proxies(&mut self.egresses, proxies)?;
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
    /// [`max_challenge_attempts`](Self::max_challenge_attempts) still apply on top.
    #[must_use]
    pub fn mitigation(mut self, policy: MitigationPolicy) -> Self {
        self.policy = Box::new(policy);
        self
    }

    /// Where what is learned about each site is kept between fetches.
    #[must_use]
    pub fn ledger(mut self, store: Arc<dyn Ledger>) -> Self {
        self.store = Some(store);
        self
    }

    /// Where the scraper reports what it does.
    #[must_use]
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// How the country, time zone and language of an proxy are found.
    #[must_use]
    pub fn geo_resolver(mut self, geo: Arc<dyn GeoResolver>) -> Self {
        self.geo = Some(geo);
        self
    }

    /// At most `calls` fetches of one site in `window`. The limit is per site, not global.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.limits = Some((calls, window));
        self
    }

    /// The seed of the first profile. The same seed gives the same profile, and each rotation
    /// derives the next seed from the last, so a run can be repeated.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// The first profile itself, instead of one drawn from the seed. A rotation replaces it with a
    /// generated profile of the same operating system.
    #[must_use]
    pub fn fingerprint(mut self, fingerprint: Fingerprint) -> Self {
        self.fingerprint = Some(fingerprint);
        self
    }

    /// How the proxy is changed. The default opens a browser context behind the new proxy.
    #[must_use]
    pub fn proxy_switch(mut self, switch: Box<dyn ProxySwitch>) -> Self {
        self.switch = Some(switch);
        self
    }

    /// Starts the browser with `launch`, a closure from the launch options to a browser (as core's
    /// `BrowserPool::with_launcher` takes), instead of core's `Browser::launch`. It is called when
    /// the scraper is built and again when it rotates its fingerprint.
    #[must_use]
    pub fn launcher<F, Fut>(mut self, launch: F) -> Self
    where
        F: Fn(LaunchOptions) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Browser, SeleniumBaseError>> + Send + 'static,
    {
        self.launcher = Some(Launcher::new(launch));
        self
    }

    /// The store [`save_session`](CdpSession::save_session) writes to, to share logins with
    /// other scrapers or a [`BrowserPool`](seleniumbase_rs::sb_cdp::BrowserPool).
    #[must_use]
    pub fn session_store(mut self, sessions: SessionStore) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// The clock the scraper reads. The default is the system clock.
    #[must_use]
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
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

    /// Starts the browser and returns the scraper.
    ///
    /// Unless a [`fingerprint`](Self::fingerprint) was given, a browser is started once to learn
    /// which Chrome is installed (headless, and closed again), so the profile can claim that
    /// version. The browser that is kept starts with the profile, in the locale of the first
    /// proxy, and in a context behind that proxy's proxy when there is one.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when no browser can be started, and [`SessionError::Geo`]
    /// when the country of an proxy has no locale.
    #[tracing::instrument(skip_all)]
    pub async fn build(self) -> Result<CdpSession, SessionError> {
        Box::pin(self.assemble()).await
    }

    /// Alias for [`build`](Self::build): launches the browser and returns the session.
    ///
    /// # Errors
    ///
    /// Same as [`build`](Self::build).
    pub async fn launch(self) -> Result<CdpSession, SessionError> {
        self.build().await
    }

    /// The work of [`build`](Self::build).
    async fn assemble(self) -> Result<CdpSession, SessionError> {
        let (mut wiring, start) = self.into_parts();
        if let Some(browser) = start.browser {
            wiring.launch = wiring.launch.into_builder().browser(browser).build()?;
            wiring.browser = browser;
        }
        let size = start.egresses.len();
        let pool = (size > 0)
            .then(|| ProxyPool::from_routes(start.egresses, start.rotation))
            .transpose()?;
        let first = pool
            .as_ref()
            .and_then(|pool| pool.pick(None, (wiring.clock)()));
        let current = match first {
            Some(proxy) => {
                let placed = ProxyLocale::resolve(&*wiring.geo, &proxy).await?;
                Some(Current {
                    key: proxy.key().clone(),
                    proxy,
                    placed,
                })
            }
            None => None,
        };
        let persona =
            start_persona(&wiring, start.fingerprint, start.seed, current.as_ref()).await?;
        let proxy = Egress {
            pool,
            size,
            current,
            site: None,
            last_rotation_cause: super::RotationCause::Initial,
        };
        start_browser(wiring, persona, proxy).await
    }

    /// Fills the defaults and splits the builder into the fixed wiring and the start settings.
    fn into_parts(self) -> (Wiring, Start) {
        let mut policy = *self.policy;
        if let Some(attempts) = self.attempts {
            policy.max_challenge_attempts = attempts;
        }
        let wiring = Wiring {
            browser: self.browser.unwrap_or(BrowserName::Chrome),
            launch: self.launch,
            launcher: self.launcher.unwrap_or_default(),
            switch: self
                .switch
                .unwrap_or_else(|| Box::new(ContextProxySwitch::new())),
            store: self
                .store
                .unwrap_or_else(|| Arc::new(InMemoryLedger::new())),
            sink: self.sink.unwrap_or_else(|| Arc::new(TracingEventSink)),
            geo: self.geo.unwrap_or_else(|| Arc::new(StaticGeoResolver)),
            policy,
            limits: self
                .limits
                .map(|(calls, window)| SiteLimits::new(calls, window)),
            puzzle_solver: self.puzzle_solver,
            sessions: self.sessions.unwrap_or_default(),

            clock: self.clock.unwrap_or_else(system_clock),
        };
        let start = Start {
            browser: self.browser,
            egresses: self.egresses,
            rotation: self.rotation,
            fingerprint: self.fingerprint,
            seed: self.seed.unwrap_or_else(random_seed),
        };
        (wiring, start)
    }
}

/// Starts the browser that stays, in the first proxy's context when there is one.
async fn start_browser(
    wiring: Wiring,
    mut persona: Persona,
    proxy: Egress,
) -> Result<CdpSession, SessionError> {
    let options = wiring.launch.with_fingerprint(&persona.fingerprint)?;
    let browser = wiring.launcher.launch(options).await?;
    let page = match wiring.open_page(&browser, proxy.current.as_ref()).await {
        Ok(page) => page,
        Err(error) => {
            if let Err(close) = browser.close().await {
                tracing::debug!(error = %close, "the browser did not close cleanly");
            }
            return Err(error);
        }
    };
    if persona.version.is_none() {
        persona.version = browser_version(&browser).await;
        persona.major = persona.version.as_ref().map(|ver| ver.major);
    }
    if !persona.fingerprint.is_version_pinned()
        && let Some(version) = &persona.version
    {
        persona.fingerprint = persona.fingerprint.align_to_version(version);
    }
    Ok(CdpSession {
        browser,
        page,
        wiring,
        persona,
        proxy,
        last: None,
    })
}

/// Parses `(spec, country)` proxy pairs and appends them to `egresses`.
pub(crate) fn push_geo_proxies<I, S>(
    egresses: &mut Vec<ProxyRoute>,
    proxies: I,
) -> Result<(), crate::network::proxy::route::ProxyRouteError>
where
    I: IntoIterator<Item = (S, CountryCode)>,
    S: AsRef<str>,
{
    for (spec, country) in proxies {
        egresses.push(ProxyRoute::parse(spec.as_ref(), Some(country))?);
    }
    Ok(())
}

/// The settings that only matter while the scraper starts.
struct Start {
    browser: Option<BrowserName>,
    egresses: Vec<ProxyRoute>,
    rotation: RotationStrategy,
    fingerprint: Option<Fingerprint>,
    seed: u64,
}

/// The profile the scraper starts with: the one given, or one generated for this machine that
/// claims the installed Chrome's version, in the locale of the first proxy.
async fn start_persona(
    wiring: &Wiring,
    explicit: Option<Fingerprint>,
    seed: u64,
    current: Option<&Current>,
) -> Result<Persona, SessionError> {
    let (mut fingerprint, version) = if let Some(fingerprint) = explicit {
        (fingerprint, None)
    } else {
        let brand = brand_for_browser(wiring.browser);
        let version = probe_version(wiring).await?;
        (
            persona_for_brand_and_version(brand, host_os(), seed, version.as_ref()),
            version,
        )
    };
    if let Some(current) = current {
        fingerprint = current.placed.localize(&fingerprint)?;
    }
    let major = version.as_ref().map(|ver| ver.major);
    Ok(Persona {
        fingerprint,
        seed,
        major,
        version,
    })
}

/// Starts a headless browser to read the version of Chrome, and closes it.
async fn probe_version(wiring: &Wiring) -> Result<Option<BrowserVersion>, SessionError> {
    let options = wiring
        .launch
        .clone()
        .into_builder()
        .headless(true)
        .build()?;
    let probe = wiring.launcher.launch(options).await?;
    let version = browser_version(&probe).await;
    if let Err(error) = probe.close().await {
        tracing::debug!(%error, "the probe browser did not close cleanly");
    }
    Ok(version)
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
