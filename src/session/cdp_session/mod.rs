//! `CdpSession`, the browser-only scraper that fetches, solves challenges, and rotates profile and proxy.
//!
//! A [`CdpSession`] drives one real Chrome through [`sb_cdp`](seleniumbase_rs::sb_cdp). It does no TLS
//! spoofing: Chrome's own handshake leaves the machine, so the page sees a genuine browser. What
//! the scraper adds is the loop a bot-protected site needs around it.
//!
//! # The fetch loop
//!
//! [`fetch`](CdpSession::fetch) loads the URL, reads the answer and the rendered page, and asks
//! the [`MitigationPolicy`] what to do with what it found:
//!
//! - a real page ends the loop;
//! - a challenge is solved in the browser ([`solve_challenge`](CdpSession::solve_challenge)),
//!   then the page is loaded again with the clearance it earned;
//! - repeated challenges change the proxy ([`rotate_proxy`](CdpSession::rotate_proxy)) and
//!   then the whole browser profile ([`rotate_fingerprint`](CdpSession::rotate_fingerprint));
//! - a block or a rate limit starts a cooldown for the site, which the next fetch respects;
//! - when the attempts allowed run out the fetch fails with [`SessionError`].
//!
//! What each site did is kept in a [`Ledger`], and what the scraper does is reported to an
//! [`EventSink`], with every URL and proxy redacted.
//!
//! # Egress and profile
//!
//! Proxies are given as `(spec, country)` pairs. The browser leaves through one proxy at a time,
//! in a browser context of its own, and the fingerprint, language and time zone follow the country
//! of that proxy. An proxy changes only when a rotation is asked for or the policy asks for one;
//! a clearance cookie belongs to the address that earned it, so the cookies stay with the proxy.
//! An proxy in the same country is a new context; one in another country also starts the browser
//! again, with the profile in that country's language and time zone.
//!
//! # Lifetime
//!
//! A launched browser lives until [`close`](CdpSession::close). There is no idle timeout and no
//! deadline in the scraper: it can sit unused for as long as the process lives and be used again.
//!
//! # Examples
//!
//! ```no_run
//! use seleniumbase_rs_stealth::network::proxy::geo::CountryCode;
//! use seleniumbase_rs_stealth::session::cdp_session::CdpSession;
//!
//! # async fn demo() -> Result<(), seleniumbase_rs_stealth::session::error::SessionError> {
//! let mut scraper = CdpSession::builder()
//!     .geo_proxies([("http://user:pass@de.proxy.example:8080", CountryCode::try_new("DE")?)])?
//!     .max_challenge_attempts(4)
//!     .build()
//!     .await?;
//! let page = scraper.fetch("https://example.com/").await?;
//! println!("{} bytes, status {}", page.body.len(), page.status);
//! scraper.close().await?;
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::client::LaunchOptionsFingerprintExt;
use crate::identity::fingerprint::{BrowserVersion, Fingerprint};
use crate::network::CountryCode;
use crate::network::proxy::geo::{GeoError, GeoResolver};
use crate::network::proxy::pool::ProxyPool;
use crate::network::proxy::route::{ProxyKey, ProxyRoute};
use crate::network::proxy::switch::{ContextProxySwitch, ProxySwitch};
use crate::session::challenge::mitigation::MitigationPolicy;
use crate::session::driver::{SessionDriver, SessionDriverBuilder, SessionStart, host_os};
use crate::session::error::SessionError;
use crate::session::ledger::events::{EventSink, SessionEvent};
use crate::session::ledger::state::Ledger;
use crate::session::solver::CaptchaPuzzleSolver;
use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::config::proxy_list::RotationStrategy;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions, Page, SessionStore};

pub(super) use self::launcher::brand_for_browser;
use self::launcher::{browser_version, persona_for_brand_and_version};
use super::cdp::{NavResponse, ProxyLocale};

pub(super) mod fetch;
mod launcher;
mod rotate;
#[cfg(test)]
mod tests;
mod types;

pub use crate::session::driver::Clock;
pub use launcher::Launcher;
#[cfg(feature = "network")]
pub(super) use launcher::{VERSION_COMMAND, wire_browser_for_brand};
pub use types::{CdpFetch, EgressReport, RotationCause};

/// Configures a [`CdpSession`]; see [`CdpSession::builder`].
///
/// Every setting has a default: Chrome with the platform's launch options, no proxy, a state kept
/// in memory, events written to `tracing`, three attempts per fetch, and a profile drawn from a
/// random seed.
pub struct CdpSessionBuilder {
    driver: SessionDriverBuilder,
    headless: Option<bool>,
    policy: Box<MitigationPolicy>,
    switch: Option<Box<dyn ProxySwitch>>,
    sessions: Option<SessionStore>,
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
            .field("egresses", &self.driver.egresses.len())
            .field("rotation", &self.driver.rotation)
            .field("seed", &self.driver.seed)
            .finish_non_exhaustive()
    }
}

/// The ports and settings that are fixed when the scraper is built.
struct Wiring {
    driver: SessionDriver,
    switch: Box<dyn ProxySwitch>,
    policy: MitigationPolicy,
    sessions: SessionStore,
}

impl Wiring {
    /// The first tab of a new browser: in a context behind the proxy of `current` when there is
    /// one, else the tab the browser opened.
    async fn open_page(
        &self,
        browser: &Browser,
        current: Option<&Current>,
    ) -> Result<Page, SessionError> {
        match current {
            Some(current) => self.switch.switch(browser, Some(&current.proxy)).await,
            None => Ok(browser.default_page().await?),
        }
    }
}

/// The browser profile the scraper presents.
struct Persona {
    fingerprint: Fingerprint,
    seed: u64,
    /// The major version of the Chrome that is running, when it could be read.
    major: Option<u32>,
    /// The live browser version (major + optional full build) from `Browser.getVersion`.
    version: Option<BrowserVersion>,
}

/// The proxy the browser leaves through now, with the optional locale of its country.
#[derive(Clone)]
struct Current {
    proxy: ProxyRoute,
    key: ProxyKey,
    placed: Option<ProxyLocale>,
}

/// Resolves the locale for `proxy`, returning `Ok(None)` when the proxy has no explicit exit
/// country and `geo` reports [`GeoError::Unknown`].
pub(super) async fn resolve_optional_locale(
    geo: &dyn GeoResolver,
    proxy: &ProxyRoute,
) -> Result<Option<ProxyLocale>, SessionError> {
    match ProxyLocale::resolve(geo, proxy).await {
        Ok(placed) => Ok(Some(placed)),
        Err(SessionError::Geo(GeoError::Unknown(_))) if !proxy.has_country() => Ok(None),
        Err(error) => Err(error),
    }
}

/// The proxy pool and the proxy in use.
struct Egress {
    pool: Option<ProxyPool>,
    size: usize,
    current: Option<Current>,
    /// The site fetched last, so a rotation can keep a site on one proxy when the pool does.
    site: Option<String>,
    /// Why the current egress was selected.
    last_rotation_cause: RotationCause,
}

/// A scraper that drives one real browser. See the [module documentation](self).
pub struct CdpSession {
    browser: Browser,
    page: Page,
    wiring: Wiring,
    persona: Persona,
    proxy: Egress,
    /// The answer to the navigation that led to the page now open.
    last: Option<NavResponse>,
}

impl fmt::Debug for CdpSession {
    /// The tab, the seed and the proxy key; never a proxy credential or a cookie.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdpSession")
            .field("page", &self.page.id())
            .field("seed", &self.persona.seed)
            .field("proxy", &self.current_key())
            .field("egresses", &self.proxy.size)
            .finish_non_exhaustive()
    }
}

impl CdpSession {
    /// The tab the scraper loads pages in. It changes when the proxy or the profile does.
    #[must_use]
    pub fn page(&self) -> &Page {
        &self.page
    }

    /// The browser the scraper drives. It changes when the profile does.
    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.browser
    }

    /// The configured browser kind launched for this session (`Chrome` by default).
    #[must_use]
    pub const fn browser_kind(&self) -> BrowserName {
        self.wiring.driver.browser
    }

    /// The fingerprint the browser presents.
    #[must_use]
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.persona.fingerprint
    }

    /// The noise seed of the profile in use.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.persona.seed
    }

    /// The proxy the browser leaves through; `None` for the direct connection.
    #[must_use]
    pub fn proxy_route(&self) -> Option<&ProxyKey> {
        self.proxy.current.as_ref().map(|current| &current.key)
    }

    /// Exit country code of the active proxy, if known.
    #[must_use]
    pub fn proxy_country(&self) -> Option<CountryCode> {
        self.proxy
            .current
            .as_ref()
            .and_then(|current| current.key.country)
    }

    /// Snapshot of the current egress (proxy, country, fingerprint seed, rotation cause).
    #[must_use]
    pub fn egress_report(&self) -> EgressReport {
        EgressReport {
            proxy: self.proxy_route().cloned(),
            country: self.proxy_country(),
            fingerprint_seed: self.persona.seed,
            rotation_cause: self.proxy.last_rotation_cause,
        }
    }

    /// The sessions saved with [`save_session`](Self::save_session).
    #[must_use]
    pub fn session_store(&self) -> &SessionStore {
        &self.wiring.sessions
    }

    /// Closes the browser. A scraper that is dropped instead leaves the browser to its own drop.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when the browser cannot be told to close.
    #[tracing::instrument(skip_all)]
    pub async fn close(self) -> Result<(), SessionError> {
        self.browser.close().await?;
        Ok(())
    }

    /// The time now in seconds since the Unix epoch, from the scraper's clock.
    fn now(&self) -> u64 {
        self.wiring.driver.now()
    }

    /// Hands an event to the sink.
    fn emit(&self, event: &SessionEvent) {
        self.wiring.driver.emit(event);
    }

    /// Starts configuring a scraper.
    #[must_use]
    pub fn builder() -> CdpSessionBuilder {
        CdpSessionBuilder::new()
    }

    /// Launches a zero-config [`CdpSession`] with default Chrome launch options, a randomized
    /// persona aligned to the installed browser, and automatic challenge mitigation.
    ///
    /// Equivalent to `CdpSession::builder().build().await`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when no browser can be started.
    pub async fn start() -> Result<Self, SessionError> {
        Self::builder().build().await
    }

    /// The key of the proxy in use, owned.
    fn current_key(&self) -> Option<ProxyKey> {
        self.proxy_route().cloned()
    }
}

impl CdpSessionBuilder {
    fn new() -> Self {
        Self {
            driver: SessionDriverBuilder::new(),
            headless: None,
            policy: Box::default(),
            switch: None,
            sessions: None,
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
        self.driver.browser = Some(browser);
        self
    }

    /// The launch options of the browser, as built. The scraper adds its fingerprint to a copy of them, so
    /// a setting made here (a user agent, say) wins over the fingerprint's.
    #[must_use]
    pub fn launch_options(mut self, launch: LaunchOptions) -> Self {
        self.driver.launch = launch;
        self
    }

    /// Sets whether the browser launches in headless mode (`true`) or visible mode (`false`).
    ///
    /// Overrides the headless setting on [`launch_options`](Self::launch_options) regardless of
    /// call order.
    #[must_use]
    pub fn headless(mut self, headless: bool) -> Self {
        self.headless = Some(headless);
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
        self.driver.launch = self
            .driver
            .launch
            .into_builder()
            .user_data_dir(dir)
            .build()?;
        Ok(self)
    }

    /// Adds a single egress proxy without an explicit exit country.
    ///
    /// Unless a custom [`geo_resolver`](Self::geo_resolver) resolves the proxy's country, the
    /// browser keeps its host or configured fingerprint locale while routing through this proxy.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Proxy`] for a spec that is not `scheme://[user:password@]host:port`
    /// with a scheme of `http`, `https`, `socks5`, or `socks5h`. The error never echoes the
    /// credentials.
    pub fn proxy(mut self, spec: impl AsRef<str>) -> Result<Self, SessionError> {
        self.driver
            .egresses
            .push(ProxyRoute::parse(spec.as_ref(), None)?);
        Ok(self)
    }

    /// Adds a single egress proxy with the country it exits in.
    ///
    /// Accepts either a [`CountryCode`] or a two-letter country string such as `"DE"` or `"US"`.
    /// The country decides the language and the time zone the browser presents while it leaves
    /// through that proxy.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Geo`] when `country` is not a valid ISO 3166-1 alpha-2 country
    /// code, or [`SessionError::Proxy`] for a spec that is not
    /// `scheme://[user:password@]host:port` with a scheme of `http`, `https`, `socks5`, or
    /// `socks5h`. The error never echoes the credentials.
    pub fn geo_proxy<C>(mut self, spec: impl AsRef<str>, country: C) -> Result<Self, SessionError>
    where
        C: TryInto<CountryCode>,
        C::Error: Into<GeoError>,
    {
        let code = country.try_into().map_err(Into::into)?;
        self.driver
            .egresses
            .push(ProxyRoute::parse(spec.as_ref(), Some(code))?);
        Ok(self)
    }

    /// Adds proxies, each with the country it exits in. The country decides the language and the
    /// time zone the browser presents while it leaves through that proxy.
    ///
    /// Each country may be a [`CountryCode`] or a two-letter country string such as `"DE"`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Geo`] when a country is not a valid ISO 3166-1 alpha-2 country
    /// code, or [`SessionError::Proxy`] for a spec that is not
    /// `scheme://[user:password@]host:port` with a scheme of http, https, socks5 or socks5h.
    /// The error never echoes the credentials.
    pub fn geo_proxies<I, S, C>(mut self, proxies: I) -> Result<Self, SessionError>
    where
        I: IntoIterator<Item = (S, C)>,
        S: AsRef<str>,
        C: TryInto<CountryCode>,
        C::Error: Into<GeoError>,
    {
        for (spec, country) in proxies {
            let code = country.try_into().map_err(Into::into)?;
            self.driver
                .egresses
                .push(ProxyRoute::parse(spec.as_ref(), Some(code))?);
        }
        Ok(self)
    }

    /// How the pool picks a proxy when one is needed, at the start and at each rotation: core's
    /// [`RotationStrategy`], round robin unless set here.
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
        self.driver.store = Some(store);
        self
    }

    /// Where the scraper reports what it does.
    #[must_use]
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.driver.sink = Some(sink);
        self
    }

    /// How the country, time zone and language of an proxy are found.
    #[must_use]
    pub fn geo_resolver(mut self, geo: Arc<dyn GeoResolver>) -> Self {
        self.driver.geo = Some(geo);
        self
    }

    /// At most `calls` fetches of one site in `window`. The limit is per site, not global.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.driver.limits = Some((calls, window));
        self
    }

    /// The seed of the first profile. The same seed gives the same profile, and each rotation
    /// derives the next seed from the last, so a run can be repeated.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.driver.seed = Some(seed);
        self
    }

    /// The first profile itself, instead of one drawn from the seed. A rotation replaces it with a
    /// generated profile of the same operating system.
    #[must_use]
    pub fn fingerprint(mut self, fingerprint: Fingerprint) -> Self {
        self.driver.fingerprint = Some(fingerprint);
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
        self.driver.set_launcher(launch);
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
        self.driver.clock = Some(clock);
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
        let headless = self.headless;
        let (mut wiring, start) = self.into_parts();
        if start.browser.is_some() || headless.is_some() {
            let mut builder = wiring.driver.launch.into_builder();
            if let Some(browser) = start.browser {
                builder = builder.browser(browser);
                wiring.driver.browser = browser;
            }
            if let Some(headless) = headless {
                builder = builder.headless(headless);
            }
            wiring.driver.launch = builder.build()?;
        }
        let size = start.egresses.len();
        let pool = (size > 0)
            .then(|| ProxyPool::from_routes(start.egresses, start.rotation))
            .transpose()?;
        let first = pool
            .as_ref()
            .and_then(|pool| pool.pick(None, wiring.driver.now()));
        let current = match first {
            Some(proxy) => {
                let placed = resolve_optional_locale(&*wiring.driver.geo, &proxy).await?;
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
            last_rotation_cause: RotationCause::Initial,
        };
        Self::start_browser(wiring, persona, proxy).await
    }

    /// Starts the browser that stays, in the first proxy's context when there is one.
    async fn start_browser(
        wiring: Wiring,
        mut persona: Persona,
        proxy: Egress,
    ) -> Result<CdpSession, SessionError> {
        let options = wiring
            .driver
            .launch
            .with_fingerprint(&persona.fingerprint)?;
        let browser = wiring.driver.launcher.launch(options).await?;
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

    /// Fills the defaults and splits the builder into the fixed wiring and the start settings.
    fn into_parts(self) -> (Wiring, SessionStart) {
        let (driver, start) = self.driver.into_parts();
        let mut policy = *self.policy;
        if let Some(attempts) = start.attempts {
            policy.max_challenge_attempts = attempts;
        }
        let wiring = Wiring {
            driver,
            switch: self
                .switch
                .unwrap_or_else(|| Box::new(ContextProxySwitch::new())),
            policy,
            sessions: self.sessions.unwrap_or_default(),
        };
        (wiring, start)
    }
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
        let brand = brand_for_browser(wiring.driver.browser);
        let version = probe_version(wiring).await?;
        (
            persona_for_brand_and_version(brand, host_os(), seed, version.as_ref()),
            version,
        )
    };
    if let Some(placed) = current.and_then(|current| current.placed.as_ref()) {
        fingerprint = placed.localize(&fingerprint)?;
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
        .driver
        .launch
        .clone()
        .into_builder()
        .headless(true)
        .build()?;
    let probe = wiring.driver.launcher.launch(options).await?;
    let version = browser_version(&probe).await;
    if let Err(error) = probe.close().await {
        tracing::debug!(error = %error, "the probe browser did not close cleanly");
    }
    Ok(version)
}
