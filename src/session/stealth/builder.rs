//! Editable preset builder and Tier 3 escape hatch for [`StealthSession`](super::StealthSession).

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "webdriver")]
use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::config::proxy_list::RotationStrategy;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};

use super::{IntoCountryCode, StealthSession};
use crate::client::{EvasionProvider, StealthScriptOptions};
use crate::identity::fingerprint::Fingerprint;
use crate::network::mitm::MitmOptions;
use crate::network::policy::{
    Http3Policy, NetworkAccess, QuicMitmPolicy, StealthPreset, WireProfileSource,
};
use crate::network::proxy::geo::{CountryCode, GeoError, GeoResolver};
use crate::network::proxy::pool::ProxyPool;
use crate::network::wire::WireFormat;
use crate::session::challenge::mitigation::{DEFAULT_MAX_CHALLENGE_ATTEMPTS, MitigationPolicy};
use crate::session::driver::{Clock, Launcher};
use crate::session::http::HttpSessionOptions;
use crate::session::hybrid::{DEFAULT_ATTEMPTS, HybridError, HybridSession, HybridSessionBuilder};
use crate::session::io::json_store::JsonLedger;
use crate::session::jar::store::CookieJar;
use crate::session::ledger::events::EventSink;
use crate::session::ledger::state::{Ledger, LedgerError};
use crate::session::passport::identity::Identity;
use crate::session::passport::policy::{EscalationMode, EscalationPolicy};
use crate::session::solver::CaptchaPuzzleSolver;

/// Escape-hatch configuration mutated inside [`StealthSessionBuilder::advanced`].
pub struct StealthAdvancedConfig {
    mitigation: Option<MitigationPolicy>,
    escalation_override: Option<EscalationPolicy>,
    max_challenge_attempts: Option<u32>,
    proxy_rotation: RotationStrategy,
    event_sink: Option<Arc<dyn EventSink>>,
    geo_resolver: Option<Arc<dyn GeoResolver>>,
    seed: Option<u64>,
    identity: Option<Identity>,
    launch_options: Option<LaunchOptions>,
    launcher: Option<Launcher>,
    #[cfg(feature = "webdriver")]
    browser_config: Option<BrowserConfig>,
    script_options: StealthScriptOptions,
    http_options: HttpSessionOptions,
    mitm_options: MitmOptions,
    wire_profile_source: WireProfileSource,
    clock: Option<Clock>,
}

impl fmt::Debug for StealthAdvancedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StealthAdvancedConfig")
            .field("mitigation", &self.mitigation)
            .field("escalation_override", &self.escalation_override)
            .field("max_challenge_attempts", &self.max_challenge_attempts)
            .field("proxy_rotation", &self.proxy_rotation)
            .field("seed", &self.seed)
            .field("has_identity", &self.identity.is_some())
            .field("http_options", &self.http_options)
            .field("mitm_options", &self.mitm_options)
            .field("wire_profile_source", &self.wire_profile_source)
            .finish_non_exhaustive()
    }
}

impl StealthAdvancedConfig {
    fn for_preset(preset: StealthPreset) -> Self {
        let (script_options, mitigation) = match preset {
            StealthPreset::Fast => (
                StealthScriptOptions::balanced(),
                MitigationPolicy {
                    max_challenge_attempts: DEFAULT_MAX_CHALLENGE_ATTEMPTS,
                    ..MitigationPolicy::default()
                },
            ),
            StealthPreset::Balanced => (
                StealthScriptOptions::balanced(),
                MitigationPolicy {
                    max_challenge_attempts: DEFAULT_ATTEMPTS,
                    ..MitigationPolicy::default()
                },
            ),
            StealthPreset::Strict => (
                StealthScriptOptions::strict(),
                MitigationPolicy {
                    max_challenge_attempts: DEFAULT_ATTEMPTS,
                    ..MitigationPolicy::default()
                },
            ),
        };

        Self {
            mitigation: Some(mitigation),
            escalation_override: None,
            max_challenge_attempts: None,
            proxy_rotation: RotationStrategy::RoundRobin,
            event_sink: None,
            geo_resolver: None,
            seed: None,
            identity: None,
            launch_options: None,
            launcher: None,
            #[cfg(feature = "webdriver")]
            browser_config: None,
            script_options,
            http_options: HttpSessionOptions::new(),
            mitm_options: MitmOptions::new(),
            wire_profile_source: WireProfileSource::Auto,
            clock: None,
        }
    }

    /// Replaces the challenge solving, proxy rotation, and cooldown decision rules.
    pub fn mitigation(&mut self, policy: MitigationPolicy) -> &mut Self {
        self.mitigation = Some(policy);
        self
    }

    /// Overrides the low-level [`EscalationPolicy`] derived from [`EscalationMode`].
    pub fn escalation_policy(&mut self, policy: EscalationPolicy) -> &mut Self {
        self.escalation_override = Some(policy);
        self
    }

    /// Caps total attempts per URL load across retries and escalations (zero is treated as one).
    pub fn max_challenge_attempts(&mut self, attempts: u32) -> &mut Self {
        self.max_challenge_attempts = Some(attempts);
        self
    }

    /// Selects how the proxy pool rotates across configured egresses (defaults to round-robin).
    pub fn proxy_rotation(&mut self, rotation: RotationStrategy) -> &mut Self {
        self.proxy_rotation = rotation;
        self
    }

    /// Forwards lifecycle, request, and challenge events to `sink` instead of `tracing`.
    pub fn event_sink(&mut self, sink: Arc<dyn EventSink>) -> &mut Self {
        self.event_sink = Some(sink);
        self
    }

    /// Resolves exit country, timezone, and locale metadata for egresses through `geo`.
    pub fn geo_resolver(&mut self, geo: Arc<dyn GeoResolver>) -> &mut Self {
        self.geo_resolver = Some(geo);
        self
    }

    /// Fixes the initial PRNG seed so generated fingerprints and rotations are deterministic.
    pub fn seed(&mut self, seed: u64) -> &mut Self {
        self.seed = Some(seed);
        self
    }

    /// Starts from a previously exported [`Identity`] (replacing any generated persona).
    pub fn identity(&mut self, identity: Identity) -> &mut Self {
        self.identity = Some(identity);
        self
    }

    /// Sets the base Chromium [`LaunchOptions`] before stealth flags and MITM wiring are layered on.
    pub fn launch_options(&mut self, launch: LaunchOptions) -> &mut Self {
        self.launch_options = Some(launch);
        self
    }

    /// Replaces `Browser::launch` with a custom async launcher (for custom binaries or test mocks).
    pub fn launcher<F, Fut>(&mut self, launch: F) -> &mut Self
    where
        F: Fn(LaunchOptions) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Browser, SeleniumBaseError>> + Send + 'static,
    {
        self.launcher = Some(Launcher::new(launch));
        self
    }

    /// Sets the base Firefox WebDriver/`BiDi` configuration before MITM and stealth layers apply.
    #[cfg(feature = "webdriver")]
    pub fn browser_config(&mut self, config: BrowserConfig) -> &mut Self {
        self.browser_config = Some(config);
        self
    }

    /// Overrides the preset's selective JS evasion flags applied to browser legs.
    pub fn script_options(&mut self, options: StealthScriptOptions) -> &mut Self {
        self.script_options = options;
        self
    }

    /// Chooses whether wire parameters come from auto-detection, a measured table, or a custom spec.
    pub fn wire_profile_source(&mut self, source: WireProfileSource) -> &mut Self {
        self.wire_profile_source = source;
        self
    }

    /// Replaces the Unix-seconds wall clock for deterministic expiry and cooldown tests.
    pub fn clock(&mut self, clock: Clock) -> &mut Self {
        self.clock = Some(clock);
        self
    }

    /// Mutates the underlying HTTP leg limits, trust roots, DNS pins, and policies in place.
    pub fn http_options_mut(&mut self) -> &mut HttpSessionOptions {
        &mut self.http_options
    }

    /// Mutates the underlying `MitmProxy` connection limits, CA, DNS pins, and policies in place.
    pub fn mitm_options_mut(&mut self) -> &mut MitmOptions {
        &mut self.mitm_options
    }
}

struct PendingProxy {
    spec: String,
    country: Option<Result<CountryCode, GeoError>>,
}

/// Editable builder for [`StealthSession`].
///
/// Created via [`StealthSession::fast`], [`StealthSession::balanced`], [`StealthSession::strict`],
/// [`StealthSession::from_preset`], or [`StealthSession::builder`].
pub struct StealthSessionBuilder {
    preset: StealthPreset,
    browser: Option<BrowserName>,
    pending_proxies: Vec<PendingProxy>,
    proxy_pool: Option<ProxyPool>,
    escalation: EscalationMode,
    rate_limit: Option<(usize, Duration)>,
    headless: Option<bool>,
    state_file: Option<PathBuf>,
    wire_format: Option<WireFormat>,
    fingerprint: Option<Fingerprint>,
    cookie_jar: Option<CookieJar>,
    evasion_providers: Vec<Arc<dyn EvasionProvider>>,
    solver: Option<Arc<dyn CaptchaPuzzleSolver>>,
    ledger: Option<Arc<dyn Ledger>>,
    advanced: StealthAdvancedConfig,
}

impl Default for StealthSessionBuilder {
    fn default() -> Self {
        Self::new(StealthPreset::Balanced)
    }
}

impl fmt::Debug for StealthSessionBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StealthSessionBuilder")
            .field("preset", &self.preset)
            .field("browser", &self.browser)
            .field("proxies", &self.pending_proxies.len())
            .field("has_proxy_pool", &self.proxy_pool.is_some())
            .field("escalation", &self.escalation)
            .field("rate_limit", &self.rate_limit)
            .field("headless", &self.headless)
            .field("has_state_file", &self.state_file.is_some())
            .field("has_wire_format", &self.wire_format.is_some())
            .field("has_fingerprint", &self.fingerprint.is_some())
            .field("has_cookie_jar", &self.cookie_jar.is_some())
            .field("evasion_providers", &self.evasion_providers.len())
            .field("has_solver", &self.solver.is_some())
            .field("has_ledger", &self.ledger.is_some())
            .finish_non_exhaustive()
    }
}

impl StealthSessionBuilder {
    pub(super) fn new(preset: StealthPreset) -> Self {
        Self {
            preset,
            browser: None,
            pending_proxies: Vec::new(),
            proxy_pool: None,
            escalation: EscalationMode::Auto,
            rate_limit: None,
            headless: None,
            state_file: None,
            wire_format: None,
            fingerprint: None,
            cookie_jar: None,
            evasion_providers: Vec::new(),
            solver: None,
            ledger: None,
            advanced: StealthAdvancedConfig::for_preset(preset),
        }
    }

    /// Selects the browser family used for both the measured wire profile and browser escalations.
    #[must_use]
    pub fn browser(mut self, browser: BrowserName) -> Self {
        self.browser = Some(browser);
        self
    }

    /// Queues one proxy URL (`http://`, `https://`, `socks5://`, or `socks5h://`), validated at
    /// [`build`](Self::build) without logging credentials.
    #[must_use]
    pub fn proxy(mut self, spec: impl AsRef<str>) -> Self {
        self.pending_proxies.push(PendingProxy {
            spec: spec.as_ref().to_owned(),
            country: None,
        });
        self
    }

    /// Queues one geo-tagged proxy URL with an ISO 3166-1 alpha-2 country code (such as `"DE"` or
    /// a [`CountryCode`]) for automatic locale and timezone alignment.
    #[must_use]
    pub fn geo_proxy(mut self, spec: impl AsRef<str>, country: impl IntoCountryCode) -> Self {
        self.pending_proxies.push(PendingProxy {
            spec: spec.as_ref().to_owned(),
            country: Some(country.into_country_code()),
        });
        self
    }

    /// Queues multiple proxy URLs into the session's rotating pool.
    #[must_use]
    pub fn proxies<I, S>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in proxies {
            self = self.proxy(spec);
        }
        self
    }

    /// Queues multiple `(proxy_url, country)` pairs for rotating, geo-aligned egress.
    #[must_use]
    pub fn geo_proxies<I, S, C>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = (S, C)>,
        S: AsRef<str>,
        C: IntoCountryCode,
    {
        for (spec, country) in proxies {
            self = self.geo_proxy(spec, country);
        }
        self
    }

    /// Applies `policy` to HTTP/3 negotiation on both the HTTP leg and `MitmProxy` upstream leg.
    #[must_use]
    pub fn http3(mut self, policy: Http3Policy) -> Self {
        self.advanced.http_options = self.advanced.http_options.http3(policy);
        self.advanced.mitm_options = self.advanced.mitm_options.http3(policy);
        self
    }

    /// Controls browser-side QUIC / HTTP/3 interception inside `MitmProxy`.
    #[must_use]
    pub fn quic_mitm(mut self, policy: QuicMitmPolicy) -> Self {
        self.advanced.mitm_options = self.advanced.mitm_options.quic_mitm(policy);
        self
    }

    /// Sets when requests stay on wire HTTP vs. escalating to a real browser leg.
    #[must_use]
    pub fn escalation(mut self, mode: EscalationMode) -> Self {
        self.escalation = mode;
        self
    }

    /// Controls allowed destination IP ranges and hosts across HTTP redirects and `MitmProxy`.
    #[must_use]
    pub fn network_access(mut self, access: NetworkAccess) -> Self {
        self.advanced.http_options = self.advanced.http_options.network_access(access.clone());
        self.advanced.mitm_options = self.advanced.mitm_options.network_access(access);
        self
    }

    /// Caps total end-to-end duration per HTTP request, redirects included (at most one hour).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.advanced.http_options = self.advanced.http_options.timeout(timeout);
        self
    }

    /// Paces both legs to at most `calls` requests per registrable site within `window`.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.rate_limit = Some((calls, window));
        self
    }

    /// Controls whether escalated Chromium or Firefox browser legs launch headless.
    #[must_use]
    pub fn headless(mut self, headless: bool) -> Self {
        self.headless = Some(headless);
        self
    }

    /// Persists per-site ledger state atomically in `path` (owner-only JSON file).
    #[must_use]
    pub fn state_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_file = Some(path.into());
        self
    }

    /// Injects a custom [`WireFormat`] (custom JA4, Akamai HTTP/2, or headers) for both legs.
    #[must_use]
    pub fn with_wire_format(mut self, format: WireFormat) -> Self {
        self.wire_format = Some(format);
        self
    }

    /// Pins the starting browser [`Fingerprint`] instead of generating one from a seed.
    #[must_use]
    pub fn with_fingerprint(mut self, fingerprint: Fingerprint) -> Self {
        self.fingerprint = Some(fingerprint);
        self
    }

    /// Seeds the initial session [`CookieJar`] and refreshes any clearance markers inside it.
    #[must_use]
    pub fn with_cookie_jar(mut self, jar: CookieJar) -> Self {
        self.cookie_jar = Some(jar);
        self
    }

    /// Uses a pre-constructed [`ProxyPool`] instead of building one from individual proxy specs.
    #[must_use]
    pub fn with_proxy_pool(mut self, pool: ProxyPool) -> Self {
        self.proxy_pool = Some(pool);
        self
    }

    /// Replaces the [`MitmOptions`] applied when a browser escalation starts `MitmProxy`.
    #[must_use]
    pub fn with_mitm_options(mut self, options: MitmOptions) -> Self {
        self.advanced.mitm_options = options;
        self
    }

    /// Replaces the [`HttpSessionOptions`] governing limits, trust roots, and DNS overrides.
    #[must_use]
    pub fn with_http_options(mut self, options: HttpSessionOptions) -> Self {
        self.advanced.http_options = options;
        self
    }

    /// Appends a custom JS [`EvasionProvider`] injected before page scripts on browser legs.
    #[must_use]
    pub fn with_evasion_provider(mut self, provider: impl EvasionProvider + 'static) -> Self {
        self.evasion_providers.push(Arc::new(provider));
        self
    }

    /// Attaches an async [`CaptchaPuzzleSolver`] invoked when interactive puzzles escalate.
    #[must_use]
    pub fn with_solver(mut self, solver: Arc<dyn CaptchaPuzzleSolver>) -> Self {
        self.solver = Some(solver);
        self
    }

    /// Supplies a custom [`Ledger`] backend (takes precedence over [`Self::state_file`]).
    #[must_use]
    pub fn with_ledger(mut self, ledger: Arc<dyn Ledger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Opens the Tier 3 escape hatch to mutate mitigation, launch, clock, or wire settings.
    #[must_use]
    pub fn advanced<F>(mut self, configure: F) -> Self
    where
        F: FnOnce(&mut StealthAdvancedConfig),
    {
        configure(&mut self.advanced);
        self
    }

    /// Alias for [`Self::build`].
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] if validation, proxy parsing, ledger opening, or leg startup fails.
    pub async fn start(self) -> Result<StealthSession, HybridError> {
        Box::pin(self.build()).await
    }

    /// Validates every queued setting and starts the [`StealthSession`].
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] when proxy specs, country codes, state files, wire formats,
    /// HTTP options, or initial session legs cannot be initialized.
    #[tracing::instrument(skip_all)]
    pub async fn build(self) -> Result<StealthSession, HybridError> {
        let preset = self.preset;
        let HybridParts {
            mut builder,
            ledger,
            state_file,
        } = self.into_hybrid_parts()?;
        if let Some(ledger) = Box::pin(resolve_ledger(ledger, state_file)).await? {
            builder = builder.ledger(ledger);
        }
        let hybrid = Box::pin(builder.build()).await?;
        Ok(StealthSession { hybrid, preset })
    }

    fn into_hybrid_parts(self) -> Result<HybridParts, HybridError> {
        let mut builder = HybridSession::builder()
            .proxy_rotation(self.advanced.proxy_rotation)
            .escalation_mode(self.escalation)
            .script_options(self.advanced.script_options)
            .http_session_options(self.advanced.http_options)
            .mitm_options(self.advanced.mitm_options);

        if let Some(browser) = self.browser {
            builder = builder.browser(browser);
        }
        builder = apply_proxies(builder, self.pending_proxies, self.proxy_pool)?;
        if let Some((calls, window)) = self.rate_limit {
            builder = builder.rate_limit(calls, window);
        }
        if let Some(launch) = self.advanced.launch_options {
            builder = builder.launch_options(launch);
        }
        if let Some(headless) = self.headless {
            builder = builder.headless(headless)?;
        }
        if let Some(launcher) = self.advanced.launcher {
            builder = builder.launcher(move |opts| {
                let inner = launcher.clone();
                async move { inner.launch(opts).await.map_err(SeleniumBaseError::from) }
            });
        }
        #[cfg(feature = "webdriver")]
        if let Some(config) = self.advanced.browser_config {
            builder = builder.browser_config(config);
        }
        if let Some(mitigation) = self.advanced.mitigation {
            builder = builder.mitigation(mitigation);
        }
        if let Some(attempts) = self.advanced.max_challenge_attempts {
            builder = builder.max_challenge_attempts(attempts);
        }
        if let Some(policy) = self.advanced.escalation_override {
            builder = builder.escalation_policy(policy);
        }
        if let Some(sink) = self.advanced.event_sink {
            builder = builder.event_sink(sink);
        }
        if let Some(geo) = self.advanced.geo_resolver {
            builder = builder.geo_resolver(geo);
        }
        if let Some(seed) = self.advanced.seed {
            builder = builder.seed(seed);
        }
        if let Some(identity) = self.advanced.identity {
            builder = builder.identity(identity);
        }
        if let Some(clock) = self.advanced.clock {
            builder = builder.clock(clock);
        }
        if let Some(fingerprint) = self.fingerprint {
            builder = builder.fingerprint(fingerprint);
        }
        if let Some(jar) = self.cookie_jar {
            builder = builder.cookie_jar(jar);
        }
        if let Some(solver) = self.solver {
            builder = builder.puzzle_solver(solver);
        }
        for provider in self.evasion_providers {
            builder = builder.evasion_provider(provider);
        }
        if let Some(format) =
            resolve_wire_format(self.wire_format, self.advanced.wire_profile_source)?
        {
            builder = builder.wire_format(format);
        }
        Ok(HybridParts {
            builder,
            ledger: self.ledger,
            state_file: self.state_file,
        })
    }
}

struct HybridParts {
    builder: HybridSessionBuilder,
    ledger: Option<Arc<dyn Ledger>>,
    state_file: Option<PathBuf>,
}

fn apply_proxies(
    mut builder: HybridSessionBuilder,
    pending: Vec<PendingProxy>,
    pool: Option<ProxyPool>,
) -> Result<HybridSessionBuilder, HybridError> {
    if let Some(pool) = pool {
        builder = builder.proxy_pool(pool);
    }
    for entry in pending {
        match entry.country {
            Some(country) => {
                let code = country?;
                builder = builder.geo_proxy(&entry.spec, code)?;
            }
            None => {
                builder = builder.proxy(&entry.spec)?;
            }
        }
    }
    Ok(builder)
}

fn resolve_wire_format(
    explicit: Option<WireFormat>,
    source: WireProfileSource,
) -> Result<Option<WireFormat>, HybridError> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    match source {
        WireProfileSource::Auto => Ok(None),
        WireProfileSource::Measured(browser, os) => Ok(Some(WireFormat::for_system(browser, os)?)),
        WireProfileSource::Custom(format) => Ok(Some(*format)),
    }
}

async fn resolve_ledger(
    explicit: Option<Arc<dyn Ledger>>,
    state_file: Option<PathBuf>,
) -> Result<Option<Arc<dyn Ledger>>, HybridError> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    let Some(path) = state_file else {
        return Ok(None);
    };
    let path_for_err = path.clone();
    let store = tokio::task::spawn_blocking(move || JsonLedger::open(path))
        .await
        .map_err(|error| LedgerError::Io {
            path: path_for_err,
            source: io::Error::other(error),
        })??;
    Ok(Some(Arc::new(store)))
}
