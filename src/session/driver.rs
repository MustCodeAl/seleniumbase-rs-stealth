//! Shared session wiring, builder state, clock, egress selection, cooldowns, and mitigation
//! decision helpers reused by [`CdpSession`](super::cdp_session::CdpSession),
//! [`HybridSession`](super::hybrid::HybridSession), and [`HttpSession`](super::http::HttpSession).

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::config::proxy_list::{ProxyOutcome, RotationStrategy};
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};

use crate::identity::fingerprint::{Fingerprint, OsType};
#[cfg(feature = "network")]
use crate::network::proxy::geo::CountryCode;
use crate::network::proxy::geo::{GeoResolver, StaticGeoResolver};
use crate::network::proxy::pool::ProxyPool;
#[cfg(feature = "network")]
use crate::network::proxy::route::ProxyRouteError;
use crate::network::proxy::route::{ProxyKey, ProxyRoute};
use crate::session::cdp::Target;
use crate::session::challenge::detect::{ChallengeKind, Detection};
use crate::session::challenge::mitigation::{
    AttemptContext, FetchKind, GiveUpReason, Mitigation, MitigationPolicy,
};
use crate::session::error::SessionError;
use crate::session::io::tracing_sink::TracingEventSink;
use crate::session::ledger::events::{EventSink, SessionEvent};
use crate::session::ledger::state::{InMemoryLedger, Ledger, SiteRecord};
use crate::session::pace::SiteLimits;
use crate::session::solver::CaptchaPuzzleSolver;

/// Starts a browser for a [`CdpSession`](super::cdp_session::CdpSession) or a stealth session: a
/// launch closure, as core's `BrowserPool::with_launcher` takes.
///
/// The scraper starts a browser when it is built and again when it rotates its fingerprint. The
/// default is core's [`Browser::launch`]; another closure can start a different build,
/// reuse a browser, or hand out a scripted one in a test.
#[derive(Clone)]
pub struct Launcher(Arc<LaunchFn>);

/// The closure a [`Launcher`] holds, its future boxed.
type LaunchFn = dyn Fn(LaunchOptions) -> Pin<Box<dyn Future<Output = Result<Browser, SeleniumBaseError>> + Send>>
    + Send
    + Sync;

impl Launcher {
    /// A launcher that calls `launch`, a closure from the launch options to a browser.
    pub fn new<F, Fut>(launch: F) -> Self
    where
        F: Fn(LaunchOptions) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Browser, SeleniumBaseError>> + Send + 'static,
    {
        Self(Arc::new(move |options| Box::pin(launch(options))))
    }

    /// Starts a browser with `options`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when no browser can be started or controlled.
    pub async fn launch(&self, options: LaunchOptions) -> Result<Browser, SessionError> {
        Ok((self.0)(options).await?)
    }
}

impl Default for Launcher {
    /// Core's [`Browser::launch`].
    fn default() -> Self {
        Self::new(|options: LaunchOptions| async move { Browser::launch(options).await })
    }
}

impl fmt::Debug for Launcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Launcher")
    }
}

/// Tells a session the time, in seconds since the Unix epoch. Tests replace it.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system clock, in seconds since the Unix epoch.
#[must_use]
pub(crate) fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    })
}

/// A seed from the operating system's randomness.
#[must_use]
pub(crate) fn random_seed() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// Derives the next deterministic fingerprint seed from `from_seed`.
#[must_use]
pub(crate) fn next_seed(from_seed: u64) -> u64 {
    Rng::new(from_seed).next_u64()
}

/// The operating system this machine runs, as the persona of a real browser on it.
#[must_use]
pub(crate) const fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

/// How an egress proxy fared, by what the site answered.
#[must_use]
pub(crate) const fn outcome_of(kind: ChallengeKind) -> ProxyOutcome {
    match kind {
        ChallengeKind::Clear => ProxyOutcome::Success,
        ChallengeKind::Blocked => ProxyOutcome::Blocked,
        _ => ProxyOutcome::Challenged,
    }
}

/// Milliseconds since `started`, saturating at `u64::MAX`.
#[must_use]
pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    saturating_ms(started.elapsed())
}

/// `elapsed` in milliseconds, saturating at `u64::MAX`.
#[must_use]
pub(crate) fn saturating_ms(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// Parses `(spec, country)` proxy pairs and appends them to `egresses`.
#[cfg(feature = "network")]
pub(crate) fn push_geo_proxies<I, S>(
    egresses: &mut Vec<ProxyRoute>,
    proxies: I,
) -> Result<(), ProxyRouteError>
where
    I: IntoIterator<Item = (S, CountryCode)>,
    S: AsRef<str>,
{
    for (spec, country) in proxies {
        egresses.push(ProxyRoute::parse(spec.as_ref(), Some(country))?);
    }
    Ok(())
}

/// Picks the next egress route from `pool`, excluding `current` when set.
pub(crate) fn pick_next_egress(
    pool: Option<&ProxyPool>,
    current: Option<&ProxyKey>,
    site: Option<&str>,
    now: u64,
) -> Result<ProxyRoute, SessionError> {
    let pool = pool.ok_or(SessionError::NoProxyLeft)?;
    let picked = match current {
        Some(active) => pool.pick_other(active, site, now),
        None => pool.pick(site, now),
    };
    picked.ok_or(SessionError::NoProxyLeft)
}

/// Builds the error for a policy that stopped: an unpassed challenge is [`SessionError::Unsolved`].
#[must_use]
pub(super) fn give_up(
    target: &Target,
    detection: &Detection,
    reason: GiveUpReason,
    attempts: u32,
) -> SessionError {
    let passable = matches!(
        detection.kind,
        ChallengeKind::JsChallenge | ChallengeKind::Interactive
    );
    if reason == GiveUpReason::AttemptsExhausted && passable {
        return SessionError::Unsolved {
            url: target.redacted.clone(),
            kind: detection.kind,
            attempts,
        };
    }
    SessionError::GaveUp {
        url: target.redacted.clone(),
        reason,
    }
}

/// Tracks a challenge solved during a fetch loop so elapsed solve duration can be reported.
pub(crate) struct Solved {
    pub(crate) kind: ChallengeKind,
    pub(crate) since: Instant,
}

/// Shared ports and runtime settings fixed when a browser-capable session is built.
pub(crate) struct SessionDriver {
    pub(crate) browser: BrowserName,
    pub(crate) launch: LaunchOptions,
    pub(crate) launcher: Launcher,
    pub(crate) store: Arc<dyn Ledger>,
    pub(crate) sink: Arc<dyn EventSink>,
    pub(crate) geo: Arc<dyn GeoResolver>,
    pub(super) limits: Option<SiteLimits>,
    pub(crate) puzzle_solver: Option<Arc<dyn CaptchaPuzzleSolver>>,
    pub(crate) clock: Clock,
}

impl SessionDriver {
    /// Current Unix timestamp in seconds from the configured clock.
    #[must_use]
    pub(crate) fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Emits `event` to the configured [`EventSink`].
    pub(crate) fn emit(&self, event: &SessionEvent) {
        self.sink.emit(event);
    }

    /// Enforces per-site pacing if rate limits were configured.
    pub(crate) async fn acquire_limit(&self, site: &str) {
        if let Some(limits) = &self.limits {
            limits.acquire(site).await;
        }
    }

    /// Loads `site`'s ledger record and rejects immediately with [`SessionError::CoolingDown`] if
    /// an active cooldown has not expired yet.
    pub(crate) async fn load_site_or_cooldown(
        &self,
        site: &str,
    ) -> Result<SiteRecord, SessionError> {
        let state = self
            .store
            .get(site)
            .await?
            .unwrap_or_else(|| SiteRecord::new(site));
        let now = self.now();
        if let Some(until) = state.cooldown_until.filter(|until| now < *until) {
            return Err(SessionError::CoolingDown {
                site: site.to_owned(),
                until,
            });
        }
        Ok(state)
    }

    /// Persists `state` back to the configured [`Ledger`].
    pub(crate) async fn save_site(&self, state: SiteRecord) -> Result<(), SessionError> {
        self.store.put(state).await?;
        Ok(())
    }

    /// Starts a cooldown on `state`, emits [`SessionEvent::CooldownStarted`], and returns the
    /// matching [`SessionError::CoolingDown`].
    pub(super) fn start_cooldown(
        &self,
        target: &Target,
        state: &mut SiteRecord,
        until: u64,
    ) -> SessionError {
        state.start_cooldown(until);
        self.emit(&SessionEvent::CooldownStarted {
            site: target.site.clone(),
            until,
        });
        SessionError::CoolingDown {
            site: target.site.clone(),
            until,
        }
    }

    /// Evaluates `policy` for a browser-mode load and emits [`SessionEvent::ActionChosen`].
    #[must_use]
    pub(super) fn decide_browser_action(
        &self,
        policy: &MitigationPolicy,
        target: &Target,
        state: &SiteRecord,
        detection: &Detection,
        attempt: u32,
        can_rotate_proxy: bool,
    ) -> Mitigation {
        let context = AttemptContext {
            attempt,
            fetch_kind: FetchKind::Browser,
            consecutive_challenges: state.consecutive_challenges,
            can_rotate_proxy,
            can_escalate: false,
            now: self.now(),
        };
        let action = policy.decide(detection, &context);
        self.emit(&SessionEvent::ActionChosen {
            site: target.site.clone(),
            action,
        });
        action
    }

    /// Emits [`SessionEvent::ChallengeSolved`] if `solved` recorded an earlier solve step.
    pub(super) fn emit_challenge_solved(
        &self,
        target: &Target,
        attempts: u32,
        solved: Option<&Solved>,
    ) {
        if let Some(solved) = solved {
            self.emit(&SessionEvent::ChallengeSolved {
                url: target.redacted.clone(),
                kind: solved.kind,
                attempts,
                elapsed_ms: elapsed_ms(solved.since),
            });
        }
    }
}

/// Startup settings consumed once while assembling a session.
pub(crate) struct SessionStart {
    pub(crate) browser: Option<BrowserName>,
    pub(crate) egresses: Vec<ProxyRoute>,
    pub(crate) rotation: RotationStrategy,
    pub(crate) attempts: Option<u32>,
    pub(crate) fingerprint: Option<Fingerprint>,
    pub(crate) seed: u64,
}

/// Shared builder state embedded by [`CdpSessionBuilder`](super::cdp_session::CdpSessionBuilder)
/// and [`HybridSessionBuilder`](super::hybrid::HybridSessionBuilder).
pub(crate) struct SessionDriverBuilder {
    pub(crate) browser: Option<BrowserName>,
    pub(crate) launch: LaunchOptions,
    pub(crate) launcher: Option<Launcher>,
    pub(crate) egresses: Vec<ProxyRoute>,
    pub(crate) rotation: RotationStrategy,
    pub(crate) attempts: Option<u32>,
    pub(crate) store: Option<Arc<dyn Ledger>>,
    pub(crate) sink: Option<Arc<dyn EventSink>>,
    pub(crate) geo: Option<Arc<dyn GeoResolver>>,
    pub(crate) limits: Option<(usize, Duration)>,
    pub(crate) puzzle_solver: Option<Arc<dyn CaptchaPuzzleSolver>>,
    pub(crate) seed: Option<u64>,
    pub(crate) fingerprint: Option<Fingerprint>,
    pub(crate) clock: Option<Clock>,
}

impl Default for SessionDriverBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionDriverBuilder {
    pub(crate) fn new() -> Self {
        Self {
            browser: None,
            launch: LaunchOptions::default(),
            launcher: None,
            egresses: Vec::new(),
            rotation: RotationStrategy::RoundRobin,
            attempts: None,
            store: None,
            sink: None,
            geo: None,
            limits: None,
            puzzle_solver: None,
            seed: None,
            fingerprint: None,
            clock: None,
        }
    }

    pub(crate) fn set_launcher<F, Fut>(&mut self, launch: F)
    where
        F: Fn(LaunchOptions) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Browser, SeleniumBaseError>> + Send + 'static,
    {
        self.launcher = Some(Launcher::new(launch));
    }

    /// Resolves defaults into a fixed [`SessionDriver`] and one-shot [`SessionStart`].
    pub(crate) fn into_parts(self) -> (SessionDriver, SessionStart) {
        let driver = SessionDriver {
            browser: self.browser.unwrap_or(BrowserName::Chrome),
            launch: self.launch,
            launcher: self.launcher.unwrap_or_default(),
            store: self
                .store
                .unwrap_or_else(|| Arc::new(InMemoryLedger::new())),
            sink: self.sink.unwrap_or_else(|| Arc::new(TracingEventSink)),
            geo: self.geo.unwrap_or_else(|| Arc::new(StaticGeoResolver)),
            limits: self
                .limits
                .map(|(calls, window)| SiteLimits::new(calls, window)),
            puzzle_solver: self.puzzle_solver,
            clock: self.clock.unwrap_or_else(system_clock),
        };
        let start = SessionStart {
            browser: self.browser,
            egresses: self.egresses,
            rotation: self.rotation,
            attempts: self.attempts,
            fingerprint: self.fingerprint,
            seed: self.seed.unwrap_or_else(random_seed),
        };
        (driver, start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::challenge::detect::ChallengeEvidence;
    use crate::session::ledger::events::CollectingEventSink;

    #[test]
    fn shared_driver_helpers_handle_clock_outcomes_cooldowns_and_egress() {
        assert!((system_clock())() > 1_700_000_000);
        assert_eq!(outcome_of(ChallengeKind::Clear), ProxyOutcome::Success);
        assert_eq!(outcome_of(ChallengeKind::Blocked), ProxyOutcome::Blocked);
        assert_eq!(
            outcome_of(ChallengeKind::JsChallenge),
            ProxyOutcome::Challenged
        );
        assert_eq!(saturating_ms(Duration::from_millis(42)), 42);
        assert_eq!(saturating_ms(Duration::MAX), u64::MAX);
        assert_ne!(next_seed(7), 7);
        assert!(pick_next_egress(None, None, None, 0).is_err());

        let sink = Arc::new(CollectingEventSink::new());
        let mut builder = SessionDriverBuilder::new();
        builder.sink = Some(Arc::clone(&sink) as Arc<dyn EventSink>);
        builder.clock = Some(Arc::new(|| 1_000));
        let (driver, _start) = builder.into_parts();
        let target = Target::parse("https://shop.example/item").expect("valid target");
        let mut record = SiteRecord::new(&target.site);
        let err = driver.start_cooldown(&target, &mut record, 1_500);
        assert!(matches!(
            err,
            SessionError::CoolingDown { until: 1_500, .. }
        ));
        assert_eq!(record.cooldown_until, Some(1_500));
        assert_eq!(sink.events().len(), 1);

        let detection = Detection {
            kind: ChallengeKind::Interactive,
            evidence: ChallengeEvidence::default(),
        };
        assert!(matches!(
            give_up(&target, &detection, GiveUpReason::AttemptsExhausted, 3),
            SessionError::Unsolved { attempts: 3, .. }
        ));
    }
}
