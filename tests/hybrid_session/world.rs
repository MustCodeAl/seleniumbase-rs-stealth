//! The scripted world the session tests run in: the shop, a launcher of scripted browsers, a clock
//! the test moves, and the sinks that record what the session did.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs_stealth::identity::fingerprint::{Fingerprint, OsType};
use seleniumbase_rs_stealth::network::proxy::geo::CountryCode;
use seleniumbase_rs_stealth::network::spec::measurement;
use seleniumbase_rs_stealth::session::challenge::mitigation::{FetchKind, MitigationPolicy};
use seleniumbase_rs_stealth::session::hybrid::{
    DEFAULT_ATTEMPTS, HybridSession, HybridSessionBuilder,
};
use seleniumbase_rs_stealth::session::ledger::events::{CollectingEventSink, SessionEvent};
use seleniumbase_rs_stealth::session::ledger::state::InMemoryLedger;
use seleniumbase_rs_stealth::session::passport::policy::Escalation;

use crate::browser::ScriptedLauncher;
use crate::site::ChallengeSite;

/// The seed of the first profile in the tests.
pub const SEED: u64 = 7;

/// How long a solve is waited for in a test that expects it to fail.
pub const BRIEF_SOLVE: Duration = Duration::from_millis(80);

/// How long a solve is waited for in a test that expects it to work.
const PATIENT_SOLVE: Duration = Duration::from_secs(20);

/// The default mitigation policy, with its solve options waiting `verify` for a result. The
/// attempts are the session's own default, so a test that sets none sees what a session does.
fn policy_with(verify: Duration) -> MitigationPolicy {
    let base = MitigationPolicy::default();
    MitigationPolicy {
        max_challenge_attempts: DEFAULT_ATTEMPTS,
        solve: base.solve.clone().verify_timeout(verify),
        ..base
    }
}

/// The policy of a test that expects a solve to fail.
pub fn brief_policy() -> MitigationPolicy {
    policy_with(BRIEF_SOLVE)
}

/// The policy of a test that expects a solve to work.
fn patient_policy() -> MitigationPolicy {
    policy_with(PATIENT_SOLVE)
}

/// The Chrome major the measured TLS and HTTP/2 of macOS belong to.
pub fn measured_major() -> u32 {
    measurement::get(Browser::Chrome, OsType::Macos)
        .expect("macOS is measured")
        .major
}

/// A fingerprint claiming the measured Chrome on macOS.
pub fn fingerprint(seed: u64) -> Fingerprint {
    Fingerprint::randomized_with_major(OsType::Macos, seed, measured_major())
}

/// A country code that is known to be valid.
pub fn country(code: &str) -> CountryCode {
    CountryCode::try_new(code).expect("a valid country code")
}

/// The instant the fake session clock starts at: 2026-09-21T00:00:00Z, in Unix seconds.
const START: u64 = 1_790_000_000;

/// The seconds since the Unix epoch the fake session clock starts at.
fn system_now() -> u64 {
    START
}

/// Everything a test needs to run a session and look at what it did.
pub struct World {
    pub site: ChallengeSite,
    pub launcher: Arc<ScriptedLauncher>,
    pub sink: CollectingEventSink,
    pub store: InMemoryLedger,
    pub clock: Arc<AtomicU64>,
}

impl World {
    /// A shop, and browsers that report the measured Chrome.
    pub async fn new() -> Self {
        let site = ChallengeSite::start().await;
        let clock = Arc::new(AtomicU64::new(system_now()));
        let product = format!("Chrome/{}.0.8059.40", measured_major());
        let launcher = Arc::new(ScriptedLauncher::new(
            product,
            site.token_source(),
            Arc::clone(&clock),
        ));
        Self {
            site,
            launcher,
            sink: CollectingEventSink::new(),
            store: InMemoryLedger::new(),
            clock,
        }
    }

    /// A builder wired to this world: the scripted launcher, the shop's authority trusted by both
    /// legs, the clock, the sinks, and the profile of the seed.
    pub fn session(&self) -> HybridSessionBuilder {
        let clock = Arc::clone(&self.clock);
        let launcher = Arc::clone(&self.launcher);
        HybridSession::builder()
            .launcher(move |options| {
                let launcher = Arc::clone(&launcher);
                async move { launcher.launch(options) }
            })
            .event_sink(Arc::new(self.sink.clone()))
            .ledger(Arc::new(self.store.clone()))
            .clock(Arc::new(move || clock.load(Ordering::SeqCst)))
            .http_session_options(self.site.http_session_options())
            .mitm_options(self.site.mitm_options())
            .fingerprint(fingerprint(SEED))
            .mitigation(patient_policy())
    }

    /// Moves the session's clock forward.
    pub fn advance(&self, seconds: u64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    /// The names of the events so far, oldest first.
    pub fn names(&self) -> Vec<&'static str> {
        self.sink.events().iter().map(SessionEvent::name).collect()
    }

    /// The changes of mode so far, oldest first.
    pub fn changes(&self) -> Vec<(FetchKind, FetchKind, Escalation)> {
        self.sink
            .events()
            .into_iter()
            .filter_map(|event| match event {
                SessionEvent::FetchKindChanged { from, to, reason } => Some((from, to, reason)),
                _ => None,
            })
            .collect()
    }
}
