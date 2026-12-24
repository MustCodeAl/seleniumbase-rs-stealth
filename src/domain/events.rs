//! Pure session events, challenges, mitigation decisions, and error types (`session`).
//!
//! Shared foundation below `network` and `session` so transport and session layers can record events
//! and propagate [`SessionError`] without circular dependencies.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::proxy::{GeoError, ProxyKey, ProxyRouteError, RedactedUrl};
use crate::identity::fingerprint::FingerprintError;
use crate::sync::locked;
use seleniumbase_rs::{ErrorKind, SeleniumBaseError};

/// A bot-protection vendor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProtectionVendor {
    /// Cloudflare (Turnstile and the JavaScript challenge).
    Cloudflare,
    DataDome,
    /// `PerimeterX` (HUMAN).
    PerimeterX,
    /// Akamai Bot Manager.
    Akamai,
    /// Imperva (Incapsula).
    Imperva,
    Kasada,
    AwsWaf,
    /// `GeeTest` v3 / v4 interactive CAPTCHA.
    GeeTest,
}

/// What a response asks of the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ChallengeKind {
    /// The page is not a challenge.
    Clear,
    /// A script must run and answer before the page is real.
    JsChallenge,
    /// A widget the user, or a solver, must complete.
    Interactive,
    /// The site refuses the client outright.
    Blocked,
    /// The site asks the client to slow down.
    RateLimited {
        /// Seconds to wait, from a `Retry-After` header that is a plain number of seconds. A
        /// date in that header is not read.
        retry_after_secs: Option<u64>,
    },
}

impl ChallengeKind {
    /// How strong a verdict is, for choosing between markers: an interactive page outranks a
    /// script challenge, which outranks a plain block.
    pub(crate) const fn strength(self) -> u8 {
        match self {
            Self::Interactive => 3,
            Self::JsChallenge => 2,
            Self::Blocked => 1,
            Self::Clear | Self::RateLimited { .. } => 0,
        }
    }
}

/// How a request is being made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FetchKind {
    /// Through a real browser.
    Browser,
    /// Through plain HTTP requests with an impersonated client.
    Http,
}

/// What to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Mitigation {
    /// The response is real; use it.
    Proceed,
    /// Try again after the wait.
    Retry {
        /// How long to wait first.
        after: Duration,
    },
    /// Hand the request to the browser.
    Escalate,
    /// Let the browser solve the challenge and wait for the clearance.
    Solve,
    /// Leave through another egress.
    RotateProxy,
    /// Present a new browser profile.
    RotateFingerprint,
    /// Leave the site alone until the time given, in seconds since the Unix epoch.
    Cooldown {
        /// When the site may be tried again.
        until: u64,
    },
    /// Stop; the request failed.
    GiveUp(GiveUpReason),
}

/// A change of mode, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Escalation {
    /// Keep the mode.
    Stay,
    /// Go from HTTP to the browser.
    Escalate(EscalateReason),
    /// Go from the browser back to HTTP.
    Demote(DemoteReason),
}

/// Why a session goes to the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EscalateReason {
    /// A fetch met this challenge.
    Challenge(ChallengeKind),
    /// The clearance for the site ends soon, or has ended.
    ClearanceExpiring {
        /// Seconds left; zero once it has ended.
        remaining_secs: u64,
    },
    /// The policy requires a clearance and the identity has none for the site.
    NoClearance,
    /// The site's history says plain requests do not work.
    SiteNeedsBrowser,
    /// The caller asked for it.
    Manual,
}

/// Why a session goes back to HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DemoteReason {
    /// The browser solved a challenge and the identity holds the clearance.
    ChallengeSolved,
    /// The caller asked for it.
    Manual,
}

impl Escalation {
    /// The mode a session in `current` is in after this transition.
    #[must_use]
    pub fn resulting_kind(self, current: FetchKind) -> FetchKind {
        match self {
            Self::Stay => current,
            Self::Escalate(_) => FetchKind::Browser,
            Self::Demote(_) => FetchKind::Http,
        }
    }
}

/// Why the policy stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum GiveUpReason {
    /// The attempts allowed are used.
    AttemptsExhausted,
    /// The attempts allowed are used, and the last answer was an outright block.
    Blocked,
    /// Only a different egress could help, and there is none.
    NoEgressLeft,
}

/// Why a state store failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LedgerError {
    /// The file could not be read or written.
    #[error("cannot read or write the state file {}: {source}", .path.display())]
    Io {
        /// The state file.
        path: PathBuf,
        /// What the operating system said.
        #[source]
        source: io::Error,
    },
    /// The file is not valid state. It is left as it is, never reset.
    #[error("the state file {} is not valid: {source}", .path.display())]
    Corrupt {
        /// The state file.
        path: PathBuf,
        /// Where the parse failed.
        #[source]
        source: serde_json::Error,
    },
    /// The file was written with a layout this version does not know.
    #[error("the state file has schema {0}, which this version cannot read")]
    Schema(u32),
    /// The file is larger than a state file is allowed to be.
    #[error("the state file {} is larger than {limit} bytes", .path.display())]
    TooLarge {
        /// The state file.
        path: PathBuf,
        /// The most it may hold.
        limit: u64,
    },
}

/// Why an identity was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// The identity is used through an proxy other than the one that earned its clearances.
    #[error("the identity belongs to {} but the request leaves through {}", describe(.expected.as_ref()), describe(.found.as_ref()))]
    ProxyMismatch {
        /// The proxy the identity is bound to.
        expected: Option<ProxyKey>,
        /// The proxy the request would leave through.
        found: Option<ProxyKey>,
    },
    /// The identity was written with a layout this version does not know.
    #[error("the identity has schema {0}, which this version cannot read")]
    Schema(u32),
    /// The fingerprint, or the identity around it, is not coherent.
    #[error("the identity is not coherent: {}", .0.join("; "))]
    Incoherent(Vec<String>),
    /// The fingerprint could not be rebuilt without its proxy.
    #[error("the fingerprint cannot be built without its proxy: {0}")]
    Fingerprint(#[from] FingerprintError),
    /// The identity claims another browser version than the one measured.
    #[error(
        "the identity claims Chrome {identity} but the wire measurement was taken on Chrome {measured}"
    )]
    WireMeasurementMismatch {
        /// The major version the identity claims.
        identity: u32,
        /// The major version that was measured.
        measured: u32,
    },
}

/// The proxy as text for a message: `no proxy` or `scheme://host:port`.
fn describe(proxy: Option<&ProxyKey>) -> String {
    proxy.map_or_else(|| "no proxy".to_owned(), ToString::to_string)
}

/// The most events a [`CollectingEventSink`] keeps. Past it, the oldest is dropped for each new one.
pub const MAX_COLLECTED_EVENTS: usize = 10_000;

/// Something a scrape did or decided, with nothing secret in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SessionEvent {
    /// A request was answered.
    Request {
        /// The URL requested, redacted.
        url: RedactedUrl,
        /// The HTTP status of the answer.
        status: u16,
        /// How the request was made.
        fetch_kind: FetchKind,
        /// How long it took, in milliseconds.
        elapsed_ms: u64,
    },
    /// An answer was a challenge.
    ChallengeDetected {
        /// The URL requested, redacted.
        url: RedactedUrl,
        /// What the answer asked for.
        kind: ChallengeKind,
        /// The vendor behind it, when known.
        vendor: Option<ProtectionVendor>,
        /// How the request was made.
        fetch_kind: FetchKind,
    },
    /// A challenge was solved.
    ChallengeSolved {
        /// The URL requested, redacted.
        url: RedactedUrl,
        /// What the challenge was.
        kind: ChallengeKind,
        /// How many attempts it took.
        attempts: u32,
        /// How long it took, in milliseconds.
        elapsed_ms: u64,
    },
    /// The mitigation policy chose what to do next.
    ActionChosen {
        /// The site the decision is about.
        site: String,
        /// What was chosen.
        action: Mitigation,
    },
    /// The session moved between HTTP and the browser.
    FetchKindChanged {
        /// The mode it left.
        from: FetchKind,
        /// The mode it entered.
        to: FetchKind,
        /// Why.
        reason: Escalation,
    },
    /// The session now leaves through another egress.
    ProxyRotated {
        /// The egress it left, `None` for the direct connection.
        from: Option<ProxyKey>,
        /// The egress it entered, `None` for the direct connection.
        to: Option<ProxyKey>,
    },
    /// The session now presents another browser profile.
    FingerprintRotated {
        /// The noise seed of the profile it left.
        from_seed: u64,
        /// The noise seed of the profile it entered.
        to_seed: u64,
    },
    /// A clearance is about to end.
    ClearanceExpiring {
        /// The site the clearance is for.
        site: String,
        /// Seconds left.
        remaining_secs: u64,
    },
    /// A site is to be left alone for a while.
    CooldownStarted {
        site: String,
        /// When it may be tried again, in seconds since the Unix epoch.
        until: u64,
    },
    /// An identity was taken out of the session.
    IdentityExported {
        /// How many cookies it holds.
        cookies: usize,
    },
    /// An identity was put into the session.
    IdentityRestored {
        /// How many cookies it holds.
        cookies: usize,
    },
}

impl SessionEvent {
    /// The name of the variant in `snake_case`, the value of the `event` field when serialized.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Request { .. } => "request",
            Self::ChallengeDetected { .. } => "challenge_detected",
            Self::ChallengeSolved { .. } => "challenge_solved",
            Self::ActionChosen { .. } => "action_chosen",
            Self::FetchKindChanged { .. } => "fetch_kind_changed",
            Self::ProxyRotated { .. } => "proxy_rotated",
            Self::FingerprintRotated { .. } => "fingerprint_rotated",
            Self::ClearanceExpiring { .. } => "clearance_expiring",
            Self::CooldownStarted { .. } => "cooldown_started",
            Self::IdentityExported { .. } => "identity_exported",
            Self::IdentityRestored { .. } => "identity_restored",
        }
    }
}

/// Where scraper events go.
///
/// Implementations are shared between tasks and are called from the scrape's own path, so
/// [`emit`](Self::emit) must not block or do slow I/O.
pub trait EventSink: Send + Sync {
    /// Takes in one event.
    fn emit(&self, event: &SessionEvent);
}

/// A sink that drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _event: &SessionEvent) {}
}

/// A sink that keeps the newest [`MAX_COLLECTED_EVENTS`] events, for tests and short runs.
///
/// Clones share one list.
#[derive(Clone, Default)]
pub struct CollectingEventSink {
    events: Arc<Mutex<VecDeque<SessionEvent>>>,
}

impl CollectingEventSink {
    /// A sink with no events.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The events so far, oldest first.
    #[must_use]
    pub fn events(&self) -> Vec<SessionEvent> {
        locked(&self.events).iter().cloned().collect()
    }

    /// The events so far, oldest first, removed from the sink.
    #[must_use]
    pub fn take(&self) -> Vec<SessionEvent> {
        locked(&self.events).drain(..).collect()
    }

    /// How many events the sink holds.
    #[must_use]
    pub fn len(&self) -> usize {
        locked(&self.events).len()
    }

    /// Whether the sink holds no event.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for CollectingEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectingEventSink")
            .field("events", &self.len())
            .finish()
    }
}

impl EventSink for CollectingEventSink {
    fn emit(&self, event: &SessionEvent) {
        let mut events = locked(&self.events);
        if events.len() >= MAX_COLLECTED_EVENTS {
            events.pop_front();
        }
        events.push_back(event.clone());
    }
}

/// Why a scrape did not produce a page.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// A proxy spec was refused.
    #[error(transparent)]
    Proxy(#[from] ProxyRouteError),
    /// A country or locale could not be resolved.
    #[error(transparent)]
    Geo(#[from] GeoError),
    /// The per-site state could not be read or written.
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    /// An identity was refused.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// A fingerprint could not be built.
    ///
    /// A fingerprint is never changed once it is built; a change builds the next one, and the
    /// core refuses a combination that is not a fingerprint.
    #[error(transparent)]
    Fingerprint(#[from] FingerprintError),
    /// A challenge was met and the attempts allowed ran out before it was passed.
    #[error("a {kind:?} challenge at {url} was not passed in {attempts} attempts")]
    Unsolved {
        /// The URL that was requested, redacted.
        url: RedactedUrl,
        /// The challenge that stood in the way.
        kind: ChallengeKind,
        /// How many attempts were made.
        attempts: u32,
    },
    /// The mitigation policy stopped.
    #[error("gave up on {url}: {reason:?}")]
    GaveUp {
        /// The URL that was requested, redacted.
        url: RedactedUrl,
        /// Why the policy stopped.
        reason: GiveUpReason,
    },
    /// The site is to be left alone for a while, so it was not requested.
    #[error("{site} is to be left alone until {until} (seconds since the Unix epoch)")]
    CoolingDown {
        /// The site, as a registrable domain.
        site: String,
        /// When it may be tried again, in seconds since the Unix epoch.
        until: u64,
    },
    /// The browser could not load the page.
    #[error("navigation to {url} failed: {reason}")]
    Navigation {
        /// The URL that was requested, redacted.
        url: RedactedUrl,
        /// What the browser said.
        reason: String,
    },
    /// An egress change was asked for and there is no other egress to change to.
    #[error("no other egress is available")]
    NoProxyLeft,
    /// The browser failed in some other way.
    #[error(transparent)]
    Browser(SeleniumBaseError),
}

impl From<SeleniumBaseError> for SessionError {
    /// A navigation failure becomes [`SessionError::Navigation`], which holds the URL redacted;
    /// every other failure is wrapped as it is.
    fn from(error: SeleniumBaseError) -> Self {
        match error.kind() {
            ErrorKind::Navigation { url, reason } => Self::Navigation {
                url: RedactedUrl::new(url),
                reason: reason.clone(),
            },
            _ => Self::Browser(error),
        }
    }
}

impl From<SessionError> for SeleniumBaseError {
    /// A browser failure comes back as it was. Anything else becomes
    /// [`ErrorKind::Stealth`] with the message of the error, which holds no credential.
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Browser(inner) => inner,
            other => Self::stealth(other.to_string()),
        }
    }
}
