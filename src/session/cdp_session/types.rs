//! Data types returned and reported by [`CdpSession`](super::CdpSession).

use std::fmt;

use crate::network::CountryCode;
use crate::network::proxy::redact::RedactedUrl;
use crate::network::proxy::route::ProxyKey;
use crate::session::challenge::detect::{ChallengeKind, Detection};

/// Why the active egress (proxy or fingerprint) was rotated before a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RotationCause {
    /// Initial egress selected at session launch.
    #[default]
    Initial,
    /// Rotated by challenge mitigation policy after a block or challenge.
    ChallengeMitigation,
    /// Rotated mid-flow after an egress connection or transport failure.
    EgressFailure,
    /// Rotated due to rate-limiting signals.
    RateLimited,
    /// Rotated explicitly by the caller.
    Manual,
}

/// Per-response report describing which proxy, country, fingerprint seed, and
/// rotation cause served the request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct EgressReport {
    /// The proxy key that served the response, or `None` for direct egress.
    pub proxy: Option<ProxyKey>,
    /// Exit country code of the proxy, if known.
    pub country: Option<CountryCode>,
    /// Deterministic seed of the active fingerprint.
    pub fingerprint_seed: u64,
    /// Why the current egress was selected.
    pub rotation_cause: RotationCause,
}

/// A page fetched through a real browser.
#[derive(Clone)]
pub struct CdpFetch {
    /// The URL the browser ended on, after redirects.
    pub url: String,
    /// The HTTP status of the answer.
    pub status: u16,
    /// The response headers as (name, value) pairs.
    pub headers: Vec<(String, String)>,
    /// The rendered page, with the changes scripts made.
    pub body: String,
    /// What detection found. The kind is [`ChallengeKind::Clear`] for a page returned by a fetch.
    pub detection: Detection,
    /// How many loads the fetch took, counting from one.
    pub attempts: u32,
    /// The challenge that was solved on the way, if one was.
    pub solved: Option<ChallengeKind>,
    /// The proxy the page came through; `None` for the direct connection.
    pub proxy: Option<ProxyKey>,
    /// Per-response egress details (proxy, country, fingerprint seed, rotation cause).
    pub egress: EgressReport,
}

impl fmt::Debug for CdpFetch {
    /// The URL redacted, the body and headers counted: either can hold a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdpFetch")
            .field("url", &RedactedUrl::new(&self.url))
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("detection", &self.detection.kind)
            .field("attempts", &self.attempts)
            .field("solved", &self.solved)
            .field("proxy", &self.proxy)
            .field("egress", &self.egress)
            .finish()
    }
}
