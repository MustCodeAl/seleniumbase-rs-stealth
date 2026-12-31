//! Auto-defaulting policy enums for progressive-disclosure network, MITM, and session config.

use seleniumbase_rs::browser::config::Browser;

pub use crate::identity::fingerprint::Http3Policy;
use crate::identity::fingerprint::OsType;
use crate::network::wire::WireFormat;

/// Controls QUIC / HTTP/3 interception inside [`MitmProxy`](crate::network::mitm::MitmProxy).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QuicMitmPolicy {
    /// Enable Rama QUIC/HTTP/3 MITM interception when UDP binds cleanly and omit
    /// `--disable-quic` from Chrome launch flags; fall back to TCP-only (`--disable-quic`)
    /// if UDP interception cannot start.
    #[default]
    Auto,
    /// Require QUIC/HTTP/3 interception and fail proxy startup if UDP binding fails.
    Required,
    /// Intercept TCP only and always pass `--disable-quic` to Chrome.
    Disabled,
}

/// Selects where a session obtains its TLS, HTTP/2, HTTP/3, and header wire profile.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub enum WireProfileSource {
    /// Match the installed browser's major version from measured tables, falling back to
    /// Rama's embedded browser profile database when compiled with `embedded-profiles`.
    #[default]
    Auto,
    /// Pin to a specific measured `(Browser, OsType)` table entry.
    Measured(Browser, OsType),
    /// Use a caller-supplied custom [`WireFormat`] (e.g., custom JA4 / Akamai / headers).
    Custom(Box<WireFormat>),
}

/// Controls which destination IP ranges and hostnames [`MitmProxy`](crate::network::mitm::MitmProxy)
/// and [`HttpSession`](crate::session::HttpSession) redirects may reach.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetworkAccess {
    /// SSRF-safe default: permit only public internet addresses; block `localhost`, loopback,
    /// RFC 1918 private ranges, link-local, CGNAT, multicast, and cloud metadata IPs.
    #[default]
    PublicOnly,
    /// Permit private and loopback destinations (useful for localhost testing and staging).
    AllowPrivate,
    /// Permit public addresses plus an explicit list of allowed hostnames or CIDR ranges.
    AllowList(Vec<String>),
}

impl NetworkAccess {
    /// Returns `true` when arbitrary private/loopback destinations are permitted.
    #[must_use]
    pub const fn allows_all_private(&self) -> bool {
        matches!(self, Self::AllowPrivate)
    }

    /// Returns `true` if `host` is explicitly listed in [`Self::AllowList`].
    #[must_use]
    pub fn is_explicitly_allowed(&self, host: &str) -> bool {
        match self {
            Self::AllowPrivate => true,
            Self::PublicOnly => false,
            Self::AllowList(entries) => {
                entries.iter().any(|entry| entry.eq_ignore_ascii_case(host))
            }
        }
    }
}

/// Editable starting-point presets shared across `StealthLayer` and `StealthSession`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StealthPreset {
    /// HTTP-first (auto H3/H2/H1), balanced JS masking, lazy browser only on hard challenges.
    Fast,
    /// Coherent measured TLS/H2/H3 + `UnknownValues::Preserve`, auto geo-alignment,
    /// automatic challenge escalation and pacing.
    #[default]
    Balanced,
    /// Full 42-surface JS masking, QUIC MITM, strict SSRF guard, and automatic proxy
    /// rotation on anti-bot vendor blocks.
    Strict,
}
