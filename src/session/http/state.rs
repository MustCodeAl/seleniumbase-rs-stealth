//! Shared runtime state and resource bounds held inside [`HttpSession`](super::HttpSession).

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::cookies::SessionJar;
use super::options::Clock;
use crate::network::http3::Http3Mode;
use crate::network::http3::alt_svc::AltSvcCache;
use crate::network::proxy::route::ProxyRoute;
use crate::network::wire::{WireFormat, WireProtocol};
use crate::session::ledger::events::{EventSink, SessionEvent};
use crate::session::pace::SiteLimits;

/// The most origins whose protocol is remembered. Past it the table starts over.
pub(super) const MAX_REMEMBERED_ORIGINS: usize = 1024;

/// The bounds a request is held to.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    pub(super) timeout: Duration,
    pub(super) max_body_bytes: usize,
    pub(super) max_request_bytes: usize,
    pub(super) max_redirects: usize,
    pub(super) follow_redirects: bool,
}

/// What the clones of a session share.
pub(super) struct Inner {
    pub(super) client: wreq::Client,
    pub(super) profile: WireFormat,
    pub(super) jar: SessionJar,
    pub(super) egress: Option<ProxyRoute>,
    pub(super) limits: Limits,
    pub(super) pacer: Option<SiteLimits>,
    pub(super) sink: Arc<dyn EventSink>,
    pub(super) clock: Clock,
    /// The protocol each origin settled on, so the next request carries the headers of that
    /// protocol (the `priority` header is for HTTP/2 only).
    pub(super) protocols: Mutex<HashMap<String, WireProtocol>>,
    #[cfg_attr(
        not(feature = "http3"),
        allow(dead_code, reason = "forwarded to Http3Options when http3 is enabled")
    )]
    pub(super) resolve: Vec<(String, SocketAddr)>,
    #[cfg_attr(
        not(feature = "http3"),
        allow(dead_code, reason = "forwarded to Http3Options when http3 is enabled")
    )]
    pub(super) root_cert_der: Option<PathBuf>,
    #[cfg_attr(
        not(feature = "http3"),
        allow(
            dead_code,
            reason = "checked by HTTP/3 bypass logic when http3 is enabled"
        )
    )]
    pub(super) bypass: Vec<String>,
    pub(super) http3_mode: Http3Mode,
    #[cfg_attr(
        not(feature = "http3"),
        allow(
            dead_code,
            reason = "forwarded to AltSvcCache cooldown when http3 is enabled"
        )
    )]
    pub(super) http3_cooldown: Duration,
    #[cfg_attr(
        not(feature = "http3"),
        allow(
            dead_code,
            reason = "forwarded to Http3Options::program when http3 is enabled"
        )
    )]
    pub(super) http3_helper: Option<PathBuf>,
    pub(super) alt_svc: AltSvcCache,
    #[cfg(feature = "http3")]
    pub(super) http3_pools:
        Mutex<HashMap<crate::network::http3::Http3Options, crate::network::http3::Http3Pool>>,
}

impl Inner {
    /// Reads the session clock.
    pub(super) fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Sends `event` to the sink without blocking.
    pub(super) fn emit(&self, event: &SessionEvent) {
        self.sink.emit(event);
    }

    /// The session's request bounds.
    pub(super) fn limits(&self) -> &Limits {
        &self.limits
    }
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inner")
            .field("profile", &self.profile)
            .field("cookies", &self.jar.len())
            .field("egress", &self.egress.as_ref().map(ProxyRoute::key))
            .finish_non_exhaustive()
    }
}
