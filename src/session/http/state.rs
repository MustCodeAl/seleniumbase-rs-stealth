//! Shared runtime state and resource bounds held inside [`HttpSession`](super::HttpSession).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::cookies::SessionJar;
use super::options::Clock;
use crate::network::policy::{Http3Policy, NetworkAccess};
use crate::network::proxy::route::ProxyRoute;
use crate::network::wire::{WireClient, WireFormat, WireProtocol};
use crate::session::ledger::events::{EventSink, SessionEvent};
use crate::session::pace::SiteLimits;

pub(super) const MAX_REMEMBERED_ORIGINS: usize = 1024;

#[derive(Clone, Debug)]
pub(super) struct Limits {
    pub(super) timeout: Duration,
    pub(super) max_body_bytes: usize,
    pub(super) max_request_bytes: usize,
    pub(super) max_redirects: usize,
    pub(super) follow_redirects: bool,
    pub(super) network_access: NetworkAccess,
}

pub(super) struct Inner {
    pub(super) client: WireClient,
    pub(super) profile: WireFormat,
    pub(super) jar: SessionJar,
    pub(super) egress: Option<ProxyRoute>,
    pub(super) limits: Limits,
    pub(super) pacer: Option<SiteLimits>,
    pub(super) sink: Arc<dyn EventSink>,
    pub(super) clock: Clock,
    pub(super) protocols: Mutex<HashMap<String, WireProtocol>>,
    pub(super) bypass: Vec<String>,
    pub(super) http3: Http3Policy,
}

impl Inner {
    pub(super) fn now(&self) -> u64 {
        (self.clock)()
    }

    pub(super) fn emit(&self, event: &SessionEvent) {
        self.sink.emit(event);
    }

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
            .field("bypass", &self.bypass)
            .field("http3", &self.http3)
            .finish_non_exhaustive()
    }
}
