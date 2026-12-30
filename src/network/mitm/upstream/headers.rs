//! Wire-leg memory and header spelling/formatting for the MITM upstream client.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use http::{HeaderName, HeaderValue};
use phantom::RequestHeader;

use crate::network::convert::HTTP2_FORBIDDEN_HEADERS;
use crate::network::spec::header_spec::RequestShape;
use crate::network::wire::{PRIORITY_HEADER, SEC_FETCH_DEST, WireFormat};

/// How `Host` is spelled on HTTP/1.1, where the client writes it first.
pub(super) const HOST_SPELLING: &str = "Host";
/// Header values `Debug` must never print.
const SENSITIVE: [&str; 2] = ["cookie", "authorization"];
/// How Chrome spells the fields of a WebSocket handshake that the measured lists may not hold
/// (Chromium's `websocket_handshake_constants`).
const WEBSOCKET_SPELLING: [&str; 9] = [
    "Connection",
    "Upgrade",
    "Pragma",
    "Cache-Control",
    "Origin",
    "Sec-WebSocket-Version",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Extensions",
    "Sec-WebSocket-Protocol",
];

/// The connection a request leaves on, which decides the spelling and the extra headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Leg {
    /// HTTP/2: lower-case names and the measured `priority`.
    Http2,
    /// HTTP/1.1: `Host` first and the measured spelling.
    Http1,
    /// A WebSocket handshake: HTTP/1.1, with Chrome's spelling of the handshake fields.
    WebSocket,
}

/// Bounded FIFO cache of negotiated wire legs per origin.
#[derive(Default)]
pub(super) struct OriginLegCache {
    entries: HashMap<Arc<str>, Leg>,
    order: VecDeque<Arc<str>>,
}

impl OriginLegCache {
    pub(super) fn get(&self, origin: &str) -> Option<Leg> {
        self.entries.get(origin).copied()
    }

    pub(super) fn insert(&mut self, origin: String, leg: Leg, max_entries: usize) {
        if let Some(existing) = self.entries.get_mut(origin.as_str()) {
            *existing = leg;
            return;
        }
        while self.entries.len() >= max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        let key: Arc<str> = Arc::from(origin);
        self.order.push_back(Arc::clone(&key));
        self.entries.insert(key, leg);
    }
}

/// Formats the browser's headers into ordered [`RequestHeader`]s with exact wire spelling,
/// skipping `Host` (derived from URI by `phantom`, except WebSocket where caller prepends it),
/// lowercasing names and appending `priority` on HTTP/2, and marking credentials sensitive.
pub(super) fn format_wire_headers(
    profile: &WireFormat,
    spelling: &HashMap<HeaderName, String>,
    list: Vec<(HeaderName, HeaderValue)>,
    leg: Leg,
) -> Vec<RequestHeader> {
    let priority = if leg == Leg::Http2 {
        priority_for(profile, &list)
    } else {
        None
    };
    let mut out = Vec::with_capacity(list.len() + usize::from(priority.is_some()));
    for (name, value) in list {
        if name == http::header::HOST {
            continue;
        }
        if leg == Leg::Http2 && HTTP2_FORBIDDEN_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let spelled = match leg {
            Leg::Http2 => name.as_str().to_owned(),
            Leg::Http1 => spelling
                .get(&name)
                .cloned()
                .unwrap_or_else(|| name.as_str().to_owned()),
            Leg::WebSocket => spelling
                .get(&name)
                .cloned()
                .or_else(|| websocket_spelling(&name).map(str::to_owned))
                .unwrap_or_else(|| name.as_str().to_owned()),
        };
        let mut header = RequestHeader::new(spelled, value.as_bytes());
        if SENSITIVE.contains(&name.as_str()) {
            header = header.sensitive();
        }
        out.push(header);
    }
    if let Some(value) = priority {
        out.push(RequestHeader::new(PRIORITY_HEADER, value.as_bytes()));
    }
    out
}

/// The measured `priority` for the request's `Sec-Fetch-Dest`, unless it has one already.
fn priority_for(profile: &WireFormat, list: &[(HeaderName, HeaderValue)]) -> Option<HeaderValue> {
    if list
        .iter()
        .any(|(name, _)| name.as_str() == PRIORITY_HEADER)
    {
        return None;
    }
    let (_, dest) = list
        .iter()
        .find(|(name, _)| name.as_str() == SEC_FETCH_DEST)?;
    let measured = profile.header_spec().priority_for(dest.to_str().ok()?)?;
    HeaderValue::from_str(measured).ok()
}

/// Chrome's spelling of a WebSocket handshake field, when `name` is one.
fn websocket_spelling(name: &HeaderName) -> Option<&'static str> {
    WEBSOCKET_SPELLING
        .iter()
        .find(|spelled| spelled.eq_ignore_ascii_case(name.as_str()))
        .copied()
}

/// The measured spelling of every header name the profile's lists hold.
pub(super) fn spelling_of(profile: &WireFormat) -> HashMap<HeaderName, String> {
    let spec = profile.header_spec();
    [RequestShape::Document, RequestShape::Fetch]
        .into_iter()
        .flat_map(|shape| spec.headers(shape))
        .filter_map(|(name, _)| {
            HeaderName::from_bytes(name.as_bytes())
                .ok()
                .map(|key| (key, name.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Leg, OriginLegCache};

    #[test]
    fn origin_leg_cache_evicts_oldest_single_entry_without_clearing_hot_origins() {
        let mut cache = OriginLegCache::default();
        cache.insert("https://a.example:443".to_owned(), Leg::Http2, 3);
        cache.insert("https://b.example:443".to_owned(), Leg::Http1, 3);
        cache.insert("https://c.example:443".to_owned(), Leg::Http2, 3);
        // Updating an existing origin keeps capacity unchanged without duplicating FIFO order.
        cache.insert("https://b.example:443".to_owned(), Leg::Http2, 3);
        // Inserting a 4th origin evicts only the oldest (`a.example`), keeping `b` and `c`.
        cache.insert("https://d.example:443".to_owned(), Leg::Http1, 3);

        assert_eq!(cache.get("https://a.example:443"), None);
        assert_eq!(cache.get("https://b.example:443"), Some(Leg::Http2));
        assert_eq!(cache.get("https://c.example:443"), Some(Leg::Http2));
        assert_eq!(cache.get("https://d.example:443"), Some(Leg::Http1));
    }
}
