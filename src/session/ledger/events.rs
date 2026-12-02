//! The scraper events and the `EventSink` trait, with every URL and egress in them already redacted.
//!
//! A [`SessionEvent`] can only hold a URL as a [`RedactedUrl`](crate::network::proxy::redact::RedactedUrl) and a proxy as a [`ProxyKey`](crate::network::proxy::route::ProxyKey), so
//! a password, a token in a query or any other credential cannot reach a sink by construction.
//! The other fields are counts, times, kinds and site names. Events serialize as JSON objects with
//! an `event` field naming the variant in `snake_case`.
//!
//! A sink is handed each event as it happens, from whatever task produced it, so [`EventSink::emit`]
//! must not block. [`NoopEventSink`] drops events, [`CollectingEventSink`] keeps the newest ones for
//! tests, and the [`TracingEventSink`](crate::session::io::tracing_sink::TracingEventSink) writes them to `tracing`.

pub use crate::domain::events::{
    CollectingEventSink, EventSink, MAX_COLLECTED_EVENTS, NoopEventSink, SessionEvent,
};

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tests;
