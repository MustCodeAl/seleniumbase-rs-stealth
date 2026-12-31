//! Per-request transport, protocol, header, body, timeout, and cookie overrides for
//! [`StealthSession`](super::StealthSession).

use std::fmt;
use std::pin::Pin;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Method;
use serde::Serialize;
use url::Url;

use super::StealthSession;
use crate::network::proxy::redact::RedactedUrl;
use crate::network::spec::header_spec::RequestShape;
use crate::network::wire::WireProtocol;
use crate::session::http::{HttpError, HttpResponse, HttpSession, ResponseHeaders};
use crate::session::hybrid::{HybridError, HybridFetch};

const JSON_CONTENT_TYPE: &str = "application/json";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestRoute {
    Auto,
    Http,
    Browser,
}

/// Configurable per-request builder returned by [`StealthSession::get`], [`StealthSession::post`],
/// and [`StealthSession::request`].
#[must_use = "a request does nothing until `.send().await` or `.await` is called"]
pub struct StealthRequest<'a> {
    session: &'a mut StealthSession,
    method: Method,
    url: String,
    route: RequestRoute,
    shape: Option<RequestShape>,
    headers: Vec<(String, String)>,
    body: Option<Bytes>,
    timeout: Option<Duration>,
    protocol: Option<WireProtocol>,
    send_cookies: bool,
    error: Option<HttpError>,
}

impl fmt::Debug for StealthRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("StealthRequest")
            .field("method", &self.method)
            .field("url", &RedactedUrl::new(&self.url))
            .field("route", &self.route)
            .field("headers", &header_names)
            .field("body_bytes", &self.body.as_ref().map(Bytes::len))
            .field("timeout", &self.timeout)
            .field("protocol", &self.protocol)
            .field("send_cookies", &self.send_cookies)
            .finish_non_exhaustive()
    }
}

impl<'a> StealthRequest<'a> {
    pub(super) fn new(session: &'a mut StealthSession, method: Method, url: String) -> Self {
        Self {
            session,
            method,
            url,
            route: RequestRoute::Auto,
            shape: None,
            headers: Vec::new(),
            body: None,
            timeout: None,
            protocol: None,
            send_cookies: true,
            error: None,
        }
    }

    /// Forces this request through the live browser leg (escalating if currently on HTTP).
    pub fn via_browser(mut self) -> Self {
        self.route = RequestRoute::Browser;
        self
    }

    /// Forces this request through the wire HTTP leg without launching or escalating to a browser.
    pub fn via_http(mut self) -> Self {
        self.route = RequestRoute::Http;
        self
    }

    /// Pins this request to a specific [`WireProtocol`] (`Http1`, `Http2`, or `Http3`).
    pub fn protocol(mut self, protocol: WireProtocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Overrides the per-request timeout, including redirects or browser navigation.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Selects navigation (`Document`) vs. script (`Fetch`) profile header ordering.
    pub fn shape(mut self, shape: RequestShape) -> Self {
        self.shape = Some(shape);
        self
    }

    /// Adds or replaces a non-reserved request header (profile-owned headers are rejected on send).
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Attaches raw payload bytes without setting `Content-Type`.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Serializes `value` as UTF-8 JSON and sets `Content-Type: application/json`.
    pub fn json<T: Serialize + ?Sized>(mut self, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => {
                self.body = Some(Bytes::from(bytes));
                self.header("content-type", JSON_CONTENT_TYPE)
            }
            Err(_error) => {
                self.error.get_or_insert(HttpError::Json {
                    kind: "the value cannot be written as JSON",
                });
                self
            }
        }
    }

    /// Encodes `fields` as `application/x-www-form-urlencoded` and sets `Content-Type`.
    pub fn form(mut self, fields: &[(&str, &str)]) -> Self {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.body = Some(Bytes::from(encoded.into_bytes()));
        self.header("content-type", FORM_CONTENT_TYPE)
    }

    /// Omits session cookies on this request and leaves the session cookie jar unchanged.
    pub fn without_cookies(mut self) -> Self {
        self.send_cookies = false;
        self
    }

    /// Executes the request on the chosen leg and returns an [`HttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`HybridError`] on invalid request parameters, timeouts, transport failures,
    /// anti-bot cooldowns, unsolved challenges, or browser errors.
    pub async fn send(self) -> Result<HttpResponse, HybridError> {
        if let Some(err) = self.error {
            return Err(err.into());
        }
        match self.route {
            RequestRoute::Browser => Box::pin(self.send_via_browser()).await,
            RequestRoute::Http => self.send_via_http().await,
            RequestRoute::Auto => {
                if self.can_use_auto_hybrid_fetch() {
                    Box::pin(self.send_via_auto_hybrid()).await
                } else {
                    self.send_via_http().await
                }
            }
        }
    }

    fn can_use_auto_hybrid_fetch(&self) -> bool {
        self.method == Method::GET
            && self.headers.is_empty()
            && self.body.is_none()
            && self.protocol.is_none()
            && self.shape.is_none()
            && self.send_cookies
    }

    async fn send_via_auto_hybrid(self) -> Result<HttpResponse, HybridError> {
        let started = Instant::now();
        let fetch = match self.timeout {
            Some(limit) => {
                tokio::time::timeout(limit, Box::pin(self.session.hybrid.fetch(&self.url)))
                    .await
                    .map_err(|_elapsed| HttpError::Request {
                        url: RedactedUrl::new(&self.url),
                        kind: "timed out",
                    })??
            }
            None => Box::pin(self.session.hybrid.fetch(&self.url)).await?,
        };
        hybrid_fetch_to_response(fetch, &self.url, started.elapsed())
    }

    async fn send_via_browser(self) -> Result<HttpResponse, HybridError> {
        if self.method != Method::GET || self.body.is_some() {
            return Err(HttpError::Options(
                "via_browser only supports GET navigation requests without a body",
            )
            .into());
        }
        let started = Instant::now();
        let fetch = match self.timeout {
            Some(limit) => tokio::time::timeout(
                limit,
                Box::pin(self.session.hybrid.load_via_browser(&self.url)),
            )
            .await
            .map_err(|_elapsed| HttpError::Request {
                url: RedactedUrl::new(&self.url),
                kind: "timed out",
            })??,
            None => Box::pin(self.session.hybrid.load_via_browser(&self.url)).await?,
        };
        hybrid_fetch_to_response(fetch, &self.url, started.elapsed())
    }

    async fn send_via_http(self) -> Result<HttpResponse, HybridError> {
        let session = self.session;
        let spec = HttpRequestSpec {
            method: self.method,
            url: self.url,
            shape: self.shape,
            headers: self.headers,
            body: self.body,
            timeout: self.timeout,
            protocol: self.protocol,
            send_cookies: self.send_cookies,
        };
        if let Some(http) = session.hybrid.http_session().cloned() {
            return execute_http_request(&http, spec).await;
        }
        let send_cookies = spec.send_cookies;
        let http = session.hybrid.transient_http_session().await?;
        let reply = execute_http_request(&http, spec).await?;
        if send_cookies {
            session.hybrid.sync_http_cookies_to_browser(&http).await?;
        }
        Ok(reply)
    }
}

impl<'a> IntoFuture for StealthRequest<'a> {
    type Output = Result<HttpResponse, HybridError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.send())
    }
}

struct HttpRequestSpec {
    method: Method,
    url: String,
    shape: Option<RequestShape>,
    headers: Vec<(String, String)>,
    body: Option<Bytes>,
    timeout: Option<Duration>,
    protocol: Option<WireProtocol>,
    send_cookies: bool,
}

async fn execute_http_request(
    http: &HttpSession,
    spec: HttpRequestSpec,
) -> Result<HttpResponse, HybridError> {
    let mut http_req = http.request(spec.method, &spec.url);
    if let Some(shape) = spec.shape {
        http_req = http_req.shape(shape);
    }
    for (name, value) in &spec.headers {
        http_req = http_req.header(name, value);
    }
    if let Some(body) = spec.body {
        http_req = http_req.body(body);
    }
    if let Some(timeout) = spec.timeout {
        http_req = http_req.timeout(timeout);
    }
    if let Some(protocol) = spec.protocol {
        http_req = http_req.protocol(protocol);
    }
    if !spec.send_cookies {
        http_req = http_req.without_cookies();
    }
    Ok(http_req.send().await?)
}

fn hybrid_fetch_to_response(
    fetch: HybridFetch,
    requested_url: &str,
    elapsed: Duration,
) -> Result<HttpResponse, HybridError> {
    let parsed_url = Url::parse(&fetch.url)
        .or_else(|_error| Url::parse(requested_url))
        .or_else(|_error| Url::parse(&format!("https://{requested_url}")))
        .map_err(|_error| HttpError::Url {
            reason: "the final URL is not valid",
        })?;
    let protocol = fetch.protocol().unwrap_or(WireProtocol::Http2);
    Ok(HttpResponse::from_parts(
        fetch.status,
        parsed_url,
        ResponseHeaders::from_pairs(fetch.headers),
        Bytes::from(fetch.body.into_bytes()),
        protocol,
        elapsed,
    ))
}
