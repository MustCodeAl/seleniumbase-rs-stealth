//! The hop loop: sends a request, stores its cookies, follows redirects by hand, and reads the
//! body within the limits.
//!
//! One request runs under one deadline that covers every hop and the body. Each hop waits for its
//! site's pace, sends the headers of the profile for the protocol the origin speaks with the
//! `Cookie` header the jar gives for that hop's URL, stores the `Set-Cookie` headers of the
//! answer, and either follows the redirect (see [`redirect`](super::redirect)) or reads the body.
//! The text of an error from the HTTP client is dropped: it can name the URL or the proxy.

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_LENGTH, HeaderMap, SET_COOKIE};
use http::{Method, Response, Version};
use http_body_util::BodyExt as _;
use phantom::{
    ContentDecoding, PreparedRequestTemplate, RequestBuilder, RequestError, RequestErrorKind,
    ResponseBody, Route,
};
use tokio::time::{Instant, timeout_at};
use url::Url;

use super::error::HttpError;
use super::options::MAX_TIMEOUT;
use super::redirect::{Hop, Prepared, RedirectFollowing, site_name, target_of};
use super::reply::{HttpResponse, ResponseHeaders};
use super::state::{Inner, MAX_REMEMBERED_ORIGINS};
use crate::network::convert;
use crate::network::http3::Http3Mode;
use crate::network::http3::alt_svc::Http3Target;
use crate::network::proxy::redact::RedactedUrl;
use crate::network::spec::header_spec::RequestShape;
use crate::network::wire::{WireFormatError, WireProtocol};
use crate::session::challenge::mitigation::FetchKind;
use crate::session::ledger::events::SessionEvent;

/// The largest buffer reserved for a body before its bytes arrive, whatever the server claims.
const MAX_PRESIZE_BYTES: usize = 1024 * 1024;
/// How much of the body of a redirect is read so that its connection can be used again.
const MAX_REDIRECT_DRAIN_BYTES: usize = 64 * 1024;
/// What a failure to meet the deadline says.
const TIMED_OUT: &str = "timed out";

/// What a hop got back, before its body is read.
struct Answer {
    status: u16,
    headers: ResponseHeaders,
    protocol: WireProtocol,
    body_source: HopBody,
}

enum HopBody {
    Phantom {
        promised_length: Option<u64>,
        body: Box<ResponseBody>,
    },
    #[cfg(feature = "http3")]
    Direct(Bytes),
}

/// Runs a prepared request to its reply.
///
/// # Errors
///
/// See [`HttpRequest::send`](super::HttpRequest::send).
pub(super) async fn run(session: &Inner, prepared: Prepared) -> Result<HttpResponse, HttpError> {
    let limits = *session.limits();
    let started = Instant::now();
    let budget = prepared.timeout.unwrap_or(limits.timeout).min(MAX_TIMEOUT);
    let deadline = started + budget;
    let shape = prepared.shape;
    let mut hop = Hop::first(prepared);
    let mut chain: Vec<RedactedUrl> = Vec::new();
    loop {
        let answer = exchange(session, &hop, shape, deadline).await?;
        let following = if limits.follow_redirects {
            RedirectFollowing::Follow
        } else {
            RedirectFollowing::Stop
        };
        let target = target_of(
            answer.status,
            &answer.headers,
            &hop.url,
            following,
            limits.redirect_target_policy,
        )?;
        let Some(next) = target else {
            let body = read_body(&hop, answer.body_source, limits.max_body_bytes, deadline).await?;
            let reply = HttpResponse {
                status: answer.status,
                url: hop.url,
                headers: answer.headers,
                body,
                protocol: answer.protocol,
                redirects: chain,
                elapsed: started.elapsed(),
            };
            announce(session, &reply);
            return Ok(reply);
        };
        if chain.len() >= limits.max_redirects {
            return Err(HttpError::TooManyRedirects(limits.max_redirects));
        }
        drain(answer.body_source, deadline).await;
        chain.push(RedactedUrl::new(next.as_str()));
        hop = hop.follow(answer.status, next);
    }
}

/// Emits the event of a finished request.
fn announce(session: &Inner, reply: &HttpResponse) {
    let elapsed_ms = u64::try_from(reply.elapsed.as_millis()).unwrap_or(u64::MAX);
    session.emit(&SessionEvent::Request {
        url: reply.redacted_url(),
        status: reply.status,
        fetch_kind: FetchKind::Http,
        elapsed_ms,
    });
}

/// Sends one hop and stores the cookies of its answer.
async fn exchange(
    session: &Inner,
    hop: &Hop,
    shape: RequestShape,
    deadline: Instant,
) -> Result<Answer, HttpError> {
    #[cfg(not(feature = "http3"))]
    if hop.protocol == Some(WireProtocol::Http3) {
        return Err(HttpError::Client {
            kind: "HTTP/3 requested but the `http3` feature is not enabled",
        });
    }

    if let Some(pacer) = &session.pacer {
        pacer.acquire(&site_name(&hop.url)).await;
    }

    #[cfg(feature = "http3")]
    if hop.protocol == Some(WireProtocol::Http3) {
        return exchange_http3(session, hop, shape, deadline, None).await;
    }

    if hop.protocol.is_none()
        && hop.url.scheme() == "https"
        && let Http3Target::Use { alt_port } =
            session
                .alt_svc
                .target_port(session.http3_mode, &origin_key(&hop.url), session.now())
        && let Some(outcome) = try_alt_svc_http3(session, hop, shape, deadline, alt_port).await
    {
        return outcome;
    }

    let inner = session;
    let chain = if hop.crossed_site {
        super::cookies::RedirectSiteChain::CrossSite
    } else {
        super::cookies::RedirectSiteChain::SameSite
    };
    let context = super::cookies::context_for(shape, &hop.method, chain);
    let cookie = inner.jar.header_for(&hop.url, context, session.now());
    let request = build_request(session, hop, shape, cookie.as_deref())?;
    let response: Response<ResponseBody> = timeout_at(deadline, request.send())
        .await
        .map_err(|_elapsed| failure(&hop.url, TIMED_OUT))?
        .map_err(|error| failure(&hop.url, classify(&error)))?;
    let protocol = if response.version() == Version::HTTP_2 {
        WireProtocol::Http2
    } else if response.version() == Version::HTTP_3 {
        WireProtocol::Http3
    } else {
        WireProtocol::Http1
    };
    remember(session, &hop.url, protocol);
    let status = response.status().as_u16();
    let promised_length = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|val| val.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok());
    let headers = headers_of(response.headers());
    store_cookies(session, &hop.url, &headers);
    if inner.http3_mode.is_enabled() {
        record_alt_svc(session, &hop.url, &headers);
    }
    Ok(Answer {
        status,
        headers,
        protocol,
        body_source: HopBody::Phantom {
            promised_length,
            body: Box::new(response.into_body()),
        },
    })
}

async fn try_alt_svc_http3(
    session: &Inner,
    hop: &Hop,
    shape: RequestShape,
    deadline: Instant,
    alt_port: Option<u16>,
) -> Option<Result<Answer, HttpError>> {
    if session.http3_mode == Http3Mode::StrictHttp3 {
        #[cfg(feature = "http3")]
        return Some(exchange_http3(session, hop, shape, deadline, alt_port).await);
        #[cfg(not(feature = "http3"))]
        {
            let _ = (hop, shape, deadline, alt_port);
            return Some(Err(HttpError::Client {
                kind: "StrictHttp3 requires the `http3` feature",
            }));
        }
    }
    #[cfg(feature = "http3")]
    {
        let bypassed = crate::network::http3::matches_no_proxy(&hop.url, &session.bypass);
        let tcp_proxy_blocked = !bypassed
            && session
                .egress
                .as_ref()
                .is_some_and(crate::network::http3::is_tcp_only_proxy);
        if tcp_proxy_blocked {
            tracing::debug!(
                "skipping opportunistic HTTP/3 because egress proxy is TCP-only; using HTTP/2"
            );
            return None;
        }
        match exchange_http3(session, hop, shape, deadline, alt_port).await {
            Ok(answer) => Some(Ok(answer)),
            Err(error) if is_http3_fallback_eligible(&error) => {
                tracing::debug!(
                    ?error,
                    "opportunistic HTTP/3 failed; cooling down origin and falling back to HTTP/2"
                );
                session.alt_svc.record_failure(
                    &origin_key(&hop.url),
                    session.now(),
                    session.http3_cooldown,
                );
                None
            }
            Err(error) => Some(Err(error)),
        }
    }
    #[cfg(not(feature = "http3"))]
    {
        let _ = (hop, shape, deadline, alt_port);
        None
    }
}

#[cfg(feature = "http3")]
fn is_http3_fallback_eligible(error: &HttpError) -> bool {
    matches!(error, HttpError::Http3 { .. } | HttpError::Client { .. })
}

#[cfg(feature = "http3")]
fn http3_pool_for(inner: &Inner) -> crate::network::http3::Http3Pool {
    use crate::network::http3::{Http3Options, Http3Pool};

    let profile = &inner.profile;
    let brand = crate::network::http3::brand_for_wire_browser(profile.kind());
    let mut options = Http3Options::new().for_browser_brand(brand, profile.major(), profile.os());
    for der in &inner.trust_roots {
        options = options.root_cert_der_bytes(der.clone());
    }
    if let Some(cert_path) = &inner.root_cert_der {
        options = options.root_cert_der(cert_path);
    }
    for (host, addr) in &inner.resolve {
        options = options.resolve(host, addr.ip());
    }

    let mut pools = crate::sync::locked(&inner.http3_pools);
    if let Some(existing) = pools.get(&options) {
        existing.clone()
    } else {
        let created = Http3Pool::new(options.clone());
        if pools.len() >= MAX_REMEMBERED_ORIGINS {
            pools.clear();
        }
        pools.insert(options, created.clone());
        created
    }
}

#[cfg(feature = "http3")]
async fn exchange_http3(
    session: &Inner,
    hop: &Hop,
    shape: RequestShape,
    deadline: Instant,
    alt_port: Option<u16>,
) -> Result<Answer, HttpError> {
    use crate::network::http3::{
        Http3Request, Http3RequestKind, http3_proxy_spec, matches_no_proxy,
    };

    let inner = session;
    let bypassed = matches_no_proxy(&hop.url, &inner.bypass);
    let proxy_spec = if bypassed {
        None
    } else if let Some(egress) = &inner.egress {
        Some(http3_proxy_spec(egress).map_err(|kind| HttpError::Client { kind })?)
    } else {
        None
    };

    let chain = if hop.crossed_site {
        super::cookies::RedirectSiteChain::CrossSite
    } else {
        super::cookies::RedirectSiteChain::SameSite
    };
    let context = super::cookies::context_for(shape, &hop.method, chain);
    let cookie = inner.jar.header_for(&hop.url, context, session.now());

    let mut header_list =
        inner
            .profile
            .headers_for(shape, cookie.as_deref(), WireProtocol::Http3)?;
    merge_headers(&mut header_list, &hop.headers);

    let request_kind = match shape {
        RequestShape::Document => Http3RequestKind::Navigation,
        RequestShape::Fetch => Http3RequestKind::Subresource,
    };
    let limit = inner.limits.max_body_bytes;
    let mut req = Http3Request::new(hop.method.as_str(), hop.url.as_str())
        .request_kind(request_kind)
        .decode_content(limit)
        .max_body(limit);
    if let Some(port) = alt_port
        && hop.url.port_or_known_default() != Some(port)
    {
        req = req.alt_port(port);
    }
    for (name, val) in header_list {
        req = req.header(name.to_ascii_lowercase(), val);
    }
    if hop.method != Method::HEAD
        && let Some(body) = &hop.body
    {
        req = req.body(body.to_vec());
    }
    if let Some(spec) = proxy_spec {
        req = req.proxy(spec);
    }
    let now = Instant::now();
    let timeout = if deadline > now {
        deadline - now
    } else {
        std::time::Duration::from_millis(1)
    };
    req = req.timeout(timeout);

    let pool = http3_pool_for(inner);
    let resp = pool.send(req).await.map_err(|source| HttpError::Http3 {
        url: RedactedUrl::new(hop.url.as_str()),
        source,
    })?;

    let status = resp.status();
    if hop.method != Method::HEAD
        && (resp
            .header("content-length")
            .and_then(|val| val.trim().parse::<usize>().ok())
            .is_some_and(|promised| promised > limit)
            || resp.body().len() > limit)
    {
        return Err(HttpError::BodyTooLarge(limit));
    }
    let headers = ResponseHeaders::new(resp.headers().to_vec());
    let body_bytes = if hop.method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(resp.into_body())
    };
    store_cookies(session, &hop.url, &headers);
    if inner.http3_mode.is_enabled() {
        record_alt_svc(session, &hop.url, &headers);
    }
    remember(session, &hop.url, WireProtocol::Http3);
    Ok(Answer {
        status,
        headers,
        protocol: WireProtocol::Http3,
        body_source: HopBody::Direct(body_bytes),
    })
}

const DEFAULT_HTTPS_PORT: u16 = 443;

fn record_alt_svc(session: &Inner, url: &Url, headers: &ResponseHeaders) {
    if url.scheme() != "https" {
        return;
    }
    let Some(host) = url.host_str() else {
        return;
    };
    let port = url.port_or_known_default().unwrap_or(DEFAULT_HTTPS_PORT);
    session.alt_svc.record(
        &origin_key(url),
        host,
        port,
        headers.get_all("alt-svc"),
        session.now(),
    );
}

/// The headers of a response with lower-case names; a value that is not UTF-8 is read with the
/// broken bytes replaced.
fn headers_of(map: &HeaderMap) -> ResponseHeaders {
    ResponseHeaders::new(
        map.iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
    )
}

/// Stores the `Set-Cookie` headers of an answer. A header that is not UTF-8 is ignored, as a
/// browser ignores it.
fn store_cookies(session: &Inner, url: &Url, headers: &ResponseHeaders) {
    let lines: Vec<&str> = headers.get_all(SET_COOKIE.as_str()).collect();
    if lines.is_empty() {
        return;
    }
    let absorbed = session.jar.absorb(url, &lines, session.now());
    tracing::debug!(
        stored = absorbed.stored,
        deleted = absorbed.deleted,
        ignored = absorbed.ignored,
        "set-cookie headers read"
    );
}

/// Remembers the protocol an origin answered on.
fn remember(session: &Inner, url: &Url, wire: WireProtocol) {
    let mut table = crate::sync::locked(&session.protocols);
    if table.len() >= MAX_REMEMBERED_ORIGINS {
        table.clear();
    }
    table.insert(origin_key(url), wire);
}

fn origin_key(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Returns `true` when `url` matches one of `bypass` (`no_proxy`) entries.
fn matches_bypass(url: &Url, bypass: &[String]) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let url_port = url.port_or_known_default();
    for raw in bypass {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (pattern_host, pattern_port) = split_bypass_entry(entry);
        if let Some(expected_port) = pattern_port
            && url_port != Some(expected_port)
        {
            continue;
        }
        let pat = pattern_host
            .trim_start_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']');
        if pat.is_empty() {
            continue;
        }
        if host_clean.eq_ignore_ascii_case(pat) {
            return true;
        }
        if host_clean.len() > pat.len()
            && host_clean[..host_clean.len() - pat.len()].ends_with('.')
            && host_clean[host_clean.len() - pat.len()..].eq_ignore_ascii_case(pat)
        {
            return true;
        }
    }
    false
}

fn split_bypass_entry(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (host, port);
    }
    if let Some((host, raw_port)) = entry.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = raw_port.parse::<u16>()
    {
        return (host, Some(port));
    }
    (entry, None)
}

/// The `phantom` request for one hop: a protocol-specific [`PreparedRequestTemplate`] carrying
/// the profile's headers merged with caller headers (exact spelling on HTTP/1.1, lowercase plus
/// `priority` on HTTP/2), sensitive `Cookie` header, opt-in advertised content decoding, and
/// per-request `Route::direct()` when the hop matches `no_proxy`.
fn build_request(
    session: &Inner,
    hop: &Hop,
    shape: RequestShape,
    cookie: Option<&str>,
) -> Result<RequestBuilder, HttpError> {
    let inner = session;
    let mut http1 = inner
        .profile
        .headers_for(shape, None, WireProtocol::Http1)?;
    let mut http2 = inner
        .profile
        .headers_for(shape, None, WireProtocol::Http2)?;
    merge_headers(&mut http1, &hop.headers);
    merge_headers(&mut http2, &hop.headers);
    let template = convert::request_template(&http1, &http2).map_err(WireFormatError::from)?;
    let prepared = PreparedRequestTemplate::new(template)
        .map_err(convert::ConvertError::from)
        .map_err(WireFormatError::from)?;

    let mut request = inner
        .client
        .request(hop.method.clone(), hop.url.as_str())
        .map_err(|error| failure(&hop.url, classify(&error)))?
        .template(&prepared)
        .content_decoding(ContentDecoding::advertised(
            u64::try_from(inner.limits.max_body_bytes).unwrap_or(u64::MAX),
        ));
    if inner.egress.is_some() && matches_bypass(&hop.url, &inner.bypass) {
        request = request.route(Route::direct());
    }
    if let Some(cookie_value) = cookie {
        let headers = convert::phantom_headers(
            &[("cookie".to_owned(), cookie_value.to_owned())],
            convert::HeaderCasing::Lowercase,
        )
        .map_err(WireFormatError::from)?;
        for header in headers {
            request = request.header(header);
        }
    }
    if let Some(body) = &hop.body {
        request = request.body(body.clone());
    }
    Ok(request)
}

/// Reads the short body of a redirect, so that its connection goes back to the pool. A long or
/// slow body is dropped, which closes the connection.
async fn drain(body_source: HopBody, deadline: Instant) {
    match body_source {
        HopBody::Phantom { mut body, .. } => {
            let mut seen = 0_usize;
            while let Ok(Some(Ok(frame))) = timeout_at(deadline, body.frame()).await {
                if let Some(chunk) = frame.data_ref() {
                    seen = seen.saturating_add(chunk.len());
                    if seen > MAX_REDIRECT_DRAIN_BYTES {
                        break;
                    }
                }
            }
        }
        #[cfg(feature = "http3")]
        HopBody::Direct(_) => {}
    }
}

/// Reads the body of the last hop within `limit` bytes, counted after decompression.
async fn read_body(
    hop: &Hop,
    body_source: HopBody,
    limit: usize,
    deadline: Instant,
) -> Result<Bytes, HttpError> {
    match body_source {
        #[cfg(feature = "http3")]
        HopBody::Direct(bytes) => {
            if hop.method != Method::HEAD && bytes.len() > limit {
                return Err(HttpError::BodyTooLarge(limit));
            }
            Ok(bytes)
        }
        HopBody::Phantom {
            promised_length,
            mut body,
        } => {
            if hop.method != Method::HEAD
                && promised_length
                    .is_some_and(|bytes| !usize::try_from(bytes).is_ok_and(|len| len <= limit))
            {
                return Err(HttpError::BodyTooLarge(limit));
            }
            let presize = promised_length
                .and_then(|bytes| usize::try_from(bytes).ok())
                .unwrap_or(0)
                .min(limit)
                .min(MAX_PRESIZE_BYTES);
            let mut collected = BytesMut::with_capacity(presize);
            while let Some(frame) = timeout_at(deadline, body.frame())
                .await
                .map_err(|_elapsed| failure(&hop.url, TIMED_OUT))?
            {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) if error.kind() == RequestErrorKind::ResponseBodyLimit => {
                        return Err(HttpError::BodyTooLarge(limit));
                    }
                    Err(error) => return Err(failure(&hop.url, classify(&error))),
                };
                if let Some(chunk) = frame.data_ref() {
                    if collected.len().saturating_add(chunk.len()) > limit {
                        return Err(HttpError::BodyTooLarge(limit));
                    }
                    collected.extend_from_slice(chunk);
                }
            }
            Ok(collected.freeze())
        }
    }
}

/// A failed request, in the words of [`HttpError::Request`].
fn failure(url: &Url, kind: &'static str) -> HttpError {
    HttpError::Request {
        url: RedactedUrl::new(url.as_str()),
        kind,
    }
}

/// What kind of failure a `phantom::RequestError` is, in a word or two. The error's own text can
/// name the URL and the proxy, so it is never kept.
fn classify(error: &RequestError) -> &'static str {
    match error.kind() {
        RequestErrorKind::Timeout => TIMED_OUT,
        RequestErrorKind::Proxy | RequestErrorKind::UnsupportedRoute => {
            "the proxy refused or failed the connection"
        }
        RequestErrorKind::Resolve => "the host name could not be resolved",
        RequestErrorKind::Tls => "the TLS handshake or the certificate failed",
        RequestErrorKind::Connect => "the connection could not be made",
        RequestErrorKind::ContentDecoding => "the body could not be decoded",
        RequestErrorKind::RequestBody | RequestErrorKind::ResponseBodyLimit => {
            "the body could not be read"
        }
        RequestErrorKind::InvalidUri
        | RequestErrorKind::UnsupportedScheme
        | RequestErrorKind::InvalidAuthority
        | RequestErrorKind::InvalidHeader
        | RequestErrorKind::RequestTemplate
        | RequestErrorKind::InvalidTarget => "the request could not be built",
        _ => "the request failed",
    }
}

/// Puts the caller's headers into the profile's list: in place when the profile lists the name,
/// else before the HTTP/2 `priority` header, which goes last.
pub(super) fn merge_headers(list: &mut Vec<(String, String)>, extra: &[(String, String)]) {
    for (name, value) in extra {
        if let Some(slot) = list
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            slot.1.clone_from(value);
            continue;
        }
        let at = match list.last() {
            Some((tail, _)) if tail.eq_ignore_ascii_case("priority") => list.len() - 1,
            _ => list.len(),
        };
        list.insert(at, (name.clone(), value.clone()));
    }
}

#[cfg(test)]
mod tests {
    use crate::network::http3::alt_svc::{
        AltSvcOutcome, DEFAULT_ALT_SVC_MAX_AGE_SECS, parse_alt_svc_for_origin,
    };

    #[test]
    fn alt_svc_parser_extracts_h3_max_age_and_clear() {
        assert_eq!(
            parse_alt_svc_for_origin("clear", "example.test", 443),
            AltSvcOutcome::Clear
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3=":443""#, "example.test", 443),
            AltSvcOutcome::Advertised {
                max_age_secs: DEFAULT_ALT_SVC_MAX_AGE_SECS,
                alt_port: None,
                persist: false,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(
                r#"h3-29=":443"; ma=3600, h3=":443"; ma=7200"#,
                "example.test",
                443
            ),
            AltSvcOutcome::Advertised {
                max_age_secs: 7200,
                alt_port: None,
                persist: false,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h2=":443"; ma=3600"#, "example.test", 443),
            AltSvcOutcome::None
        );
    }

    #[cfg(feature = "http3")]
    mod http3_integration {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Duration;

        use seleniumbase_rs::browser::config::Browser;

        use super::super::super::{HttpError, HttpSession, HttpSessionOptions};
        use crate::network::http3::Http3Mode;
        use crate::network::proxy::route::ProxyRoute;
        use crate::network::wire::WireFormat;
        use crate::session::jar::store::CookieJar;

        #[tokio::test]
        async fn prefer_http3_sets_negative_cooldown_and_skips_tcp_only_proxy() {
            let now = Arc::new(AtomicU64::new(1_000));
            let clock = {
                let now = Arc::clone(&now);
                Arc::new(move || now.load(Ordering::Relaxed))
            };
            let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
            let closed = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
            let options = HttpSessionOptions::new()
                .http3_mode(Http3Mode::PreferHttp3)
                .http3_cooldown(Duration::from_secs(300))
                .timeout(Duration::from_millis(500))
                .connect_timeout(Duration::from_millis(250))
                .resolve("blocked.test", closed)
                .clock(clock);
            let session = HttpSession::assemble(profile.clone(), CookieJar::new(), None, options)
                .expect("session");

            // H3 fails against closed port 1, sets cooldown, and falls back to H2/H1.
            let err = session
                .get("https://blocked.test:1/")
                .await
                .expect_err("closed port");
            assert!(matches!(err, HttpError::Request { .. }), "{err:?}");
            assert!(
                session
                    .inner()
                    .alt_svc
                    .is_in_cooldown("https://blocked.test:1", 1_000)
            );

            // TCP-only HTTP proxy: StrictHttp3 errors explicitly, PreferHttp3 skips H3 cleanly.
            let http_proxy = ProxyRoute::parse("http://127.0.0.1:1", None).expect("http proxy");
            let strict_sess = HttpSession::assemble(
                profile.clone(),
                CookieJar::new(),
                Some(http_proxy.clone()),
                HttpSessionOptions::new().http3_mode(Http3Mode::StrictHttp3),
            )
            .expect("strict sess");
            let strict_err = strict_sess
                .get("https://shop.test/")
                .await
                .expect_err("tcp-only proxy rejected in StrictHttp3");
            assert!(
                matches!(strict_err, HttpError::Client { .. }),
                "{strict_err:?}"
            );

            let prefer_sess = HttpSession::assemble(
                profile,
                CookieJar::new(),
                Some(http_proxy),
                HttpSessionOptions::new()
                    .http3_mode(Http3Mode::PreferHttp3)
                    .timeout(Duration::from_millis(500))
                    .connect_timeout(Duration::from_millis(250)),
            )
            .expect("prefer sess");
            let prefer_err = prefer_sess
                .get("https://shop.test/")
                .await
                .expect_err("proxy port closed");
            assert!(
                matches!(prefer_err, HttpError::Request { .. }),
                "{prefer_err:?}"
            );
        }

        #[tokio::test]
        async fn http3_fallback_acquires_pacer_once_not_twice() {
            let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
            let closed = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
            let options = HttpSessionOptions::new()
                .http3_mode(Http3Mode::PreferHttp3)
                .timeout(Duration::from_millis(500))
                .connect_timeout(Duration::from_millis(250))
                .rate_limit(1, Duration::from_secs(60))
                .resolve("paced.test", closed);
            let session =
                HttpSession::assemble(profile, CookieJar::new(), None, options).expect("session");

            // A 1-call / 60s limiter would stall for ~60s if fallback re-acquired the pacer.
            let result =
                tokio::time::timeout(Duration::from_secs(5), session.get("https://paced.test:1/"))
                    .await
                    .expect("H3 fallback must not double-acquire the pacer");
            let err = result.expect_err("closed fallback port");
            assert!(matches!(err, HttpError::Request { .. }), "{err:?}");
        }
    }
}
