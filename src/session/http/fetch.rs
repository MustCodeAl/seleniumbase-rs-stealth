//! The hop loop: sends a request, stores its cookies, follows redirects by hand, and reads the
//! body within the limits.
//!
//! One request runs under one deadline that covers every hop and the body. Each hop waits for its
//! site's pace, sends the headers of the profile for the protocol the origin speaks with the
//! `Cookie` header the jar gives for that hop's URL, stores the `Set-Cookie` headers of the
//! answer, and either follows the redirect (see [`redirect`](super::redirect)) or reads the body.
//! The text of an error from the HTTP client is dropped: it can name the URL or the proxy.

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use tokio::time::{Instant, timeout_at};
use url::Url;
use wreq::Method;
use wreq::header::SET_COOKIE;

use super::error::HttpError;
use super::options::MAX_TIMEOUT;
use super::redirect::{Hop, Prepared, site_name, target_of};
use super::reply::{HttpResponse, ResponseHeaders};
use super::state::{Inner, MAX_REMEMBERED_ORIGINS};
use crate::network::convert;
use crate::network::http3::Http3Mode;
use crate::network::http3::alt_svc::Http3Target;
use crate::network::proxy::redact::RedactedUrl;
use crate::network::spec::header_spec::RequestShape;
use crate::network::wire::{HOST_HEADER, WireFormatError, WireProtocol};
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
    Wreq(Box<wreq::Response>),
    #[cfg_attr(
        not(feature = "http3"),
        allow(
            dead_code,
            reason = "constructed only when the http3 feature is enabled"
        )
    )]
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
        let target = target_of(
            answer.status,
            &answer.headers,
            &hop.url,
            limits.follow_redirects,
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
    #[cfg(feature = "http3")]
    if hop.protocol == Some(WireProtocol::Http3) {
        return exchange_http3(session, hop, shape, deadline, None).await;
    }
    #[cfg(not(feature = "http3"))]
    if hop.protocol == Some(WireProtocol::Http3) {
        return Err(HttpError::Client {
            kind: "HTTP/3 requested but the `http3` feature is not enabled",
        });
    }

    if hop.protocol.is_none()
        && hop.url.scheme() == "https"
        && let Http3Target::Use { alt_port } =
            session
                .alt_svc
                .target_port(session.http3_mode, &origin_key(&hop.url), session.now())
    {
        if session.http3_mode == Http3Mode::StrictHttp3 {
            #[cfg(feature = "http3")]
            return exchange_http3(session, hop, shape, deadline, alt_port).await;
            #[cfg(not(feature = "http3"))]
            return Err(HttpError::Client {
                kind: "StrictHttp3 requires the `http3` feature",
            });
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
            } else {
                match exchange_http3(session, hop, shape, deadline, alt_port).await {
                    Ok(answer) => return Ok(answer),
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
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }

    let inner = session;
    if let Some(pacer) = &inner.pacer {
        pacer.acquire(&site_name(&hop.url)).await;
    }
    let chain = if hop.crossed_site {
        super::cookies::RedirectSiteChain::CrossSite
    } else {
        super::cookies::RedirectSiteChain::SameSite
    };
    let context = super::cookies::context_for(shape, &hop.method, chain);
    let cookie = inner.jar.header_for(&hop.url, context, session.now());
    let wire = wire_for(session, &hop.url);
    let request = build_request(session, hop, shape, cookie.as_deref(), wire)?;
    let response = timeout_at(deadline, request.send())
        .await
        .map_err(|_elapsed| failure(&hop.url, TIMED_OUT))?
        .map_err(|error| failure(&hop.url, classify(&error)))?;
    let protocol = if response.version() == wreq::Version::HTTP_2 {
        WireProtocol::Http2
    } else if response.version() == wreq::Version::HTTP_3 {
        WireProtocol::Http3
    } else {
        WireProtocol::Http1
    };
    remember(session, &hop.url, protocol);
    let headers = headers_of(response.headers());
    store_cookies(session, &hop.url, &headers);
    if inner.http3_mode.is_enabled() {
        record_alt_svc(session, &hop.url, &headers);
    }
    Ok(Answer {
        status: response.status().as_u16(),
        headers,
        protocol,
        body_source: HopBody::Wreq(Box::new(response)),
    })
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
    if let Some(helper) = &inner.http3_helper {
        options = options.program(helper);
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

    if let Some(pacer) = &inner.pacer {
        pacer.acquire(&site_name(&hop.url)).await;
    }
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

    let mut target_url = hop.url.clone();
    if let Some(port) = alt_port
        && hop.url.port_or_known_default() != Some(port)
    {
        let _ = target_url.set_port(Some(port));
    }

    let request_kind = match shape {
        RequestShape::Document => Http3RequestKind::Navigation,
        RequestShape::Fetch => Http3RequestKind::Subresource,
    };
    let mut req =
        Http3Request::new(hop.method.as_str(), target_url.as_str()).request_kind(request_kind);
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

    let limit = inner.limits.max_body_bytes;
    if hop.method != Method::HEAD
        && let Some(promised) = resp
            .header("content-length")
            .and_then(|val| val.trim().parse::<usize>().ok())
        && promised > limit
    {
        return Err(HttpError::BodyTooLarge(limit));
    }
    let body_bytes = if hop.method == Method::HEAD {
        Bytes::new()
    } else {
        let raw = resp.body();
        if raw.len() > limit {
            return Err(HttpError::BodyTooLarge(limit));
        }
        Bytes::from(raw.to_vec())
    };

    let headers = ResponseHeaders::new(resp.headers().to_vec());
    store_cookies(session, &hop.url, &headers);
    if inner.http3_mode.is_enabled() {
        record_alt_svc(session, &hop.url, &headers);
    }
    remember(session, &hop.url, WireProtocol::Http3);
    Ok(Answer {
        status: resp.status(),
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
fn headers_of(map: &wreq::header::HeaderMap) -> ResponseHeaders {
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

/// The protocol to write headers for: the one the origin settled on, HTTP/2 for an origin not met
/// yet (nearly every site speaks it), and HTTP/1.1 for a plain `http` URL.
fn wire_for(session: &Inner, url: &Url) -> WireProtocol {
    if url.scheme() == "http" {
        return WireProtocol::Http1;
    }
    let table = crate::sync::locked(&session.protocols);
    table
        .get(&origin_key(url))
        .copied()
        .unwrap_or(WireProtocol::Http2)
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

/// The wreq request for one hop: the profile's headers for `wire` with the cookie and the
/// caller's headers in, in the profile's order.
fn build_request(
    session: &Inner,
    hop: &Hop,
    shape: RequestShape,
    cookie: Option<&str>,
    wire: WireProtocol,
) -> Result<wreq::RequestBuilder, HttpError> {
    let inner = session;
    let mut list = inner.profile.headers_for(shape, cookie, wire)?;
    merge_headers(&mut list, &hop.headers);
    let leading: &[&'static str] = match wire {
        WireProtocol::Http1 => &[HOST_HEADER],
        WireProtocol::Http2 | WireProtocol::Http3 => &[],
    };
    let (headers, order) = convert::wreq_headers(&list, leading).map_err(WireFormatError::from)?;
    let mut request = inner
        .client
        .request(hop.method.clone(), hop.url.as_str())
        .default_headers(false)
        .headers(headers)
        .orig_headers(order);
    if let Some(body) = &hop.body {
        request = request.body(body.clone());
    }
    Ok(request)
}

/// Reads the short body of a redirect, so that its connection goes back to the pool. A long or
/// slow body is dropped, which closes the connection.
async fn drain(body_source: HopBody, deadline: Instant) {
    if let HopBody::Wreq(response) = body_source {
        let mut stream = std::pin::pin!(response.bytes_stream());
        let mut seen = 0_usize;
        while let Ok(Some(Ok(chunk))) = timeout_at(deadline, stream.next()).await {
            seen = seen.saturating_add(chunk.len());
            if seen > MAX_REDIRECT_DRAIN_BYTES {
                break;
            }
        }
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
        HopBody::Direct(bytes) => {
            if hop.method != Method::HEAD && bytes.len() > limit {
                return Err(HttpError::BodyTooLarge(limit));
            }
            Ok(bytes)
        }
        HopBody::Wreq(response) => {
            let promised = response.content_length();
            if hop.method != Method::HEAD && promised.is_some_and(|bytes| bytes > limit as u64) {
                return Err(HttpError::BodyTooLarge(limit));
            }
            let presize = promised
                .and_then(|bytes| usize::try_from(bytes).ok())
                .unwrap_or(0)
                .min(limit)
                .min(MAX_PRESIZE_BYTES);
            let mut body = BytesMut::with_capacity(presize);
            let mut stream = std::pin::pin!(response.bytes_stream());
            while let Some(chunk) = timeout_at(deadline, stream.next())
                .await
                .map_err(|_elapsed| failure(&hop.url, TIMED_OUT))?
            {
                let chunk = chunk.map_err(|error| failure(&hop.url, classify(&error)))?;
                if body.len().saturating_add(chunk.len()) > limit {
                    return Err(HttpError::BodyTooLarge(limit));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body.freeze())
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

/// What kind of failure an HTTP client error is, in a word or two. The error's own text can name
/// the URL and the proxy, so it is never kept.
fn classify(error: &wreq::Error) -> &'static str {
    if error.is_timeout() {
        TIMED_OUT
    } else if error.is_proxy_connect() {
        "the proxy refused or failed the connection"
    } else if error.is_dns() {
        "the host name could not be resolved"
    } else if error.is_tls() {
        "the TLS handshake or the certificate failed"
    } else if error.is_connect() {
        "the connection could not be made"
    } else if error.is_connection_reset() {
        "the connection was reset"
    } else if error.is_decode() {
        "the body could not be decoded"
    } else if error.is_body() {
        "the body could not be read"
    } else if error.is_builder() {
        "the request could not be built"
    } else {
        "the request failed"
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

    #[cfg(all(unix, feature = "http3"))]
    mod http3_integration {
        use std::fmt::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Duration;

        use http::Method;
        use seleniumbase_rs::browser::config::Browser;

        use super::super::super::{HttpError, HttpSession, HttpSessionOptions};
        use crate::network::http3::{Http3Error, Http3Mode};
        use crate::network::proxy::route::ProxyRoute;
        use crate::network::spec::header_spec::RequestShape;
        use crate::network::wire::{WireFormat, WireProtocol};
        use crate::session::jar::store::CookieJar;

        fn fake_helper(dir: &Path, answers: &[&str]) -> PathBuf {
            let mut script = String::from("#!/bin/sh\n");
            writeln!(
                script,
                "printf '%s\\n' \"$*\" >> '{}'",
                dir.join("argv.txt").display()
            )
            .expect("write");
            for answer in answers {
                script.push_str("IFS= read -r line || exit 0\n");
                writeln!(
                    script,
                    "printf '%s\\n' \"$line\" >> '{}'",
                    dir.join("requests.txt").display()
                )
                .expect("write");
                writeln!(script, "printf '%s\\n' '{answer}'").expect("write");
            }
            let path = dir.join("fake-h3d");
            std::fs::write(&path, script).expect("write script");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            path
        }

        #[tokio::test]
        async fn strict_http3_forwards_persona_headers_request_kind_and_authenticated_socks5_without_cli_leak()
         {
            let dir = tempfile::tempdir().expect("tempdir");
            let program = fake_helper(
                dir.path(),
                &[
                    r#"{"id":1,"status":200,"protocol":"h3","headers":[["content-type","text/plain"]],"body":"b2s="}"#,
                    r#"{"id":2,"status":200,"protocol":"h3","headers":[],"body":"cG9zdA=="}"#,
                ],
            );
            let profile = WireFormat::measured(Browser::Firefox).expect("measured firefox");
            let expected_ua = profile.client_headers().user_agent.clone();
            let proxy =
                ProxyRoute::parse("socks5h://alice:s%40cret@127.0.0.1:1080", None).expect("proxy");
            let options = HttpSessionOptions::new()
                .http3_mode(Http3Mode::StrictHttp3)
                .http3_helper(&program)
                .bypass("bypassed.test");
            let session = HttpSession::assemble(profile, CookieJar::new(), Some(proxy), options)
                .expect("session");

            let nav = session
                .request(Method::GET, "https://shop.test/home")
                .header("x-custom", "yes")
                .send()
                .await
                .expect("nav h3");
            assert_eq!((nav.status(), nav.protocol()), (200, WireProtocol::Http3));
            assert_eq!(nav.text().expect("utf8"), "ok");

            // Subresource on the same session shares the same worker (no duplicate spawn) & bypasses proxy.
            let sub = session
                .request(Method::POST, "https://bypassed.test/api")
                .shape(RequestShape::Fetch)
                .body("hello")
                .send()
                .await
                .expect("sub h3");
            assert_eq!((sub.status(), sub.protocol()), (200, WireProtocol::Http3));

            let argv = std::fs::read_to_string(dir.path().join("argv.txt")).expect("argv");
            assert_eq!(argv.lines().count(), 1, "one worker for both kinds: {argv}");
            assert!(!argv.contains("alice") && !argv.contains("cret"), "{argv}");
            assert!(argv.contains("firefox-"), "{argv}");
            assert!(!argv.contains("--request-kind"), "{argv}");

            let reqs: Vec<serde_json::Value> =
                std::fs::read_to_string(dir.path().join("requests.txt"))
                    .expect("reqs")
                    .lines()
                    .map(|line| serde_json::from_str(line).expect("json"))
                    .collect();
            assert_eq!(reqs[0]["request_kind"], "navigation");
            assert_eq!(
                reqs[0]["proxy"],
                "socks5h://alice:s%2540cret@127.0.0.1:1080"
            );
            let headers0 = reqs[0]["headers"].as_array().expect("headers");
            assert!(
                headers0
                    .iter()
                    .any(|pair| { pair[0] == "user-agent" && pair[1] == expected_ua })
            );
            assert!(
                headers0
                    .iter()
                    .any(|pair| { pair[0] == "x-custom" && pair[1] == "yes" })
            );

            assert_eq!(reqs[1]["request_kind"], "subresource");
            assert!(reqs[1].get("proxy").is_none(), "bypassed host skips proxy");
        }

        #[tokio::test]
        async fn strict_http3_respects_head_max_body_and_preserves_error_message() {
            let dir = tempfile::tempdir().expect("tempdir");
            let program = fake_helper(
                dir.path(),
                &[
                    r#"{"id":1,"status":200,"protocol":"h3","headers":[],"body":"aWdub3JlZA=="}"#,
                    r#"{"id":2,"status":200,"protocol":"h3","headers":[],"body":"dG9vLWxvbmc="}"#,
                    r#"{"id":3,"error":{"kind":"send","message":"quic handshake reset by peer"}}"#,
                ],
            );
            let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
            let options = HttpSessionOptions::new()
                .http3_mode(Http3Mode::StrictHttp3)
                .http3_helper(&program)
                .max_body_bytes(4);
            let session =
                HttpSession::assemble(profile, CookieJar::new(), None, options).expect("session");

            let head = session
                .request(Method::HEAD, "https://shop.test/head")
                .send()
                .await
                .expect("head ok");
            assert!(head.bytes().is_empty(), "HEAD must ignore body bytes");

            let too_big = session
                .get("https://shop.test/big")
                .await
                .expect_err("exceeds max_body_bytes");
            assert!(matches!(too_big, HttpError::BodyTooLarge(4)), "{too_big:?}");

            let failed = session
                .get("https://shop.test/err")
                .await
                .expect_err("strict propagates real Http3Error");
            assert!(
                matches!(
                    &failed,
                    HttpError::Http3 {
                        source: Http3Error::Failed { message, .. },
                        ..
                    } if message == "quic handshake reset by peer"
                ),
                "{failed:?}"
            );
        }

        #[tokio::test]
        async fn prefer_http3_sets_negative_cooldown_and_skips_tcp_only_proxy() {
            let dir = tempfile::tempdir().expect("tempdir");
            let program = fake_helper(
                dir.path(),
                &[r#"{"id":1,"error":{"kind":"send","message":"udp blocked"}}"#],
            );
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
                .http3_helper(&program)
                .resolve("blocked.test", closed)
                .clock(clock);
            let session = HttpSession::assemble(profile.clone(), CookieJar::new(), None, options)
                .expect("session");

            // H3 fails, sets cooldown, falls back to wreq (which fails connecting to closed port 1).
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

            // Second attempt inside cooldown must NOT hit sbrs-h3d again.
            now.store(1_100, Ordering::Relaxed);
            let err2 = session
                .get("https://blocked.test:1/")
                .await
                .expect_err("closed port");
            assert!(matches!(err2, HttpError::Request { .. }), "{err2:?}");
            let req_lines = std::fs::read_to_string(dir.path().join("requests.txt")).expect("reqs");
            assert_eq!(req_lines.lines().count(), 1, "cooldown blocked H3 retry");

            // TCP-only HTTP proxy: StrictHttp3 errors explicitly, PreferHttp3 skips cleanly.
            let http_proxy = ProxyRoute::parse("http://127.0.0.1:1", None).expect("http proxy");
            let strict_sess = HttpSession::assemble(
                profile.clone(),
                CookieJar::new(),
                Some(http_proxy.clone()),
                HttpSessionOptions::new()
                    .http3_mode(Http3Mode::StrictHttp3)
                    .http3_helper(&program),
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

            let dir2 = tempfile::tempdir().expect("tempdir2");
            let unused_program = fake_helper(dir2.path(), &[]);
            let prefer_sess = HttpSession::assemble(
                profile,
                CookieJar::new(),
                Some(http_proxy),
                HttpSessionOptions::new()
                    .http3_mode(Http3Mode::PreferHttp3)
                    .http3_helper(&unused_program),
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
            assert!(!dir2.path().join("requests.txt").exists());
        }
    }
}
