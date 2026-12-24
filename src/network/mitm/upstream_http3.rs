use std::io::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;

use super::body::{Capped, ProxyBody};
use super::destination;
use super::{MitmError, MitmOptions};
use crate::network::http3::alt_svc::AltSvcCache;
use crate::network::http3::{
    Http3Mode, Http3Options, Http3Pool, Http3Request, Http3RequestKind, brand_for_wire_browser,
    http3_proxy_spec, is_tcp_only_proxy,
};
use crate::network::proxy::route::ProxyRoute;
use crate::network::wire::{SEC_FETCH_DEST, WireFormat};

pub(super) struct Http3Upstream {
    pub(super) mode: Http3Mode,
    pub(super) cooldown: Duration,
    pool: Http3Pool,
    pub(super) alt_svc: AltSvcCache,
    proxy_spec: Option<String>,
    pub(super) tcp_only_proxy: bool,
    allow_private_destinations: bool,
    resolve: Vec<(String, std::net::SocketAddr)>,
    timeout: Duration,
    _root_cert_file: Option<tempfile::NamedTempFile>,
}

pub(super) enum Http3AttemptError {
    Transport(&'static str),
    Fatal(&'static str),
}

pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub(super) fn build_http3_upstream(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<Option<Http3Upstream>, MitmError> {
    if !options.http3_mode.is_enabled() {
        return Ok(None);
    }
    let tcp_only_proxy = egress.is_some_and(is_tcp_only_proxy);
    let proxy_spec = match egress {
        Some(route) if !tcp_only_proxy => Some(http3_proxy_spec(route).map_err(MitmError::Egress)?),
        _ => None,
    };

    let brand = brand_for_wire_browser(profile.kind());
    let mut h3_opts = Http3Options::new().for_browser_brand(brand, profile.major(), profile.os());
    if let Some(helper) = &options.http3_helper {
        h3_opts = h3_opts.program(helper);
    }
    let root_cert_file = if let Some(der) = options.upstream_roots.first() {
        let mut file = tempfile::NamedTempFile::new().map_err(|_err| {
            MitmError::InvalidOptions("failed to create temporary upstream root file for HTTP/3")
        })?;
        file.write_all(der).map_err(|_err| {
            MitmError::InvalidOptions("failed to write temporary upstream root file for HTTP/3")
        })?;
        h3_opts = h3_opts.root_cert_der(file.path());
        Some(file)
    } else {
        None
    };
    for (host, addr) in &options.resolve {
        h3_opts = h3_opts.resolve(host, addr.ip());
    }
    let timeout = options.connect_timeout.saturating_add(options.read_timeout);
    Ok(Some(Http3Upstream {
        mode: options.http3_mode,
        cooldown: options.http3_cooldown,
        pool: Http3Pool::new(h3_opts),
        alt_svc: AltSvcCache::default(),
        proxy_spec,
        tcp_only_proxy,
        allow_private_destinations: options.allow_private_destinations,
        resolve: options.resolve.clone(),
        timeout,
        _root_cert_file: root_cert_file,
    }))
}

pub(super) async fn collect_capped_body(
    mut capped: Capped<Incoming>,
) -> Result<Bytes, &'static str> {
    let mut out = Vec::new();
    while let Some(frame) = capped.frame().await {
        let frame = frame.map_err(|_err| "a body failed or grew past the limit")?;
        if let Some(data) = frame.data_ref() {
            out.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(out))
}

async fn check_http3_destination(
    h3: &Http3Upstream,
    url: &url::Url,
) -> Result<(), Http3AttemptError> {
    if h3.allow_private_destinations || h3.proxy_spec.is_some() {
        return Ok(());
    }
    let Some(host) = url.host_str() else {
        return Err(Http3AttemptError::Fatal("the destination host is missing"));
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Some(reason) = destination::refused_host(host) {
        let _ = reason;
        return Err(Http3AttemptError::Fatal(
            "the destination is a local, private or reserved address",
        ));
    }
    let mut matched_override = false;
    let mut public_override = false;
    for (resolved_host, addr) in &h3.resolve {
        if resolved_host.eq_ignore_ascii_case(bare) {
            matched_override = true;
            if !destination::is_internal(addr.ip()) {
                public_override = true;
            }
        }
    }
    if matched_override {
        return if public_override {
            Ok(())
        } else {
            Err(Http3AttemptError::Fatal(
                "the destination is a local, private or reserved address",
            ))
        };
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let Ok(addrs) = tokio::net::lookup_host((bare, port)).await else {
        return Err(Http3AttemptError::Transport(
            "the upstream host does not resolve",
        ));
    };
    let mut saw_any = false;
    let mut saw_public = false;
    for addr in addrs {
        saw_any = true;
        if !destination::is_internal(addr.ip()) {
            saw_public = true;
        }
    }
    if saw_any && !saw_public {
        return Err(Http3AttemptError::Fatal(
            "the destination is a local, private or reserved address",
        ));
    }
    Ok(())
}

pub(super) async fn send_http3_attempt(
    h3: &Http3Upstream,
    method: &Method,
    url: &url::Url,
    headers: &[(HeaderName, HeaderValue)],
    body: Option<&[u8]>,
    alt_port: Option<u16>,
    max_body: usize,
) -> Result<Response<ProxyBody>, Http3AttemptError> {
    check_http3_destination(h3, url).await?;

    let mut target_url = url.clone();
    if let Some(port) = alt_port
        && url.port_or_known_default() != Some(port)
    {
        let _ = target_url.set_port(Some(port));
    }

    let is_navigation = headers.iter().any(|(name, val)| {
        (name.as_str() == "sec-fetch-mode" && val.as_bytes() == b"navigate")
            || (name.as_str() == SEC_FETCH_DEST && val.as_bytes() == b"document")
    });
    let kind = if is_navigation {
        Http3RequestKind::Navigation
    } else {
        Http3RequestKind::Subresource
    };

    let mut req = Http3Request::new(method.as_str(), target_url.as_str())
        .request_kind(kind)
        .timeout(h3.timeout);
    for (name, val) in headers {
        if let Ok(val_str) = val.to_str() {
            req = req.header(name.as_str().to_ascii_lowercase(), val_str);
        }
    }
    if *method != Method::HEAD
        && let Some(bytes) = body
    {
        req = req.body(bytes.to_vec());
    }
    if let Some(proxy) = &h3.proxy_spec {
        req = req.proxy(proxy);
    }

    let resp = h3.pool.send(req).await.map_err(|err| {
        tracing::debug!(error = %err, "MITM HTTP/3 upstream send failed");
        Http3AttemptError::Transport("the upstream HTTP/3 request failed")
    })?;

    if *method != Method::HEAD
        && (resp
            .header("content-length")
            .and_then(|val| val.trim().parse::<usize>().ok())
            .is_some_and(|len| len > max_body)
            || resp.body().len() > max_body)
    {
        return Err(Http3AttemptError::Fatal(
            "a body failed or grew past the limit",
        ));
    }

    let mut builder = Response::builder().status(resp.status());
    for (name, value) in resp.headers() {
        if let (Ok(h_name), Ok(h_val)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(h_name, h_val);
        }
    }
    let body_bytes = if *method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(resp.body().to_vec())
    };
    let proxy_body = Full::new(body_bytes)
        .map_err(|never| match never {})
        .boxed_unsync();
    builder
        .body(proxy_body)
        .map_err(|_err| Http3AttemptError::Fatal("the upstream HTTP/3 response was invalid"))
}

pub(super) fn record_mitm_alt_svc(
    h3: &Http3Upstream,
    origin_key: &str,
    url: &url::Url,
    headers: &HeaderMap,
) {
    let Some(host) = url.host_str() else {
        return;
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let values = headers
        .get_all("alt-svc")
        .iter()
        .filter_map(|val| val.to_str().ok());
    h3.alt_svc
        .record(origin_key, host, port, values, now_secs());
}
