//! HTTP/2 settings, header templates, cookie placement, and egress proxy route conversion.

use http::header::{HeaderName, HeaderValue};
use phantom::profile::{
    CookiePlacement, Http2HpackSettings, Http2IdleTimeout, Http2Priority, Http2PseudoHeader,
    Http2Setting, Http2Settings, Http2StreamSettings, RequestField, RequestTemplate,
};
use phantom::{HttpProxy, RequestHeader, Route, Socks4Proxy, Socks5Proxy};

use super::error::ConvertError;
use crate::network::spec::akamai::{MAX_STREAM_ID, PseudoHeader};
use crate::network::spec::h2_spec::{H2Spec, INITIAL_CONNECTION_WINDOW, setting_id};

/// Header names whose values are marked sensitive, so `Debug` never prints them.
pub(crate) const SENSITIVE_HEADERS: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];
/// Transport-generated header names rejected inside a [`RequestTemplate`].
const TEMPLATE_GENERATED_HEADERS: [&str; 6] = [
    "host",
    "cookie",
    "content-length",
    "transfer-encoding",
    "trailer",
    "alt-used",
];
/// Connection-specific header names forbidden on HTTP/2 and HTTP/3.
pub(crate) const HTTP2_FORBIDDEN_HEADERS: [&str; 5] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "upgrade",
    "te",
];

/// Maps a spec [`PseudoHeader`] to `phantom-profile`'s [`Http2PseudoHeader`].
const fn pseudo_header(pseudo: PseudoHeader) -> Http2PseudoHeader {
    match pseudo {
        PseudoHeader::Method => Http2PseudoHeader::Method,
        PseudoHeader::Authority => Http2PseudoHeader::Authority,
        PseudoHeader::Scheme => Http2PseudoHeader::Scheme,
        PseudoHeader::Path => Http2PseudoHeader::Path,
    }
}

/// Maps one `(id, value)` HTTP/2 SETTINGS entry to [`Http2Setting`].
const fn h2_setting(id: u16, value: u32) -> Option<Http2Setting> {
    match id {
        setting_id::HEADER_TABLE_SIZE => Some(Http2Setting::HeaderTableSize(value)),
        setting_id::ENABLE_PUSH => Some(Http2Setting::EnablePush(value != 0)),
        setting_id::MAX_CONCURRENT_STREAMS => Some(Http2Setting::MaxConcurrentStreams(value)),
        setting_id::INITIAL_WINDOW_SIZE => Some(Http2Setting::InitialWindowSize(value)),
        setting_id::MAX_FRAME_SIZE => Some(Http2Setting::MaxFrameSize(value)),
        setting_id::MAX_HEADER_LIST_SIZE => Some(Http2Setting::MaxHeaderListSize(value)),
        setting_id::ENABLE_CONNECT_PROTOCOL => {
            Some(Http2Setting::EnableConnectProtocol(value != 0))
        }
        setting_id::NO_RFC7540_PRIORITIES => Some(Http2Setting::NoRfc7540Priorities(value != 0)),
        _ => None,
    }
}

/// Turns an [`H2Spec`] into `phantom-profile` [`Http2Settings`].
///
/// The connection window is the protocol's 65 535 plus the measured `WINDOW_UPDATE`.
/// Standalone RFC 7540 `PRIORITY` frames are not emitted by `phantom-profile` and are refused
/// honestly with [`ConvertError::UnsupportedPriorityFrames`].
///
/// # Errors
///
/// Returns a [`ConvertError`] for unsupported priority frames, a stream id above `2^31 - 1`, a
/// weight outside `1..=256`, or settings that fail `phantom-profile` validation.
pub fn http2_settings(spec: &H2Spec) -> Result<Http2Settings, ConvertError> {
    if !spec.priority_frames.is_empty() {
        return Err(ConvertError::UnsupportedPriorityFrames);
    }
    let initial_settings = spec
        .settings
        .iter()
        .filter_map(|&(id, value)| h2_setting(id, value))
        .collect();
    let initial_connection_window_size =
        INITIAL_CONNECTION_WINDOW.saturating_add(spec.window_update);
    let pseudo_header_order = spec
        .pseudo_order
        .iter()
        .copied()
        .map(pseudo_header)
        .collect();
    let headers_priority = match spec.headers_priority {
        Some(headers) => {
            if headers.depends_on > MAX_STREAM_ID {
                return Err(ConvertError::StreamId(headers.depends_on));
            }
            if !(1..=256).contains(&headers.weight) {
                return Err(ConvertError::Weight(headers.weight));
            }
            Some(Http2Priority {
                dependency_stream_id: headers.depends_on,
                weight: headers.weight,
                exclusive: headers.exclusive,
            })
        }
        None => None,
    };
    let first_stream_id = spec.initial_stream_id.unwrap_or(1);
    if first_stream_id > MAX_STREAM_ID {
        return Err(ConvertError::StreamId(first_stream_id));
    }
    let settings = Http2Settings {
        initial_settings,
        initial_connection_window_size,
        initial_stream_window_target: None,
        pseudo_header_order,
        extended_connect_pseudo_header_order: None,
        headers_priority,
        extended_connect_priority: None,
        hpack: Http2HpackSettings::default(),
        streams: Http2StreamSettings {
            first_stream_id,
            ..Http2StreamSettings::default()
        },
        preface_ping_after: None,
        ping_timeout: None,
        ping_failure_retries: 0,
        idle_ping_after: None,
        idle_ping_timeout: None,
        idle_timeout: Http2IdleTimeout::Unlimited,
    };
    settings.validate()?;
    Ok(settings)
}

/// Validates one header name and value without leaking the value into any error message.
fn validate_header(name: &str, value: &str) -> Result<HeaderName, ConvertError> {
    let refuse = |reason| ConvertError::Header {
        name: name.to_owned(),
        reason,
    };
    let header_name =
        HeaderName::from_bytes(name.as_bytes()).map_err(|_bad| refuse("not a valid name"))?;
    let _header_value = HeaderValue::from_str(value).map_err(|_bad| refuse("not a valid value"))?;
    Ok(header_name)
}

/// How [`phantom_headers`] formats header names on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderCasing {
    /// Keep each input header name's exact spelling (for HTTP/1.1).
    Preserve,
    /// Lowercase every header name (required for HTTP/2 and HTTP/3).
    Lowercase,
}

/// Turns a rendered header list into ordered [`RequestHeader`] values for `phantom`.
///
/// `Host` is skipped because `phantom` derives it from the URI (writing it first on HTTP/1.1).
/// `casing` selects whether header names keep exact spelling ([`HeaderCasing::Preserve`]) or are
/// lowercased ([`HeaderCasing::Lowercase`]). Values of `Cookie`, `Authorization`, and
/// `Proxy-Authorization` are marked sensitive so `Debug` never prints them.
///
/// # Errors
///
/// Returns [`ConvertError::Header`] for a name that is not an HTTP token or a value that is not
/// a valid header value.
pub fn phantom_headers(
    list: &[(String, String)],
    casing: HeaderCasing,
) -> Result<Vec<RequestHeader>, ConvertError> {
    let mut headers = Vec::with_capacity(list.len());
    for (name, value) in list {
        let parsed = validate_header(name, value)?;
        if parsed == http::header::HOST {
            continue;
        }
        let wire_name = match casing {
            HeaderCasing::Lowercase => parsed.as_str().to_owned(),
            HeaderCasing::Preserve => name.clone(),
        };
        let mut header = RequestHeader::new(wire_name, value.clone());
        if SENSITIVE_HEADERS.contains(&parsed.as_str()) {
            header = header.sensitive();
        }
        headers.push(header);
    }
    Ok(headers)
}

/// Wire header formatting rules for [`template_fields`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum TemplateWireForm {
    Http1,
    Http2Or3,
}

/// Converts a rendered header list into [`RequestField`] entries for one protocol list.
fn template_fields(
    list: &[(String, String)],
    form: TemplateWireForm,
) -> Result<Vec<RequestField>, ConvertError> {
    let is_h2_or_h3 = form == TemplateWireForm::Http2Or3;
    let mut fields = Vec::with_capacity(list.len());
    let mut seen: Vec<String> = Vec::with_capacity(list.len());
    for (name, value) in list {
        let parsed = validate_header(name, value)?;
        let lower = parsed.as_str();
        if TEMPLATE_GENERATED_HEADERS.contains(&lower) {
            continue;
        }
        if is_h2_or_h3 && HTTP2_FORBIDDEN_HEADERS.contains(&lower) {
            continue;
        }
        if seen.iter().any(|existing| existing == lower) {
            continue;
        }
        seen.push(lower.to_owned());
        let wire_name = if is_h2_or_h3 { lower } else { name.as_str() };
        fields.push(RequestField::literal(wire_name, value.as_str()));
    }
    Ok(fields)
}

/// Builds a validated [`RequestTemplate`] from HTTP/1.1 and HTTP/2 rendered header lists.
///
/// Transport-generated headers (`Host`, `Cookie`, `Content-Length`, `Transfer-Encoding`,
/// `Trailer`, `Alt-Used`) are omitted so the client places them per [`CookiePlacement`] and body
/// framing; HTTP/2 and HTTP/3 lists are lowercased and drop connection-specific fields.
///
/// # Errors
///
/// Returns [`ConvertError::Header`] for an invalid header name/value or
/// [`ConvertError::InvalidRequestTemplate`] if `phantom-profile` rejects the resulting template.
pub fn request_template(
    http1: &[(String, String)],
    http2: &[(String, String)],
) -> Result<RequestTemplate, ConvertError> {
    let http1_fields = template_fields(http1, TemplateWireForm::Http1)?;
    let http2_fields = template_fields(http2, TemplateWireForm::Http2Or3)?;
    let template = RequestTemplate {
        http1_fields,
        http3_fields: Some(http2_fields.clone()),
        http2_fields,
        http2_priority: None,
        requested_client_hint_placement: false,
        restarts_for_connection_accept_ch: false,
    };
    template.validate()?;
    Ok(template)
}

/// Computes [`CookiePlacement`] from a rendered browser header list.
///
/// Places `Cookie` where the list has a `Cookie` slot, or immediately after `Accept-Language`
/// (before any later headers and before `priority`), matching Chrome/Firefox/Safari wire order.
pub(crate) fn cookie_placement_from_headers(list: &[(String, String)]) -> CookiePlacement {
    let split_after = list
        .iter()
        .position(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|index| index + 1)
        .or_else(|| {
            list.iter()
                .position(|(name, _)| name.eq_ignore_ascii_case("accept-language"))
                .map(|index| index + 1)
        });
    let mut before: Vec<String> = match split_after {
        Some(start) => list[start..]
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .filter(|name| name != "cookie")
            .collect(),
        None => Vec::new(),
    };
    if !before.iter().any(|name| name == "priority") {
        before.push("priority".to_owned());
    }
    CookiePlacement::before_fields(before)
}

/// The scheme `phantom` must use for an egress proxy.
///
/// A `socks5` proxy resolves host names at the proxy in browser traffic, whereas `socks5` without
/// `h` resolves locally and leaks DNS lookups, so `socks5` is mapped to `socks5h`.
pub(crate) fn proxy_scheme(scheme: &str) -> &str {
    if scheme == "socks5" {
        "socks5h"
    } else {
        scheme
    }
}

/// Builds a [`phantom::Route`] from raw scheme/host/port/credentials parts, keeping credentials
/// out of the proxy URI and `Debug` output.
pub(crate) fn phantom_route_from_parts(
    scheme: &str,
    host: &str,
    port: u16,
    credentials: Option<(&str, &str)>,
    address_error: &'static str,
    credentials_error: &'static str,
) -> Result<Route, &'static str> {
    let bracketed_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mapped = proxy_scheme(scheme);
    let address = format!("{mapped}://{bracketed_host}:{port}");
    match mapped {
        "http" | "https" => {
            let mut proxy = HttpProxy::new(address.as_str()).map_err(|_err| address_error)?;
            if let Some((user, password)) = credentials {
                proxy = proxy
                    .with_basic_auth(user, password)
                    .map_err(|_err| credentials_error)?;
            }
            Ok(Route::http_proxy(proxy))
        }
        "socks5h" => {
            let mut proxy = Socks5Proxy::new(address.as_str()).map_err(|_err| address_error)?;
            if let Some((user, password)) = credentials {
                proxy = proxy
                    .with_username_password(user, password)
                    .map_err(|_err| credentials_error)?;
            }
            Ok(Route::socks5(proxy))
        }
        "socks4" | "socks4a" => {
            let mut proxy = Socks4Proxy::new(address.as_str()).map_err(|_err| address_error)?;
            if let Some((user, _password)) = credentials {
                proxy = proxy.with_user_id(user).map_err(|_err| credentials_error)?;
            }
            Ok(Route::socks4(proxy))
        }
        _ => Err(address_error),
    }
}
