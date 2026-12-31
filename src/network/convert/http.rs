//! HTTP/2 early-frame / pseudo-header profile conversion, wire header validation,
//! and egress proxy conversion for `rama`.

use rama::http::proto::h2::ext::{HeadersDependency, HeadersPriority};
use rama::http::proto::h2::frame::{
    EarlyFrame, Priority, Setting, SettingId, Settings, StreamDependency, StreamId, WindowUpdate,
};
use rama::http::proto::h2::{PseudoHeader as RamaPseudoHeader, PseudoHeaderOrder};
use rama::http::{HeaderName, HeaderValue};
use rama::net::address::ProxyAddress;

use super::error::ConvertError;
use crate::network::proxy::route::ProxyRoute;
use crate::network::spec::akamai::{MAX_STREAM_ID, PseudoHeader};
use crate::network::spec::h2_spec::{H2Spec, INITIAL_CONNECTION_WINDOW};

pub(crate) const SENSITIVE_HEADERS: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];

/// RFC 9113 §6.9 maximum flow-control window size (`2^31 - 1`).
const MAX_H2_WINDOW_SIZE: u32 = 0x7FFF_FFFF;
/// RFC 9113 §6.5.2 `SETTINGS_INITIAL_WINDOW_SIZE` identifier.
const SETTING_INITIAL_WINDOW_SIZE: u16 = 4;

/// Normalizes `socks5` to `socks5h` so DNS resolution happens remotely on the proxy.
#[must_use]
pub fn proxy_scheme(scheme: &str) -> &str {
    match scheme {
        "socks5" => "socks5h",
        other => other,
    }
}

/// Compiled HTTP/2 connection and request fingerprint ready to attach to `rama` connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RamaHttp2Profile {
    /// Literal initial `SETTINGS` frame preserving exact wire order and identifiers.
    pub(crate) initial_settings: Settings,
    /// Early frames emitted right after the connection preface (`SETTINGS`, `WINDOW_UPDATE`, `PRIORITY`).
    pub(crate) early_frames: Vec<EarlyFrame>,
    /// Exact pseudo-header ordering (`:method`, `:authority`, `:scheme`, `:path`).
    pub(crate) pseudo_header_order: PseudoHeaderOrder,
    /// Optional `HEADERS` frame priority dependency for outbound request streams.
    pub(crate) headers_priority: Option<HeadersPriority>,
    /// Initial connection window size (`65_535 + window_update`).
    pub(crate) initial_connection_window_size: u32,
    /// Initial client stream id.
    pub(crate) initial_stream_id: u32,
}

const fn map_pseudo_header(pseudo: PseudoHeader) -> RamaPseudoHeader {
    match pseudo {
        PseudoHeader::Method => RamaPseudoHeader::Method,
        PseudoHeader::Authority => RamaPseudoHeader::Authority,
        PseudoHeader::Scheme => RamaPseudoHeader::Scheme,
        PseudoHeader::Path => RamaPseudoHeader::Path,
    }
}

fn map_weight(weight: u16) -> Result<u8, ConvertError> {
    if !(1..=256).contains(&weight) {
        return Err(ConvertError::Weight(weight));
    }
    u8::try_from(weight - 1).map_err(|_overflow| ConvertError::Weight(weight))
}

/// Encodes a client-initiated stream `WINDOW_UPDATE` early frame when `initial_stream_id > 1`.
///
/// `rama`'s H2 replayer derives the first client stream ID from this entry and raises each
/// opened stream's receive window right after its `HEADERS` (matching Firefox's stream 3 flow).
fn stream_window_early_frame(spec: &H2Spec, initial_stream_id: u32) -> Option<EarlyFrame> {
    if initial_stream_id <= 1 {
        return None;
    }
    let stream_window = spec
        .setting(SETTING_INITIAL_WINDOW_SIZE)
        .unwrap_or(INITIAL_CONNECTION_WINDOW);
    let target_window = INITIAL_CONNECTION_WINDOW.saturating_add(spec.window_update);
    let max_safe = MAX_H2_WINDOW_SIZE.saturating_sub(stream_window);
    let desired = target_window.saturating_sub(stream_window);
    let increment = if desired > 0 {
        desired.min(max_safe)
    } else {
        1.min(max_safe)
    };
    (increment > 0).then(|| {
        EarlyFrame::WindowUpdate(WindowUpdate::new(
            StreamId::from(initial_stream_id),
            increment,
        ))
    })
}

/// Converts an [`H2Spec`] into a [`RamaHttp2Profile`] (including standalone `PRIORITY` frames).
///
/// # Errors
///
/// Returns [`ConvertError::StreamId`] or [`ConvertError::Weight`] on out-of-range values.
pub(crate) fn http2_profile(spec: &H2Spec) -> Result<RamaHttp2Profile, ConvertError> {
    let initial_stream_id = spec.initial_stream_id.unwrap_or(1);
    if initial_stream_id == 0
        || initial_stream_id > MAX_STREAM_ID
        || initial_stream_id.is_multiple_of(2)
    {
        return Err(ConvertError::StreamId(initial_stream_id));
    }

    let entries: Vec<Setting> = spec
        .settings
        .iter()
        .map(|&(id, value)| Setting::new(SettingId::from(id), value))
        .collect();
    let settings = Settings::from_ordered_entries(entries.into_boxed_slice()).map_err(|_err| {
        ConvertError::Header {
            name: "SETTINGS".to_owned(),
            reason: "invalid HTTP/2 SETTINGS frame",
        }
    })?;

    let mut early_frames =
        Vec::with_capacity(2 + usize::from(initial_stream_id > 1) + spec.priority_frames.len());
    early_frames.push(EarlyFrame::Settings(settings.clone()));

    if spec.window_update > 0 {
        early_frames.push(EarlyFrame::WindowUpdate(WindowUpdate::new(
            StreamId::zero(),
            spec.window_update,
        )));
    }

    for frame in &spec.priority_frames {
        if frame.stream_id == 0 || frame.stream_id > MAX_STREAM_ID {
            return Err(ConvertError::StreamId(frame.stream_id));
        }
        if frame.depends_on > MAX_STREAM_ID {
            return Err(ConvertError::StreamId(frame.depends_on));
        }
        let weight = map_weight(frame.weight)?;
        let dep = StreamDependency::new(StreamId::from(frame.depends_on), weight, frame.exclusive);
        early_frames.push(EarlyFrame::Priority(Priority::new(
            StreamId::from(frame.stream_id),
            dep,
        )));
    }

    if let Some(stream_frame) = stream_window_early_frame(spec, initial_stream_id) {
        early_frames.push(stream_frame);
    }

    let headers_priority = match spec.headers_priority {
        Some(hp) => {
            if hp.depends_on > MAX_STREAM_ID {
                return Err(ConvertError::StreamId(hp.depends_on));
            }
            let weight = map_weight(hp.weight)?;
            let dependency = if hp.depends_on == 0 {
                HeadersDependency::Root
            } else {
                HeadersDependency::ByWeight
            };
            let mut priority = HeadersPriority::new(weight, hp.exclusive, dependency);
            priority.send_when_locally_disabled = true;
            Some(priority)
        }
        None => None,
    };

    let pseudo_header_order =
        PseudoHeaderOrder::from_iter(spec.pseudo_order.iter().copied().map(map_pseudo_header));

    Ok(RamaHttp2Profile {
        initial_settings: settings,
        early_frames,
        pseudo_header_order,
        headers_priority,
        initial_connection_window_size: INITIAL_CONNECTION_WINDOW
            .saturating_add(spec.window_update),
        initial_stream_id,
    })
}

/// Validates wire headers into `rama` [`HeaderName`]/[`HeaderValue`] pairs, preserving
/// exact wire order and HTTP/1.1 original casing while marking credential headers sensitive.
///
/// `Host` headers are skipped because `rama` derives authority from the target URI.
///
/// # Errors
///
/// Returns [`ConvertError::Header`] (never echoing the value) if any name or value is invalid.
pub(crate) fn validate_wire_headers(
    headers: &[(String, String)],
) -> Result<Vec<(HeaderName, HeaderValue)>, ConvertError> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        let header_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_err| ConvertError::Header {
                name: name.clone(),
                reason: "not a valid name",
            })?;
        let mut header_value =
            HeaderValue::from_bytes(value.as_bytes()).map_err(|_err| ConvertError::Header {
                name: name.clone(),
                reason: "not a valid value",
            })?;
        if SENSITIVE_HEADERS
            .iter()
            .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
        {
            header_value.set_sensitive(true);
        }
        out.push((header_name, header_value));
    }
    Ok(out)
}

/// Converts a [`ProxyRoute`] into a `rama` [`ProxyAddress`] supporting HTTP, HTTPS,
/// SOCKS5/5H, and MASQUE egress without leaking credentials in errors.
///
/// # Errors
///
/// Returns [`ConvertError::InvalidProxy`] if the route cannot be encoded.
pub(crate) fn rama_proxy_address(route: &ProxyRoute) -> Result<ProxyAddress, ConvertError> {
    let (scheme, host, port, credentials) = route.client_proxy_parts();
    let scheme = proxy_scheme(scheme);
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let uri = match credentials {
        Some((user, pass)) => format!("{scheme}://{user}:{pass}@{host_part}:{port}"),
        None => format!("{scheme}://{host_part}:{port}"),
    };
    uri.parse::<ProxyAddress>()
        .map_err(|_err| ConvertError::InvalidProxy("proxy address was refused".to_owned()))
}
