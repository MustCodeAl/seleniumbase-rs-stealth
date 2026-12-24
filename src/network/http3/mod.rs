//! Unified HTTP/3 layer: QUIC/HTTP/3 wire capture parsers and the `sbrs-h3d` client & pool.
//!
//! - [`capture`]: RFC 9001 Initial packet decryption, TLS `ClientHello` / transport parameter
//!   extraction, and HTTP/3 frame / SETTINGS / QPACK decoding (available with `network`).
//! - Client & pool (`feature = "http3"`): [`Http3Client`], [`Http3Pool`], [`Http3Options`],
//!   [`Http3Request`], [`Http3RequestKind`], [`Http3Response`], [`Http3Mode`], and [`Http3Error`],
//!   speaking over stdin/stdout JSON lines to the standalone `sbrs-h3d` helper (`h3d/`).
//!
//! `sbrs-h3d` runs out of process because `phantom-http`'s BoringSSL and `wreq`'s BoringSSL
//! export 6,047 colliding unprefixed C symbols (`docs/design/http3.md`).

use std::fmt;
use std::str::FromStr;

#[cfg(feature = "http3")]
use seleniumbase_rs::browser::config::Browser;
use serde::{Deserialize, Serialize};
#[cfg(feature = "http3")]
use url::Url;

#[cfg(feature = "http3")]
use crate::domain::proxy::ProxyRoute;
#[cfg(feature = "http3")]
use crate::identity::fingerprint::BrowserBrand;

pub(crate) mod alt_svc;
pub mod capture;

#[cfg(feature = "http3")]
mod client;
#[cfg(feature = "http3")]
mod error;
#[cfg(feature = "http3")]
mod request;

#[cfg(feature = "http3")]
pub use client::{Http3Client, Http3Options, Http3Pool};
#[cfg(feature = "http3")]
pub use error::{HELPER_VAR, Http3Error};
#[cfg(feature = "http3")]
pub use request::{Http3Request, Http3RequestKind, Http3Response};

#[cfg(all(test, unix, feature = "http3"))]
mod tests;

/// Policy controlling whether `https://` requests use HTTP/3 via `sbrs-h3d`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Http3Mode {
    /// Never attempt HTTP/3 automatically (default).
    #[default]
    Disabled,
    /// Learn `Alt-Svc` (`h3` / `h3-29`) advertisements and opportunistically upgrade subsequent
    /// hops, falling back to HTTP/2 with negative cooldown on failure.
    AltSvc,
    /// Attempt HTTP/3 on the first `https://` hop without waiting for `Alt-Svc`, falling back
    /// to HTTP/2 with negative cooldown on failure.
    PreferHttp3,
    /// Require HTTP/3 on every `https://` hop and propagate errors without HTTP/2 fallback.
    StrictHttp3,
}

impl Http3Mode {
    /// Returns the canonical snake-case string representation of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::AltSvc => "alt_svc",
            Self::PreferHttp3 => "prefer_http3",
            Self::StrictHttp3 => "strict_http3",
        }
    }

    /// Returns `true` when HTTP/3 is active (`AltSvc`, `PreferHttp3`, or `StrictHttp3`).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Returns `true` when failed HTTP/3 attempts may fall back to HTTP/2 (`AltSvc`, `PreferHttp3`).
    #[must_use]
    pub const fn allows_fallback(self) -> bool {
        matches!(self, Self::AltSvc | Self::PreferHttp3)
    }
}

impl fmt::Display for Http3Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing [`Http3Mode`] from a string fails.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown HTTP/3 mode `{0}`; expected disabled, alt_svc, prefer_http3, or strict_http3")]
pub struct ParseHttp3ModeError(String);

impl FromStr for Http3Mode {
    type Err = ParseHttp3ModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => Ok(Self::Disabled),
            "alt_svc" | "alt-svc" | "altsvc" => Ok(Self::AltSvc),
            "prefer_http3" | "prefer-http3" | "prefer" => Ok(Self::PreferHttp3),
            "strict_http3" | "strict-http3" | "strict" => Ok(Self::StrictHttp3),
            _ => Err(ParseHttp3ModeError(s.trim().to_owned())),
        }
    }
}

/// Maps core's [`Browser`] to [`BrowserBrand`] for `sbrs-h3d` profile selection.
#[cfg(feature = "http3")]
#[must_use]
pub(crate) const fn brand_for_wire_browser(browser: Browser) -> BrowserBrand {
    match browser {
        Browser::Edge => BrowserBrand::Edge,
        Browser::Brave => BrowserBrand::Brave,
        Browser::Opera => BrowserBrand::Opera,
        Browser::Vivaldi => BrowserBrand::Vivaldi,
        Browser::Firefox => BrowserBrand::Firefox,
        Browser::Safari => BrowserBrand::Safari,
        _ => BrowserBrand::Chrome,
    }
}

/// Formats `egress` into a proxy URI accepted by `sbrs-h3d`, preserving full credentials
/// (never using redacted `Display`).
///
/// # Errors
///
/// Returns a static error reason if `egress` is a TCP-only `http://` or `https://` proxy.
#[cfg(feature = "http3")]
pub(crate) fn http3_proxy_spec(egress: &ProxyRoute) -> Result<String, &'static str> {
    let (scheme, host, port, credentials) = egress.client_proxy_parts();
    match scheme {
        "socks5" | "socks5h" => {
            let host_fmt = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            match credentials {
                Some((user, pass)) => Ok(format!(
                    "{scheme}://{}:{}@{host_fmt}:{port}",
                    percent_encode_userinfo(user),
                    percent_encode_userinfo(pass)
                )),
                None => Ok(format!("{scheme}://{host_fmt}:{port}")),
            }
        }
        _ => Err("HTTP/3 cannot use a TCP-only HTTP/HTTPS proxy; use socks5:// or socks5h://"),
    }
}

/// Returns `true` when `egress` uses a UDP-capable scheme (`socks5` / `socks5h`).
#[cfg(feature = "http3")]
pub(crate) fn is_tcp_only_proxy(egress: &ProxyRoute) -> bool {
    !matches!(egress.key().scheme.as_str(), "socks5" | "socks5h")
}

#[cfg(feature = "http3")]
fn percent_encode_userinfo(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

/// Returns `true` when `url` matches a `no_proxy` bypass entry.
#[cfg(feature = "http3")]
pub(crate) fn matches_no_proxy(url: &Url, bypass: &[String]) -> bool {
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
        let (pattern_host, pattern_port) = split_no_proxy_entry(entry);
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

#[cfg(feature = "http3")]
fn split_no_proxy_entry(entry: &str) -> (&str, Option<u16>) {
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
