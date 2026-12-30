//! Proxy route parsing for exact in-process HTTP/3 (`socks5://`, `socks5h://`, `connect-udp://`).

use phantom::{ConnectUdpProxy, Route, Socks5Proxy};

use super::error::Http3Error;

const DEFAULT_MASQUE_PATH: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";

fn percent_decode(input: &str) -> String {
    const HEX_RADIX: u32 = 16;
    const HIGH_NIBBLE_SHIFT: u32 = 4;
    const PERCENT_TRIPLE_LEN: usize = 3;

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                char::from(bytes[idx + 1]).to_digit(HEX_RADIX),
                char::from(bytes[idx + 2]).to_digit(HEX_RADIX),
            )
            && let Ok(decoded) = u8::try_from((hi << HIGH_NIBBLE_SHIFT) | lo)
        {
            out.push(decoded);
            idx += PERCENT_TRIPLE_LEN;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_proxy_userinfo(rest: &str) -> (Option<(String, String)>, &str, &str) {
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if let Some((userinfo, hostport)) = authority.rsplit_once('@') {
        let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        (
            Some((percent_decode(user), percent_decode(pass))),
            hostport,
            tail,
        )
    } else {
        (None, authority, tail)
    }
}

/// Parses a proxy specification into a [`phantom::Route`] suitable for exact HTTP/3.
pub(super) fn parse_route(spec: &str) -> Result<Route, Http3Error> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("direct") {
        return Ok(Route::direct());
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(Http3Error::Proxy(
            "invalid HTTP/3 proxy: expected socks5://, socks5h://, or connect-udp:// URL"
                .to_owned(),
        ));
    };
    let lower_scheme = scheme.to_ascii_lowercase();
    match lower_scheme.as_str() {
        "http" => Err(Http3Error::Proxy(
            "HTTP CONNECT proxy cannot carry QUIC/HTTP/3 (UDP required); use socks5://, socks5h://, or connect-udp://"
                .to_owned(),
        )),
        "socks4" | "socks4a" => Err(Http3Error::Proxy(
            "SOCKS4 proxy cannot carry QUIC/HTTP/3 (UDP required); use socks5://, socks5h://, or connect-udp://"
                .to_owned(),
        )),
        "socks5" | "socks5h" => {
            let (creds, hostport, tail) = split_proxy_userinfo(rest);
            let clean = format!("{lower_scheme}://{hostport}{tail}");
            let mut proxy = Socks5Proxy::new(&clean)?;
            if let Some((user, pass)) = creds {
                proxy = proxy.with_username_password(user, pass)?;
            }
            Ok(Route::socks5(proxy))
        }
        "connect-udp" | "masque" => {
            let (creds, hostport, tail) = split_proxy_userinfo(rest);
            let path = if tail.is_empty() || tail == "/" {
                DEFAULT_MASQUE_PATH
            } else {
                tail
            };
            let template = format!("https://{hostport}{path}");
            let mut proxy = ConnectUdpProxy::new(&template)?;
            if let Some((user, pass)) = creds {
                proxy = proxy.with_basic_auth(user, pass)?;
            }
            Ok(Route::connect_udp(proxy))
        }
        "https" => {
            if !rest.contains("{target_host}") && !rest.contains("{target_port}") {
                return Err(Http3Error::Proxy(
                    "HTTPS CONNECT proxy cannot carry QUIC/HTTP/3 without a MASQUE {target_host}/{target_port} template; use socks5://, socks5h://, or connect-udp://"
                        .to_owned(),
                ));
            }
            let (creds, hostport, tail) = split_proxy_userinfo(rest);
            let template = format!("https://{hostport}{tail}");
            let mut proxy = ConnectUdpProxy::new(&template)?;
            if let Some((user, pass)) = creds {
                proxy = proxy.with_basic_auth(user, pass)?;
            }
            Ok(Route::connect_udp(proxy))
        }
        other => Err(Http3Error::Proxy(format!(
            "unsupported proxy scheme {other:?}; expected socks5://, socks5h://, or connect-udp://"
        ))),
    }
}
