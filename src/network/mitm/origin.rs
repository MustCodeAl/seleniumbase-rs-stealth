//! Origin parsing, `Host`/SNI matching, User-Agent major check, and header order + `priority`
//! projection for [`MitmProxy`](super::MitmProxy).

use bytes::Bytes;
use rama::extensions::Extension;
use rama::http::header::{AUTHORIZATION, CONNECTION, COOKIE, PROXY_AUTHORIZATION, USER_AGENT};
use rama::http::proto::h1::head::{HeadErrorKind, HeadParser};
use rama::http::{HeaderMap, HeaderName, HeaderValue};
use rama::net::address::AuthorityRef;
use rama::net::uri::Uri;
use url::Host;

use super::websocket::forwarded_request_headers;
use super::{MitmError, MitmOptions, PRIME_HOST, destination};
use crate::network::spec::header_spec::{CHROME_TOKEN, RequestShape};
use crate::network::wire::{PRIORITY_HEADER, SEC_FETCH_DEST, WireFormat};

const HTTP_PORT: u16 = 80;
pub(super) const HTTPS_PORT: u16 = 443;
const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
const CONNECT_PREFIX: &[u8] = b"CONNECT ";
const CLOSE_TOKEN: &[u8] = b"close";
pub(super) const HOST_HEADER: HeaderName = HeaderName::from_static("Host");

/// Framing expectations for upstream request header projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpstreamFraming {
    /// Plain `http://` origin: `Host` goes first and HTTP/2-only `priority` is omitted.
    Http1,
    /// HTTPS origin: ALPN negotiates HTTP/2 vs HTTP/1.1, so `priority` is appended for H2
    /// (and stripped if the connection settles on HTTP/1.1).
    Negotiated,
}

/// Transport scheme for requests routed to an [`Origin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    /// Plain HTTP (absolute-form requests and `ws://` inside a `CONNECT` tunnel).
    Http,
    /// HTTPS (TLS-terminated `CONNECT` tunnels and `wss://`).
    Https,
}

impl Scheme {
    /// Lower-case scheme string.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    const fn default_port(self) -> u16 {
        match self {
            Self::Http => HTTP_PORT,
            Self::Https => HTTPS_PORT,
        }
    }
}

/// Target origin of a `CONNECT` tunnel or absolute-form HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Extension)]
pub(super) struct Origin {
    scheme: Scheme,
    /// Canonical lower-case host as written in a URL (IPv6 in brackets).
    host: String,
    port: u16,
}

impl Origin {
    /// Parses a raw authority-form `CONNECT` target (`host:port`).
    pub(super) fn from_connect_target(raw: &str) -> Result<(Self, Host<String>), MitmError> {
        let uri = Uri::parse_authority_form(raw)
            .map_err(|_err| MitmError::BadTarget("CONNECT target is not valid authority-form"))?;
        Self::from_connect(&uri)
    }

    /// Parses a `CONNECT` target (`host:port`, port required) alongside its parsed [`Host`].
    pub(super) fn from_connect(uri: &Uri) -> Result<(Self, Host<String>), MitmError> {
        let authority = uri
            .authority()
            .filter(|authority| uri.scheme().is_none() && authority.port_u16().is_some())
            .ok_or(MitmError::BadTarget("CONNECT takes host:port"))?;
        let (origin, host) = Self::from_authority(Scheme::Https, authority)?;
        if let Host::Domain(ref name) = host
            && !is_valid_leaf_domain(name)
        {
            return Err(MitmError::NotIntercepted(
                "cannot issue a certificate for this host",
            ));
        }
        Ok((origin, host))
    }

    /// Switches this tunnel origin from `https` to `http` for plaintext `ws://` upgrades.
    pub(super) fn without_tls(self) -> Self {
        Self {
            scheme: Scheme::Http,
            ..self
        }
    }

    /// Parses an absolute-form `http://` request URI.
    pub(super) fn from_absolute(uri: &Uri) -> Result<Self, MitmError> {
        if uri.scheme_str() != Some(Scheme::Http.as_str()) {
            return Err(MitmError::BadTarget(
                "only http:// requests are taken without CONNECT",
            ));
        }
        let authority = uri
            .authority()
            .ok_or(MitmError::BadTarget("the request names no host"))?;
        Self::from_authority(Scheme::Http, authority).map(|(origin, _host)| origin)
    }

    fn from_authority(
        scheme: Scheme,
        authority: AuthorityRef<'_>,
    ) -> Result<(Self, Host<String>), MitmError> {
        let (host, port) = parse_authority(authority, scheme.default_port()).ok_or(
            MitmError::BadTarget("the target is not a valid host and port"),
        )?;
        let origin = Self {
            scheme,
            host: host_text(&host),
            port,
        };
        Ok((origin, host))
    }

    /// Host without IPv6 brackets.
    pub(super) fn bare_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    /// Whether this origin uses HTTPS transport.
    pub(super) const fn is_https(&self) -> bool {
        matches!(self.scheme, Scheme::Https)
    }

    /// Canonical `Host` header value matching this origin, omitting default scheme ports.
    pub(super) fn host_header_value(&self) -> Option<HeaderValue> {
        let text = if self.port == self.scheme.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        HeaderValue::from_str(&text).ok()
    }

    /// Whether this origin targets the proxy's internal priming host.
    pub(super) fn is_priming_host(&self) -> bool {
        self.bare_host().eq_ignore_ascii_case(PRIME_HOST)
    }

    /// Checks whether a peeked TLS SNI domain matches this origin's host.
    pub(super) fn matches_sni(&self, sni: &str) -> bool {
        self.bare_host().eq_ignore_ascii_case(sni)
    }

    /// Refuses literal internal addresses and `localhost` names unless `options.network_access`
    /// allows them.
    pub(super) fn check_destination(&self, options: &MitmOptions) -> Result<(), MitmError> {
        if self.is_priming_host() {
            return Ok(());
        }
        let bare = self.bare_host();
        if options.network_access.is_explicitly_allowed(bare) {
            return Ok(());
        }
        if let Some(reason) = destination::refused_host(bare) {
            return Err(MitmError::NotIntercepted(reason));
        }
        Ok(())
    }

    /// Checks that a `Host` header names this origin (same host and port, no userinfo).
    pub(super) fn accepts_host_header(&self, value: &HeaderValue) -> bool {
        let Ok(text) = value.to_str() else {
            return false;
        };
        if text.is_empty() || text.contains('@') {
            return false;
        }
        let Ok(authority) = AuthorityRef::parse(text.as_bytes()) else {
            return false;
        };
        let Some((host, port)) = parse_authority(authority, self.scheme.default_port()) else {
            return false;
        };
        host_text(&host) == self.host && port == self.port
    }

    /// Full target URL for `path_and_query`, omitting default scheme ports.
    pub(super) fn url(&self, path_and_query: &str) -> String {
        let path = if path_and_query.is_empty() {
            "/"
        } else {
            path_and_query
        };
        if self.port == self.scheme.default_port() {
            format!("{}://{}{path}", self.scheme.as_str(), self.host)
        } else {
            format!(
                "{}://{}:{}{path}",
                self.scheme.as_str(),
                self.host,
                self.port
            )
        }
    }

    /// Normalized `scheme://host:port` origin key.
    #[cfg(test)]
    pub(super) fn key(&self) -> String {
        format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }
}

fn parse_authority(authority: AuthorityRef<'_>, default_port: u16) -> Option<(Host<String>, u16)> {
    if authority.userinfo().is_some() {
        return None;
    }
    let port = match authority.port_u16() {
        Some(0) => return None,
        Some(port) => port,
        None => default_port,
    };
    let host_str = authority.host().to_str();
    let host = if let Ok(v6) = host_str.parse::<std::net::Ipv6Addr>() {
        Host::Ipv6(v6)
    } else {
        Host::parse(host_str.as_ref()).ok()?
    };
    Some((host, port))
}

fn host_text(host: &Host<String>) -> String {
    match host {
        Host::Domain(name) => name.to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => format!("[{ip}]"),
    }
}

/// Rejects wildcard names (such as `*.wild.test`) and invalid DNS labels that cannot receive
/// a concrete leaf certificate.
fn is_valid_leaf_domain(domain: &str) -> bool {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_NAME_LEN {
        return false;
    }
    trimmed.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= MAX_DNS_LABEL_LEN
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    })
}

/// Extracts the Chrome major version from a `User-Agent` header when present.
pub(super) fn claimed_chrome_major(headers: &HeaderMap) -> Option<u32> {
    let agent = headers.get(USER_AGENT)?.to_str().ok()?;
    let (_, rest) = agent.split_once(CHROME_TOKEN)?;
    let digits = rest
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|digits| !digits.is_empty())?;
    digits.parse().ok()
}

/// Projects browser headers in their original order, dropping hop-by-hop/proxy fields and
/// injecting the profile's HTTP/2 `priority` header when `Sec-Fetch-Dest` is present and
/// `priority` was not already supplied by the browser.
#[cfg(test)]
pub(super) fn build_upstream_headers(
    headers: &HeaderMap,
    profile: &WireFormat,
) -> Vec<(String, String)> {
    let kept = forwarded_request_headers(headers);
    let mut out: Vec<(String, String)> = Vec::with_capacity(kept.len() + 1);
    let mut sec_fetch_dest: Option<String> = None;
    let mut has_priority = false;
    for (name, value) in kept {
        let val_str = match value.to_str() {
            Ok(text) => text,
            Err(err) => {
                tracing::trace!(%err, header = %name, "skipping non-ASCII browser header value");
                continue;
            }
        };
        let key = name.as_str();
        if key.eq_ignore_ascii_case(SEC_FETCH_DEST) {
            sec_fetch_dest = Some(val_str.to_owned());
        } else if key.eq_ignore_ascii_case(PRIORITY_HEADER) {
            has_priority = true;
        }
        out.push((key.to_owned(), val_str.to_owned()));
    }
    if !has_priority
        && let Some(dest) = sec_fetch_dest.as_deref()
        && let Some(priority) = profile.header_spec().priority_for(dest)
    {
        out.push((PRIORITY_HEADER.to_owned(), priority.to_owned()));
    }
    out
}

/// Rewrites `name` to the profile's measured HTTP/1.1 spelling when listed, otherwise keeps its
/// original wire spelling. HTTP/2 lowers header names on the wire automatically.
fn measured_header_name(name: &HeaderName, profile: &WireFormat) -> HeaderName {
    let spec = profile.header_spec();
    spec.headers(RequestShape::Document)
        .iter()
        .chain(spec.headers(RequestShape::Fetch))
        .find(|(measured, _)| measured.eq_ignore_ascii_case(name.as_str()))
        .and_then(|(measured, _)| HeaderName::from_bytes(measured.as_bytes()).ok())
        .unwrap_or_else(|| name.clone())
}

/// Builds an ordered `rama` [`HeaderMap`] preserving browser header order and measured HTTP/1.1
/// spellings while stripping hop-by-hop/proxy fields and marking credentials sensitive.
pub(super) fn build_upstream_header_map(
    headers: &HeaderMap,
    origin: &Origin,
    profile: &WireFormat,
    framing: UpstreamFraming,
) -> HeaderMap {
    let kept = forwarded_request_headers(headers);
    let mut out = HeaderMap::with_capacity(kept.len() + 2);
    if framing == UpstreamFraming::Http1
        && let Some(host) = origin.host_header_value()
    {
        out.append(HOST_HEADER.clone(), host);
    }
    let mut sec_fetch_dest: Option<String> = None;
    let mut has_priority = false;
    for (name, mut value) in kept {
        if name == COOKIE || name == AUTHORIZATION || name == PROXY_AUTHORIZATION {
            value.set_sensitive(true);
        }
        if name.as_str().eq_ignore_ascii_case(SEC_FETCH_DEST)
            && let Ok(text) = value.to_str()
        {
            sec_fetch_dest = Some(text.to_owned());
        } else if name.as_str().eq_ignore_ascii_case(PRIORITY_HEADER) {
            has_priority = true;
        }
        let spelled = measured_header_name(&name, profile);
        out.append(spelled, value);
    }
    if framing == UpstreamFraming::Negotiated
        && !has_priority
        && let Some(dest) = sec_fetch_dest.as_deref()
        && let Some(priority) = profile.header_spec().priority_for(dest)
        && let Ok(value) = HeaderValue::from_str(priority)
    {
        out.append(HeaderName::from_static(PRIORITY_HEADER), value);
    }
    out
}

/// Parsed outer HTTP/1.x `CONNECT` request head.
pub(super) struct ParsedConnectHead {
    pub(super) target: String,
    pub(super) is_http11: bool,
    pub(super) headers: HeaderMap,
}

/// Failure kind while parsing an outer HTTP/1.x `CONNECT` request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectHeadError {
    BadSyntax,
    TooManyHeaders,
}

/// Parses a complete HTTP/1.x `CONNECT` head bounded by `max_headers`.
pub(super) fn parse_connect_head(
    raw_head: &Bytes,
    max_headers: usize,
) -> Result<ParsedConnectHead, ConnectHeadError> {
    let line_end = raw_head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or(ConnectHeadError::BadSyntax)?;
    let line =
        std::str::from_utf8(&raw_head[..line_end]).map_err(|_utf8| ConnectHeadError::BadSyntax)?;
    let mut parts = line.split(' ');
    let (Some("CONNECT"), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ConnectHeadError::BadSyntax);
    };
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(ConnectHeadError::BadSyntax),
    };
    let header_block = raw_head.slice(line_end + 2..);
    let headers = HeadParser::new()
        .with_max_headers(max_headers)
        .parse_fields(&header_block)
        .map_err(|err| {
            if err.kind() == HeadErrorKind::TooManyHeaders {
                ConnectHeadError::TooManyHeaders
            } else {
                ConnectHeadError::BadSyntax
            }
        })?;
    Ok(ParsedConnectHead {
        target: target.to_owned(),
        is_http11,
        headers,
    })
}

/// Returns the byte offset immediately after the first `\r\n\r\n` head terminator.
pub(super) fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Whether `buf` matches the leading bytes of `CONNECT `.
pub(super) fn matches_connect_prefix(buf: &[u8]) -> bool {
    let len = buf.len().min(CONNECT_PREFIX.len());
    buf[..len] == CONNECT_PREFIX[..len]
}

/// Whether any `Connection` header lists the `close` token.
pub(super) fn requests_close(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        value
            .as_bytes()
            .split(|&byte| byte == b',')
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(CLOSE_TOKEN))
    })
}
