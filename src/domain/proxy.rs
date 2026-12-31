//! Pure proxy routing, country codes, URL redaction, and secret wrappers (`network-spec`).
//!
//! Shared foundation below `network` and `session` so both layers share value and error types
//! without circular dependencies.

use std::fmt;

use serde::{Deserialize, Serialize};

use seleniumbase_rs::sb_cdp::Proxy;

/// Query keys whose values are replaced by `***`. Matching ignores ASCII case and sees through
/// percent-encoding, so `to%6Ben` is `token`.
pub const SENSITIVE_QUERY_KEYS: [&str; 12] = [
    "token",
    "access_token",
    "key",
    "api_key",
    "sig",
    "signature",
    "password",
    "pass",
    "auth",
    "session",
    "sid",
    "secret",
];

/// What a sensitive query value becomes.
const REDACTED_VALUE: &str = "***";

/// What a string that does not parse as a URL becomes. The input is never echoed.
pub(crate) const UNPARSEABLE: &str = "<unparseable url>";

/// What follows the scheme of a URL that has no host, such as `data:` or `mailto:`. Such a URL
/// can hold anything, userinfo included, so none of it is kept.
const OPAQUE: &str = "<opaque>";

/// A secret string. It prints as `<redacted>` and is never serialized. [`Secret::expose`] is the
/// one way out, and it belongs where the value must leave the process.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret value, for the one consumer that needs it, such as a launch command.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// A URL with its userinfo and fragment removed and its sensitive query values replaced. The
/// only constructor redacts, so every value of this type is safe to log and to serialize.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RedactedUrl(String);

impl RedactedUrl {
    /// Redacts `raw`. A string that does not parse as a URL becomes a fixed placeholder, and a
    /// URL without a host (`data:`, `mailto:`) keeps only its scheme.
    #[must_use]
    pub fn new(raw: &str) -> Self {
        let Ok(url) = url::Url::parse(raw) else {
            return Self(UNPARSEABLE.to_owned());
        };
        if url.cannot_be_a_base() {
            return Self(format!("{}:{OPAQUE}", url.scheme()));
        }
        Self(strip_credentials_and_query(url))
    }

    /// The stand-in for an address that could not be read, for an error that must not echo what
    /// it was given.
    #[must_use]
    pub fn placeholder() -> Self {
        Self(UNPARSEABLE.to_owned())
    }

    /// The redacted URL as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for RedactedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Removes userinfo and fragments from a parsed URL and redacts sensitive query values.
fn strip_credentials_and_query(mut url: url::Url) -> String {
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
    if let Some(query) = url.query() {
        let redacted = redact_query(query);
        url.set_query(Some(&redacted));
    }
    url.to_string()
}

/// Replaces the value of every sensitive `key=value` pair of `query` and keeps every other byte.
fn redact_query(query: &str) -> String {
    let pairs: Vec<String> = query
        .split('&')
        .map(|segment| match segment.split_once('=') {
            Some((key, _)) if is_sensitive(key) => format!("{key}={REDACTED_VALUE}"),
            _ => segment.to_owned(),
        })
        .collect();
    pairs.join("&")
}

/// Whether the (possibly percent-encoded) query key `raw_key` names a secret.
fn is_sensitive(raw_key: &str) -> bool {
    url::form_urlencoded::parse(raw_key.as_bytes())
        .next()
        .is_some_and(|(key, _)| {
            SENSITIVE_QUERY_KEYS
                .iter()
                .any(|sensitive| key.eq_ignore_ascii_case(sensitive))
        })
}

/// An ISO 3166-1 alpha-2 country code, upper case. Only a valid one can be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    /// Validates a two-letter code and upper-cases it.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCountry`] unless `code` is exactly two ASCII letters.
    pub fn try_new(code: &str) -> Result<Self, GeoError> {
        match code.as_bytes() {
            [first, second] if first.is_ascii_alphabetic() && second.is_ascii_alphabetic() => {
                Ok(Self([
                    first.to_ascii_uppercase(),
                    second.to_ascii_uppercase(),
                ]))
            }
            _ => Err(GeoError::InvalidCountry(code.to_owned())),
        }
    }

    /// The code as text, such as `DE`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("??")
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<String> for CountryCode {
    type Error = GeoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(&value)
    }
}

impl TryFrom<&str> for CountryCode {
    type Error = GeoError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl std::str::FromStr for CountryCode {
    type Err = GeoError;

    /// Reads a two-letter code, as [`CountryCode::try_new`] does.
    fn from_str(code: &str) -> Result<Self, Self::Err> {
        Self::try_new(code)
    }
}

impl From<CountryCode> for String {
    fn from(code: CountryCode) -> Self {
        code.as_str().to_owned()
    }
}

/// Why a geo lookup or a country code was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GeoError {
    /// The text is not a two-letter country code.
    #[error("`{0}` is not an ISO 3166-1 alpha-2 country code")]
    InvalidCountry(String),
    /// The locale table has no entry for this country.
    #[error("no locale is known for {0}")]
    NoLocale(CountryCode),
    /// The egress has no country, so nothing can be looked up for it.
    #[error("no geo information for egress {0}")]
    Unknown(ProxyKey),
}

impl From<std::convert::Infallible> for GeoError {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

/// The schemes a proxy may use. Any other scheme is refused when the spec is parsed.
const SCHEMES: [&str; 4] = ["http", "https", "socks5", "socks5h"];

/// The scheme assumed for a spec written without one, such as `proxy.example:8080`.
const DEFAULT_SCHEME: &str = "http";

/// What stands between the scheme and the authority of a URL.
const SCHEME_SEPARATOR: &str = "://";

/// Ensures a proxy spec starts with a scheme before URL parsing.
fn normalize_proxy_spec(spec: &str) -> String {
    let trimmed = spec.trim();
    if trimmed.contains(SCHEME_SEPARATOR) {
        trimmed.to_owned()
    } else {
        format!("{DEFAULT_SCHEME}{SCHEME_SEPARATOR}{trimmed}")
    }
}

/// Validates and extracts a redacted [`ProxyKey`] from `full`.
fn parse_proxy_key(full: &str, country: Option<CountryCode>) -> Result<ProxyKey, ProxyRouteError> {
    let address = || ProxyRouteError::Address(RedactedUrl::new(full));
    let url = parse_non_opaque_url(full)?;
    let scheme = validate_scheme(&url)?;
    ensure_authority_only(&url, &address)?;
    let host = extract_proxy_host(&url).ok_or_else(address)?;
    let port = url.port_or_known_default().ok_or_else(address)?;
    Ok(ProxyKey {
        scheme: scheme.to_owned(),
        host,
        port,
        country,
    })
}

/// Parses `full` as a URL with an authority, never echoing userinfo on failure.
///
/// Returns a placeholder for cannot-be-a-base URLs because the text before the
/// first colon may be a username rather than a scheme.
fn parse_non_opaque_url(full: &str) -> Result<url::Url, ProxyRouteError> {
    let url =
        url::Url::parse(full).map_err(|_error| ProxyRouteError::Address(RedactedUrl::new(full)))?;
    if url.cannot_be_a_base() {
        return Err(ProxyRouteError::Address(RedactedUrl::placeholder()));
    }
    Ok(url)
}

/// Checks that the URL scheme is one of [`SCHEMES`].
fn validate_scheme(url: &url::Url) -> Result<&str, ProxyRouteError> {
    let scheme = url.scheme();
    if !SCHEMES.contains(&scheme) {
        return Err(ProxyRouteError::Scheme(scheme.to_owned()));
    }
    Ok(scheme)
}

/// Rejects proxy URLs carrying a path, query, or fragment.
fn ensure_authority_only(
    url: &url::Url,
    address: &impl Fn() -> ProxyRouteError,
) -> Result<(), ProxyRouteError> {
    let has_path = !matches!(url.path(), "" | "/");
    if has_path || url.query().is_some() || url.fragment().is_some() {
        return Err(address());
    }
    Ok(())
}

/// Extracts and lower-cases the host from a validated proxy URL.
///
/// Explicit lower-casing is needed because `url` preserves case for opaque
/// non-special schemes such as `socks5` and `socks5h`.
fn extract_proxy_host(url: &url::Url) -> Option<String> {
    match url.host() {
        Some(url::Host::Domain(domain)) if !domain.is_empty() => Some(domain.to_ascii_lowercase()),
        Some(url::Host::Ipv4(ip)) => Some(ip.to_string()),
        Some(url::Host::Ipv6(ip)) => Some(ip.to_string()),
        _ => None,
    }
}

/// Rebuilds the normalized launch spec while preserving userinfo as written.
fn format_launch_spec(full: &str, key: &ProxyKey) -> String {
    let address_text = key.to_string();
    match userinfo_of(full) {
        Some(userinfo) => {
            let hostport = &address_text[key.scheme.len() + SCHEME_SEPARATOR.len()..];
            format!("{}{SCHEME_SEPARATOR}{userinfo}@{hostport}", key.scheme)
        }
        None => address_text,
    }
}

/// The text before the last `@` of the authority of `url`, when there is any. It is taken from
/// the spelling the caller used, because [`Proxy`] wants the credentials as written.
fn userinfo_of(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once(SCHEME_SEPARATOR)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    (!userinfo.is_empty()).then_some(userinfo)
}

/// The part of an egress that may be stored, logged and serialized: where traffic goes, never how
/// to authenticate. Only this type is ever serialized.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxyKey {
    /// `http`, `https`, `socks5` or `socks5h`.
    pub scheme: String,
    /// The host name or address, lower case, without brackets for IPv6 literals.
    pub host: String,
    /// The port, explicit or the scheme's default.
    pub port: u16,
    /// The country the egress is in, when the spec or the pool says so.
    pub country: Option<CountryCode>,
}

impl fmt::Display for ProxyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "{}://[{}]:{}", self.scheme, self.host, self.port)
        } else {
            write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

/// A proxy the traffic leaves through. Its credentials live in the [`Proxy`] and in the spec kept
/// for launching; neither is printed or serialized, and this type does not implement `Serialize`.
#[derive(Clone)]
pub struct ProxyRoute {
    proxy: Proxy,
    key: ProxyKey,
    #[cfg(test)]
    spec: Secret,
}

impl ProxyRoute {
    /// Parses `spec`, written as `scheme://[user:password@]host:port`, or as `host:port` for http.
    /// The credentials are taken out of the string here; nothing downstream sees them unless it
    /// asks for the proxy or the launch spec. They are passed on as written, not percent-decoded,
    /// as [`Proxy::parse`] takes them. The `socks5` schemes need a port; `http` and `https` default
    /// to 80 and 443. A spec with a path, query or fragment is refused.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyRouteError::Scheme`] for a scheme other than http, https, socks5 or socks5h, and
    /// [`ProxyRouteError::Address`] when no host or port can be read, or the spec carries more than an
    /// address. The address error never echoes the credentials.
    pub fn parse(spec: &str, country: Option<CountryCode>) -> Result<Self, ProxyRouteError> {
        let full = normalize_proxy_spec(spec);
        let key = parse_proxy_key(&full, country)?;
        let spec_text = format_launch_spec(&full, &key);
        let proxy = Proxy::parse(&spec_text)
            .map_err(|_error| ProxyRouteError::Address(RedactedUrl::new(&full)))?;
        Ok(Self {
            proxy,
            key,
            #[cfg(test)]
            spec: Secret::new(spec_text),
        })
    }

    /// The storable part of this egress.
    #[must_use]
    pub fn key(&self) -> &ProxyKey {
        &self.key
    }

    /// The proxy for a browser context, such as `ContextOptions::proxy`.
    #[must_use]
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// The exit country of this route, or its key when none was given.
    pub(crate) fn country_or_key(&self) -> Result<CountryCode, ProxyKey> {
        self.key.country.ok_or_else(|| self.key.clone())
    }

    /// Returns `true` when this route carries an explicit exit country.
    #[cfg(feature = "session")]
    #[must_use]
    pub(crate) const fn has_country(&self) -> bool {
        self.key.country.is_some()
    }

    /// Whether `other` shares the same `(scheme, host, port)` endpoint, ignoring country.
    #[cfg(feature = "network")]
    #[must_use]
    pub(crate) fn same_endpoint(&self, other: &ProxyKey) -> bool {
        self.key.scheme == other.scheme
            && self.key.host == other.host
            && self.key.port == other.port
    }

    /// Components needed to configure an upstream HTTP/SOCKS client proxy without leaking `Proxy`.
    #[cfg(feature = "network")]
    pub(crate) fn client_proxy_parts(&self) -> (&str, &str, u16, Option<(&str, &str)>) {
        (
            &self.key.scheme,
            &self.key.host,
            self.key.port,
            self.proxy.credentials(),
        )
    }

    /// The spec a launch takes, credentials included. Crate-internal: nothing public exposes it.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn launch_spec(&self) -> Secret {
        self.spec.clone()
    }
}

impl fmt::Debug for ProxyRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ProxyRoute").field(&self.key).finish()
    }
}

impl fmt::Display for ProxyRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.key)
    }
}

/// Why an egress spec was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyRouteError {
    /// The scheme is not one a proxy may use.
    #[error("unsupported proxy scheme `{0}`; use http, https, socks5 or socks5h")]
    Scheme(String),
    /// No host or port could be read from the spec. The message holds the redacted spec.
    #[error("cannot read a host and port from {0}")]
    Address(RedactedUrl),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_code_try_from_str_normalizes_and_rejects_invalid() {
        let code = CountryCode::try_from("de").expect("valid two-letter code");
        assert_eq!(code.as_str(), "DE");

        let from_owned = CountryCode::try_from("jp".to_owned()).expect("valid owned code");
        assert_eq!(from_owned.as_str(), "JP");

        let err = CountryCode::try_from("DEU").expect_err("three-letter code is rejected");
        assert!(matches!(err, GeoError::InvalidCountry(raw) if raw == "DEU"));
    }

    #[test]
    fn country_code_try_into_unifies_str_string_and_country_code() {
        fn accept<C>(value: C) -> Result<CountryCode, GeoError>
        where
            C: TryInto<CountryCode>,
            C::Error: Into<GeoError>,
        {
            value.try_into().map_err(Into::into)
        }

        let us = CountryCode::try_new("US").expect("US");
        assert_eq!(accept(us).expect("CountryCode"), us);
        assert_eq!(accept("us").expect("&str"), us);
        assert_eq!(accept("us".to_owned()).expect("String"), us);
        assert!(matches!(accept("12"), Err(GeoError::InvalidCountry(_))));
    }
}
