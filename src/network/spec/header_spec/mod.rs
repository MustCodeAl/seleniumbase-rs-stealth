//! The header names, values and order per request shape, with the HTTP/2 `priority` header set per destination.
//!
//! A [`HeaderSpec`] says which headers a request carries, in which order, with which
//! capitalisation, for two request shapes: a top-level navigation ([`RequestShape::Document`])
//! and a script-issued request ([`RequestShape::Fetch`]). Most values are literal. The ones
//! that belong to the caller's identity are placeholders, resolved at request time from a
//! [`ClientHeaders`]: the `User-Agent`, `Accept-Language`, the client hints and the cookie.
//! Because the caller supplies them, any of them can be changed without touching the spec,
//! and any header can be replaced by name with [`ClientHeaders::override_header`] or
//! [`HeaderSpec::with_header`].
//!
//! A spec is built from a captured header list ([`HeaderSpec::from_captured`]), or written by
//! hand as plain data and checked with [`HeaderSpec::validate`]. Names keep the capitalisation
//! they were captured with (HTTP/1 shows it); an HTTP/2 sender lowercases them.
//!
//! The HTTP/2 `priority` header is not part of the lists. It depends on what the request is
//! for, so it is looked up by the `Sec-Fetch-Dest` value with [`HeaderSpec::priority_for`]
//! and goes last in the header block.
//!
//! ```
//! use seleniumbase_rs_stealth::network::spec::header_spec::{ClientHeaders, HeaderSpec, RequestShape};
//!
//! let captured = [("Accept", "*/*"), ("User-Agent", "Agent/1.0"), ("Host", "example.test")];
//! let spec = HeaderSpec::from_captured(&captured, &captured)?;
//! let identity = ClientHeaders::new("Agent/2.0");
//! let headers = spec.render(RequestShape::Fetch, &identity)?;
//! // `Host` belongs to the connection; the user agent is the caller's.
//! assert_eq!(
//!     headers,
//!     [("Accept".to_owned(), "*/*".to_owned()), ("User-Agent".to_owned(), "Agent/2.0".to_owned())]
//! );
//! # Ok::<(), seleniumbase_rs_stealth::network::spec::header_spec::HeaderSpecError>(())
//! ```

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::fingerprint::randomize::{
    brave_hints, chromium_hints, edge_hints, opera_hints, vivaldi_hints,
};
use crate::identity::fingerprint::{BrandVersion, BrowserBrand, ClientHints, Fingerprint, OsType};
use seleniumbase_rs::browser::config::Browser;

/// The token that carries the Chrome major version in a user agent.
pub(crate) const CHROME_TOKEN: &str = "Chrome/";
/// `Sec-CH-UA-Mobile` for a desktop browser.
const NOT_MOBILE: &str = "?0";
/// `Sec-CH-UA-Mobile` for a mobile browser.
const MOBILE: &str = "?1";

/// Parses the leading ASCII integer immediately following `token` in `user_agent`.
fn token_major(user_agent: &str, token: &str) -> Option<u32> {
    let (_, rest) = user_agent.split_once(token)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The Chrome major version a user agent claims, from its `Chrome/` token.
#[must_use]
pub fn chrome_major(user_agent: &str) -> Option<u32> {
    token_major(user_agent, CHROME_TOKEN)
}

/// The major version `user_agent` claims for `kind`.
#[must_use]
pub fn browser_major(user_agent: &str, kind: Browser) -> Option<u32> {
    match kind {
        Browser::Chrome
        | Browser::Brave
        | Browser::Chromium
        | Browser::Vivaldi
        | Browser::Comet
        | Browser::ChromeForTesting => token_major(user_agent, CHROME_TOKEN),
        Browser::ChromeHeadlessShell => token_major(user_agent, CHROME_TOKEN)
            .or_else(|| token_major(user_agent, "HeadlessChrome/")),
        Browser::Edge => token_major(user_agent, "Edg/")
            .or_else(|| token_major(user_agent, "EdgA/"))
            .or_else(|| token_major(user_agent, "EdgiOS/"))
            .or_else(|| token_major(user_agent, "HeadlessEdg/")),
        Browser::Opera => {
            token_major(user_agent, "OPR/").or_else(|| token_major(user_agent, "OPT/"))
        }
        Browser::Firefox => token_major(user_agent, "Firefox/"),
        Browser::Safari if user_agent.contains("Safari/") => token_major(user_agent, "Version/"),
        _ => None,
    }
}

/// A string as a structured header field writes it: in quotes, with `\` and `"` escaped.
fn quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if character == '\\' || character == '"' {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

/// The `Sec-CH-UA` value of a brand list: `"Brand";v="1", "Other";v="2"`.
fn sec_ch_ua(brands: &[BrandVersion]) -> String {
    brands
        .iter()
        .map(|entry| format!("{};v={}", quote(&entry.brand), quote(&entry.version)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What `Sec-CH-UA-Platform` names an operating system: Chrome on Windows says `Windows`, never
/// `Win32`, and on macOS `macOS`.
fn hints_platform(os: OsType) -> &'static str {
    match os {
        OsType::Windows => "Windows",
        OsType::Macos => "macOS",
        OsType::Linux => "Linux",
        OsType::Android => "Android",
        OsType::Ios => "iOS",
    }
}

/// The most headers one list may hold.
pub const MAX_HEADERS: usize = 128;
/// The longest header name, in bytes.
pub const MAX_NAME_LEN: usize = 256;
/// The longest header value, in bytes.
pub const MAX_VALUE_LEN: usize = 8192;
/// The most `Sec-Fetch-Dest` values that can carry their own `priority`.
pub const MAX_PRIORITY_DESTINATIONS: usize = 32;

/// Headers that belong to the connection, not to a profile: the transport sets them.
///
/// [`HeaderSpec::from_captured`] drops them from captures; [`HeaderSpec::validate`] refuses them.
/// The credential headers in [`CREDENTIAL_HEADERS`] are treated the same way.
pub const TRANSPORT_HEADERS: [&str; 9] = [
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "te",
];

/// Headers that carry credentials. A profile never holds one: a capture may have seen it, and
/// the caller adds it to the requests that need it.
pub const CREDENTIAL_HEADERS: [&str; 1] = ["authorization"];

/// What a request is, for the purpose of choosing its headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RequestShape {
    /// A top-level navigation.
    Document,
    /// A request made by a script (`fetch`, `XMLHttpRequest`).
    Fetch,
}

/// The value of one header in a [`HeaderSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HeaderSource {
    /// Exactly this text.
    Literal(String),
    /// The identity's `User-Agent`.
    UserAgent,
    /// The identity's `Sec-CH-UA`; the header is left out when the identity has none.
    SecChUa,
    /// The identity's `Sec-CH-UA-Mobile`; left out when the identity has none.
    SecChUaMobile,
    /// The identity's `Sec-CH-UA-Platform`; left out when the identity has none.
    SecChUaPlatform,
    /// The identity's `Accept-Language`; left out when the identity has none.
    AcceptLanguage,
    /// The identity's cookie; left out when the identity has none.
    Cookie,
}

/// The header names, their order and their values, per request shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderSpec {
    /// Headers of a navigation, in order.
    #[serde(default)]
    pub document: Vec<(String, HeaderSource)>,
    /// Headers of a script-issued request, in order.
    #[serde(default)]
    pub fetch: Vec<(String, HeaderSource)>,
    /// The HTTP/2 `priority` header value for each `Sec-Fetch-Dest` value.
    #[serde(default)]
    pub priority_by_dest: Vec<(String, String)>,
}

/// The caller's values for the placeholders of a [`HeaderSpec`].
///
/// The cookie is a secret, so `Debug` shows it and the override values only as `<redacted>`.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientHeaders {
    pub user_agent: String,
    /// The `Accept-Language` value, when the request has one.
    pub accept_language: Option<String>,
    /// The `Sec-CH-UA` value, when the request has one.
    pub sec_ch_ua: Option<String>,
    /// The `Sec-CH-UA-Mobile` value, when the request has one.
    pub sec_ch_ua_mobile: Option<String>,
    /// The `Sec-CH-UA-Platform` value, when the request has one.
    pub sec_ch_ua_platform: Option<String>,
    /// The `Cookie` value, when the request has one.
    pub cookie: Option<String>,
    /// Header values that replace whatever the spec says, by case-insensitive name.
    pub overrides: Vec<(String, String)>,
}

/// Why a header spec or a header value was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HeaderSpecError {
    /// A header name that is empty, too long or not an HTTP token.
    #[error("`{0}` is not a valid header name")]
    InvalidName(String),
    /// A header value with control characters, edge whitespace, or too long.
    #[error("the value of header `{name}` is not a valid header value")]
    InvalidValue {
        /// The header the value belongs to.
        name: String,
    },
    /// A pseudo-header, which belongs to the HTTP/2 spec.
    #[error("`{0}` is a pseudo-header; pseudo-headers belong to the HTTP/2 spec")]
    PseudoHeader(String),
    /// A connection-level or credential header, or `priority`, which has its own table.
    #[error(
        "`{0}` is set by the transport, the caller or the priority table, not by the header lists"
    )]
    ReservedHeader(String),
    /// The same header twice in one list.
    #[error("header `{0}` appears more than once")]
    DuplicateName(String),
    /// The same `Sec-Fetch-Dest` twice in the priority table.
    #[error("destination `{0}` appears more than once in the priority table")]
    DuplicateDestination(String),
    /// A list longer than [`MAX_HEADERS`].
    #[error("more than {} headers", MAX_HEADERS)]
    TooManyHeaders,
    /// A priority table longer than [`MAX_PRIORITY_DESTINATIONS`].
    #[error("more than {} priority destinations", MAX_PRIORITY_DESTINATIONS)]
    TooManyDestinations,
    /// A captured `priority` header in a list that has no `Sec-Fetch-Dest` to key it by.
    #[error("a captured priority header has no Sec-Fetch-Dest to belong to")]
    PriorityWithoutDestination,
}

impl fmt::Debug for ClientHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |value: &Option<String>| value.as_ref().map(|_| "<redacted>");
        f.debug_struct("ClientHeaders")
            .field("user_agent", &self.user_agent)
            .field("accept_language", &self.accept_language)
            .field("sec_ch_ua", &self.sec_ch_ua)
            .field("sec_ch_ua_mobile", &self.sec_ch_ua_mobile)
            .field("sec_ch_ua_platform", &self.sec_ch_ua_platform)
            .field("cookie", &redacted(&self.cookie))
            .field(
                "overrides",
                &self
                    .overrides
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl ClientHeaders {
    /// An identity with a user agent and nothing else.
    #[must_use]
    pub fn new(user_agent: impl Into<String>) -> Self {
        Self {
            user_agent: user_agent.into(),
            accept_language: None,
            sec_ch_ua: None,
            sec_ch_ua_mobile: None,
            sec_ch_ua_platform: None,
            cookie: None,
            overrides: Vec::new(),
        }
    }

    /// Overrides the outgoing `Accept-Language` header sent on navigation and fetch requests.
    #[must_use]
    pub fn accept_language(mut self, value: impl Into<String>) -> Self {
        self.accept_language = Some(value.into());
        self
    }

    /// Sets the three client-hint headers a browser sends on every request.
    #[must_use]
    pub fn client_hints(
        mut self,
        brands: impl Into<String>,
        mobile: impl Into<String>,
        platform: impl Into<String>,
    ) -> Self {
        self.sec_ch_ua = Some(brands.into());
        self.sec_ch_ua_mobile = Some(mobile.into());
        self.sec_ch_ua_platform = Some(platform.into());
        self
    }

    /// Attaches a raw `Cookie` header value when synthesizing request headers outside a jar.
    #[must_use]
    pub fn cookie(mut self, value: impl Into<String>) -> Self {
        self.cookie = Some(value.into());
        self
    }

    /// Replaces the value of the header `name` (any capitalisation) wherever a spec has it.
    #[must_use]
    pub fn override_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.push((name.into(), value.into()));
        self
    }

    /// The identity a captured header list shows, or `None` when it has no `User-Agent`.
    #[must_use]
    pub fn from_captured<N: AsRef<str>, V: AsRef<str>>(headers: &[(N, V)]) -> Option<Self> {
        let mut identity = Self::new(String::new());
        let mut has_user_agent = false;
        for (name, value) in headers {
            let value = value.as_ref().to_owned();
            match name.as_ref().to_ascii_lowercase().as_str() {
                "user-agent" => {
                    identity.user_agent = value;
                    has_user_agent = true;
                }
                "accept-language" => identity.accept_language = Some(value),
                "sec-ch-ua" => identity.sec_ch_ua = Some(value),
                "sec-ch-ua-mobile" => identity.sec_ch_ua_mobile = Some(value),
                "sec-ch-ua-platform" => identity.sec_ch_ua_platform = Some(value),
                "cookie" => identity.cookie = Some(value),
                _ => {}
            }
        }
        has_user_agent.then_some(identity)
    }

    /// The identity a fingerprint claims: its user agent, its `Accept-Language` (the
    /// `accept_languages` setting, else `languages`) and its client hints. `None` when the
    /// fingerprint has no user agent.
    ///
    /// The client hints are the fingerprint's own when it sets them. Otherwise they are the
    /// ones Chrome sends for the major its user agent claims, as core computes them
    /// ([`chromium_hints`]), on the fingerprint's operating system. A fingerprint that turns
    /// client hints off, or whose user agent names no Chrome, gets none. This is the default way
    /// to fill them, so that an HTTP client claims what the browser tab claims; the other way,
    /// the values a real browser sent, is [`ClientHeaders::from_captured`].
    #[must_use]
    pub fn from_fingerprint(fingerprint: &Fingerprint) -> Option<Self> {
        let resolved = fingerprint.resolved_mimics_cow();
        let fingerprint = resolved.as_ref();
        let user_agent = fingerprint.user_agent().as_str()?;
        let mut identity = Self::new(user_agent);
        let language = fingerprint
            .accept_languages()
            .as_str()
            .or(fingerprint.languages().as_str());
        if let Some(language) = language {
            identity = identity.accept_language(language);
        }
        if !fingerprint.browser_type().is_chromium()
            || fingerprint.os_type() == OsType::Ios
            || fingerprint.client_hints().is_off()
        {
            return Some(identity);
        }
        if let Some(hints) = fingerprint.client_hints().value() {
            return Some(identity.client_hints_from(hints));
        }
        let Some(major) = chrome_major(user_agent) else {
            return Some(identity);
        };
        let platform = hints_platform(fingerprint.os_type());
        let mut hints = match fingerprint.browser_brand() {
            BrowserBrand::Edge => edge_hints(
                token_major(user_agent, "Edg/")
                    .or_else(|| token_major(user_agent, "EdgA/"))
                    .or_else(|| token_major(user_agent, "HeadlessEdg/"))
                    .unwrap_or(major),
            ),
            BrowserBrand::Brave => brave_hints(major),
            BrowserBrand::Opera => opera_hints(
                major,
                token_major(user_agent, "OPR/")
                    .or_else(|| token_major(user_agent, "OPT/"))
                    .unwrap_or(major),
            ),
            BrowserBrand::Vivaldi => vivaldi_hints(major),
            BrowserBrand::Chrome | BrowserBrand::Firefox | BrowserBrand::Safari => {
                chromium_hints(major)
            }
        };
        platform.clone_into(&mut hints.platform);
        hints.mobile = fingerprint.os_type().is_mobile();
        Some(identity.client_hints_from(&hints))
    }

    /// Sets the three client-hint headers a browser sends on every request from core's
    /// [`ClientHints`]: the brand list, whether it is mobile, and the platform.
    #[must_use]
    pub fn client_hints_from(self, hints: &ClientHints) -> Self {
        self.client_hints(
            sec_ch_ua(&hints.brands),
            if hints.mobile { MOBILE } else { NOT_MOBILE },
            quote(&hints.platform),
        )
    }

    /// The override for the header `name`; the last one given wins.
    fn override_for(&self, name: &str) -> Option<&str> {
        self.overrides
            .iter()
            .rev()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The value a placeholder stands for, or `None` when the identity has no such value.
    fn resolve<'a>(&'a self, value: &'a HeaderSource) -> Option<&'a str> {
        match value {
            HeaderSource::Literal(text) => Some(text),
            HeaderSource::UserAgent => Some(&self.user_agent),
            HeaderSource::SecChUa => self.sec_ch_ua.as_deref(),
            HeaderSource::SecChUaMobile => self.sec_ch_ua_mobile.as_deref(),
            HeaderSource::SecChUaPlatform => self.sec_ch_ua_platform.as_deref(),
            HeaderSource::AcceptLanguage => self.accept_language.as_deref(),
            HeaderSource::Cookie => self.cookie.as_deref(),
        }
    }
}

impl HeaderSpec {
    /// Builds a spec from the headers of one captured navigation and one captured fetch.
    ///
    /// PseudoHeader-headers and the transport headers in [`TRANSPORT_HEADERS`] are dropped. The
    /// identity headers become placeholders. A `priority` header (an HTTP/2 capture) moves to
    /// the priority table, keyed by the same request's `Sec-Fetch-Dest`.
    ///
    /// # Errors
    ///
    /// Returns a [`HeaderSpecError`] when a name or value is invalid, a header repeats, or a
    /// `priority` header has no `Sec-Fetch-Dest` to belong to.
    pub fn from_captured<N: AsRef<str>, V: AsRef<str>>(
        document: &[(N, V)],
        fetch: &[(N, V)],
    ) -> Result<Self, HeaderSpecError> {
        let mut priority_by_dest = Vec::new();
        let document = captured_list(document, &mut priority_by_dest)?;
        let fetch = captured_list(fetch, &mut priority_by_dest)?;
        let spec = Self {
            document,
            fetch,
            priority_by_dest,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Checks a spec written by hand or read from a file.
    ///
    /// # Errors
    ///
    /// Returns the first problem found: an invalid or duplicate name, a pseudo-header, a
    /// reserved header, a bad value, or a list or table that is too long.
    pub fn validate(&self) -> Result<(), HeaderSpecError> {
        validate_list(&self.document)?;
        validate_list(&self.fetch)?;
        validate_priority_table(&self.priority_by_dest)
    }

    /// The header list of a request shape.
    #[must_use]
    pub fn headers(&self, shape: RequestShape) -> &[(String, HeaderSource)] {
        match shape {
            RequestShape::Document => &self.document,
            RequestShape::Fetch => &self.fetch,
        }
    }

    /// The headers to send, in order, with the placeholders filled from `identity`.
    ///
    /// A placeholder the identity has no value for leaves its header out.
    ///
    /// # Errors
    ///
    /// Returns [`HeaderSpecError::InvalidValue`] when a resolved value is not a valid header
    /// value.
    pub fn render(
        &self,
        shape: RequestShape,
        identity: &ClientHeaders,
    ) -> Result<Vec<(String, String)>, HeaderSpecError> {
        let mut out = Vec::new();
        for (name, value) in self.headers(shape) {
            let resolved = identity
                .override_for(name)
                .or_else(|| identity.resolve(value));
            let Some(text) = resolved else { continue };
            validate_value(name, text)?;
            out.push((name.clone(), text.to_owned()));
        }
        Ok(out)
    }

    /// The `priority` header value for requests whose `Sec-Fetch-Dest` is `dest`.
    #[must_use]
    pub fn priority_for(&self, dest: &str) -> Option<&str> {
        self.priority_by_dest
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(dest))
            .map(|(_, value)| value.as_str())
    }

    /// A copy with the header `name` set to `value` for `shape`: replaced in place (keeping
    /// its capitalisation and position) when the list has it, appended when it does not.
    ///
    /// # Errors
    ///
    /// Returns a [`HeaderSpecError`] when the name or value is invalid or the result would
    /// not validate.
    pub fn with_header(
        &self,
        shape: RequestShape,
        name: &str,
        value: HeaderSource,
    ) -> Result<Self, HeaderSpecError> {
        validate_name(name)?;
        let mut next = self.clone();
        let list = match shape {
            RequestShape::Document => &mut next.document,
            RequestShape::Fetch => &mut next.fetch,
        };
        match list
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            Some(entry) => entry.1 = value,
            None => list.push((name.to_owned(), value)),
        }
        next.validate()?;
        Ok(next)
    }

    /// A copy without the header `name` (any capitalisation) in the list of `shape`.
    #[must_use]
    pub fn without_header(&self, shape: RequestShape, name: &str) -> Self {
        let mut next = self.clone();
        let list = match shape {
            RequestShape::Document => &mut next.document,
            RequestShape::Fetch => &mut next.fetch,
        };
        list.retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        next
    }

    /// A copy with the `priority` header for `dest` set to `value`.
    ///
    /// # Errors
    ///
    /// Returns a [`HeaderSpecError`] when the destination or value is invalid or the table
    /// would be too long.
    pub fn with_priority(&self, dest: &str, value: &str) -> Result<Self, HeaderSpecError> {
        let mut next = self.clone();
        match next
            .priority_by_dest
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(dest))
        {
            Some(entry) => value.clone_into(&mut entry.1),
            None => next
                .priority_by_dest
                .push((dest.to_owned(), value.to_owned())),
        }
        next.validate()?;
        Ok(next)
    }
}

/// The placeholder for a lowercase header name that carries the caller's identity.
fn placeholder_for(lower_name: &str) -> Option<HeaderSource> {
    match lower_name {
        "user-agent" => Some(HeaderSource::UserAgent),
        "accept-language" => Some(HeaderSource::AcceptLanguage),
        "sec-ch-ua" => Some(HeaderSource::SecChUa),
        "sec-ch-ua-mobile" => Some(HeaderSource::SecChUaMobile),
        "sec-ch-ua-platform" => Some(HeaderSource::SecChUaPlatform),
        "cookie" => Some(HeaderSource::Cookie),
        _ => None,
    }
}

/// One captured list as spec entries; a `priority` header goes to `priority_table` instead.
fn captured_list<N: AsRef<str>, V: AsRef<str>>(
    raw: &[(N, V)],
    priority_table: &mut Vec<(String, String)>,
) -> Result<Vec<(String, HeaderSource)>, HeaderSpecError> {
    let mut entries = Vec::new();
    let mut destination: Option<String> = None;
    let mut priority: Option<String> = None;
    for (name, value) in raw {
        let (name, value) = (name.as_ref(), value.as_ref());
        let lower = name.to_ascii_lowercase();
        if name.starts_with(':') || is_set_elsewhere(&lower) {
            continue;
        }
        match lower.as_str() {
            "priority" if priority.is_some() => {
                return Err(HeaderSpecError::DuplicateName(lower));
            }
            "priority" => {
                priority = Some(value.to_owned());
                continue;
            }
            "sec-fetch-dest" => destination = Some(value.to_owned()),
            _ => {}
        }
        let kept =
            placeholder_for(&lower).unwrap_or_else(|| HeaderSource::Literal(value.to_owned()));
        entries.push((name.to_owned(), kept));
    }
    if let Some(priority) = priority {
        let destination = destination.ok_or(HeaderSpecError::PriorityWithoutDestination)?;
        record_priority(priority_table, destination, priority)?;
    }
    Ok(entries)
}

/// Adds a destination's priority; the same destination with the same value is one entry.
fn record_priority(
    table: &mut Vec<(String, String)>,
    destination: String,
    priority: String,
) -> Result<(), HeaderSpecError> {
    match table
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(&destination))
    {
        Some((_, known)) if *known == priority => Ok(()),
        Some(_) => Err(HeaderSpecError::DuplicateDestination(destination)),
        None => {
            table.push((destination, priority));
            Ok(())
        }
    }
}

/// Whether a lowercase header name is set by the transport or supplied by the caller.
fn is_set_elsewhere(lower_name: &str) -> bool {
    TRANSPORT_HEADERS.contains(&lower_name) || CREDENTIAL_HEADERS.contains(&lower_name)
}

fn is_token(text: &str) -> bool {
    const SPECIALS: &[u8] = b"!#$%&'*+-.^_`|~";
    !text.is_empty()
        && text.len() <= MAX_NAME_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || SPECIALS.contains(&b))
}

fn validate_name(name: &str) -> Result<(), HeaderSpecError> {
    if name.starts_with(':') {
        Err(HeaderSpecError::PseudoHeader(name.to_owned()))
    } else if is_token(name) {
        Ok(())
    } else {
        Err(HeaderSpecError::InvalidName(name.to_owned()))
    }
}

/// A value is text without control characters or edge whitespace, within the size limit.
fn validate_value(name: &str, value: &str) -> Result<(), HeaderSpecError> {
    let edge_space = |c: char| c == ' ' || c == '\t';
    let bad = value.len() > MAX_VALUE_LEN
        || value.chars().any(|c| c.is_control() && c != '\t')
        || value.starts_with(edge_space)
        || value.ends_with(edge_space);
    if bad {
        Err(HeaderSpecError::InvalidValue {
            name: name.to_owned(),
        })
    } else {
        Ok(())
    }
}

fn validate_list(list: &[(String, HeaderSource)]) -> Result<(), HeaderSpecError> {
    if list.len() > MAX_HEADERS {
        return Err(HeaderSpecError::TooManyHeaders);
    }
    let mut seen: Vec<String> = Vec::with_capacity(list.len());
    for (name, value) in list {
        validate_name(name)?;
        let lower = name.to_ascii_lowercase();
        if lower == "priority" || is_set_elsewhere(&lower) {
            return Err(HeaderSpecError::ReservedHeader(lower));
        }
        if seen.contains(&lower) {
            return Err(HeaderSpecError::DuplicateName(lower));
        }
        if let HeaderSource::Literal(text) = value {
            validate_value(name, text)?;
        }
        seen.push(lower);
    }
    Ok(())
}

fn validate_priority_table(table: &[(String, String)]) -> Result<(), HeaderSpecError> {
    if table.len() > MAX_PRIORITY_DESTINATIONS {
        return Err(HeaderSpecError::TooManyDestinations);
    }
    for (index, (destination, value)) in table.iter().enumerate() {
        if !is_token(destination) {
            return Err(HeaderSpecError::InvalidName(destination.clone()));
        }
        let earlier = table.get(..index).unwrap_or_default();
        if earlier
            .iter()
            .any(|(known, _)| known.eq_ignore_ascii_case(destination))
        {
            return Err(HeaderSpecError::DuplicateDestination(destination.clone()));
        }
        validate_value("priority", value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
