//! Constant-time 128-bit `Proxy-Authorization: Basic` check for browser proxy auth.

use std::sync::atomic::Ordering;

use base64::Engine as _;
use rama::http::header::{CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, UPGRADE};
use rama::http::{Body, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;

use super::origin::{Origin, claimed_chrome_major};
use super::websocket::exceeds;
use super::{MitmError, MitmState};
use crate::network::proxy::Secret;

/// Random bytes in a proxy token or priming path: 128 bits.
const TOKEN_BYTES: usize = 16;
const PROXY_AUTH_CHALLENGE: &str = "Basic realm=\"seleniumbase-rs\"";
const PRIMING_TYPE: &str = "text/html; charset=utf-8";
const NO_STORE: &str = "no-store";
pub(super) const CLOSE: &str = "close";

/// Proxy Basic-auth credentials verified in constant time.
#[derive(Clone)]
pub(crate) struct ProxyToken {
    username: String,
    password: Secret,
    expected_header: Vec<u8>,
}

impl ProxyToken {
    /// Generates a fresh 128-bit hex password for `username`.
    pub(crate) fn generate(username: &str) -> Result<Self, MitmError> {
        let password = Secret::new(random_hex()?);
        Ok(Self::from_credentials(username, password))
    }

    /// Builds credentials for an explicit `(username, password)` pair.
    pub(crate) fn from_credentials(username: &str, password: Secret) -> Self {
        let raw = format!("{username}:{}", password.expose());
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        let expected_header = format!("Basic {encoded}").into_bytes();
        Self {
            username: username.to_owned(),
            password,
            expected_header,
        }
    }

    /// Returns `(username, password)` for CDP/BiDi auth responders.
    pub(crate) fn credentials(&self) -> (&str, &str) {
        (&self.username, self.password.expose())
    }

    /// Returns the secret password wrapper.
    pub(crate) fn password_secret(&self) -> &Secret {
        &self.password
    }

    /// Constant-time comparison against the exact `Basic <base64>` header value.
    pub(crate) fn verify(&self, header_value: &[u8]) -> bool {
        if header_value.len() != self.expected_header.len() {
            return false;
        }
        bool::from(header_value.ct_eq(&self.expected_header))
    }
}

impl std::fmt::Debug for ProxyToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyToken")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Draws 128 random bits formatted as 32 lower-case hex digits.
pub(crate) fn random_hex() -> Result<String, MitmError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_unspecified| MitmError::Random)?;
    Ok(hex(&bytes))
}

/// Encodes `bytes` as lower-case hex, two digits per byte.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    const HIGH_NIBBLE_SHIFT: u8 = 4;
    const LOW_NIBBLE_MASK: u8 = 0x0f;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> HIGH_NIBBLE_SHIFT)]));
        text.push(char::from(DIGITS[usize::from(byte & LOW_NIBBLE_MASK)]));
    }
    text
}

/// Checks `Proxy-Authorization` in constant time against `state.token`.
pub(super) fn is_proxy_authorized(headers: &HeaderMap, state: &MitmState) -> bool {
    headers
        .get(header::PROXY_AUTHORIZATION)
        .is_some_and(|val| state.token.verify(val.as_bytes()))
}

/// Verifies `Proxy-Authorization`, incrementing `unauthorized` and returning a `407` challenge on mismatch.
pub(super) fn verify_proxy_auth(req: &Request, state: &MitmState) -> Result<(), Box<Response>> {
    if !is_proxy_authorized(req.headers(), state) {
        state.counters.unauthorized.fetch_add(1, Ordering::Relaxed);
        return Err(Box::new(proxy_auth_required()));
    }
    Ok(())
}

fn proxy_auth_required() -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
    resp.headers_mut().insert(
        header::PROXY_AUTHENTICATE,
        HeaderValue::from_static(PROXY_AUTH_CHALLENGE),
    );
    resp.headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

/// Serves the proxy's internal credential-priming page on `PRIME_HOST` without touching upstream.
pub(super) fn answer_priming_host(state: &MitmState, req: &Request) -> Response {
    let is_prime = req.method() == Method::GET
        && !req.headers().contains_key(UPGRADE)
        && req.uri().request_target().as_ref() == state.prime_path.as_ref();
    if !is_prime {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_FOUND;
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static(CLOSE));
        return resp;
    }
    state.counters.primed.fetch_add(1, Ordering::Relaxed);
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(PRIMING_TYPE));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    resp
}

/// Enforces header count, `Host` origin match, announced body cap, and Chrome major parity.
pub(super) fn check_request(
    state: &MitmState,
    origin: &Origin,
    headers: &HeaderMap,
    measured_major: u32,
) -> Result<(), (StatusCode, MitmError)> {
    if headers.len() > state.options.max_headers {
        return Err((
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            MitmError::BadTarget("request header count exceeded limit"),
        ));
    }
    let mut hosts = headers.get_all(HOST).iter();
    let host_ok = hosts
        .next()
        .is_some_and(|val| origin.accepts_host_header(val))
        && hosts.next().is_none();
    if !host_ok {
        return Err((StatusCode::BAD_REQUEST, MitmError::HostMismatch));
    }
    let limit = state.options.max_body_bytes;
    if exceeds(headers, limit) {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            MitmError::BodyTooLarge { limit },
        ));
    }
    if let Some(browser) = claimed_chrome_major(headers).filter(|major| *major != measured_major) {
        return Err((
            StatusCode::BAD_GATEWAY,
            MitmError::VersionMismatch {
                browser,
                measured: measured_major,
            },
        ));
    }
    Ok(())
}
