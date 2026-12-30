//! Conversion between [`StoredCookie`] and the CDP [`Cookie`] that `Network.getAllCookies` and
//! `Network.setCookies` carry.

use std::time::Duration;

use super::super::set_cookie::MAX_LIFETIME_SECS;
use super::rules::{canonical_domain, validate};
use super::{IgnoreReason, ROOT_PATH, StoredCookie};
use seleniumbase_rs::sb_cdp::Cookie;

/// The marker CDP puts before the domain of a domain cookie.
const DOMAIN_COOKIE_DOT: char = '.';

/// The largest whole number of seconds an `f64` holds exactly: 2^53.
const MAX_EXACT_SECONDS: f64 = 9_007_199_254_740_992.0;

/// The CDP form of `cookie`: a domain cookie's domain gets a leading dot, a session cookie has no
/// expiry.
pub(super) fn to_cdp(cookie: &StoredCookie) -> Cookie {
    let domain = if cookie.host_only {
        cookie.domain.clone()
    } else {
        format!("{DOMAIN_COOKIE_DOT}{}", cookie.domain)
    };
    let mut cdp = Cookie::new(cookie.name.clone(), cookie.value.clone())
        .domain(domain)
        .path(cookie.path.clone())
        .http_only(cookie.http_only)
        .secure(cookie.secure);
    if let Some(seconds) = cookie.expires {
        cdp = cdp.expires(seconds_to_f64(seconds));
    }
    if let Some(same_site) = cookie.same_site {
        cdp = cdp.same_site(same_site);
    }
    cdp
}

/// The stored form of a CDP cookie, created and last accessed at `now`. The domain is lowered
/// and must be a valid host; an empty path becomes `/`; the expiry is capped at
/// [`MAX_LIFETIME_SECS`] after `now`. The cookie must then pass the checks every stored cookie
/// passes.
pub(super) fn from_cdp(cookie: &Cookie, now: u64) -> Result<StoredCookie, IgnoreReason> {
    let (bare, host_only) = match cookie.domain.strip_prefix(DOMAIN_COOKIE_DOT) {
        Some(rest) => (rest, false),
        None => (cookie.domain.as_str(), true),
    };
    let domain = canonical_domain(&bare.to_ascii_lowercase()).ok_or(IgnoreReason::Malformed)?;
    let expires = match cookie.expires {
        Some(seconds) => {
            let at = seconds_from_f64(seconds).ok_or(IgnoreReason::Malformed)?;
            Some(at.min(now.saturating_add(MAX_LIFETIME_SECS)))
        }
        None => None,
    };
    let path = if cookie.path.is_empty() {
        ROOT_PATH.to_owned()
    } else {
        cookie.path.clone()
    };
    let stored = StoredCookie {
        name: cookie.name.clone(),
        value: cookie.value.clone(),
        domain,
        host_only,
        path,
        expires,
        secure: cookie.secure,
        http_only: cookie.http_only,
        same_site: cookie.same_site,
        created: now,
        last_access: now,
    };
    validate(&stored)?;
    Ok(stored)
}

fn seconds_to_f64(seconds: u64) -> f64 {
    Duration::from_secs(seconds).as_secs_f64()
}

/// Whole seconds from a CDP expiry: the fraction is dropped and a time before the epoch is the
/// epoch. `None` for NaN or an infinity.
fn seconds_from_f64(seconds: f64) -> Option<u64> {
    if !seconds.is_finite() {
        return None;
    }
    let whole = seconds.clamp(0.0, MAX_EXACT_SECONDS).floor();
    Some(Duration::try_from_secs_f64(whole).ok()?.as_secs())
}
