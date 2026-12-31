//! Redirects by hand: which statuses are followed, where to, and what the next hop carries.
//!
//! The client never follows a redirect itself. The session does, one hop at a time, so that each
//! hop stores its `Set-Cookie` headers, sends the cookies that apply to its own URL, and carries
//! only the headers that may cross to where it is going:
//!
//! - `301` and `302` turn a `POST` into a `GET` without its body, `303` turns anything but
//!   `HEAD` into a `GET`, `307` and `308` keep the method and the body;
//! - a redirect to another origin (scheme, host or port) drops every header the caller set
//!   except `Accept` and `Content-Type`, so an `Authorization` or an API key never follows a
//!   redirect to a host the caller did not name;
//! - once a hop has changed site, the rest of the chain is cross-site for `SameSite` cookies;
//! - a target that is not http or https, or that carries credentials, is refused.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use http::Method;
use url::{Host, Url};

use super::error::HttpError;
use super::reply::ResponseHeaders;
use crate::network::mitm::destination::AZURE_WIRESERVER;
use crate::network::policy::NetworkAccess;
use crate::network::proxy::redact::RedactedUrl;
use crate::network::spec::header_spec::RequestShape;
use crate::session::jar::store::site_of;

/// The longest `Location` value followed, in bytes.
pub(super) const MAX_LOCATION_BYTES: usize = 16 * 1024;
/// HTTP status for Moved Permanently.
const HTTP_MOVED_PERMANENTLY: u16 = 301;
/// HTTP status for Found.
const HTTP_FOUND: u16 = 302;
/// HTTP status for See Other.
const HTTP_SEE_OTHER: u16 = 303;
/// HTTP status for Temporary Redirect.
const HTTP_TEMPORARY_REDIRECT: u16 = 307;
/// HTTP status for Permanent Redirect.
const HTTP_PERMANENT_REDIRECT: u16 = 308;
/// The statuses that are followed.
const REDIRECT_STATUSES: [u16; 5] = [
    HTTP_MOVED_PERMANENTLY,
    HTTP_FOUND,
    HTTP_SEE_OTHER,
    HTTP_TEMPORARY_REDIRECT,
    HTTP_PERMANENT_REDIRECT,
];

/// Where a request stands between two hops.
#[derive(Clone)]
pub(super) struct Hop {
    pub(super) method: Method,
    pub(super) url: Url,
    /// The headers the caller set, still to be sent.
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Option<Bytes>,
    /// A hop of the chain has changed site.
    pub(super) crossed_site: bool,
    /// Explicit wire protocol requested, if any.
    pub(super) protocol: Option<crate::network::wire::WireProtocol>,
    /// Whether to attach session cookies and absorb `Set-Cookie` responses.
    pub(super) send_cookies: bool,
}

impl Hop {
    /// The first hop of a prepared request.
    pub(super) fn first(prepared: Prepared) -> Self {
        Self {
            method: prepared.method,
            url: prepared.url,
            headers: prepared.headers,
            body: prepared.body,
            crossed_site: false,
            protocol: prepared.protocol,
            send_cookies: prepared.send_cookies,
        }
    }

    /// The hop that follows this one after a redirect with `status` to `next`.
    pub(super) fn follow(self, status: u16, next: Url) -> Self {
        let same_origin = self.url.origin() == next.origin();
        let crossed_site = self.crossed_site || !same_schemeful_site(&self.url, &next);
        let (method, keep_body) = rewrite(&self.method, status);
        let body = if keep_body { self.body } else { None };
        let protocol = self.protocol;
        let send_cookies = self.send_cookies;
        let headers = self
            .headers
            .into_iter()
            .filter(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                let travels = same_origin || CROSS_ORIGIN_HEADERS.contains(&lower.as_str());
                travels && (keep_body || !BODY_REPRESENTATION_HEADERS.contains(&lower.as_str()))
            })
            .collect();
        Self {
            method,
            url: next,
            headers,
            body,
            crossed_site,
            protocol,
            send_cookies,
        }
    }
}

/// The registrable domain of a URL's host, or the host itself when it has none (an address).
pub(super) fn site_name(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    site_of(&host).unwrap_or(host)
}

/// Whether `a` and `b` share the same RFC 6265bis schemeful site: `(scheme, registrable domain)`.
fn same_schemeful_site(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme()) && site_name(a) == site_name(b)
}

/// Whether a `3xx` response should be followed to its `Location` target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RedirectFollowing {
    /// Follow `3xx` redirect responses.
    Follow,
    /// Return `3xx` responses directly without following.
    Stop,
}

/// Whether `status` is a redirect the session follows.
pub(super) fn is_redirect(status: u16) -> bool {
    REDIRECT_STATUSES.contains(&status)
}

/// The method of the next hop, and whether it keeps the body.
fn rewrite(method: &Method, status: u16) -> (Method, bool) {
    match status {
        HTTP_SEE_OTHER if *method != Method::HEAD => (Method::GET, false),
        HTTP_MOVED_PERMANENTLY | HTTP_FOUND if *method == Method::POST => (Method::GET, false),
        _ => (method.clone(), true),
    }
}

/// The URL a redirect points to, or `None` when the answer is not a redirect that is followed.
///
/// # Errors
///
/// Returns [`HttpError::RedirectRefused`] when the `Location` is too long, is not a URL, is not
/// http or https, or carries credentials.
pub(super) fn target_of(
    status: u16,
    headers: &ResponseHeaders,
    from: &Url,
    following: RedirectFollowing,
    policy: &NetworkAccess,
) -> Result<Option<Url>, HttpError> {
    if following == RedirectFollowing::Stop || !is_redirect(status) {
        return Ok(None);
    }
    let Some(location) = headers.get("location") else {
        return Ok(None);
    };
    let refuse = |reason: &'static str| HttpError::RedirectRefused {
        url: RedactedUrl::placeholder(),
        reason,
    };
    if location.len() > MAX_LOCATION_BYTES {
        return Err(refuse("the Location header is too long"));
    }
    let mut target = from
        .join(location.trim())
        .map_err(|_error| refuse("the Location header is not a URL"))?;
    let target_check = check_target(&target).and_then(|()| match policy {
        NetworkAccess::AllowPrivate => Ok(()),
        NetworkAccess::PublicOnly => check_public_target(&target),
        NetworkAccess::AllowList(entries) => check_allow_list_target(&target, entries),
    });
    target_check.map_err(|error| HttpError::RedirectRefused {
        url: RedactedUrl::new(target.as_str()),
        reason: match error {
            HttpError::Url { reason } => reason,
            _ => "the target cannot be requested",
        },
    })?;
    target.set_fragment(None);
    Ok(Some(target))
}

/// The only caller headers that survive a redirect to another origin.
pub(super) const CROSS_ORIGIN_HEADERS: [&str; 2] = ["accept", "content-type"];

/// Body and representation headers stripped whenever a redirect drops the request body.
const BODY_REPRESENTATION_HEADERS: [&str; 6] = [
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-location",
    "transfer-encoding",
];

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_benchmark = octets[0] == 198 && (octets[1] & 0b1111_1110) == 18;
    let is_reserved = octets[0] >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_this_network
        || is_cgnat
        || is_ietf_protocol
        || is_benchmark
        || is_reserved
        || ip == AZURE_WIRESERVER)
}

fn ipv4_from_segments(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segs = ip.segments();
    let is_ipv4_compatible_non_public =
        segs[..6] == [0; 6] && !is_public_ipv4(ipv4_from_segments(segs[6], segs[7]));
    let is_six_to_four_non_public =
        segs[0] == 0x2002 && !is_public_ipv4(ipv4_from_segments(segs[1], segs[2]));
    let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    let is_nat64_non_public = segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2..6] == [0, 0, 0, 0]
        && !is_public_ipv4(ipv4_from_segments(segs[6], segs[7]));
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ipv4_compatible_non_public
        || is_six_to_four_non_public
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_documentation
        || is_nat64_local
        || is_nat64_non_public)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn check_public_target(url: &Url) -> Result<(), HttpError> {
    let Some(host) = url.host() else {
        return Err(HttpError::Url {
            reason: "it has no host",
        });
    };
    let allowed = match host {
        Host::Domain(domain) => {
            let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            if normalized.is_empty()
                || normalized == "localhost"
                || normalized.ends_with(".localhost")
                || normalized == "ip6-localhost"
                || normalized == "ip6-loopback"
            {
                false
            } else if let Ok(ip) = normalized.parse::<IpAddr>() {
                is_public_ip(ip)
            } else {
                true
            }
        }
        Host::Ipv4(ip) => is_public_ipv4(ip),
        Host::Ipv6(ip) => is_public_ipv6(ip),
    };
    if allowed {
        Ok(())
    } else {
        Err(HttpError::Url {
            reason: "redirects to non-public hosts are blocked by NetworkAccess::PublicOnly",
        })
    }
}

fn ip_matches_allow_entry(ip: IpAddr, entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Ok(exact) = trimmed.parse::<IpAddr>() {
        return exact == ip;
    }
    let Some((addr_str, prefix_str)) = trimmed.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(prefix)) = (addr_str.parse::<IpAddr>(), prefix_str.parse::<u32>()) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip_v4), IpAddr::V4(net_v4)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
            };
            (u32::from(ip_v4) & mask) == (u32::from(net_v4) & mask)
        }
        (IpAddr::V6(ip_v6), IpAddr::V6(net_v6)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX.checked_shl(128 - prefix).unwrap_or(0)
            };
            (u128::from(ip_v6) & mask) == (u128::from(net_v6) & mask)
        }
        _ => false,
    }
}

fn check_allow_list_target(url: &Url, entries: &[String]) -> Result<(), HttpError> {
    if check_public_target(url).is_ok() {
        return Ok(());
    }
    let Some(host) = url.host() else {
        return Err(HttpError::Url {
            reason: "it has no host",
        });
    };
    let allowed = match host {
        Host::Domain(domain) => {
            let normalized = domain.trim_end_matches('.');
            entries.iter().any(|entry| {
                entry
                    .trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(normalized)
            }) || normalized.parse::<IpAddr>().is_ok_and(|ip| {
                entries
                    .iter()
                    .any(|entry| ip_matches_allow_entry(ip, entry))
            })
        }
        Host::Ipv4(ip) => entries
            .iter()
            .any(|entry| ip_matches_allow_entry(IpAddr::V4(ip), entry)),
        Host::Ipv6(ip) => entries
            .iter()
            .any(|entry| ip_matches_allow_entry(IpAddr::V6(ip), entry)),
    };
    if allowed {
        Ok(())
    } else {
        Err(HttpError::Url {
            reason: "redirects to non-public hosts not listed in NetworkAccess::AllowList are blocked",
        })
    }
}

/// A request as it leaves [`HttpRequest::send`]: checked, and ready for the hop loop.
#[derive(Clone)]
pub(super) struct Prepared {
    pub(super) method: Method,
    pub(super) url: Url,
    pub(super) shape: RequestShape,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Option<Bytes>,
    pub(super) timeout: Option<std::time::Duration>,
    pub(super) protocol: Option<crate::network::wire::WireProtocol>,
    pub(super) send_cookies: bool,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("Prepared")
            .field("method", &self.method)
            .field("url", &RedactedUrl::new(self.url.as_str()))
            .field("shape", &self.shape)
            .field("headers", &names)
            .field("body_bytes", &self.body.as_ref().map(Bytes::len))
            .field("timeout", &self.timeout)
            .field("protocol", &self.protocol)
            .field("send_cookies", &self.send_cookies)
            .finish()
    }
}

/// The URL of a request: http or https, with a host and no credentials.
///
/// # Errors
///
/// Returns [`HttpError::Url`] with a reason that does not echo the URL.
pub(super) fn parse_url(raw: &str) -> Result<Url, HttpError> {
    let mut url = Url::parse(raw).map_err(|_error| HttpError::Url {
        reason: "it is not a URL",
    })?;
    check_target(&url)?;
    url.set_fragment(None);
    Ok(url)
}

/// Checks a URL that is about to be requested.
///
/// # Errors
///
/// Returns [`HttpError::Url`] for another scheme than http or https, a missing host, or
/// credentials in the URL.
pub(super) fn check_target(url: &Url) -> Result<(), HttpError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(HttpError::Url {
            reason: "only http and https can be requested",
        });
    }
    if url.host().is_none() {
        return Err(HttpError::Url {
            reason: "it has no host",
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HttpError::Url {
            reason: "it carries credentials; set an Authorization header instead",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(raw: &str) -> Url {
        Url::parse(raw).expect("a test URL")
    }

    fn headers(pairs: &[(&str, &str)]) -> ResponseHeaders {
        ResponseHeaders::new(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        )
    }

    fn hop(method: Method, at: &str, extra: &[(&str, &str)], body: Option<&'static str>) -> Hop {
        Hop::first(Prepared {
            method,
            url: url(at),
            shape: RequestShape::Fetch,
            headers: extra
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: body.map(|text| Bytes::from_static(text.as_bytes())),
            timeout: None,
            protocol: None,
            send_cookies: true,
        })
    }

    #[test]
    fn only_the_five_statuses_are_followed() {
        for status in [301, 302, 303, 307, 308] {
            assert!(is_redirect(status), "{status}");
        }
        for status in [200, 204, 300, 304, 305, 306, 309, 404, 500] {
            assert!(!is_redirect(status), "{status}");
        }
    }

    #[test]
    fn the_method_and_body_follow_the_status() {
        for (method, status, expect, keeps) in [
            (Method::POST, 301, Method::GET, false),
            (Method::POST, 302, Method::GET, false),
            (Method::POST, 303, Method::GET, false),
            (Method::PUT, 303, Method::GET, false),
            (Method::HEAD, 303, Method::HEAD, true),
            (Method::POST, 307, Method::POST, true),
            (Method::POST, 308, Method::POST, true),
            (Method::PUT, 301, Method::PUT, true),
            (Method::GET, 302, Method::GET, true),
        ] {
            let next = hop(method.clone(), "https://a.test/", &[], Some("body"))
                .follow(status, url("https://a.test/next"));
            assert_eq!(next.method, expect, "{method} {status}");
            assert_eq!(next.body.is_some(), keeps, "{method} {status}");
        }
    }

    #[test]
    fn all_body_representation_headers_go_with_the_body() {
        let all_body_headers = [
            ("Content-Type", "application/json"),
            ("Content-Length", "2"),
            ("Content-Encoding", "gzip"),
            ("Content-Language", "en-US"),
            ("Content-Location", "/payload"),
            ("Transfer-Encoding", "chunked"),
            ("x-a", "1"),
        ];
        for status in [301, 302, 303] {
            let next = hop(
                Method::POST,
                "https://a.test/",
                &all_body_headers,
                Some("{}"),
            )
            .follow(status, url("https://a.test/next"));
            assert_eq!(
                next.headers,
                [("x-a".to_owned(), "1".to_owned())],
                "status {status} must strip all six body/representation headers"
            );
        }
        let kept = hop(
            Method::POST,
            "https://a.test/",
            &all_body_headers,
            Some("{}"),
        )
        .follow(307, url("https://a.test/next"));
        assert_eq!(kept.headers.len(), all_body_headers.len());
    }

    #[test]
    fn a_redirect_to_another_origin_drops_what_the_caller_set_but_accept_and_content_type() {
        let sent = [
            ("Authorization", "Bearer s3cret"),
            ("X-Api-Key", "k"),
            ("Accept", "application/json"),
            ("Content-Type", "text/plain"),
            ("Referer", "https://a.test/"),
        ];
        for target in [
            "https://b.test/x",
            "https://a.test:8443/x",
            "http://a.test/x",
            "https://sub.a.test/x",
        ] {
            let next =
                hop(Method::POST, "https://a.test/", &sent, Some("b")).follow(307, url(target));
            let names: Vec<&str> = next.headers.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(names, ["Accept", "Content-Type"], "{target}");
        }
        let same =
            hop(Method::GET, "https://a.test/", &sent, None).follow(302, url("https://a.test/y"));
        assert_eq!(same.headers.len(), 5, "the same origin keeps every header");
    }

    #[test]
    fn a_chain_that_changed_site_stays_cross_site() {
        let there =
            hop(Method::GET, "https://a.test/", &[], None).follow(302, url("https://b.test/"));
        assert!(there.crossed_site);
        let back = there.follow(302, url("https://a.test/again"));
        assert!(
            back.crossed_site,
            "a chain that left the site never becomes same-site again"
        );
        let sub =
            hop(Method::GET, "https://a.test/", &[], None).follow(302, url("https://www.a.test/"));
        assert!(!sub.crossed_site, "a subdomain is the same site");
        let co =
            hop(Method::GET, "https://x.co.uk/", &[], None).follow(302, url("https://y.co.uk/"));
        assert!(co.crossed_site, "a public suffix separates sites");
        let upgraded =
            hop(Method::GET, "http://a.test/", &[], None).follow(302, url("https://a.test/secure"));
        assert!(
            upgraded.crossed_site,
            "http -> https on the same host is cross-site under Schemeful Same-Site"
        );
        let downgraded =
            hop(Method::GET, "https://a.test/", &[], None).follow(302, url("http://a.test/plain"));
        assert!(
            downgraded.crossed_site,
            "https -> http on the same host is cross-site under Schemeful Same-Site"
        );
    }

    #[test]
    fn the_target_is_resolved_against_the_url_and_a_fragment_is_dropped() {
        let from = url("https://a.test/dir/page?q=1");
        let location = |value: &str| {
            target_of(
                302,
                &headers(&[("location", value)]),
                &from,
                RedirectFollowing::Follow,
                &NetworkAccess::AllowPrivate,
            )
            .expect("followed")
            .expect("a target")
        };
        assert_eq!(location("/abs").as_str(), "https://a.test/abs");
        assert_eq!(location("rel").as_str(), "https://a.test/dir/rel");
        assert_eq!(location("//b.test/p").as_str(), "https://b.test/p");
        assert_eq!(location("http://b.test/p#frag").as_str(), "http://b.test/p");
        assert_eq!(location("  /trim  ").as_str(), "https://a.test/trim");
    }

    #[test]
    fn nothing_is_followed_when_it_is_off_or_there_is_no_location() {
        let from = url("https://a.test/");
        let with = headers(&[("location", "/x")]);
        let allow = NetworkAccess::AllowPrivate;
        assert!(
            target_of(302, &with, &from, RedirectFollowing::Stop, &allow)
                .expect("ok")
                .is_none()
        );
        assert!(
            target_of(200, &with, &from, RedirectFollowing::Follow, &allow)
                .expect("ok")
                .is_none()
        );
        assert!(
            target_of(304, &with, &from, RedirectFollowing::Follow, &allow)
                .expect("ok")
                .is_none()
        );
        assert!(
            target_of(302, &headers(&[]), &from, RedirectFollowing::Follow, &allow)
                .expect("ok")
                .is_none()
        );
    }

    #[test]
    fn a_target_that_is_not_http_or_carries_credentials_is_refused() {
        let from = url("https://a.test/");
        for value in [
            "file:///etc/passwd",
            "ftp://b.test/",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://alice:s3cret@b.test/",
            "https://alice@b.test/",
        ] {
            let error = target_of(
                302,
                &headers(&[("location", value)]),
                &from,
                RedirectFollowing::Follow,
                &NetworkAccess::AllowPrivate,
            )
            .expect_err(value);
            assert!(
                matches!(error, HttpError::RedirectRefused { .. }),
                "{value}"
            );
            let shown = format!("{error} {error:?}");
            assert!(
                !shown.contains("s3cret") && !shown.contains("alice"),
                "{shown}"
            );
        }
        let long = format!("/{}", "a".repeat(MAX_LOCATION_BYTES));
        let error = target_of(
            302,
            &headers(&[("location", long.as_str())]),
            &from,
            RedirectFollowing::Follow,
            &NetworkAccess::AllowPrivate,
        )
        .expect_err("too long");
        assert!(matches!(error, HttpError::RedirectRefused { .. }));
    }

    #[test]
    fn public_only_policy_blocks_non_public_redirect_targets_and_allows_public_ones() {
        let from = url("https://example.com/start");
        let blocked = [
            "http://localhost/admin",
            "https://localhost./admin",
            "https://api.localhost/internal",
            "http://127.0.0.1/secret",
            "http://127.255.255.254/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://224.0.0.1/",
            "http://[::1]/",
            "http://[::]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[ff02::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:100.64.0.1]/",
            "http://168.63.129.16/",
            "http://[::127.0.0.1]/",
            "http://[2002:7f00:0001::1]/",
        ];
        for location in blocked {
            let err = target_of(
                302,
                &headers(&[("location", location)]),
                &from,
                RedirectFollowing::Follow,
                &NetworkAccess::PublicOnly,
            )
            .expect_err(location);
            assert!(
                matches!(err, HttpError::RedirectRefused { .. }),
                "{location}: {err:?}"
            );
            assert!(
                target_of(
                    302,
                    &headers(&[("location", location)]),
                    &from,
                    RedirectFollowing::Follow,
                    &NetworkAccess::AllowPrivate,
                )
                .expect(location)
                .is_some()
            );
        }
        for public_location in [
            "https://example.org/next",
            "https://93.184.216.34/",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
            "https://[::ffff:93.184.216.34]/",
        ] {
            assert!(
                target_of(
                    302,
                    &headers(&[("location", public_location)]),
                    &from,
                    RedirectFollowing::Follow,
                    &NetworkAccess::PublicOnly,
                )
                .expect(public_location)
                .is_some()
            );
        }
    }

    #[test]
    fn allow_list_policy_permits_public_and_explicit_hosts_or_cidrs_only() {
        let from = url("https://example.com/start");
        let allow_list = NetworkAccess::AllowList(vec![
            "localhost".to_owned(),
            "10.0.0.0/8".to_owned(),
            "::1/128".to_owned(),
        ]);
        for allowed in [
            "https://example.org/next",
            "http://localhost/admin",
            "http://10.24.0.5/staging",
            "http://[::1]/local",
        ] {
            assert!(
                target_of(
                    302,
                    &headers(&[("location", allowed)]),
                    &from,
                    RedirectFollowing::Follow,
                    &allow_list,
                )
                .expect(allowed)
                .is_some()
            );
        }
        for refused in [
            "http://127.0.0.1/secret",
            "http://192.168.1.1/router",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fc00::1]/internal",
        ] {
            let err = target_of(
                302,
                &headers(&[("location", refused)]),
                &from,
                RedirectFollowing::Follow,
                &allow_list,
            )
            .expect_err(refused);
            assert!(
                matches!(err, HttpError::RedirectRefused { .. }),
                "{refused}: {err:?}"
            );
        }
    }

    #[test]
    fn the_site_of_an_address_is_the_address() {
        assert_eq!(site_name(&url("https://127.0.0.1:8443/")), "127.0.0.1");
        assert_eq!(
            site_name(&url("https://a.b.example.co.uk/")),
            "example.co.uk"
        );
        assert_eq!(site_name(&url("https://localhost/")), "localhost");
    }
}
