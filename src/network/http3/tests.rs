//! Unit tests for the native in-process HTTP/3 client, profile resolver, route parser, and pool.

use std::net::IpAddr;
use std::time::Duration;

use crate::identity::fingerprint::{BrowserType, Fingerprint, OsType, Spoof};

use super::profiles::{CATALOG_ENTRIES, resolve_profile, select_profile_and_defaults};
use super::route::parse_route;
use super::*;

#[test]
fn options_build_browser_selectors_and_proxy_shortcuts() {
    let opts = Http3Options::new()
        .for_browser(BrowserType::Firefox, 157, OsType::Windows)
        .request_kind(Http3RequestKind::Subresource)
        .socks5("127.0.0.1:1080")
        .default_timeout(Duration::from_secs(12));
    assert_eq!(opts.resolved_profile(), "firefox-157-windows-r3");

    let masque = Http3Options::new()
        .for_browser(BrowserType::Safari, 26, OsType::Ios)
        .connect_udp("proxy.example:443");
    assert_eq!(masque.resolved_profile(), "safari-26-ios");
}

#[test]
fn all_catalog_entries_instantiate_for_navigation_and_subresource() {
    for entry in CATALOG_ENTRIES {
        for kind in [Http3RequestKind::Navigation, Http3RequestKind::Subresource] {
            let (profile, _fallbacks) = select_profile_and_defaults(entry.selector, kind)
                .unwrap_or_else(|err| panic!("{} ({kind}) failed: {err}", entry.selector));
            assert!(
                profile.http3().is_some(),
                "{} must carry an HTTP/3 layer",
                entry.selector
            );
        }
    }
}

#[test]
fn resolve_profile_matches_exact_and_fallback_selectors() {
    assert_eq!(resolve_profile("chrome-159-macos"), "chrome-159-macos");
    assert_eq!(
        resolve_profile("firefox-157-windows"),
        "firefox-157-windows-r3"
    );
    assert_eq!(resolve_profile("edge-157-windows"), "edge-157-windows");
    assert_eq!(resolve_profile("safari-26-ios"), "safari-26-ios");
    assert_eq!(resolve_profile("vivaldi-158-macos"), "chrome-158-macos");
}

#[test]
fn route_parser_accepts_udp_proxies_and_refuses_tcp_only_proxies() {
    assert!(parse_route("").is_ok());
    assert!(parse_route("direct").is_ok());
    assert!(parse_route("socks5://127.0.0.1:1080").is_ok());
    assert!(parse_route("socks5h://user:p%40ss@127.0.0.1:1080").is_ok());
    assert!(parse_route("connect-udp://proxy.example:443").is_ok());
    assert!(
        parse_route(
            "https://proxy.example:443/.well-known/masque/udp/{target_host}/{target_port}/"
        )
        .is_ok()
    );
    assert!(parse_route("http://127.0.0.1:8080").is_err());
    assert!(parse_route("https://127.0.0.1:8443").is_err());
    assert!(parse_route("socks4://127.0.0.1:1080").is_err());
    assert!(parse_route("ftp://127.0.0.1:21").is_err());
}

#[test]
fn request_builder_helpers_set_headers_query_form_and_text_body() {
    let req = Http3Request::post("https://example.com/submit")
        .query([("a", "1 2"), ("b", "x&y")])
        .bearer_auth("tok-123")
        .referer("https://example.com/")
        .origin("https://example.com")
        .accept_language("en-US,en;q=0.9")
        .cookie("sid=abc")
        .text_body("hello world")
        .request_kind(Http3RequestKind::Subresource)
        .alt_port(8443)
        .decode_content(1024)
        .max_body(2048);

    assert_eq!(req.url, "https://example.com/submit?a=1+2&b=x%26y");
    assert_eq!(req.body.as_deref(), Some(b"hello world".as_slice()));
    assert_eq!(req.alt_port, Some(8443));
    assert_eq!(req.request_kind, Some(Http3RequestKind::Subresource));
    assert_eq!(req.decode_limit, Some(1024));
    assert_eq!(req.max_body, Some(2048));
    assert!(
        req.headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer tok-123")
    );
    assert!(
        req.headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == "text/plain; charset=utf-8")
    );

    let form_req = Http3Request::post("https://example.com/form")
        .basic_auth("alice", "s3cr3t")
        .form([("k", "v 1")]);
    assert_eq!(form_req.body.as_deref(), Some(b"k=v+1".as_slice()));
    assert!(
        form_req
            .headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == "application/x-www-form-urlencoded")
    );
}

#[test]
fn response_helpers_inspect_headers_cookies_status_classes_and_into_body() {
    let resp = Http3Response {
        status: 201,
        protocol: "h3".to_owned(),
        headers: vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Set-Cookie".to_owned(), "a=1; Path=/".to_owned()),
            ("set-cookie".to_owned(), "b=2; Secure".to_owned()),
        ],
        body: br#"{"ok":true}"#.to_vec(),
    };
    assert!(resp.is_success());
    assert!(!resp.is_redirect());
    assert!(!resp.is_client_error());
    assert!(!resp.is_server_error());
    assert_eq!(resp.content_type(), Some("application/json"));
    assert_eq!(resp.cookies(), vec!["a=1; Path=/", "b=2; Secure"]);
    assert_eq!(resp.text().expect("utf8"), r#"{"ok":true}"#);
    assert_eq!(resp.text_lossy(), r#"{"ok":true}"#);
    let parsed: serde_json::Value = resp.json().expect("json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(resp.into_body(), br#"{"ok":true}"#);
}

#[test]
fn http3_mode_defaults_parses_and_roundtrips() {
    assert_eq!(Http3Mode::default(), Http3Mode::Disabled);
    assert!(!Http3Mode::Disabled.is_enabled());
    assert!(Http3Mode::AltSvc.is_enabled());
    assert!(Http3Mode::AltSvc.allows_fallback());
    assert!(Http3Mode::PreferHttp3.allows_fallback());
    assert!(!Http3Mode::StrictHttp3.allows_fallback());
    for mode in [
        Http3Mode::Disabled,
        Http3Mode::AltSvc,
        Http3Mode::PreferHttp3,
        Http3Mode::StrictHttp3,
    ] {
        let parsed: Http3Mode = mode.as_str().parse().expect("roundtrip");
        assert_eq!(parsed, mode);
    }
    assert!("invalid".parse::<Http3Mode>().is_err());
}

#[test]
fn for_browser_brand_and_for_fingerprint_map_all_browsers() {
    let cases = [
        (BrowserBrand::Chrome, 159, OsType::Macos, "chrome-159-macos"),
        (BrowserBrand::Edge, 157, OsType::Windows, "edge-157-windows"),
        (
            BrowserBrand::Brave,
            158,
            OsType::Windows,
            "brave-158-windows",
        ),
        (
            BrowserBrand::Opera,
            139,
            OsType::Windows,
            "opera-139-windows",
        ),
        (
            BrowserBrand::Firefox,
            157,
            OsType::Windows,
            "firefox-157-windows-r3",
        ),
        (BrowserBrand::Safari, 26, OsType::Macos, "safari-26-macos"),
        (BrowserBrand::Safari, 26, OsType::Ios, "safari-26-ios"),
    ];
    for (brand, major, os, expected) in cases {
        let opts = Http3Options::new().for_browser_brand(brand, major, os);
        assert_eq!(opts.resolved_profile(), expected);
    }

    let fp = Fingerprint::firefox_desktop();
    assert_eq!(
        Http3Options::new().for_fingerprint(&fp).resolved_profile(),
        "firefox-157-windows-r3"
    );
    let safari_ios = Fingerprint::ios_mobile_safari();
    assert_eq!(
        Http3Options::new()
            .for_fingerprint(&safari_ios)
            .resolved_profile(),
        "safari-26-ios"
    );
}

#[test]
fn opera_without_ua_falls_back_to_opera_default_not_chromium_core_version() {
    let fp = Fingerprint::opera_desktop()
        .to_builder()
        .user_agent(Spoof::Natural)
        .build()
        .expect("builds");
    let opts = Http3Options::new().for_fingerprint(&fp);
    assert_eq!(opts.resolved_profile(), "opera-139-windows");
}

#[tokio::test]
async fn in_process_client_and_pool_start_ping_and_validate_inputs() {
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    let opts = Http3Options::new()
        .profile("chrome-159-macos")
        .resolve("example.test", ip)
        .default_header("accept-language", "en-US");
    let client = Http3Client::start(&opts).expect("in-process H3 client builds");
    assert!(client.is_alive());
    client.ping().await.expect("ping succeeds");

    let bad_method = client
        .send(Http3Request::new("BAD METHOD", "https://example.test/"))
        .await
        .expect_err("invalid method refused");
    assert!(matches!(bad_method, Http3Error::Failed { ref kind, .. } if kind == "request"));

    let zero_alt = client
        .send(Http3Request::get("https://example.test/").alt_port(0))
        .await
        .expect_err("zero alt_port refused");
    assert!(matches!(zero_alt, Http3Error::Failed { ref kind, .. } if kind == "request"));

    let pool = opts.pool(2);
    pool.ping().await.expect("pool ping succeeds");
    let acquired = pool.acquire().await.expect("acquire succeeds");
    pool.release(acquired).await;

    let bad_proxy = Http3Client::start(&Http3Options::new().proxy("http://127.0.0.1:8080"));
    assert!(matches!(bad_proxy, Err(Http3Error::Proxy(_))));
}
