//! Unit tests of the proxy's rules: options, tokens, credentials, targets, header projection,
//! Chrome switches, Firefox BiDi config, HTTP/3 policies, and QUIC MITM toggling.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::Method;
use rama::http::{HeaderMap, HeaderName, HeaderValue};
use rama::net::address::ProxyProtocol;
use rama::net::uri::Uri;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::sb_cdp::LaunchOptions;

use super::auth::{ProxyToken, hex, random_hex};
use super::origin::{Origin, build_upstream_headers, claimed_chrome_major};
use super::relay::build_wire_client;
use super::websocket::{forwarded_request_headers, forwarded_response_headers};
use super::{
    DEFAULT_MAX_WEBSOCKET_BYTES, DEFAULT_WEBSOCKET_IDLE_TIMEOUT, DISABLE_QUIC_ARG, MAX_CONNECTIONS,
    MAX_HEADER_BYTES, MAX_HEADERS, MIN_HEADER_BYTES, MitmError, MitmOptions, MitmProxy, PRIME_HOST,
    PROXY_EVERYTHING_ARG, PROXY_USER, chrome_args_for,
};
use crate::domain::events::NoopEventSink;
use crate::domain::proxy::{ProxyRoute, Secret};
use crate::network::convert::rama_proxy_address;
use crate::network::policy::{Http3Policy, NetworkAccess, QuicMitmPolicy};
use crate::network::spec::measurement;
use crate::network::tls_server::EphemeralCa;
use crate::network::wire::{WireFormat, WireRequest};

fn headers(list: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in list {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
            HeaderValue::from_str(value).expect("valid header value"),
        );
    }
    map
}

fn names(list: &[(HeaderName, HeaderValue)]) -> Vec<&str> {
    list.iter().map(|(name, _)| name.as_str()).collect()
}

fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
}

#[test]
fn default_options_are_valid() {
    MitmOptions::default()
        .validate()
        .expect("defaults are valid");
}

#[test]
fn options_outside_their_bounds_are_refused() {
    let cases = [
        MitmOptions::default().max_connections(0),
        MitmOptions::default().max_connections(MAX_CONNECTIONS + 1),
        MitmOptions::default().max_header_bytes(MIN_HEADER_BYTES - 1),
        MitmOptions::default().max_header_bytes(MAX_HEADER_BYTES + 1),
        MitmOptions::default().max_headers(0),
        MitmOptions::default().max_headers(MAX_HEADERS + 1),
        MitmOptions::default().max_body_bytes(0),
        MitmOptions::default().idle_timeout(Duration::ZERO),
        MitmOptions::default().handshake_timeout(Duration::ZERO),
        MitmOptions::default().connect_timeout(Duration::ZERO),
        MitmOptions::default().read_timeout(Duration::ZERO),
        MitmOptions::default().websocket_idle_timeout(Duration::ZERO),
        MitmOptions::default().max_websocket_bytes(0),
        MitmOptions::default().resolve(" ", "127.0.0.1:1".parse().expect("valid socket addr")),
    ];
    for options in cases {
        assert!(
            matches!(options.validate(), Err(MitmError::InvalidOptions(_))),
            "{options:?}"
        );
    }
}

#[test]
fn the_websocket_bounds_have_defaults_and_show_in_debug() {
    let shown = format!("{:?}", MitmOptions::default());
    assert!(
        shown.contains(&format!(
            "websocket_idle_timeout: {DEFAULT_WEBSOCKET_IDLE_TIMEOUT:?}"
        )),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            "max_websocket_bytes: {DEFAULT_MAX_WEBSOCKET_BYTES}"
        )),
        "{shown}"
    );
    MitmOptions::default()
        .websocket_idle_timeout(Duration::from_millis(1))
        .max_websocket_bytes(1)
        .validate()
        .expect("minimum bounds are valid");
}

#[test]
fn the_websocket_hello_is_the_measured_one_without_its_gaps_and_offers_http1_only() {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
    let spec = profile
        .websocket_tls_spec()
        .expect("measured websocket ClientHello");
    let entry = measurement::get(profile.kind(), profile.os()).expect("measurement entry");
    let measured = entry.tls_websocket.as_ref().expect("measured websocket");
    assert_eq!(
        spec,
        measured.without_known_gaps(&entry.provenance.known_gaps)
    );
    assert_eq!(spec.alpn, ["http/1.1".to_owned()]);
    assert_ne!(
        spec.ja4(),
        profile.tls_spec().ja4(),
        "websocket ClientHello differs from regular H2 ClientHello"
    );
}

#[test]
fn options_debug_counts_roots_and_never_prints_a_key() {
    let ca = Arc::new(EphemeralCa::generate().expect("CA generates"));
    let options = MitmOptions::default()
        .trust_upstream_root(vec![0x30, 0x82, 0x01])
        .ca(Arc::clone(&ca));
    let shown = format!("{options:?}");
    assert!(shown.contains("upstream_roots: 1"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

#[test]
fn the_token_is_128_random_bits_in_hex() {
    let first = Secret::new(random_hex().expect("token generates"));
    let second = Secret::new(random_hex().expect("token generates"));
    assert_eq!(first.expose().len(), 32);
    assert!(first.expose().bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(first.expose(), second.expose());
    assert_eq!(format!("{first:?}"), "<redacted>");
}

#[test]
fn hex_is_lower_case_and_two_digits_per_byte() {
    assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
}

#[test]
fn credentials_accept_only_the_exact_basic_value() {
    let token = Secret::new("0123456789abcdef0123456789abcdef");
    let credentials = ProxyToken::from_credentials(PROXY_USER, token.clone());
    let good = basic(PROXY_USER, token.expose());
    assert!(credentials.verify(good.as_bytes()));

    let refused = [
        String::new(),
        basic(PROXY_USER, "0123456789abcdef0123456789abcdee"),
        basic("other", token.expose()),
        good.replacen("Basic", "basic", 1),
        format!("{good} "),
        format!("Bearer {}", token.expose()),
    ];
    for value in refused {
        assert!(!credentials.verify(value.as_bytes()), "accepted {value:?}");
    }
}

#[test]
fn connect_targets_parse_names_addresses_and_ports() {
    let cases = [
        ("example.test:443", "https://example.test/"),
        ("EXAMPLE.test:8443", "https://example.test:8443/"),
        ("127.0.0.1:443", "https://127.0.0.1/"),
        ("[::1]:9443", "https://[::1]:9443/"),
    ];
    for (target, url) in cases {
        let uri = Uri::parse_authority_form(target).expect("valid authority-form target");
        let (origin, _host) = Origin::from_connect(&uri).expect(target);
        assert_eq!(origin.url("/"), url, "{target}");
    }
}

#[test]
fn connect_targets_without_a_port_or_with_port_zero_are_refused() {
    for target in ["example.test", "example.test:0"] {
        if let Ok(uri) = Uri::parse_authority_form(target) {
            assert!(
                matches!(Origin::from_connect(&uri), Err(MitmError::BadTarget(_))),
                "{target}"
            );
        }
    }
    let http_uri: Uri = "http://example.test:443/".parse().expect("valid URI");
    assert!(matches!(
        Origin::from_connect(&http_uri),
        Err(MitmError::BadTarget(_))
    ));
}

#[test]
fn connect_targets_with_user_information_are_refused() {
    assert!(matches!(
        Origin::from_connect_target("user@example.test:443"),
        Err(MitmError::BadTarget(_))
    ));
}

#[test]
fn absolute_form_takes_http_only() {
    let plain: Uri = "http://plain.test:8080/a?b=1".parse().expect("valid URI");
    let origin = Origin::from_absolute(&plain).expect("http accepted");
    assert_eq!(origin.url("/a?b=1"), "http://plain.test:8080/a?b=1");
    assert_eq!(origin.key(), "http://plain.test:8080");
    for refused in ["https://secure.test/", "/relative"] {
        let uri: Uri = refused.parse().expect("valid URI");
        assert!(
            matches!(Origin::from_absolute(&uri), Err(MitmError::BadTarget(_))),
            "{refused}"
        );
    }
}

#[test]
fn the_host_header_must_name_the_origin() {
    let uri = Uri::parse_authority_form("origin.test:443").expect("valid target");
    let (origin, _host) = Origin::from_connect(&uri).expect("valid origin");
    for good in ["origin.test", "ORIGIN.test", "origin.test:443"] {
        assert!(
            origin.accepts_host_header(&HeaderValue::from_static(good)),
            "{good}"
        );
    }
    for bad in [
        "other.test",
        "origin.test:8443",
        "user@origin.test",
        "origin.test:0",
        "",
    ] {
        assert!(
            !origin.accepts_host_header(&HeaderValue::from_static(bad)),
            "{bad}"
        );
    }
}

#[test]
fn hop_by_hop_proxy_and_listed_headers_are_dropped_and_the_order_kept() {
    let request = headers(&[
        ("host", "origin.test"),
        ("connection", "keep-alive, X-Hop"),
        ("sec-ch-ua", "\"Chromium\";v=\"155\""),
        ("x-hop", "1"),
        ("proxy-authorization", "Basic c2I6dG9rZW4="),
        ("user-agent", "Mozilla/5.0"),
        ("proxy-connection", "keep-alive"),
        ("keep-alive", "timeout=5"),
        ("te", "gzip"),
        ("trailer", "x-end"),
        ("transfer-encoding", "chunked"),
        ("upgrade", "websocket"),
        ("accept", "*/*"),
        ("cookie", "a=1"),
    ]);
    let kept = forwarded_request_headers(&request);
    assert_eq!(
        names(&kept),
        ["sec-ch-ua", "user-agent", "accept", "cookie"]
    );
}

#[test]
fn te_trailers_is_the_one_te_that_goes_upstream() {
    let kept = forwarded_request_headers(&headers(&[("te", "Trailers"), ("accept", "*/*")]));
    assert_eq!(names(&kept), ["te", "accept"]);
}

#[test]
fn build_upstream_headers_preserves_order_and_injects_priority() {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
    let request = headers(&[
        ("host", "origin.test"),
        ("sec-ch-ua", "\"Chromium\";v=\"155\""),
        ("user-agent", "Mozilla/5.0"),
        ("sec-fetch-dest", "document"),
        ("accept", "text/html"),
    ]);
    let projected = build_upstream_headers(&request, &profile);
    let keys: Vec<&str> = projected.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        &keys[..4],
        ["sec-ch-ua", "user-agent", "sec-fetch-dest", "accept"]
    );
    if let Some(expected_priority) = profile.header_spec().priority_for("document") {
        assert_eq!(
            projected.last(),
            Some(&("priority".to_owned(), expected_priority.to_owned()))
        );
    }
}

#[test]
fn response_hop_by_hop_headers_are_dropped() {
    let response = headers(&[
        ("content-type", "text/html"),
        ("connection", "close, x-private"),
        ("x-private", "1"),
        ("keep-alive", "timeout=5"),
        ("proxy-authenticate", "Basic"),
        ("content-encoding", "br"),
        ("content-length", "10"),
    ]);
    let kept = forwarded_response_headers(&response);
    let kept_names: Vec<&str> = kept.keys().map(HeaderName::as_str).collect();
    assert_eq!(
        kept_names,
        ["content-type", "content-encoding", "content-length"]
    );
}

#[test]
fn a_length_that_came_with_chunking_is_dropped_both_ways() {
    let smuggling = headers(&[
        ("content-length", "4"),
        ("transfer-encoding", "chunked"),
        ("accept", "*/*"),
    ]);
    assert_eq!(names(&forwarded_request_headers(&smuggling)), ["accept"]);
    let kept = forwarded_response_headers(&smuggling);
    assert_eq!(
        kept.keys().map(HeaderName::as_str).collect::<Vec<_>>(),
        ["accept"]
    );

    let plain = headers(&[("content-length", "4"), ("accept", "*/*")]);
    assert_eq!(
        names(&forwarded_request_headers(&plain)),
        ["content-length", "accept"]
    );
}

#[test]
fn the_claimed_chrome_major_is_read_from_the_user_agent() {
    let agent = |value: &str| headers(&[("user-agent", value)]);
    let chrome = "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/155.0.0.0 Safari/537.36";
    assert_eq!(claimed_chrome_major(&agent(chrome)), Some(155));
    assert_eq!(
        claimed_chrome_major(&agent("Mozilla/5.0 HeadlessChrome/154.0.1.2")),
        Some(154)
    );
    assert_eq!(claimed_chrome_major(&agent("curl/8.7.1")), None);
    assert_eq!(claimed_chrome_major(&agent("Chrome/")), None);
    assert_eq!(claimed_chrome_major(&HeaderMap::new()), None);
}

#[test]
fn chrome_args_include_spki_pin_loopback_and_toggle_disable_quic() {
    let ca = EphemeralCa::generate().expect("CA generates");
    let tcp_only = chrome_args_for(&ca, false);
    assert_eq!(
        tcp_only,
        [
            format!("--ignore-certificate-errors-spki-list={}", ca.spki_pin()),
            PROXY_EVERYTHING_ARG.to_owned(),
            DISABLE_QUIC_ARG.to_owned(),
        ]
    );
    let with_quic = chrome_args_for(&ca, true);
    assert_eq!(
        with_quic,
        [
            format!("--ignore-certificate-errors-spki-list={}", ca.spki_pin()),
            PROXY_EVERYTHING_ARG.to_owned(),
        ]
    );
    assert!(
        !tcp_only
            .iter()
            .any(|arg| arg == "--ignore-certificate-errors")
    );
}

async fn started() -> MitmProxy {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
    MitmProxy::start(
        profile,
        None,
        MitmOptions::default(),
        Arc::new(NoopEventSink),
    )
    .await
    .expect("mitm starts")
}

#[tokio::test]
async fn the_launch_line_has_the_proxy_and_switches_but_never_the_token() {
    let mitm = started().await;
    let spec = mitm.proxy_url();
    let token = spec
        .expose()
        .rsplit_once('@')
        .and_then(|(userinfo, _)| userinfo.rsplit_once(':'))
        .map(|(_, token)| token.to_owned())
        .expect("token in spec");
    let options = mitm
        .configure_launch(
            LaunchOptions::builder()
                .headless(true)
                .build()
                .expect("valid launch options"),
        )
        .expect("configure_launch succeeds");
    let args = options.browser_args(Path::new("/tmp/sb-mitm-unit"));

    let server = format!("--proxy-server=http://127.0.0.1:{}", mitm.port());
    assert!(args.contains(&server), "{args:?}");
    for wanted in mitm.launch_args() {
        assert!(args.contains(&wanted), "{wanted} missing from {args:?}");
    }
    assert!(
        args.iter().all(|arg| !arg.contains(&token)),
        "token must not appear on command line"
    );
    assert!(mitm.local_addr().ip().is_loopback());
    for shown in [
        format!("{mitm:?}"),
        format!("{:?}", mitm.browser_proxy()),
        format!("{spec:?}"),
        format!("{spec}"),
    ] {
        assert!(!shown.contains(&token), "token leaked in {shown}");
    }
    mitm.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn the_priming_page_is_on_the_priming_host_under_a_random_path_without_the_token() {
    let (mitm, other) = (started().await, started().await);
    let url = mitm.prime_url();
    let token = mitm
        .proxy_url()
        .expose()
        .rsplit_once('@')
        .and_then(|(userinfo, _)| userinfo.rsplit_once(':'))
        .map(|(_, token)| token.to_owned())
        .expect("token in spec");

    let path = url
        .strip_prefix(&format!("https://{PRIME_HOST}/"))
        .expect("https on priming host");
    assert_eq!(path.len(), 32, "{url}");
    assert!(
        path.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{url}"
    );
    assert!(!url.contains(&token), "token in priming URL");
    assert_ne!(url, other.prime_url(), "priming paths must be unique");
    assert!(
        !format!("{mitm:?}").contains(path),
        "Debug must not show priming path"
    );
    mitm.shutdown(Duration::from_secs(5)).await;
    other.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn the_launch_opens_the_priming_page_unless_it_has_a_start_page_already() {
    let mitm = started().await;

    let primed = mitm
        .configure_launch(LaunchOptions::default())
        .expect("valid launch options");
    let kept = mitm
        .configure_launch(
            LaunchOptions::builder()
                .url("https://example.com/")
                .build()
                .expect("valid launch options"),
        )
        .expect("valid launch options");
    let replaced = mitm
        .configure_launch(LaunchOptions::default())
        .and_then(|options| options.into_builder().url("https://example.org/").build())
        .expect("valid launch options");

    assert_eq!(primed.url(), Some(mitm.prime_url().as_str()));
    assert_eq!(kept.url(), Some("https://example.com/"));
    assert_eq!(replaced.url(), Some("https://example.org/"));
    mitm.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn invalid_options_never_bind() {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
    let started = MitmProxy::start(
        profile,
        None,
        MitmOptions::default().max_connections(0),
        Arc::new(NoopEventSink),
    )
    .await;
    assert!(matches!(started, Err(MitmError::InvalidOptions(_))));
}

#[test]
fn a_socks5_egress_is_given_to_rama_as_socks5h_so_names_resolve_at_the_proxy() {
    for spec in [
        "socks5://alice:s3cret@10.0.0.1:1080",
        "socks5h://alice:s3cret@10.0.0.1:1080",
        "socks5://10.0.0.1:1080",
    ] {
        let egress = ProxyRoute::parse(spec, None).expect(spec);
        let addr = rama_proxy_address(&egress).expect(spec);
        assert!(
            matches!(
                addr.protocol,
                ProxyProtocol::Socks5 {
                    remote_dns: true,
                    ..
                }
            ),
            "{spec}: expected remote-DNS Socks5, got {:?}",
            addr.protocol
        );
    }
}

#[test]
fn every_scheme_an_egress_may_have_makes_a_proxy() {
    for spec in [
        "http://alice:s3cret@proxy.example:8080",
        "https://proxy.example:8443",
        "socks5://alice:s3cret@10.0.0.1:1080",
        "socks5h://10.0.0.1:1080",
        "http://[2001:db8::1]:3128",
        "socks5://[2001:db8::1]:1080",
    ] {
        let egress = ProxyRoute::parse(spec, None).expect(spec);
        assert!(rama_proxy_address(&egress).is_ok(), "{spec}");
    }
}

#[tokio::test]
async fn firefox_mitm_browser_config_enables_bidi_without_proxy_credentials() {
    let profile = WireFormat::measured(Browser::Firefox).expect("measured firefox");
    let proxy = MitmProxy::start(
        profile,
        None,
        MitmOptions::default(),
        Arc::new(NoopEventSink),
    )
    .await
    .expect("mitm starts");

    let mut base = seleniumbase_rs::BrowserConfig::default();
    base.browser.kind = Browser::Firefox;
    let configured = proxy.configure_firefox_browser_config(base);

    assert!(configured.session.bidi);
    let server = configured
        .browser
        .proxy
        .server
        .as_deref()
        .expect("proxy server configured");
    assert_eq!(server, format!("http://{}", proxy.local_addr()));
    assert!(
        !server.contains('@') && !server.contains(PROXY_USER),
        "Firefox proxy URL must not embed credentials: {server}"
    );

    #[cfg(feature = "webdriver")]
    assert_firefox_bidi_auth(&proxy).await;

    proxy.shutdown(Duration::from_secs(2)).await;
}

#[cfg(feature = "webdriver")]
async fn assert_firefox_bidi_auth(proxy: &MitmProxy) {
    let action = proxy.bidi_auth_action();
    assert!(matches!(
        action,
        seleniumbase_rs::AuthAction::ProvideCredentials { .. }
    ));
    let disconnected = seleniumbase_rs::BrowserSession::disconnected();
    let auth_err = proxy
        .answer_bidi_auth(
            &disconnected,
            seleniumbase_rs::RequestId::from("req-407".to_owned()),
        )
        .await
        .expect_err("disconnected session fails");
    assert!(matches!(
        auth_err.kind(),
        seleniumbase_rs::error::ErrorKind::SessionNotStarted
    ));
    let intercept_err = proxy
        .register_firefox_bidi_auth_intercept(&disconnected)
        .await
        .expect_err("disconnected intercept fails");
    assert!(matches!(
        intercept_err.kind(),
        seleniumbase_rs::error::ErrorKind::SessionNotStarted
    ));
}

#[tokio::test]
async fn configure_launch_sets_prime_url_when_unset_and_keeps_custom_url() {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");
    let proxy = MitmProxy::start(
        profile,
        None,
        MitmOptions::default(),
        Arc::new(NoopEventSink),
    )
    .await
    .expect("mitm starts");

    let default_launch = proxy
        .configure_launch(LaunchOptions::builder().build().expect("default options"))
        .expect("configure default launch");
    assert_eq!(default_launch.url(), Some(proxy.prime_url().as_str()));

    let custom_launch = proxy
        .configure_launch(
            LaunchOptions::builder()
                .url("about:blank")
                .build()
                .expect("custom options"),
        )
        .expect("configure custom launch");
    assert_eq!(custom_launch.url(), Some("about:blank"));
    assert!(
        proxy
            .prime_url()
            .starts_with(&format!("https://{PRIME_HOST}/"))
    );

    proxy.shutdown(Duration::from_secs(2)).await;
}

#[test]
fn mitm_options_expose_http3_and_quic_mitm_setters_and_debug() {
    let opts = MitmOptions::default()
        .http3(Http3Policy::Prefer)
        .quic_mitm(QuicMitmPolicy::Required);
    let shown = format!("{opts:?}");
    assert!(shown.contains("Prefer"), "{shown}");
    assert!(shown.contains("Required"), "{shown}");
}

#[tokio::test]
async fn mitm_proxy_toggles_disable_quic_with_quic_mitm_policy() {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");

    let disabled = MitmProxy::start(
        profile.clone(),
        None,
        MitmOptions::default()
            .network_access(NetworkAccess::AllowPrivate)
            .quic_mitm(QuicMitmPolicy::Disabled),
        Arc::new(NoopEventSink),
    )
    .await
    .expect("disabled quic mitm starts");
    assert!(!disabled.is_quic_active());
    assert!(disabled.quic_addr().is_none());
    assert!(
        disabled
            .launch_args()
            .contains(&DISABLE_QUIC_ARG.to_owned())
    );
    disabled.shutdown(Duration::from_secs(2)).await;

    let required = MitmProxy::start(
        profile,
        None,
        MitmOptions::default()
            .network_access(NetworkAccess::AllowPrivate)
            .quic_mitm(QuicMitmPolicy::Required),
        Arc::new(NoopEventSink),
    )
    .await
    .expect("required quic mitm starts");
    assert!(required.is_quic_active());
    assert!(required.quic_addr().is_some());
    assert!(
        !required
            .launch_args()
            .contains(&DISABLE_QUIC_ARG.to_owned())
    );
    required.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn mitm_upstream_http3_enforces_private_guard_and_tcp_proxy_rejection() {
    let profile = WireFormat::measured(Browser::Chrome).expect("measured chrome");

    // Private destination guard blocks resolved loopback under PublicOnly.
    let guarded_opts = MitmOptions::default().http3(Http3Policy::Force).resolve(
        "internal.test",
        "127.0.0.1:443".parse().expect("valid addr"),
    );
    let guarded = build_wire_client(&profile, None, &guarded_opts, None, Http3Policy::Force)
        .expect("wire client builds");
    let err = guarded
        .send(
            WireRequest {
                method: Method::GET,
                url: "https://internal.test/".to_owned(),
                headers: Vec::new(),
                body: None,
                protocol: None,
            },
            1024,
            Some(Duration::from_secs(2)),
        )
        .await
        .expect_err("private destination refused");
    let msg = err.to_string();
    assert!(
        msg.contains("local, private") || msg.contains("private") || msg.contains("blocked"),
        "{msg}"
    );

    // Http3Policy::Force rejects TCP-only HTTP proxy.
    let http_proxy = ProxyRoute::parse("http://127.0.0.1:1", None).expect("valid proxy");
    let strict_proxy = build_wire_client(
        &profile,
        Some(&http_proxy),
        &guarded_opts,
        None,
        Http3Policy::Force,
    )
    .expect("wire client builds");
    let tcp_err = strict_proxy
        .send(
            WireRequest {
                method: Method::GET,
                url: "https://example.test/".to_owned(),
                headers: Vec::new(),
                body: None,
                protocol: None,
            },
            1024,
            Some(Duration::from_secs(2)),
        )
        .await
        .expect_err("TCP-only proxy rejected");
    assert!(tcp_err.to_string().contains("TCP-only"), "{tcp_err}");

    // Http3Policy::Prefer falls back to TCP after H3 failure and fails cleanly on closed port.
    let prefer_opts = MitmOptions::default()
        .network_access(NetworkAccess::AllowPrivate)
        .http3(Http3Policy::Prefer)
        .resolve("closed.test", "127.0.0.1:1".parse().expect("valid addr"));
    let prefer = build_wire_client(&profile, None, &prefer_opts, None, Http3Policy::Prefer)
        .expect("wire client builds");
    let _ = prefer
        .send(
            WireRequest {
                method: Method::GET,
                url: "https://closed.test:1/".to_owned(),
                headers: Vec::new(),
                body: None,
                protocol: None,
            },
            1024,
            Some(Duration::from_secs(2)),
        )
        .await
        .expect_err("closed port fails");
}
