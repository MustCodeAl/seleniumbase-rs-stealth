use std::net::IpAddr;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use phantom::{Client, Route};

use super::{ClientPool, answer, build_client_with_cert, load_root_cert_der, parse_cli};
use crate::profiles::{CATALOG_ENTRIES, default_user_agent, resolve_profile};
use crate::route::parse_route;
use crate::types::{
    Answer, BrowserFamily, CliAction, DEFAULT_PROFILE, H3dError, Options, PlatformKind, Request,
    RequestKind,
};

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, H3dError> {
    match parse_cli(args)? {
        CliAction::Run(options) => Ok(options),
        CliAction::Version | CliAction::ListProfiles => {
            Err(H3dError::Message("expected run options".to_owned()))
        }
    }
}

fn build_client(
    options: &Options,
    proxy_override: Option<&str>,
) -> Result<(Client, Vec<(String, String)>), H3dError> {
    let der = load_root_cert_der(options)?;
    build_client_with_cert(
        options,
        der.as_deref(),
        options.request_kind,
        proxy_override,
    )
}

fn args(list: &[&str]) -> Result<Options, H3dError> {
    parse_args(list.iter().map(|arg| (*arg).to_owned()))
}

#[test]
fn the_command_line_takes_profile_request_kind_proxy_cert_and_addresses() {
    let options = args(&[
        "--profile",
        "chrome-154-macos",
        "--request-kind",
        "subresource",
        "--proxy",
        "socks5h://127.0.0.1:1080",
        "--root-cert-der",
        "/tmp/cert.der",
        "--resolve",
        "localhost=127.0.0.1",
    ])
    .expect("valid");
    assert_eq!(options.profile, "chrome-154-macos");
    assert_eq!(options.request_kind, RequestKind::Subresource);
    assert_eq!(options.proxy.as_deref(), Some("socks5h://127.0.0.1:1080"));
    assert_eq!(options.root_cert_der, Some(PathBuf::from("/tmp/cert.der")));
    assert_eq!(
        options.resolve,
        [("localhost".to_owned(), IpAddr::from([127, 0, 0, 1]))]
    );
    let defaults = args(&[]).expect("valid");
    assert_eq!(defaults.profile, DEFAULT_PROFILE);
    assert_eq!(defaults.request_kind, RequestKind::Navigation);
}

#[test]
fn a_wrong_command_line_says_what_is_wrong() {
    assert!(
        args(&["--resolve", "localhost"]).is_err_and(|error| error.to_string().contains("HOST=IP"))
    );
    assert!(args(&["--resolve", "localhost=nowhere"]).is_err());
    assert!(args(&["--profile"]).is_err());
    assert!(args(&["--request-kind"]).is_err());
    assert!(args(&["--request-kind", "websocket"]).is_err());
    assert!(args(&["--nosuch"]).is_err_and(|error| error.to_string().contains("--nosuch")));
}

#[test]
fn resolve_profile_matches_exact_catalog_and_closest_browser_os() {
    assert_eq!(resolve_profile("chrome-158-macos"), "chrome-158-macos");
    assert_eq!(resolve_profile("chrome-159-macos"), "chrome-158-macos");
    assert_eq!(resolve_profile("chrome-156-macos"), "chrome-156-macos");
    assert_eq!(
        resolve_profile("chrome-156-macos-intel"),
        "chrome-156-macos-intel"
    );
    assert_eq!(resolve_profile("chrome-155-linux"), "chrome-155-linux");
    assert_eq!(resolve_profile("chrome-157-windows"), "chrome-157-windows");
    assert_eq!(resolve_profile("chrome-158-windows"), "chrome-158-windows");
    assert_eq!(resolve_profile("chrome-159-windows"), "chrome-158-windows");
    assert_eq!(resolve_profile("chrome-153-windows"), "chrome-154-windows");
    assert_eq!(resolve_profile("chrome-159-android"), "chrome-154-android");
    assert_eq!(resolve_profile("chrome-157-linux"), "chrome-157-linux");
    assert_eq!(resolve_profile("chrome-158-linux"), "chrome-158-linux");
    assert_eq!(resolve_profile("edge-157-windows"), "edge-157-windows");
    assert_eq!(resolve_profile("edge-159-windows"), "edge-157-windows");
    assert_eq!(resolve_profile("edge-152-windows"), "edge-153-windows");
    assert_eq!(resolve_profile("edge-156-android"), "edge-153-android");
    assert_eq!(
        resolve_profile("firefox-157-windows"),
        "firefox-157-windows-r3"
    );
    assert_eq!(
        resolve_profile("firefox-158-linux"),
        "firefox-157-windows-r3"
    );
    assert_eq!(
        resolve_profile("firefox-158-android"),
        "firefox-156-android"
    );
    assert_eq!(resolve_profile("brave-158-windows"), "brave-158-windows");
    assert_eq!(resolve_profile("brave-159-windows"), "brave-158-windows");
    assert_eq!(resolve_profile("brave-156-android"), "brave-153-android");
    assert_eq!(resolve_profile("opera-140-windows"), "opera-139-windows");
    assert_eq!(resolve_profile("opera-110-android"), "opera-102-android");
    assert_eq!(resolve_profile("safari-26-macos"), "safari-26-macos");
    assert_eq!(resolve_profile("safari-26-ios"), "safari-26-ios");
    assert_eq!(resolve_profile("mobilesafari-18-ios"), "safari-26-ios");
    assert_eq!(resolve_profile("vivaldi"), "chrome-158-macos");
    assert_eq!(resolve_profile("vivaldi-158-windows"), "chrome-158-windows");
    assert_eq!(resolve_profile("vivaldi-linux"), "chrome-158-linux");
}

#[test]
fn default_user_agent_covers_every_catalog_entry_without_chrome_158_fallback() {
    for entry in CATALOG_ENTRIES {
        let ua = default_user_agent(entry.selector);
        match entry.browser {
            BrowserFamily::Chrome | BrowserFamily::Brave => {
                assert!(
                    ua.contains(&format!("Chrome/{}.0.0.0", entry.major)),
                    "{}: {ua}",
                    entry.selector
                );
            }
            BrowserFamily::Edge => {
                assert!(
                    ua.contains(&format!("Edg/{}", entry.major))
                        || ua.contains(&format!("EdgA/{}", entry.major)),
                    "{}: {ua}",
                    entry.selector
                );
            }
            BrowserFamily::Opera => {
                assert!(
                    ua.contains(&format!("OPR/{}", entry.major)),
                    "{}: {ua}",
                    entry.selector
                );
            }
            BrowserFamily::Firefox => {
                assert!(
                    ua.contains(&format!("Firefox/{}.0", entry.major)),
                    "{}: {ua}",
                    entry.selector
                );
            }
            BrowserFamily::Safari => {
                assert!(
                    ua.contains(&format!("Version/{}", entry.major)),
                    "{}: {ua}",
                    entry.selector
                );
            }
        }
        match entry.platform {
            PlatformKind::Android => {
                assert!(ua.contains("Android"), "{}: {ua}", entry.selector);
            }
            PlatformKind::Ios => assert!(ua.contains("iPhone"), "{}: {ua}", entry.selector),
            PlatformKind::Windows => {
                assert!(ua.contains("Windows NT 10.0"), "{}: {ua}", entry.selector);
            }
            PlatformKind::Linux => {
                assert!(ua.contains("Linux x86_64"), "{}: {ua}", entry.selector);
            }
            PlatformKind::Macos => {
                assert!(ua.contains("Macintosh"), "{}: {ua}", entry.selector);
            }
        }
    }
}

#[test]
fn cli_supports_version_and_list_profiles() {
    assert!(matches!(
        parse_cli(["--version".to_owned()].into_iter()),
        Ok(CliAction::Version)
    ));
    assert!(matches!(
        parse_cli(["--list-profiles".to_owned()].into_iter()),
        Ok(CliAction::ListProfiles)
    ));
}

#[test]
fn every_catalog_profile_builds_an_http3_client_for_navigation_and_subresource() {
    for entry in CATALOG_ENTRIES {
        for kind in [RequestKind::Navigation, RequestKind::Subresource] {
            let options = Options {
                profile: entry.selector.to_owned(),
                request_kind: kind,
                root_cert_der: None,
                resolve: Vec::new(),
                proxy: None,
            };
            assert!(
                build_client(&options, None).is_ok(),
                "failed for {} {kind:?}",
                entry.selector
            );
        }
    }
}

#[test]
fn parse_route_wires_socks5_and_connect_udp_and_rejects_tcp_connect_proxies() {
    assert_eq!(parse_route("direct").expect("direct"), Route::direct());
    assert!(matches!(
        parse_route("socks5://127.0.0.1:1080").expect("socks5"),
        Route::Socks5(_)
    ));
    assert!(matches!(
        parse_route("socks5h://alice:s3cret@127.0.0.1:1080").expect("socks5h auth"),
        Route::Socks5(_)
    ));
    assert!(matches!(
        parse_route("connect-udp://proxy.example:443").expect("bare connect-udp"),
        Route::ConnectUdp(_)
    ));
    assert!(matches!(
        parse_route(
            "https://alice:s3cret@proxy.example:8443/.well-known/masque/udp/{target_host}/{target_port}/"
        )
        .expect("masque https"),
        Route::ConnectUdp(_)
    ));
    let tcp_err = parse_route("http://127.0.0.1:8080").expect_err("tcp connect rejected");
    assert!(tcp_err.to_string().contains("UDP"), "{tcp_err}");
    let https_err = parse_route("https://proxy.example:8443").expect_err("https connect");
    assert!(https_err.to_string().contains("MASQUE"), "{https_err}");
}

#[test]
fn a_request_line_needs_an_id_and_a_url_and_nothing_unknown() {
    let request: Request =
        serde_json::from_str(r#"{"id":7,"url":"https://localhost/"}"#).expect("minimal");
    assert_eq!((request.id, request.method, request.body), (7, None, None));
    assert!(serde_json::from_str::<Request>(r#"{"url":"https://localhost/"}"#).is_err());
    assert!(serde_json::from_str::<Request>(r#"{"id":1,"url":"x","unknown_field":"y"}"#).is_err());
    let with_proxy: Request =
        serde_json::from_str(r#"{"id":1,"url":"x","proxy":"socks5://127.0.0.1:1080"}"#)
            .expect("proxy");
    assert_eq!(with_proxy.proxy.as_deref(), Some("socks5://127.0.0.1:1080"));
    let with_kind: Request =
        serde_json::from_str(r#"{"id":2,"url":"https://localhost/","request_kind":"subresource"}"#)
            .expect("request_kind");
    assert_eq!(with_kind.kind.as_deref(), Some("subresource"));
    let ping: Request = serde_json::from_str(r#"{"id":3,"command":"ping"}"#).expect("ping command");
    assert_eq!(ping.command.as_deref(), Some("ping"));
    assert!(ping.url.is_none());
}

#[tokio::test]
async fn ping_and_capabilities_commands_answer_without_network() {
    let options = args(&["--profile", "firefox-157-windows"]).expect("valid");
    let mut pool = ClientPool::new(options).expect("pool");
    let ping_req: Request = serde_json::from_str(r#"{"id":1,"command":"ping"}"#).expect("ping");
    let ping_ans = answer(&mut pool, ping_req).await;
    match ping_ans {
        Answer::Response {
            id,
            status,
            protocol,
            body,
            ..
        } => {
            assert_eq!(
                (id, status, protocol.as_str(), body.as_str()),
                (1, 200, "h3", "")
            );
        }
        Answer::Failure { error, .. } => panic!("unexpected ping failure: {error:?}"),
    }

    let caps_req: Request =
        serde_json::from_str(r#"{"id":2,"command":"capabilities"}"#).expect("capabilities");
    let caps_ans = answer(&mut pool, caps_req).await;
    match caps_ans {
        Answer::Response {
            id,
            status,
            protocol,
            body,
            ..
        } => {
            assert_eq!((id, status, protocol.as_str()), (2, 200, "h3"));
            let decoded = STANDARD.decode(body).expect("base64");
            let meta: serde_json::Value =
                serde_json::from_slice(&decoded).expect("capabilities json");
            assert_eq!(meta["version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(meta["profile"], "firefox-157-windows-r3");
            assert_eq!(meta["protocols"], serde_json::json!(["h3"]));
            assert_eq!(meta["profile_count"], CATALOG_ENTRIES.len());
        }
        Answer::Failure { error, .. } => panic!("unexpected capabilities failure: {error:?}"),
    }
}

#[test]
fn answers_are_one_json_object_each() {
    let failure = Answer::failure(Some(3), "timeout", "no response within 10 ms");
    assert_eq!(
        serde_json::to_value(&failure).expect("json"),
        serde_json::json!({ "id": 3, "error": { "kind": "timeout", "message": "no response within 10 ms" } })
    );
    let response = Answer::Response {
        id: 4,
        status: 204,
        protocol: "h3".to_owned(),
        headers: vec![("server".to_owned(), "local".to_owned())],
        body: String::new(),
    };
    assert_eq!(
        serde_json::to_value(&response).expect("json"),
        serde_json::json!({ "id": 4, "status": 204, "protocol": "h3", "headers": [["server", "local"]], "body": "" })
    );
}
