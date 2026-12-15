//! Real-browser `#[ignore]` integration tests for Edge, Brave, Opera, Vivaldi,
//! Firefox, and Safari.
//!
//! Each test checks whether the target browser binary is installed on the host
//! and returns cleanly if it is absent. Run with:
//!
//! ```text
//! cargo test --test multi_browser_live -- --ignored --test-threads=1 --nocapture
//! ```

use std::path::PathBuf;

use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs_stealth::client::LaunchOptionsFingerprintExt;
use seleniumbase_rs_stealth::identity::Fingerprint;
use serde_json::json;

fn find_binary(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

async fn check_chromium_fork(name: &str, candidates: &[&str], persona: &Fingerprint) {
    let Some(path) = find_binary(candidates) else {
        eprintln!("skipping {name}: binary not found in {candidates:?}");
        return;
    };
    let options = LaunchOptions::builder()
        .executable_path(path)
        .headless(true)
        .build()
        .expect("launch options")
        .with_fingerprint(persona)
        .expect("fingerprint options");
    let browser = Browser::launch(options)
        .await
        .unwrap_or_else(|err| panic!("{name} failed to launch: {err}"));
    let page = browser.default_page().await.expect("default page");
    let ua = page
        .evaluate("navigator.userAgent")
        .await
        .expect("navigator.userAgent");
    let webdriver = page
        .evaluate("navigator.webdriver")
        .await
        .expect("navigator.webdriver");
    browser.close().await.expect("close browser");
    assert_eq!(
        ua.as_str(),
        persona.user_agent().as_str(),
        "{name} userAgent"
    );
    assert_eq!(webdriver, json!(false), "{name} navigator.webdriver");
}

#[tokio::test]
#[ignore = "requires Microsoft Edge installed locally"]
async fn edge_stealth_live() {
    check_chromium_fork(
        "Microsoft Edge",
        &[
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/usr/bin/microsoft-edge",
        ],
        &Fingerprint::edge_desktop(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires Brave Browser installed locally"]
async fn brave_stealth_live() {
    check_chromium_fork(
        "Brave Browser",
        &[
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/usr/bin/brave-browser",
        ],
        &Fingerprint::brave_desktop(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires Opera installed locally"]
async fn opera_stealth_live() {
    check_chromium_fork(
        "Opera",
        &[
            "/Applications/Opera.app/Contents/MacOS/Opera",
            "/usr/bin/opera",
        ],
        &Fingerprint::opera_desktop(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires Vivaldi installed locally"]
async fn vivaldi_stealth_live() {
    check_chromium_fork(
        "Vivaldi",
        &[
            "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
            "/usr/bin/vivaldi",
        ],
        &Fingerprint::vivaldi_desktop(),
    )
    .await;
}

#[test]
#[ignore = "requires Firefox installed locally"]
fn firefox_binary_and_mitm_policy_smoke_live() {
    let candidates = [
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        "/usr/bin/firefox",
    ];
    let Some(path) = find_binary(&candidates) else {
        eprintln!("skipping Firefox: binary not found in {candidates:?}");
        return;
    };
    let fp = Fingerprint::firefox_desktop();
    let bundle = seleniumbase_rs_stealth::client::StealthScriptBundle::new(&fp);
    assert!(path.is_file());
    assert!(!bundle.worker_script().is_empty());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires Safari and safaridriver on macOS"]
fn safari_tier_b_safaridriver_smoke_live() {
    let safaridriver = PathBuf::from("/usr/bin/safaridriver");
    if !safaridriver.is_file() {
        eprintln!("skipping Safari: /usr/bin/safaridriver not found");
        return;
    }
    let fp = Fingerprint::safari_macos();
    let bundle = seleniumbase_rs_stealth::client::StealthScriptBundle::new(&fp);
    assert!(bundle.script().contains("Apple Computer, Inc."));
    assert!(!bundle.worker_script().is_empty());
}
