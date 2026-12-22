//! Records a real browser rendering specimen (`RecordedRendering`) through Pure CDP.
//!
//! Ignored by default because it launches a live Chrome browser. Run it with:
//!
//! ```text
//! cargo test --features "client test-util" --test rendering_recorder_chrome -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Set `SB_WRITE_RENDERING=/path/to/file.json` to persist the recorded JSON document.

use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs_stealth::identity::fingerprint::mimic::{RecordedRendering, recording_script};
use serde_json::Value;

#[seleniumbase_rs::tokio::test]
#[ignore = "Requires live Chrome; run with -- --ignored to record a rendering specimen"]
async fn record_rendering_specimen_from_live_chrome() {
    let options = LaunchOptions::builder()
        .headless(true)
        .no_sandbox(std::env::var_os("CI").is_some())
        .build()
        .expect("launch options");
    let browser = Browser::launch(options).await.expect("launch Chrome");
    let page = browser.default_page().await.expect("default page");
    page.goto("about:blank").await.expect("open blank page");

    let raw: Value = page
        .evaluate(&recording_script())
        .await
        .expect("evaluate recording script");

    let host = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let record = RecordedRendering::from_probe_value(
        &host,
        format!("chromium-{host}"),
        &host,
        true,
        &raw,
        jiff::Timestamp::now().to_string(),
        "rendering_recorder_chrome",
    );

    assert!(
        record.canvas_hash.is_some(),
        "expected canvas hash from live Chrome: {raw}"
    );
    let json = record
        .to_json_pretty()
        .expect("serialize recorded rendering");
    if let Ok(path) = std::env::var("SB_WRITE_RENDERING") {
        record
            .write_to_file(&path)
            .expect("write SB_WRITE_RENDERING");
    }
    println!("{json}");

    if let Err(err) = browser.close().await {
        eprintln!("browser close failed: {err}");
    }
}
