//! Progressive-disclosure `StealthSession` example across all three API tiers.
//!
//! Run offline against the local loopback TLS shop:
//!
//! ```text
//! cargo run -p seleniumbase-rs-stealth --example stealth_session --features network
//! ```
//!
//! Or fetch a remote URL with the zero-config Tier 1 entry point:
//!
//! ```text
//! cargo run -p seleniumbase-rs-stealth --example stealth_session --features network -- https://example.com
//! ```

mod stealth_support;

use std::error::Error;
use std::process::ExitCode;
use std::time::Duration;

use seleniumbase_rs_stealth::prelude::*;
use stealth_support::shop::Shop;

#[tokio::main]
async fn main() -> ExitCode {
    let target = std::env::args().nth(1);
    let outcome = match target {
        Some(url) => run_zero_config(&url).await,
        None => run_loopback_demo().await,
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("stealth_session: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Tier 1: zero-config `StealthSession::start()` with auto H3/H2/H1 and lazy browser escalation.
async fn run_zero_config(url: &str) -> std::result::Result<(), Box<dyn Error>> {
    let mut session = StealthSession::start().await?;
    let response = session.get(url).send().await?;
    println!(
        "tier 1 GET {url} -> {} over {:?} ({} bytes, profile {})",
        response.status(),
        response.protocol(),
        response.bytes().len(),
        session.wire_format().source(),
    );
    session.close().await?;
    Ok(())
}

/// Tiers 2 and 3: editable preset builder, local CA trust, and per-request overrides offline.
async fn run_loopback_demo() -> std::result::Result<(), Box<dyn Error>> {
    stealth_support::measured_chrome()?;
    let shop = Shop::start().await?;

    let mut session = StealthSession::strict()
        .browser(Browser::Chrome)
        .http3(Http3Policy::Auto)
        .quic_mitm(QuicMitmPolicy::Auto)
        .escalation(EscalationMode::HttpOnly)
        .network_access(NetworkAccess::AllowPrivate)
        .timeout(Duration::from_secs(15))
        .headless(true)
        .with_http_options(shop.http_session_options()?)
        .with_mitm_options(shop.mitm_options()?)
        .build()
        .await?;

    println!(
        "started {:?} preset with wire profile {}",
        session.preset(),
        session.wire_format().source(),
    );

    let open = session
        .get(shop.url("/open"))
        .via_http()
        .protocol(WireProtocol::Http1)
        .header("x-stealth-example", "tier-3")
        .send()
        .await?;
    println!(
        "GET /open       -> {} over {:?} (mode {:?})",
        open.status(),
        open.protocol(),
        session.fetch_kind(),
    );

    let solved = session.get(shop.url("/__solve")).via_http().send().await?;
    println!(
        "GET /__solve    -> {} ({} cookie(s) stored)",
        solved.status(),
        session.cookies().len(),
    );

    let authed = session.get(shop.url("/")).via_http().send().await?;
    println!(
        "GET / (cookies) -> {} ({} bytes)",
        authed.status(),
        authed.bytes().len(),
    );

    let bare = session
        .get(shop.url("/"))
        .via_http()
        .without_cookies()
        .send()
        .await?;
    println!(
        "GET / (bare)    -> {} (without_cookies override)",
        bare.status(),
    );

    session.close().await?;
    Ok(())
}
