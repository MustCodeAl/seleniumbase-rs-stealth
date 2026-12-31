# seleniumbase-rs-stealth

The layered stealth module for [seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs). Import it when core's built-in undetected mode (`undetected::patcher`, `sb_cdp::human`) is not enough and you need coherent browser identity, multi-surface JS/CDP masking, wire-level TLS/HTTP2/HTTP3 impersonation, or resilient anti-bot sessions.

Documentation: <https://mustcodeal-seleniumbase-rs.docs7.io>. Start with
[Stealth](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/introduction),
[Advanced stealth](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/advanced/overview), and
[Stealthy scraping](https://mustcodeal-seleniumbase-rs.docs7.io/scraping/stealthy/overview).

> [!IMPORTANT]
> User docs live on the core site under `docs/stealth` (and `docs/scraping`) in
> [seleniumbase-rs](https://github.com/MustCodeAl/seleniumbase-rs): Docs7 builds only that
> repository's `docs/`. This repository's `docs/` holds design and contributor notes.

## Four independent layers

`seleniumbase-rs-stealth` is a single library crate organized into four strictly separated layers. Every layer ships with sensible out-of-the-box defaults and opens up full deep controls underneath, so you opt into only the layer you need:

| Layer | Feature | Zero BoringSSL? | What it owns | Good default |
|---|---|---|---|---|
| **1. `identity`** | Always on (`--no-default-features`) | Yes | Pure persona & fingerprint modeling: unified `fingerprint` module (`Fingerprint`, `ProfileFingerprint`, `FingerprintGenerator`, `FingerprintOptions`, `BayesianSampler`, `HeaderGenerator`, `FingerprintConverter`, `audit_coherence`, `compare`, `consistency`, `file`, `schema`), `Spoof<T>`, `StealthPolicy`, `mimic` specimens, `profile_payloads`, `capture` probes | `Fingerprint::randomized(OsType::Macos, 42)` / `BayesianSampler::sample(&SampleConstraints::default())?` |
| **2. `client`** | `client` (in default) | Yes | Client-side browser masking: `StealthLayer` (`Default`, `balanced`, `strict`, `minimal`), 42-surface `StealthScriptBundle` / `StealthScriptOptions`, 34 modular JS `EvasionProvider` passes (Chromium/Firefox/Safari/mobile Navigator, WebGPU, `queryLocalFonts`, Generic Sensors, `DeviceOrientation`/`DeviceMotion`, Gamepad, and `StorageManager`), `StealthPlan` CDP overrides, launch/page extension traits (`LaunchOptionsFingerprintExt`, `BrowserConfigFingerprintExt`, `PageFingerprintExt`, plus `BaseCaseFingerprintExt` behind `webdriver`), core Layer-0 re-exports | `LaunchOptions::default().with_stealth(&StealthLayer::default())?` |
| **3. `network`** | `network-spec` *(pure)* / `network` *(Rama 0.6 + BoringSSL)* | `network-spec`: Yes; `network`: BoringSSL | Pure `spec` (TLS `ClientHello`, JA3/JA4/peetprint, Akamai H2, H3, headers, measured browser tables) and `proxy` (`ProxyPool`, `ProxyRoute`, `GeoResolver`, redaction, `ProxySwitch`); opt-in unified `rama 0.6` + BoringSSL `wire` (`WireFormat`, `WireClient`), `mitm` (`MitmProxy`, HTTP/1.1 + H2 + QUIC/H3 + WebSocket), `tls_server` (`EphemeralCa`), auto-defaulting `policy` (`Http3Policy`, `QuicMitmPolicy`, `NetworkAccess`, `StealthPreset`), and wire `capture` | `WireFormat::random(42)?`, `MitmProxy::start(profile, None, MitmOptions::default(), sink).await?` |
| **4. `session`** | `session` (in default) | Yes (CDP); BoringSSL only if `network` enabled | Multi-request workflows: `StealthSession` front door (with `network`), multi-browser `CdpSession` (CDP-only), `HttpSession` (unified wire HTTP/1.1+2+3, default `NetworkAccess::PublicOnly` SSRF guard, Schemeful Same-Site redirects, with `network`), `HybridSession` (dual-mode HTTP and real Chromium/Firefox browsers behind `MitmProxy`, with `network`), plus `challenge` detection & `MitigationPolicy`, `CookieJar`, `Ledger`, `Passport` (`EscalationMode` / `EscalationPolicy`), `SessionError`, `SessionEvent` | `StealthSession::start().await?`, `CdpSession::start().await?`, `HybridSession::builder().build().await?` |
| **`webdriver`** | `webdriver` (in default) | Yes | Optional WebDriver integration (`BaseCaseFingerprintExt`, `client::cdp`, `ProfileParams::apply_runtime_overrides`), forwarding `seleniumbase-rs/webdriver`. Disable default features (`default-features = false, features = ["session"]`) to drop `thirtyfour`. | `sb.apply_stealth_layer(&layer).await?` |

## Choosing only the layer you need

```toml
# Layer 1 only: pure fingerprint synthesis & coherence auditing (zero BoringSSL, zero WebDriver):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", default-features = false }

# Layers 1 + 2: fingerprints + in-browser JS/CDP masking on your own Page/LaunchOptions (zero BoringSSL, zero WebDriver):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", default-features = false, features = ["client"] }

# Layers 1-4 Pure CDP: includes CdpSession, challenge handling, proxy pool, cookie jar, ledger (zero BoringSSL, zero WebDriver):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", default-features = false, features = ["session"] }

# Layers 1-4 default (`session` + `webdriver`): adds WebDriver `BaseCaseFingerprintExt` and `client::cdp` (zero BoringSSL):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth" }

# Full stack + unified Rama 0.6 TLS/HTTP1/HTTP2/HTTP3/QUIC MITM, StealthSession, HttpSession, HybridSession (needs cmake + C/C++):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["network"] }

# Full stack + Rama embedded browser profile fallback database:
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["embedded-profiles"] }
```

`seleniumbase-rs-stealth` re-exports all of `seleniumbase-rs` (`sb_cdp`, `BrowserConfig`, `undetected`, plus `BaseCase` when `webdriver` is enabled). Everyday automation imports live in `seleniumbase_rs_stealth::prelude::*`, while low-level building blocks (`TlsSpec`, `H2Spec`, `MitmProxy`, `WireFormat`, `CookieJar`, `EscalationPolicy`) live in `seleniumbase_rs_stealth::advanced::*`.

## Quick examples

### Layer 2 (`client`): 2-line browser masking with good defaults
```rust,no_run
use seleniumbase_rs_stealth::prelude::*;

# async fn demo() -> Result<()> {
let layer = StealthLayer::default();
let options = LaunchOptions::default().with_stealth(&layer)?;
let browser = CdpBrowser::launch(options).await?;
let page = browser.default_page().await?;
page.goto("https://example.com").await?;
browser.close().await?;
# Ok(())
# }
```

### Layer 4 (`session`): `StealthSession` quickstart (`features = ["network"]`)
```rust,no_run
use seleniumbase_rs_stealth::prelude::*;

# async fn demo() -> std::result::Result<(), Box<dyn std::error::Error>> {
// Zero-config balanced defaults (auto H3/H2/H1, auto QUIC MITM, lazy browser escalation)
let mut session = StealthSession::start().await?;
let reply = session.get("https://example.com").send().await?;
println!("{} ({:?})", reply.status(), reply.protocol());
session.close().await?;

// Editable preset builder with geo-tagged proxy and per-request transport override
let mut strict = StealthSession::strict()
    .browser(Browser::Chrome)
    .geo_proxy("http://user:pass@de.proxy.example:8080", "DE")
    .http3(Http3Policy::Auto)
    .escalation(EscalationMode::Auto)
    .build()
    .await?;
let page = strict.get("https://example.com").via_browser().send().await?;
println!("{} bytes", page.bytes().len());
strict.close().await?;
# Ok(())
# }
```

Low-level building blocks (`HttpSession`, `HybridSession`, `MitmProxy`, `WireFormat`, `CookieJar`, `EscalationPolicy`) remain available under `seleniumbase_rs_stealth::advanced::*`.

## Status & honesty notes

- **Experimental:** types and paths may evolve between releases; nothing here is published to crates.io.
- **Wire measurements:** embedded wire tables cover 14 measured profiles across Chrome (macOS, Windows, Linux, Android), Edge (Windows, Android), Brave (Windows, Android), Opera (Windows, Android), Firefox (Windows, Android, including RFC 8879 ZSTD cert compression and HTTP/2 `initial_stream_id = 3`), and Safari (macOS, iOS). Unmeasured `(Browser, OsType)` pairs (such as Chrome on iOS or Safari on Windows) return typed `NotMeasured` errors rather than guessing.
- **Safari support tiers:**
  - **Tier A (Wire TLS/HTTP2 + Persona):** Full measured Safari 26 macOS and iOS wire impersonation (`WireFormat::for_system(Browser::Safari, OsType::Macos | OsType::Ios)`), WebKit header ordering (zero `Sec-CH-UA*`), and `Fingerprint::{safari_macos, safari_ios, ios_mobile_safari}` personas.
  - **Tier B (Live Browser Driving, macOS only):** Classic `safaridriver` WebDriver with post-load JS best-effort. Apple's `safaridriver` does not expose WebDriver BiDi pre-document preload scripts, CDP emulation overrides, or programmatic proxy authentication, so pre-document JS spoofing is limited on live Safari.
- **Unified HTTP/1.1, HTTP/2, and HTTP/3 (`network`):** Built on `rama 0.6` and BoringSSL behind opaque `WireClient` and `MitmProxy` boundaries so no `rama` types leak into the public API. `Http3Policy` (`Auto`, `Prefer`, `Force`, `Disabled`), `QuicMitmPolicy` (`Auto`, `Required`, `Disabled`), `NetworkAccess` (`PublicOnly` SSRF guard by default, `AllowPrivate`, `AllowList`), and `EscalationMode` (`Auto`, `HttpOnly`, `BrowserOnly`, `Custom`) configure `StealthSession`, `HttpSession`, `HybridSession`, and `MitmProxy`. See `docs/http3.md` and `docs/design/http3.md` for measured wire matches and known QUIC/H3 details.
- **Code quality:** `#![forbid(unsafe_code)]`, `thiserror` error enums, pure domain purity enforced by `tests/session_domain_purity.rs`.
- **Testing:** everything is verified against local servers, mocked CDP, Node V8, and local Chrome, never against live third-party services.

## Building & testing

Run `mise run gate` for the full check suite, or run each step individually:

```sh
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo fmt --all -- --check
cargo clippy --no-default-features --all-targets -- -D warnings
cargo clippy --no-default-features --features client --all-targets -- -D warnings
cargo clippy --no-default-features --features session --all-targets -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo clippy --features "network test-util test-fixtures" --all-targets -- -D warnings
cargo test --no-default-features
cargo test --no-default-features --features client
cargo test --no-default-features --features session
cargo test --features "network test-util test-fixtures"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny --all-features check
```

To build against a local checkout of `seleniumbase-rs`, add an uncommitted `.cargo/config.toml`:

```toml
[patch."https://github.com/MustCodeAl/seleniumbase-rs"]
seleniumbase-rs = { path = "../seleniumbase-rs" }
```

Chrome tests (`*_chrome.rs`) are `#[ignore]`d; run one binary at a time with `-- --ignored --test-threads=1`.

## License

Licensed under either of:

- MIT License: [LICENSE-MIT](LICENSE-MIT)
- Apache License, Version 2.0: [LICENSE-APACHE](LICENSE-APACHE)

at your option. Commercial use, commercial support, enterprise licensing, and custom integrations are permitted under both licenses.

Third-party component attributions and notices live in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository is licensed as above ([LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE)), without additional terms or conditions.
