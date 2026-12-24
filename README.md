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

`seleniumbase-rs-stealth` is a single library crate organized into four strictly separated layers (plus one standalone `h3d/` HTTP/3 helper binary). Every layer ships with sensible out-of-the-box defaults and opens up full deep controls underneath, so you opt into only the layer you need:

| Layer | Feature | Zero BoringSSL? | What it owns | Good default |
|---|---|---|---|---|
| **1. `identity`** | Always on (`--no-default-features`) | Yes | Pure persona & fingerprint modeling: unified `fingerprint` module (`Fingerprint`, `ProfileFingerprint`, `FingerprintGenerator`, `FingerprintOptions`, `BayesianSampler`, `HeaderGenerator`, `FingerprintConverter`, `audit_coherence`, `compare`, `consistency`, `file`, `schema`), `Spoof<T>`, `StealthPolicy`, `mimic` specimens, `profile_payloads`, `capture` probes | `Fingerprint::randomized(OsType::Macos, 42)` / `BayesianSampler::sample(&SampleConstraints::default())?` |
| **2. `client`** | `client` (in default) | Yes | Client-side browser masking: `StealthLayer` (`Default`, `balanced`, `strict`, `minimal`), 42-surface `StealthScriptBundle` / `StealthScriptOptions`, 32 modular JS `EvasionProvider` passes, `StealthPlan` CDP overrides, launch/page extension traits (`LaunchOptionsFingerprintExt`, `BrowserConfigFingerprintExt`, `PageFingerprintExt`, plus `BaseCaseFingerprintExt` behind `webdriver`), core Layer-0 re-exports | `LaunchOptions::default().with_stealth(&StealthLayer::default())?` |
| **3. `network`** | `network-spec` *(pure)* / `network` + `http3` *(BoringSSL)* | `network-spec`: Yes; `network`/`http3`: BoringSSL | Pure `spec` (TLS `ClientHello`, JA3/JA4/peetprint, Akamai H2, H3, headers, measured browser tables) and `proxy` (`ProxyPool`, `ProxyRoute`, `GeoResolver`, redaction, `ProxySwitch`); opt-in BoringSSL `wire` (`WireFormat`), `mitm` (`MitmProxy`), `tls_server` (`EphemeralCa`), wire `capture`, and unified `http3` (`Http3Client`, `Http3Pool`, `capture`) | `WireFormat::random(...)`, `MitmProxy::start(MitmOptions::default()).await?`, `Http3Client::start(&Http3Options::new())?` |
| **4. `session`** | `session` (in default) | Yes (CDP); BoringSSL only if `network` enabled | Resilient multi-request workflows: multi-browser `CdpSession` (CDP-only), `HttpSession` (wire HTTP/2+3, with `network`), `HybridSession` (dual-mode HTTP and real Chromium/Firefox browsers behind `MitmProxy`, with `network`), plus `challenge` detection & `MitigationPolicy`, `CookieJar`, `Ledger`, `Passport`, `SessionError`, `SessionEvent` | `CdpSession::builder().build().await?`, `HttpSession::new(...)`, `HybridSession::builder().build()?` |
| **`webdriver`** | `webdriver` (in default) | Yes | Optional WebDriver integration (`BaseCaseFingerprintExt`, `client::cdp`, `client::uc` CDP helpers, `ProfileParams::apply_runtime_overrides`), forwarding `seleniumbase-rs/webdriver`. Disable default features (`default-features = false, features = ["session"]`) to drop `thirtyfour`. | `sb.apply_stealth_layer(&layer).await?` |
| **`sbrs-h3d`** (`h3d/`) | Standalone binary | `phantom-http` BoringSSL | Out-of-process HTTP/3 helper binary (`cargo install --path h3d`). Kept as a separate process strictly because `wreq`'s `btls-sys` and `phantom-http`'s `phantom-btls-sys` export 6,047 colliding unprefixed BoringSSL C symbols (`docs/design/http3.md`). | `Http3Client::start(&Http3Options::new())?` |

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

# Full stack + TLS/HTTP2 impersonation, MitmProxy, HttpSession, HybridSession (needs cmake + C/C++):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["network"] }

# Full stack + HTTP/3 client/pool & Alt-Svc upgrade (also run `cargo install --path h3d`):
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["http3"] }
```

`seleniumbase-rs-stealth` re-exports all of `seleniumbase-rs` (`sb_cdp`, `BrowserConfig`, `undetected`, plus `BaseCase` when `webdriver` is enabled), and exposes a curated `seleniumbase_rs_stealth::prelude::*` combining core and enabled stealth layers, so downstream projects need only one dependency.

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

### Layer 4 (`session`): `CdpSession`, `HttpSession`, and `HybridSession`
```rust,ignore
use seleniumbase_rs_stealth::session::{CdpSession, HttpSession, HybridSession};
use seleniumbase_rs_stealth::network::{MitmProxy, WireFormat};
```

## Status & honesty notes

- **Experimental:** types and paths may evolve between releases; nothing here is published to crates.io.
- **Wire measurements:** embedded wire tables cover 14 measured profiles across Chrome (macOS, Windows, Linux, Android), Edge (Windows, Android), Brave (Windows, Android), Opera (Windows, Android), Firefox (Windows, Android, including RFC 8879 ZSTD cert compression and HTTP/2 `initial_stream_id = 3`), and Safari (macOS, iOS). Unmeasured `(Browser, OsType)` pairs (such as Chrome on iOS or Safari on Windows) return typed `NotMeasured` errors rather than guessing.
- **Safari support tiers:**
  - **Tier A (Wire TLS/HTTP2 + Persona):** Full measured Safari 26 macOS and iOS wire impersonation (`WireFormat::for_system(Browser::Safari, OsType::Macos | OsType::Ios)`), WebKit header ordering (zero `Sec-CH-UA*`), and `Fingerprint::{safari_macos, safari_ios, ios_mobile_safari}` personas.
  - **Tier B (Live Browser Driving, macOS only):** Classic `safaridriver` WebDriver with post-load JS best-effort. Apple's `safaridriver` does not expose WebDriver BiDi pre-document preload scripts, CDP emulation overrides, or programmatic proxy authentication, so pre-document JS spoofing is limited on live Safari.
- **HTTP/3:** `h3d/` pins `phantom-http = "=0.7.1"` (`chrome-158-macos` default, mapping Chrome 159 and Vivaldi to `chrome-158-macos` until fresh captures ship, with full `default_user_agent` coverage across all 29 catalog entries, `--version`/`--list-profiles`, and per-request `request_kind` / `ping` / `capabilities`). `Http3Mode` (`Disabled`, `AltSvc`, `PreferHttp3`, `StrictHttp3`) and RFC 7838 `AltSvcCache` with negative cooldown power `HttpSession`, `MitmProxy` upstream HTTP/3 replay, and `HybridSession` (`HybridFetch::protocol()`). See `docs/http3.md` and `docs/design/http3.md` for measured matches and known QUIC Initial / control-stream differences.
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
cargo clippy --features "http3 test-util test-fixtures" --all-targets -- -D warnings
cargo test --no-default-features
cargo test --no-default-features --features client
cargo test --no-default-features --features session
cargo test --features "http3 test-util test-fixtures"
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

MIT, see [LICENSE](LICENSE).
