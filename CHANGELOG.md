# Changelog

All notable changes to the unified `seleniumbase-rs-stealth` facade and its
`seleniumbase-rs-codec`, `seleniumbase-rs-scrape` and `seleniumbase-rs-wire` (formerly `seleniumbase-rs-mimic`) implementations. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The crates are experimental
and not published to crates.io, so their types and paths may change between commits.

## [Unreleased]

## [0.20.0] - 2026-12-31

### Added

- **Progressive-disclosure 4-layer stealth API (`prelude`, `advanced`, `session::stealth`)**:
  - Added `StealthSession` and `StealthSessionBuilder` (Tier 1 `StealthSession::start().await?`, Tier 2 `fast()`/`balanced()`/`strict()` presets + direct setters, Tier 3 component injection, live proxy/wire controls, and per-request `.via_browser()`/`.via_http()`/`.protocol()` overrides).
  - Added `EscalationMode` (`Auto`, `HttpOnly`, `BrowserOnly`, `Custom`), `Http3Policy` (`Auto`, `Prefer`, `Force`, `Disabled`), `QuicMitmPolicy` (`Auto`, `Required`, `Disabled`), `NetworkAccess`, `StealthPreset`, `TryFrom<&str> for CountryCode`, and `From<seleniumbase_rs::browser::config::Browser> for BrowserBrand`.
  - Added front-door constructors `Fingerprint::random()`, `Fingerprint::generate(...)`, and `Fingerprint::from_capture(...)`, plus `CdpSession::start().await?`, `.proxy()`, `.geo_proxy()`, and `.headless()`.
  - Generalized `LaunchOptionsFingerprintExt::with_stealth`, `BrowserConfigFingerprintExt::with_stealth`, and `PageFingerprintExt::apply_stealth` (plus `BaseCaseFingerprintExt::apply_stealth`) to accept `impl Into<StealthLayer>`.
  - Added WebSocket (`ws://`/`wss://`) relay and optional loopback QUIC/HTTP/3 interception (`QuicMitmPolicy`) to `MitmProxy`.

### Changed

- **Unified `rama 0.6.0` BoringSSL transport & MITM stack (`network`)**: Replaced `phantom-http`/`phantom-net`/`phantom-btls`/`hyper` with `rama 0.6.0` across `WireClient`, `WireFormat`, `MitmProxy`, `EphemeralCa`, `HttpSession`, and `HybridSession` with zero `rama::*` types in the public API and zero BoringSSL under `--no-default-features`, `--features client`, and `--features session`.
- **Removed duplicate `QuicMode` enum** in favor of unified `Http3Policy`, split `prelude::*` vs `advanced::*` exports cleanly, pinned `seleniumbase-rs` and `antibot-detector` to `v0.20.0`, and updated licensing to `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`, `THIRD_PARTY_NOTICES.md`).

## [0.19.0] - 2026-12-29

### Added

- **Unified `phantom-http 0.8.1` + `phantom-profile 0.8.1` + `phantom-btls` Wire & In-Process HTTP/3 Stack (`network`, `http3`)**:
  - Replaced `wreq`, standalone `btls`, and the external `h3d/` (`sbrs-h3d`) helper workspace with unified in-process `phantom-http = "=0.8.1"`, `phantom-net = "=0.8.1"`, `phantom-profile 0.8.1`, `phantom-btls = "=0.5.6-phantom.19"`, and `phantom-tokio-btls = "=0.5.6-phantom.19"` across `WireFormat`, `MitmProxy`, `HttpSession`, `HybridSession`, and native `Http3Client` / `Http3Pool`.
  - Promoted `chrome-159-macos` to `DEFAULT_PROFILE` across all 30 catalog entries with full `default_user_agent` coverage, and added `Http3Request::alt_port(u16)` wired to `phantom::RequestBuilder::alt_svc_alternative` for RFC 7838 `Alt-Svc` port routing without mutating `:authority` or TLS SNI.
- **Navigator & Web Fingerprinting API Parity (`client::providers::builtin`, `client::script`, `identity::fingerprint`)**:
  - Added mobile empty `PluginArray`/`MimeTypeArray` (with `Symbol.iterator` and `pdfViewerEnabled = false`), `ProfileFingerprint::global_privacy_control` (`navigator.globalPrivacyControl`), standard Navigator properties (`appCodeName`, `appName`, `product`, `vendorSub`, `cookieEnabled`, `onLine`, `javaEnabled`, Gecko-only `taintEnabled`), secure-context presence guards (`locks`, `credentials`, `serviceWorker`, `wakeLock`, `mediaSession`), Chromium desktop `navigator.devicePosture`, WebKit `navigator.audioSession`, and iOS `navigator.standalone`.
  - Expanded non-Chromium Blink-only API cleanup (`bluetooth`, `contacts`, `hid`, `usb`, `xr`, `keyboard`, `ink`, `scheduling`, `windowControlsOverlay`, `devicePosture`, `presentation`, `virtualKeyboard`, `getInstalledRelatedApps`, `managed`, `cpuPerformance`, `storageBuckets`, `serial`, `window.EyeDropper`, `window.documentPictureInPicture`, `window.BarcodeDetector`, `window.queryLocalFonts`, Gecko `setAppBadge`/`clearAppBadge` + desktop `share`/`canShare`, WebKit `login`).
  - Wired `window.queryLocalFonts()`, Generic Sensor API cleanup and desktop/mobile quantization alongside `DeviceOrientationEvent`/`DeviceMotionEvent`, browser-accurate `navigator.getGamepads()`, `StorageManager.prototype.persisted()`, and WebGPU `webgpu_enabled: false` removal plus non-Chromium `GPUAdapter.prototype.requestAdapterInfo` cleanup.
- **Opt-in SSRF Redirect Guard (`session::http`, `prelude`)**:
  - Added `#[non_exhaustive]` `RedirectTargetPolicy::{AllowAll, PublicOnly}` and `HttpSessionOptions::redirect_target_policy`, re-exported from `session::http`, `session`, and `prelude`, blocking redirects to localhost, loopback, RFC 1918, link-local, CGNAT, and non-public IPv4/IPv6 ranges when `PublicOnly` is active.
- **Tooling, CI, Renovate, and Context7**:
  - Added `renovate.json` and `context7.json`; aligned `clippy.toml` and updated `.gitlab-ci.yml` (`MISE_VERSION: "v2026.12.21"`, `MBX_VERSION: "v2.6.1"`, `UNSLOPPY_VERSION: "v0.10.1"`, `RNINJA_VERSION: "v0.1.6"`) and `.github/workflows/ci.yml` (`mise` `2026.12.21`).

### Changed

- **Unified `StealthScriptBundle` onto `EvasionRegistry` (`client::script`, `client::providers`)**:
  - Consolidated `StealthScriptBundle` and `StealthScriptOptions` directly onto the 34-pass `EvasionRegistry` pipeline (`src/client/script/bundle.rs`), retiring duplicate legacy script builders (`src/client/script/params/`, `guards.rs`, `noise.rs`) and splitting monolithic built-in providers (`core.rs`, `environment.rs`) into nine focused submodules (`runtime`, `navigator`, `layout`, `graphics`, `noise`, `connectivity`, `media_fonts`, `locale`, `dom_guards`).
- **Unified `SessionDriver` (`session::driver`, P0-5) & `UserAgentInfo::parse` (`identity::ua`, P1-4)**:
  - Extracted shared `SessionDriver` orchestration across `CdpSession` and `HybridSession` (`src/session/driver.rs`), and unified duplicate User-Agent token/brand/version parsers onto `UserAgentInfo::parse` (`src/identity/ua.rs`).
- **Consolidated Challenge Detection onto `antibot-detector::challenge` (`session::challenge::detect`, P0-4)**:
  - Delegated vendor signature and HTML/status/header challenge classification in `session::challenge::detect` to `antibot-detector::challenge` (`v0.19.1`), removing duplicated `src/session/challenge/markers.rs`.
- **Dependencies & Explicit Crate-Root Re-exports (`Cargo.toml`, `src/lib.rs`)**:
  - Pinned `seleniumbase-rs` to `0.19.1` (`tag = "v0.19.1"`) and `antibot-detector` to `0.19.1` (`tag = "v0.19.1"`).
  - Replaced `pub use seleniumbase_rs::*;` in `src/lib.rs` with explicit feature-gated item re-exports, eliminated avoidable `#[expect]`/`#[allow]` suppressions and bare `.unwrap()` calls, replaced raw boolean `phantom_headers` casing with `HeaderCasing`, and preserved `#[source]` error chains across `thiserror` error types (`100/100` `unsloppy` hygiene).

### Removed

- Removed `h3d/` (`sbrs-h3d` external HTTP/3 subprocess helper workspace), superseded by native in-process `phantom-http 0.8.1`.
- Removed unused `client::reactor` and `client::uc` wrappers in favor of core `seleniumbase_rs::undetected` and `StealthLayer` / `StealthPlan` hooks.
- Removed legacy `src/session/challenge/markers.rs` and `src/client/script/{guards.rs, noise.rs, params/}`.

### Fixed

- **Multi-Browser P0/P1 Stealth Fixes (`identity`, `client`, `session`)**:
  - Enforced `client_hints(Spoof::Off)` on Safari personas so WebKit profiles never leak Chromium `Sec-CH-UA*` headers or `navigator.userAgentData`.
  - Fixed `BrowserBrand::Vivaldi` propagation across User-Agent, Client Hints, script evasion parameters, and HTTP/3 profile selection.
  - Enabled Firefox WebDriver BiDi via `Capability::Bidi` and `firefox_pref` overrides (`StealthLaunchHook` + `BrowserConfigFingerprintExt`).
  - Wired `StealthLayer::from_profile`, `Browser.grantPermissions` origin/permission alignment, and `fp.proxy()` propagation across launch and session builders.
- **HTTP Redirect & Pacer Accuracy (`session::http`, `network::mitm`, `network::http3`)**:
  - Preserved origin `:authority` and TLS SNI on RFC 7838 `Alt-Svc` port overrides (`alt_port`), enforced RFC 6265bis Schemeful Same-Site checks (`same_schemeful_site`), stripped all six body representation headers on body-dropping `301`/`302`/`303` redirects, acquired the per-site pacer once per hop across HTTP/3 -> HTTP/2 fallback, and stopped falling back to Chromium `core_version` for UA-less Opera/Safari personas in `Http3Options::for_fingerprint`.

## [0.18.0] - 2026-12-24

### Added

- **Multi-browser stealth parity (`identity`, `client`, `session`)**:
  - Inferred `BrowserBrand::Vivaldi` from both `Vivaldi/` User-Agent tokens and `"Vivaldi"` `Sec-CH-UA` Client Hints brands in `ScriptParams`, recognized `HeadlessEdg/` as `BrowserBrand::Edge` across brand inference (`fields`, `ProfileFingerprint`, `ScriptParams`), version parsing and `rewrite_user_agent`, and matched `EdgA/`/`EdgiOS/`/`HeadlessEdg/`/`OPT/` in drawn Client Hints and `build_user_agent_metadata`.
  - Classified Brave pages via `Boolean(navigator.brave)` in `HttpSession` probes (`from_page` / `from_browser_session`), refused `HeadlessEdg` alongside `HeadlessChrome` on raw page handoffs, and normalized `HeadlessChrome`/`HeadlessEdg` product tokens via `scrub_headless_user_agent`.
  - Expanded Firefox stealth launch preferences in `StealthLaunchHook` to set `general.platform.override`, `general.oscpu.override`, `general.buildID.override` (when configured), `geo.enabled` / `geo.prompt.testing` / `geo.prompt.testing.allow` (when geolocation is configured, or `geo.enabled = false` when `Spoof::Off`), and `layout.css.prefers-color-scheme.content-override` (matching `ColorScheme`), without overwriting explicit caller preferences.
  - Propagated configured Firefox timezones into `moz:firefoxOptions.env.TZ` (preserving existing env keys and caller `TZ` overrides) in `BrowserConfigFingerprintExt::{with_fingerprint, with_stealth}` and `ProfileParams::to_browser_config`.
  - Added Firefox `browserVersion` alignment in `StealthLaunchHook::on_browser` (querying `session.status` with `Browser.getVersion` fallback when available and respecting pinned versions) and wired Firefox WebDriver BiDi runtime emulation overrides (`emulation.setGeolocationOverride`, `emulation.setLocaleOverride`, `emulation.setTimezoneOverride`) in `StealthLaunchHook::on_page_created` with graceful degradation when unsupported.
  - Added multi-browser `HybridSession` support (`HybridSessionBuilder::browser`, `HybridSession::browser_kind`) across all Chromium-family browsers (wiring measured wire specs, Opera dual `OPR/`/`Chrome/` core version alignment, and desktop wire OS fallback) plus a Firefox WebDriver/`BiDi` leg behind `webdriver` (`HybridSessionBuilder::{browser_config, webdriver_launcher}`, `HybridSession::browser_session`) with automatic MITM CA trust, BiDi proxy auth, and origin-deferred cookie import.
- **HTTP/3 multi-browser, RFC 7838 `Alt-Svc`, MITM upstream, & `HybridSession` upgrade (`h3d/`, `network::http3`, `session::http`, `network::mitm`, `session::hybrid`)**:
  - Upgraded `sbrs-h3d` (`h3d/src/main.rs`) with `"vivaldi"` profile resolution, complete `default_user_agent` coverage across all 29 `CATALOG_ENTRIES`, `--version` and `--list-profiles` CLI flags, per-request `request_kind` (`"navigation"` / `"subresource"`), `"ping"` and `"capabilities"` JSON commands, and verified `phantom-http 0.7.1` `ClientBuilder::{redirect_policy(RedirectPolicy::none()), max_http3_connections_per_origin(1), max_retained_http3_connections(64)}` settings.
  - Added `Http3Mode` (`Disabled`, `AltSvc`, `PreferHttp3`, `StrictHttp3`), `Http3Options::for_browser_brand`, brand-accurate `Http3Options::for_fingerprint`, `SBRS_H3D` -> `SBRS_H3D_BIN` -> sibling binary -> `$HOME/.cargo/bin/sbrs-h3d` -> `PATH` discovery, `Http3Request::request_kind`, and `Http3Client::ping` / `Http3Pool::ping` in `network::http3`.
  - Added `HttpSessionOptions::{http3_mode, http3_cooldown, http3_helper}` (preserving `http3_alt_svc(bool)`), shared RFC 7838 `AltSvcCache` (`clear`, `h3`, `h3-29`, same-host port overrides, `ma=`, `persist=1`, cross-host rejection, and negative cooldown suppressing retries), and upgraded `HttpSession::exchange_http3` to forward full `WireFormat::headers_for(..., WireProtocol::Http3)` persona headers, respect `bypass` (`no_proxy`), forward authenticated `socks5`/`socks5h` proxies via `Http3Request::proxy` (never CLI argv), skip TCP-only proxies in `AltSvc`/`PreferHttp3`, respect `max_body_bytes` and `HEAD`, share one worker across `Navigation`/`Subresource`, and preserve real errors in `HttpError::Http3`.
  - Added `#[cfg(feature = "http3")]` `MitmOptions::{http3_mode, http3_alt_svc, http3_helper, http3_cooldown}` and an additive HTTP/3 upstream leg in `MitmProxy` (`Upstream`) while keeping `--disable-quic` on the browser leg, plus `HybridSessionBuilder` HTTP/3 option forwarding and `HybridFetch::protocol()`.
- **Fingerprint `Mimic` (`Spoof::Mimic`, `Specimen::{Build, Machine, Place, Rendering}`, `RecordedRendering`)**:
  - Promoted `Rendering` from an uninhabited stub to ship the bundled `chrome-159-macos-aarch64` (`src/identity/fingerprint/recordings/chrome-159-macos-aarch64.json`) recording via `LazyLock`, exposing `Rendering::all()`, `Rendering::named()`, `Rendering::build()`, `Rendering::machine()`, `Rendering::provenance()`, and `Rendering::recording()`.
  - Re-exported `Build`, `Machine`, `Place`, `Provenance`, `RecordedRendering`, `Rendering`, `Specimen`, and `UnknownSpecimen` from `identity::fingerprint`.
  - Wired end-to-end `Spoof::Mimic` resolution across `FingerprintBuilder::build`, `Fingerprint::{from_specimen, from_specimen_with_seed, resolve_mimics, has_mimics, mimic_of, with_recorded_rendering}`, `FingerprintBuilder::mimic`, `Fingerprint::validate()`, `ProfileFingerprint::from_fingerprint`, `evasions::{bootstrap_script, session_script, window_size, launch_args, raw_overrides}`, `StealthPlan::new`, `StealthLayer`, `firefox.rs` (`FirefoxPrefsInput`, `FirefoxBidiInput`, `firefox_oscpu_for_fingerprint`), `ClientHeaders::from_fingerprint`, and `WireFormat::from_fingerprint`.

### Changed

- Updated `seleniumbase-rs` dependency to `0.18.0`.
- Migrated static hygiene tooling, `mise.toml`, `.gitignore`, and `.gitlab-ci.yml` to `unsloppy v0.6.0` (`unsloppy.toml`, `unsloppy:` CI job, `[tasks.unsloppy*]`), removing standalone `deslopfy.toml`, `h3d/deslopfy.toml`, and `deslop-please-allow.json`.

## [0.17.7] - 2026-12-22

### Changed

- Updated `seleniumbase-rs` dependency to `0.17.7`.
- Enabled crate-level `clippy::unwrap_used`, `clippy::expect_used`, and `PoisonError::into_inner` `disallowed-methods` enforcement; centralized `RwLock` poison recovery in `src/sync.rs` and added justified `#[expect(...)]` annotations on constant-invariant sites (`deslop` static error count: `9 -> 0`).
- Added a cached GitLab CI `deslop` job (`v0.5.0`) running `deslop check --severity error`.

## [0.17.3] - 2026-12-19

### Added

- Implemented `From<Option<&str>>`, `From<Option<String>>`, `From<Option<&String>>`, and `From<Option<Cow<'_, str>>>` for `Spoof<String>` (plus `From<Option<u32 | f64 | bool | KeyboardLayout | ClientHints>>`, `From<&[&str]>` / `From<&[String]>` for `Spoof<Vec<String>>`), so `.oscpu(gecko_oscpu(OsType::Windows))` compiles without unwrapping.
- Added `client_hints_strip_rule()`, `client_hints_strip_rules()`, and `StealthLayer::client_hints_strip_rules()`, and wired automatic fallback Client Hints header stripping into `LaunchOptionsFingerprintExt::{with_fingerprint, with_stealth}` whenever `client_hints` is `Spoof::Off` (covering initial tabs and `target="_blank"` popups without shadowing user rules).
- Added `FingerprintBuilder::accept_languages_list`, widened `FingerprintBuilder::audio_sample_rate` to `impl Into<Option<u32>>`, and added `Default` + `.launch()` aliases on `CdpSessionBuilder` and `HybridSessionBuilder`.

### Fixed

- Preserved explicit `client_hints(Spoof::Off)` across `ProfileFingerprint` (`client_hints_disabled`), `resolve_client_hints`, and `ClientHintsProvider::applies` (even when `native_spoofing: true`), stopped `evasions::build_user_agent_metadata` from synthesizing `"Chromium"` for Firefox UAs, fixed `validate()` warning on `Spoof::Natural` `max_touch_points`, and reused `randomize::safari_ios_user_agent()` in `Fingerprint::ios_mobile_safari()`.
- Updated `seleniumbase-rs` dependency to `0.17.3`.

## [0.17.2] - 2026-12-17

### Changed

- Updated `seleniumbase-rs` dependency to `0.17.2` (`v0.17.2`).

## [0.17.1] - 2026-12-15

### Changed

- **Networking & TLS performance (`network::mitm`, `network::tls_server`, `network::http3`, `network::proxy`, `network::capture`)**:
  - Enabled `TCP_NODELAY` on all accepted `MitmProxy` and capture listener TCP sockets to eliminate 40–200 ms Nagle/delayed-ACK stalls on CONNECT, TLS, HTTP/1.1, and WebSocket handshakes.
  - Released `EphemeralCa`'s global leaf-cache mutex before BoringSSL X.509 certificate creation and P-256 signing so concurrent `CONNECT` tunnels do not block cache hits or sibling host issuance.
  - Preserved healthy `sbrs-h3d` helpers in `Http3Pool::send` across upstream `Http3Error::Failed` responses instead of destroying QUIC/0-RTT state and respawning child processes.
  - Replaced O(N²) linear scans in `ProxyPool` (`route_of`, `report`, `report_route`) with O(1) `HashMap` indices, and delegated HTTP/3 QPACK `huffman_decode` to `h2_frames::huffman::decode`'s canonical table.
- **Stealth client, JS injection, & session performance (`client`, `session`)**:
  - Eliminated redundant 3× JS bundle compilations in `StealthLayer::{default, balanced, strict, minimal}` and `StealthPlan::new` (via `worker_script_for_fingerprint`), reused `self.plan` in `StealthLayer::apply_to_cdp_page`, wrapped `StealthLaunchHook` payload in `Arc<HookPayload>` (eliminating ~100 KB deep clones per new page), cached pre-sorted `EvasionRegistry` singletons in `LazyLock`, and pipelined independent CDP overrides concurrently.
  - Fixed double full-canvas pixel perturbation in `OffscreenCanvas.prototype.convertToBlob`, avoided overwriting `canvas_noise`'s async `HTMLCanvasElement.prototype.toBlob` wrapper with synchronous base64 re-encoding, and hoisted `HTMLIFrameElement.prototype.contentWindow` descriptor lookup outside `Document.prototype.createElement`.
  - Replaced `challenge::detect`'s up-to-1 MiB body `.to_ascii_lowercase()` + per-header copies with zero-allocation ASCII case-insensitive byte scanning, batched `restore_session` `localStorage` writes into a single `Runtime.evaluate`, and moved `JsonLedger` pretty-JSON serialization into `spawn_blocking` behind a `RwLock` so readers never stall on disk `fsync`.

## [0.17.0] - 2026-12-15

### Added

- **Dynamic live-browser version alignment (`identity::fingerprint`, `client`, `session::cdp_session`)**:
  - Added `BrowserVersion` (`src/identity/fingerprint/model/version.rs`, re-exported from `identity` and `prelude`), `Fingerprint::{is_version_pinned, align_to_version, align_to_major, align_to_browser_version}`, `ProfileFingerprint::{align_to_version, align_to_major, align_to_browser_version}`, and `StealthLayer::{is_version_pinned, align_to_browser_version, align_to_version, align_to_major}` so unpinned personas automatically align User-Agent, `core_version`, and Chromium Client Hints to the live running browser.
  - Added `PageFingerprintExt::apply_fingerprint_aligned` and `BaseCaseFingerprintExt::apply_fingerprint_aligned`, updated `StealthLaunchHook` to align unpinned payloads on launch, and updated `CdpSession` (`probe_version`, `start_browser`) to align unpinned personas to the probed `BrowserVersion`.
- **Worker-scope stealth bootstrap (`client`)**:
  - Added `StealthScriptBundle::worker_script` and `StealthPlan::worker_script` (`src/client/script/params.rs`, `src/client/apply.rs`) generating a `WorkerGlobalScope`-safe JS bootstrap (`WorkerNavigator`, `hardwareConcurrency`, `deviceMemory`, Client Hints, WebGL, and `Date.prototype.getTimezoneOffset` without `window.` or `document.` references), and switched `ScriptParams` secure-context and WebGL checks to `globalThis`.
- **Multi-browser & live-browser examples and test binaries (`examples/`, `tests/`)**:
  - Added `examples/multi_browser_stealth.rs` and `tests/multi_browser_stealth.rs` covering offline Firefox (desktop/Android), Edge, Brave, Opera, Vivaldi, and Safari (macOS/iOS) stealth scripts, worker-scope safety, headers, and wire profiles.
  - Registered and added `#[ignore]`d real-browser test binaries in `tests/chrome/`: `client_hints_chrome.rs`, `fingerprint_consistency_chrome.rs`, `fingerprint_surfaces_chrome.rs`, `stealth_audit_chrome.rs`, `stealth_providers_chrome.rs`, and `multi_browser_live.rs`.

### Changed

- **Compatibility with `seleniumbase-rs` `0.17.0` & dependency updates**:
  - Bumped crate version to `0.17.0` (retaining `h3d/` at `0.11.2`).
  - Upgraded `jiff` from `0.2.38` to `1.1.1` (updating capture test `to_zoned` calls to `to_zoned_datetime`), and refreshed root and `h3d/` dependencies (`serde_json`, `tracing`, `psl`, `tokio`, `hyper`, `hyper-util`).
- **Full `cargo-deslopfy` opt-in rules & doc sync (`deslopfy.toml`, `h3d/deslopfy.toml`, `docs/design/`)**:
  - Enabled all remaining `cargo-deslopfy` opt-in rules (`comment-without-why`, `short-ident`, `magic-number`) in `deslopfy.toml` and `h3d/deslopfy.toml` with zero violations across `src/`, `examples/`, and `tests/`.
  - Synced `docs/design/http3.md`, `docs/design/stealth_names.md`, `CLAUDE.md` (`phantom-http = "=0.7.1"`), and `examples/*.rs` package invocation comments (`-p seleniumbase-rs-stealth`).
- **Nextest, coverage, mutation, and CI tooling (`mise.toml`, `.gitlab-ci.yml`, `Cargo.toml`)**:
  - Expanded `mise.toml` with `fmt-fix`, `lint-all`, `nextest`, `nextest-all`, `coverage`, `mutants`, `deslopfy`, `examples`, `chrome`, `live-browsers`, `tokensave-sync`, `gate-release`, `nextest-gate`, and `MBX_SCHEDULER_TESTS = "1"` across test/coverage/mutants tasks.
  - Migrated `.gitlab-ci.yml` to `mbx` (`v2.0.1`), `rninja` (`0.1.3`), and `cargo-nextest` (`MBX_SCHEDULER_TESTS = "1"`, `.mbx/` and `.rninja-cache/` caching, `mbx gc`), and tightened crate-level `[lints.rust]` and `[lints.clippy]` rules in `Cargo.toml`.

### Fixed

- **Mobile PDF viewer launch prefs & `Browser.getVersion` capability (`src/client/apply.rs`)**:
  - Declared `Capability::LaunchPrefs` on Chromium's `StealthLaunchHook` and set `plugins.always_open_pdf_externally = true` (Chromium) / `pdfjs.disabled = true` (Firefox) when `!pdf_viewer_enabled(fp)` so mobile personas expose empty `navigator.plugins` and `navigator.pdfViewerEnabled === false`, closing the live-Chrome Android `plugins_vs_device` gap (4/4 personas passing).
  - Updated `attach_hook` to grant `Capability::Cdp("Browser")` via `PluginSet::with_trusted` for `Browser.getVersion` alignment and wired `WorkerOverrides` + `worker_init_script` on `LaunchOptionsFingerprintExt::with_fingerprint`.

## [0.16.5] - 2026-12-11

### Added

- **Multi-browser persona taxonomy, presets, and JS surfaces (`identity::fingerprint`, `client`)**:
  - Added desktop `BrowserType::Safari` alongside engine helpers (`is_chromium`, `is_gecko`, `is_webkit`, `default_brand`) and `BrowserBrand` (`Chrome`, `Edge`, `Brave`, `Opera`, `Vivaldi`, `Firefox`, `Safari`), re-exported from `identity`.
  - Added desktop and mobile persona presets (`Fingerprint::firefox_desktop`, `firefox_android`, `safari_macos`, `safari_ios`, `chrome_android`, `edge_android`, `brave_desktop`, `brave_android`, `opera_desktop`, `opera_android`, `vivaldi_desktop`) with mobile DPR/viewport coherence validation, matching `fingerprint!` macro arms, and `randomize` UA/Client-Hints builders (`safari_macos_user_agent`, `safari_ios_user_agent`, `brave_user_agent`, `brave_hints`, `opera_user_agent`, `opera_hints`, `vivaldi_user_agent`).
  - Added Gecko (`navigator.oscpu`, `navigator.buildID`, empty `vendor`, `"20100101"` `productSub`, PDF plugins on desktop vs empty on mobile), WebKit (`window.safari`, `"Apple Computer, Inc."` `vendor`, `"20030107"` `productSub`), and Chromium fork (`navigator.brave.isBrave()`, Edge `Edg/`, Opera `OPR/` UA-CH brands) JS surfaces in `NavigatorPropsProvider`, `PluginsProvider`, `ScriptParams`, and `build_user_agent_metadata`.
  - Documented Safari Tier A (measured wire TLS/HTTP2 + persona) vs Tier B (`safaridriver` macOS classic WebDriver + post-load JS best-effort) support boundaries in `README.md`.
- **Multi-browser wire parity & HTTP handoff (`network`, `session::http`)**:
  - Added 13 measured multi-browser wire profiles in `src/network/spec/measured/` covering Chrome (Windows, Linux, Android alongside macOS), Edge (Windows, Android), Brave (Windows, Android with `Sec-GPC: 1`), Opera (Windows, Android), Firefox (157 Windows & 156 Android with RFC 8879 ZSTD cert compression, `record_size_limit`, HTTP/2 `initial_stream_id = 3`, and zero `Sec-CH-UA*`), and Safari (26 macOS & iOS with WebKit TLS/H2 and zero `Sec-CH-UA*`).
  - Added `WireFormat::for_brand`, `header_spec::browser_major`, and lifted Chromium-only / `chrome_major != 155` gates in `WireFormat::from_fingerprint`, `ClientHeaders::from_fingerprint`, and `session::http::page::profile_of` while keeping strict `NotMeasured` and `VersionMismatch` checks.
  - Added loopback TLS/HTTP2 wire proof in `tests/impersonate_wire/multi_browser.rs` covering Firefox 157, Safari 26 macOS/iOS, Edge, Brave, Opera, Vivaldi, and captured `probe_firefox_linux.json` / `probe_safari_ios.json` fixtures.
- **Firefox BiDi launch hooks, WebDriver session handoff, and Firefox MITM BiDi auth (`client`, `session::http`, `network::mitm`)**:
  - Made `StealthLaunchHook` and `BrowserConfigFingerprintExt` engine-aware: Firefox automatically enables BiDi (`config.session.bidi = true`), populates `FirefoxOptions` prefs (`dom.webdriver.enabled`, `general.useragent.override`, `intl.accept_languages`, WebRTC ICE prefs) without Chromium switches, and installs the Gecko bootstrap script via BiDi preload; Safari declares Tier B post-navigation script capability only without launch mutations; `ProfileParams` maps `"vivaldi"` to `Browser::Vivaldi` and routes Firefox/Safari to WebDriver mode.
  - Added `HttpSession::from_browser_session` and `HttpSession::sync_cookies_back_to_session` (feature `webdriver`) for handing off Firefox, Safari, Edge, and Chrome `BrowserSession`s to/from `HttpSession`.
  - Added `MitmProxy::configure_firefox_browser_config` and (feature `webdriver`) `bidi_auth_action`, `answer_bidi_auth`, `register_firefox_bidi_auth_intercept`, and `handle_bidi_auth_event` for answering Firefox MITM proxy `407` challenges over WebDriver BiDi `network.continueWithAuth`.
- **Firefox MITM CA exports & `policies.json` helper (`network::tls_server`, `network::mitm`)**:
  - Added `EphemeralCa::{certificate_der, certificate_pem}`, `MitmProxy::{ca, firefox_mitm_policy}`, and `FirefoxMitmPolicy` / `FirefoxMitmFiles` for generating Mozilla Enterprise `policies.json` (`Certificates.Install`) without external `certutil`.
- **RFC 8879 `CERT_COMPRESSION_ZSTD` (`3`) (`network::convert`)**: Added optional `zstd` certificate compressor/decompressor with the 16 MiB handshake decompression cap and verified round-trip and loopback wire ClientHello emission.

### Changed

- **Chrome 159 catalog & dependency currency (`identity::fingerprint::catalog`, `h3d/`)**:
  - Bumped `CURRENT_STABLE_MAJOR` and `PRESET_CHROMIUM_MAJOR` to `159` (`CHROMIUM_MAJORS = [156..159]`, adding verified `GooglePublished` rows for `158.0.8127.110` and `159.0.8154.59` in `KNOWN_FULL_VERSIONS`).
  - Upgraded `h3d/` from `phantom-http = "=0.6.0"` to `=0.7.1` (defaulting to `chrome-158-macos` and adding verified Chrome 157/158, Edge 157, Brave 157/158, and Opera 139 catalog entries), updated `h3d/` dev-dependencies (`h3 = "=0.0.9"`, `h3-quinn = "=0.0.12"`, `rcgen = "=0.14.12"`), and ran `cargo update` in root and `h3d/`.

### Fixed

- **Cross-engine JS & profile leaks (`client`, `identity::profile_payloads`)**:
  - Gated `ChromeRuntimeProvider`, `BatteryProvider`, and `BluetoothProvider` strictly on Chromium personas, deleting `window.chrome`, `navigator.deviceMemory`, and `navigator.userAgentData` on Firefox and Safari personas.
  - Parameterized `WebglProvider` and `ScriptParams::push_webgl_parameters` unmasked/masked `VENDOR`/`RENDERER`/`SHADING_LANGUAGE_VERSION` strings by engine (`Mozilla`/Gecko and WebKit without `Chromium)` suffixes).
  - Hardened `MediaCodecsProvider` to reject Ogg/Vorbis/Theora (`audio/ogg`, `video/ogg`, `vorbis`, `theora`) and MP4 VP9 leaks on WebKit/Safari personas across `canPlayType`, `MediaSource`/`ManagedMediaSource.isTypeSupported`, and `MediaCapabilities.decodingInfo`.
  - Fixed `ProfileParams::browser()` so `"safari"` / `"mobile_safari"` map to `Browser::Safari` and `"edge"` / `"brave"` / `"opera"` map to their respective `Browser` variants instead of `Browser::Chrome`.

## [0.16.1] - 2026-12-10

### Changed

- **Compatibility with `seleniumbase-rs` `0.16.1` (`1081d098`)**:
  - Bumped crate version to `0.16.1` and updated `Cargo.lock` to `seleniumbase-rs` `0.16.1` (`1081d098`).
- **Deslopfy opt-in rules & typed HTTP/3 capture errors**:
  - Enabled all 15 `cargo-deslopfy` opt-in rules in `deslopfy.toml` and `h3d/deslopfy.toml` with zero baselines and zero inline suppressions.
  - Upgraded the `network::http3::capture` diagnostic parsers (`decode_field_section`, `client_initial_keys`, `parse_long_header`, `decrypt_initial`, `parse_transport_params`) from `Result<_, String>` to typed `#[non_exhaustive]` `thiserror::Error` enums (`H3WireError`, `InitialPacketError`), re-exported from `network::http3::capture`.
  - Replaced fixed sleeps in integration tests (`cdp_session_chrome`, `impersonate_http`, `impersonate_mitm`) with event-driven connection/timeout synchronization and cleaned up stylistic debt (`short-ident`, `magic-number`, decorative comment banners, and redundant comments) across `src/` and `h3d/`.

## [0.16.0] - 2026-12-03

### Changed

- **Compatibility with `seleniumbase-rs` `0.16.0` (`8cebad53`)**:
  - Bumped crate version to `0.16.0` and updated `Cargo.lock` to `seleniumbase-rs` `0.16.0` (`8cebad53`) alongside refreshed ecosystem lockfile dependencies.
- **Zero-slop cleanup (`cargo-deslopfy 0.5` & `deslop-please`)**:
  - Resolved all `deslop-please` and `cargo-deslopfy 0.5` (`duplicate-const`, `write-only-field`) findings across the crate with zero suppressions, baselines, or `lint-allow` comments: shared duplicated protocol/capture constants across `network::capture`, `network::mitm`, `network::spec`, `network::wire`, `network::convert`, `session::cdp_session`, `session::http`, and `session::hybrid`, and strengthened unit tests to assert captured `Frame::ty`, `Field::repr`, `FieldSection::{required_insert_count, base}`, `Initial::packet_len`, and `EgressReport::{fingerprint_seed, rotation_cause}` metadata.

### Fixed

- **`StealthScriptOptions::plugins_mime` wiring (`src/client/script/params.rs`, `src/client/script/tests.rs`)**: Wired the `plugins_mime` option into script generation so disabling it suppresses the `navigator.plugins` / `navigator.mimeTypes` shim as documented, and added a regression unit test.

## [0.15.0] - 2026-12-01

### Added

- **Curated prelude (`src/prelude.rs`)**: Added `pub mod prelude;` (`use seleniumbase_rs_stealth::prelude::*;`) re-exporting `seleniumbase_rs::prelude::*`, `identity` types (`CapturedFingerprint`, `Fingerprint`, `FingerprintBuilder`, `FingerprintGenerator`, `GeneratedFingerprint`, `Locale`, `OsType`, `ProfileFingerprint`, `Spoof`, `StealthPolicy`, `audit_coherence`, `fingerprint!`), and feature-gated `client` (`BaseCaseFingerprintExt` behind `webdriver`, `BrowserConfigFingerprintExt`, `LaunchOptionsFingerprintExt`, `PageFingerprintExt`, `PageScriptTarget`, `StealthLayer`, `StealthPlan`, `StealthScriptBundle`, `StealthScriptOptions`), `network-spec` (`CountryCode`, `LocaleExt`, `ProxyPool`, `ProxyRoute`, `StaticGeoResolver`), `session` (`CdpFetch`, `CdpSession`, `CdpSessionBuilder`, `CookieJar`, `Identity`, `MitigationPolicy`, `ProtectionVendor`, `ProxySwitch`, `SessionError`, `SessionEvent`), `network` (`HttpError`, `HttpFetch`, `HttpSession`, `HttpSessionOptions`, `HybridError`, `HybridFetch`, `HybridSession`, `HybridSessionBuilder`, `MitmOptions`, `MitmProxy`, `WireFormat`, `WireFormatBuilder`), and `http3` (`Http3Client`, `Http3Options`, `Http3Pool`) items.
- **Optional `webdriver` feature**: Added `webdriver = ["seleniumbase-rs/webdriver"]` to `[features]` (`default = ["session", "webdriver"]`) and disabled default features on the `seleniumbase-rs` dependency and dev-dependency, allowing `--no-default-features`, `--features client`, and `--features session` builds to drop `thirtyfour` and WebDriver dependencies while keeping default builds unchanged.
- **Repeatable `mise` tasks and CI integration**: Added `[tools]` (`rust = "1.100"`, `cargo-deny = "0.20"`), `test-no-default`, and `h3d` tasks plus per-tier `doc` and `lint` checks in `mise.toml`, wired `.github/workflows/ci.yml` (`jdx/mise-action@v5` + `mise run ...`), and updated `.gitlab-ci.yml` and `.gitignore` to run CI through `mise`.

### Changed

- **Compatibility with `seleniumbase-rs` `0.15.0`**:
  - Bumped crate version to `0.15.0`.
  - Gated WebDriver-only items (`client::BaseCaseFingerprintExt`, `client::cdp`, `client::uc::{apply_uc_stealth, override_user_agent, override_timezone, override_geolocation, clear_cdc_properties}`, `ProfileParams::apply_runtime_overrides`, and the `BaseCase`/`BrowserSession` checks in `client::apply` tests) behind `#[cfg(feature = "webdriver")]`.
  - Updated cross-layer and WebDriver doc references in `src/lib.rs`, `src/identity/`, `src/client/`, `src/network/`, and `src/session/` so `RUSTDOCFLAGS="-D warnings" cargo doc` passes across `--no-default-features`, `client`, `session`, and `--all-features`.

### Fixed

- Enabled `serde_json/preserve_order` on the `session` feature in `Cargo.toml` so `network::capture::record::MeasuredFile` preserves JSON object key ordering even when `webdriver` (`thirtyfour`) is disabled.

## [0.13.0] - 2026-12-01

### Changed

- **Compatibility with `seleniumbase-rs` `0.13.0` (`0214bfd9`)**:
  - Updated `Cargo.lock` to `seleniumbase-rs` `0.13.0` (`0214bfd9`).
  - Migrated `SeleniumBaseError` variant construction and pattern matching to the canonical `SeleniumBaseError` + `ErrorKind` API (`SeleniumBaseError::{invalid_config, stealth, unsupported}`, `SeleniumBaseError::from(io_err)`, and `error.kind()` matching `ErrorKind::{Captcha, CdpDriver, InvalidConfig, Io, Navigation, Stealth}`) across `src/identity/`, `src/client/`, `src/session/`, and `tests/cdp_session.rs`.
  - Updated intra-doc links and `docs/tutorial.md` references from `SeleniumBaseError::*` variants to `ErrorKind::*`.

## [0.12.0] - 2026-11-29

### Added

- **`CdpSession` egress & profile hooks (`src/session/cdp_session/`)**: Added `CdpSessionBuilder::user_data_dir`, `CdpSession::proxy_country()`, `CdpSession::egress_report()`, `EgressReport`, `RotationCause`, and mid-flow `RotationCause::EgressFailure` retries.

### Removed

- **Non-core batching & profile storage moved to `seleniumbase-rs-plugins`**: Removed `ProfileStore`/`ProfileBundle`/`ProfileSet`/`save_profile`/`load_profile` (now in `seleniumbase-rs-plugin-browser`) and `CdpSession::scrape_urls`/`ScrapeOptions`/`ScrapeOutcome`/`HostQueue`/`parse_retry_after` (now in `seleniumbase-rs-plugin-batcher`).

## [0.11.2] - 2026-11-29

### Changed

- **Stealth session, client & fingerprint refactoring (`src/session/`, `src/client/`, `src/identity/fingerprint/`)**: Unified `session::cdp::Target` across `cdp_session::fetch` and `hybrid::fetch`, split `evasions::raw_overrides` and `script::{from_parts, render_with}` while sharing `push_canvas_perturb_preamble` and `push_nav_proto_guard`, and decomposed `FingerprintGenerator::generate_with`, `BayesianSampler::sample`, and `ProfileFingerprint::from_fingerprint` into focused helpers (removing their `#[allow(clippy::too_many_lines)]` suppressions).

## [0.11.1] - 2026-11-28

### Changed

- **`src/identity/fingerprint/mod.rs`**: Refactored `draw_random` into focused helpers and added `draw_random_anchors_locale_to_timezone_and_rejects_random_proxy`.

### Fixed

- **`src/client/apply.rs`**: Declared `Network`, `Emulation`, and `Page` CDP capabilities on `StealthLaunchHook::metadata` so `CdpSession` launches pass core capability verification without `CapabilityError`.
- **`src/session/http/mod.rs`**: Re-exported `MAX_PACED_SITES` from `session::http` to eliminate the `unused_imports` clippy failure on minimal feature builds.

## [0.11.0] - 2026-11-27

### Changed

- **Layered single-crate architecture (`identity` → `client` → `network` → `session` + standalone `h3d/`)**:
  - Collapsed the 5-crate facade workspace (`crates/{evasion,codec,scrape,wire}` + bloated root `src/`) into a single feature-gated library crate (`seleniumbase-rs-stealth`) with four strictly separated layers:
    - **`identity`** *(always on, `--no-default-features`, zero BoringSSL)*: consolidated all fingerprinting and fingerprint-aspect modules into one `src/identity/fingerprint/` tree (`mod.rs`, `spoof.rs`, `mimic.rs`, `policy.rs`, `settings.rs`, `randomize.rs`, `profile.rs`, `generator.rs`, `bayesian.rs`, `compare.rs`, `consistency.rs`, `file.rs`, `schema.rs`), deduplicating canonical `SpeechVoice`, `ColorScheme`, and `DynamicRange` (`HdrMode`), disambiguating `CoherenceAudit` from `CoherenceReport`, alongside `profile_payloads`, `js`, and `capture`.
    - **Removed flat crate-root stealth re-exports (`lib.rs`)**: `Fingerprint` and `OsType` are imported cleanly from `seleniumbase_rs_stealth::identity` (and `Spoof`, `mimic`, `policy`, `settings`, `randomize` under `identity::fingerprint::*`), while `StealthLayer`, `StealthPlan`, and `*FingerprintExt` traits live under `seleniumbase_rs_stealth::client`.
    - **`client`** *(feature `client`, pure Rust, zero BoringSSL)*: replaced public `StealthPlugin` and `FingerprintPlugin` with module-native `StealthLayer` (`Default`, `balanced`, `strict`, `minimal`), keeping the core `Plugin` adapter `pub(crate)` internal; houses the 42-surface `StealthScriptBundle` / `StealthScriptOptions`, 32 JS `EvasionProvider`s, `StealthPlan`, unified engine extension traits (`LaunchOptionsFingerprintExt`, `BrowserConfigFingerprintExt`, `PageFingerprintExt`, `BaseCaseFingerprintExt`), and core Layer-0 re-exports.
    - **`network`** *(feature `network-spec` pure Rust / zero BoringSSL; features `network` and `http3` opt into BoringSSL)*: absorbs pure wire specs (`network::spec`), proxy pools & geo routing (`network::proxy`), wire capture (`network::capture`), `WireFormat`, `MitmProxy`, `EphemeralCa`, and combines all wire-side HTTP/3 code (`http3.rs` + `capture_h3/`) into one unified `network::http3` module (`client`, `request`, `capture`, `tests`).
    - **`session`** *(feature `session`, default, zero BoringSSL; `HttpSession` and `HybridSession` unlock with `network`)*: unifies the three transport-named session runners (`CdpSession` [formerly `BrowserScraper`], `HttpSession`, and `HybridSession` [formerly `StealthSession`]) alongside `challenge`, `jar`, `ledger`, `passport`, `SessionError` (formerly `ScrapeError`), and `SessionEvent` (formerly `ScrapeEvent`), and consolidates duplicate per-site rate limiting into shared `session::pace::SiteLimits`.
  - Moved `crates/h3d/` to `h3d/` (synced to `v0.11.0` / MSRV `1.100`), removed the leftover `spike/http3/` scratch folder and `.DS_Store` files, adopted `style_edition = "2024"` in `rustfmt.toml`, and updated `.gitlab-ci.yml` (`RUST_VERSION: "1.100"`), `deny.toml`, `CLAUDE.md`, and `README.md`.

### Fixed

- Filtered plugin-disallowed Chromium flags (such as `IsolateOrigins`) via `seleniumbase_rs::plugin_api::switch_policy::refusal` inside the internal `StealthLaunchHook::before_launch` adapter so `with_fingerprint` and `with_stealth` never fail core capability checks at browser launch.

## [0.10.0] - 2026-11-26

### Added

- **`seleniumbase-rs-evasion` (`crates/evasion`)**: Wired the evasion crate extracted from `seleniumbase-rs` core (`capture`, `evasions`, `fingerprint`, `identity`, `js`, `mimic`, `policy`, `profile_payloads`, `providers`, `randomize`, `settings`, `spoof`, `uc`, plus `fingerprint!` macro and `schemas/fingerprint.schema.json`), re-exporting core-owned `patcher`, `dprocess`, `reactor`, `behavior`, `humanize`, and `cdp` modules under one canonical namespace.
- **`identity` bridge (`StealthPlan`, `FingerprintPlugin`, `LaunchOptionsFingerprintExt`, `PageFingerprintExt`, `BaseCaseFingerprintExt`)**: Added ADR 004 `FingerprintPlugin` and extension traits layering fingerprints onto `LaunchOptions`, `sb_cdp::Page`, and `BaseCase` while preserving explicit caller launch overrides.

### Changed

- Migrated `seleniumbase-rs-stealth`, `seleniumbase-rs-codec`, `seleniumbase-rs-scrape`, and `seleniumbase-rs-wire` from `seleniumbase_rs::evasion::*` to `seleniumbase_rs_evasion::*` against `seleniumbase-rs` 0.10.0, re-exporting `pub use seleniumbase_rs_evasion as evasion` from the `seleniumbase-rs-stealth` facade.

## [0.9.4] - 2026-11-26

### Added

- **HTTP/3 proxy routing, request kinds, and catalog resolution**:
  - `sbrs-h3d` now wires `Options.proxy` and per-request `Request.proxy` into `phantom::Route` (`socks5://` / `socks5h://` UDP relay and `connect-udp://` / MASQUE `https://`), rejecting TCP-only `http://` CONNECT proxies with a clear error.
  - `sbrs-h3d` adds `--request-kind navigation|subresource` and smart catalog profile resolution (`resolve_profile`) across Chrome, Edge, Firefox, Brave, Opera, and Safari entries.
  - `crates/wire/src/http3.rs` adds `Http3RequestKind`, `Http3Options::for_browser()`, `request_kind()`, `socks5()`, `connect_udp()`, `default_header()`, `default_headers()`, `user_agent()`, `default_timeout()`, `pool(max_idle)`, `Http3Client::{is_alive, get, post_json}`, `Http3Pool::{get, post_json}`, `Http3Request::{headers, bearer_auth, basic_auth, referer, origin, accept_language, cookie, query, form, text_body, json}`, and `Http3Response::{headers_all, cookies, content_type, is_success, is_redirect, is_client_error, is_server_error, text, text_lossy, json}`.
- **`HttpSession` HTTP/3 pooling and `Alt-Svc` discovery**:
  - `HttpSession` now pools `sbrs-h3d` helpers via `Http3Pool` keyed by effective `Http3Options`, forwarding `resolve`, `root_cert_der`, proxy route, and `RequestShape`.
  - Added `HttpSessionOptions::http3_alt_svc(bool)` and `HttpSessionOptions::root_cert_der(path)`, with `Alt-Svc` (`h3`, `ma=`, `clear`) parsing and clean fallback to HTTP/2 on opportunistic failures.
- **Advanced fingerprinting options, Bayesian sampling, and selective script injection**:
  - Added `FingerprintOptions`, `FingerprintOptionsBuilder`, `ScreenConstraints`, `ConnectionOverride`, and `FingerprintGenerator::generate_with(&FingerprintOptions)`.
  - Added `BayesianSampler` (`sample`, `sample_batch`, `sample_with_headers`), `HeaderGenerator`, `FingerprintConverter` (`to_cdp_commands`, `to_chromium_launch_args`, `to_playwright_context_options`, `to_json_pretty`), and `audit_coherence`.
  - Added `StealthScriptOptions`, `StealthScriptBundle::from_profile_with`, `StealthScriptBundle::from_generated_with`, and `StealthPlugin::with_script_options`.

## [0.9.3] - 2026-11-25

### Fixed

- **HTTP/3 profile resolution**: `Http3Options::for_version()` now caps the Chromium major
  version to the highest available `phantom-http 0.6.0` profile (`chrome-156-*`). Previously,
  versions above 156 (e.g. 157) produced invalid profile strings that caused immediate
  `HelperMissing` errors. `for_fingerprint()` now passes `u32::MAX` when no version is set,
  so it always resolves to the highest available profile rather than a hardcoded fallback.

### Added

- `Http3Options::for_version()` documents the `MAX_CHROME_MAJOR` ceiling and fallback strategy.

## [Unreleased]

The workspace follows the fingerprint API v2 of seleniumbase-rs: one `Spoof<T>`
(`Natural`, `Random`, `Value`, `Off`) per setting, read through accessors
(`fp.timezone()`, `fp.screen().value()`), and a built `Fingerprint` that is never
mutated. A change goes through `fp.to_builder()....build()?`, and `build()` can fail.
The design is `docs/design/fingerprint-api-v2.md` in seleniumbase-rs, and its
`CHANGELOG.md` (`## Unreleased`) has the migration table. `Cargo.lock` pins the core
at `c0bd111`; a core from before that change does not compile against these crates.
Only `scrape` and `mimic` were affected; `codec` holds no fingerprint.


### Breaking

- **Plain setter and lookup names, as in core** (core 0.8.5 and later keep `with_*` for constructors
  and for `&self` methods that build a changed copy, as `Path::with_extension` does, and drop `get_`
  from getters). Rename the calls; the behaviour is the same and every JSON and wire format
  (the measured files, the identity file, the header and TLS specs) loads byte for byte as before.
  No aliases are kept.
  - codec: `measurement::get_version` is `measurement::version`.
    `ClientHeaders::with_accept_language`, `with_client_hints`, `with_client_hints_from`,
    `with_cookie` and `with_override` are `accept_language`, `client_hints`, `client_hints_from`,
    `cookie` and `override_header` (`override` is a reserved word). The test fixture
    `HelloBuilder::with_body` and `with_grease` are `body` and `grease`.
  - scrape: `ProxyPool::with_quarantine` is `quarantine`, the name core's `ProxyList::quarantine`
    has; `Capture::with_timeout` is `timeout`.
  - Kept, each with its reason: `measurement::get` (a lookup by key in a table, as
    `HashMap::get`), `ResponseHeaders::get` and `get_all` (the names of `http::HeaderMap`), and every
    `&self` method that returns a changed copy and may refuse it: `HeaderSpec::with_header` and
    `with_priority`, `TlsSpec::with_ja3`, `with_ja4_raw`, `with_peetprint`,
    `with_signature_algorithms` and `with_observed_order`, `H2Spec::with_akamai`.

- **Built against core 0.8.7 (main `9baed7d1`).** Core builds launch options, sessions and proxy
  lists with builders and plain setters now, so the scrapers and the stealth session make their
  `LaunchOptions` with `options.into_builder().fingerprint(&fp).build()?` (in place of
  `with_fingerprint`), keep local storage in a `Session` with `Session::into_builder()` and
  `SessionBuilder::local_storage` (in place of `with_local_storage`), and set a `ProxyList`'s
  rotation and quarantine with `rotation` and `quarantine`. Core's selector parameters are
  `impl Into<SelectorBuf>`, a string still works.
  `deny.toml` now ignores RUSTSEC-2026-0543 (chrono is unmaintained, no safe upgrade) with its
  reason written beside it: the scrape and wire crates still use chrono's `DateTime<Utc>` in the
  capture API, and moving them to `time` or `jiff` is a lane of its own.

- **The error enums that could grow are `#[non_exhaustive]`**: `ClientHelloError`, `Ja3Error`,
  `PeetprintError`, `Ja4Error`, `GeoError`, `SetCookieError` and `JarError`, as the other error
  enums of the crates were. A `match` on one outside its crate needs a `_` arm. `CountryCode`
  implements `FromStr` (`"de".parse::<CountryCode>()`), the same check as `CountryCode::try_new`.

- **Instants are jiff's, and chrono is gone** (the scrape and wire crates were the last to use it;
  core moved in 0.8.5). `MeasuredFile::stamp` (scrape), `MeasuredDoc::stamp` and
  `measure_and_write` (wire) take a `jiff::Timestamp` in place of chrono's `DateTime<Utc>`; pass
  `jiff::Timestamp::now()` for the present. Both crates depend on `jiff` 0.2, as core does, and
  neither on `chrono`. `parse_cookie_date` reads the date with jiff's civil types and answers what
  it answered: every format it accepted still parses to the same seconds since the Unix epoch,
  `Fri, 31 Dec 9999 23:59:59 GMT` and `Mon, 01 Jan 1601 00:00:00 GMT` included. What is saved keeps
  its text: `provenance.captured_on` is the UTC date as `2026-10-11`, and the measured file committed
  before the change (`crates/codec/src/measured/chrome-155-macos.json`) loads and saves back byte
  for byte, with a stamp of its own day, in tests of both crates.
  `deny.toml` no longer ignores RUSTSEC-2026-0543: `cargo tree -i chrono --workspace
  --all-features` finds no package, and `Cargo.lock` has no `chrono` or `iana-time-zone`.

- **`CountryCode::new` is `CountryCode::try_new`**: a constructor that returns a `Result` is
  `try_new`. Rename the calls; the check, the error (`GeoError::InvalidCountry`) and the
  `FromStr`, `TryFrom<String>` and serde forms are the same.

- **Closed-set enums that may grow are `#[non_exhaustive]`**: `IgnoreReason` and `SiteContext`
  (`jar::store`), `Escalation` (`passport::policy`), `Passes`, `Protocol` and `Seen`
  (`capture_h2`, wire), `Ja4Order` and `Ja4Section` (codec). A `match` on one outside its crate
  needs a `_` arm; building a variant, comparing and the serde forms are unchanged. No match
  elsewhere in the workspace broke, so no arm was added.


- **`WireFormat` and its builder read the identity from core's types** (design note rows
  "`ImpersonationProfile`", "`CustomProfileBuilder::*`", "Accept-Language from a language list"
  and "`GeoInfo.coordinates`"):
  - `WireFormat::user_agent()` and `WireFormat::accept_language()` are removed: they returned
    the values of the identity, which `client_headers()` gives (`.user_agent`,
    `.accept_language`).
  - `WireFormatBuilder::user_agent`, `accept_language` and `client_hints` are removed.
    `WireFormatBuilder::fingerprint(&Fingerprint)` takes the identity of a core fingerprint
    (`ClientHeaders::from_fingerprint`; it fails with `WireFormatError::Fingerprint` for one
    without a user agent), and `WireFormatBuilder::client_headers(ClientHeaders)` takes one
    captured from a browser or written by hand, the other way.
  - `HttpSession::from_page` builds the `Accept-Language` of the page's languages with core's
    `Locale::accept_language_list` (the same rule; the wire crate's copy is gone).
  - `GeoInfo::coordinates` is a core `Geolocation`, not a `(f64, f64)`.

- **The scrape runtime builds on core's patterns** (design note rows "`BrowserLauncher`,
  `ChromeLauncher`" and "`EgressSwitch`, `ContextProxySwitch`"):
  - The `BrowserLauncher` trait and `ChromeLauncher` are gone. `BrowserScraperBuilder::launcher`
    and `StealthSessionBuilder::launcher` take a launch closure, from the `LaunchOptions` to a
    `Browser`, as core's `BrowserPool::with_launcher` does; the default is core's
    `Browser::launch`. `Launcher` is the cloneable form both builders keep.
  - `ContextProxySwitch` is no longer public: without a `ProxySwitch`, the scraper takes core's
    path (`Browser::new_context_with` with `ContextOptions::proxy`, the context before dropped).
    `ProxySwitch` stays the seam for another way, such as the MITM upstream swap.
  - `MitigationPolicy` holds core's `SolveOptions` (`solve`) in place of its
    `rotate_proxy_after` and `rotate_fingerprint_after` fields: the browser legs solve a widget
    with it (presses, rounds, cooldown, clearance cookie), and the decision table rotates when
    `proxy_rotation_due` / `fingerprint_rotation_due` say so for the challenges in a row (the
    defaults are unchanged: the proxy after 2, the fingerprint after 3). The policy is no longer
    `Copy`, nor is `HttpRules`.

- **`ProxyPool` builds on core's `ProxyList`** (design note row "`ProxyPool`, `RotationStrategy`"):
  - The pool no longer rotates, counts failures, quarantines or remembers sticky sites itself.
    It holds a core `ProxyList` (`config::proxy_list`) and the routes in the order of its
    entries, and delegates to core's caller-clocked forms (`pick_at`, `pick_where_at`,
    `report_at`), turning the Unix seconds its caller gives it into the `SystemTime` core takes.
    What it adds is the exit country (`pick_in`) and the `ProxyRoute` it returns.
  - `RotationStrategy`, `ProxyOutcome` and `MAX_STICKY_SITES` are gone from this crate: core's
    `RotationStrategy` (`Random` now takes an `Option<u64>` seed) and `ProxyOutcome` are used
    directly, and the crate root no longer re-exports `RotationStrategy`.
  - `ProxyPool::new` is `ProxyPool::from_routes`, which is fallible (core's list refuses a host
    such as a socks host with a `%`), beside the new `ProxyPool::from_list(ProxyList)` and
    `ProxyPool::from_geo_proxies`. `ProxyPool::quarantine` is `with_quarantine(after_failures,
    Duration)`, as core's. A pool of a core list keeps the list's rotation and quarantine; a pool
    of routes starts with the old default (`DEFAULT_QUARANTINE_AFTER` failures, then
    `DEFAULT_QUARANTINE_SECS`: three failures, ten minutes).
  - `BrowserScraperBuilder::proxy_strategy` and `StealthSessionBuilder::proxy_strategy` are
    `proxy_rotation`.

- **`solve_timeout` goes** (design note row "`solve_timeout` (both builders)"):
  `BrowserScraperBuilder::solve_timeout`, `StealthSessionBuilder::solve_timeout` and
  `DEFAULT_SOLVE_TIMEOUT` are removed. Both set what core's `SolveOptions::verify_timeout` sets,
  how long to wait for the result of a solve, and the wait for the clearance after a solve now
  reads `MitigationPolicy.solve.verify_timeout_allowed()`, so one setting bounds the solver's
  check after a press and the wait for the clearance. `MitigationPolicy::default()` sets the
  verify timeout to `DEFAULT_VERIFY_TIMEOUT` (`challenge::mitigation`, thirty seconds, where
  core's own default is five), so the default is unchanged in effect. To change it, give the
  builder a policy: `.mitigation(MitigationPolicy { solve: SolveOptions::new()
  .verify_timeout(..), ..MitigationPolicy::default() })`.

- **`BrowserKind` goes; core's `browser::config::Browser` names the browser** (design note row
  "codec `BrowserKind`"): the enum `seleniumbase_rs_codec::BrowserKind` (and the facade's
  `codec::BrowserKind`) is removed, and every item that took or held it takes core's `Browser`:
  `WireMeasurement::kind`, `WireMeasurementError::NotMeasured::kind` and
  `VersionNotMeasured::kind`, `measurement::get`, `get_version`, `newest`, `newest_on` and
  `measured_systems`, `WireFormat::measured` and `for_system`, `WireFormatBuilder::base_on`,
  `WireMeasurementRef::kind` and `runtime::capture::record::EntryId::kind`.
  - Only Chrome is measured. `measurement::for_kind` returns `Option<&WireMeasurement>`
    (`None` for a browser with no capture) in place of a panic on a variant without one, and a
    measured file whose `kind` is another browser is refused as inconsistent.
  - The data is unchanged: the measured JSON files still say `"kind": "Chrome"` (core's
    `Browser` is spelled the same way), a test loads every embedded file and keeps that
    spelling, and the identity file still writes the browser as `chrome` and still refuses
    `Chrome` or an unknown name.


- **The launch options are built `LaunchOptions`, not builders.** The core crate keeps what
  `LaunchOptions` was built from (`LaunchOptions::fingerprint()`) and makes it again with
  `with_fingerprint`, `with_headless`, `with_proxy`, `with_args` and `with_url`, under one rule
  (a value set on the options wins over the fingerprint's, in any order). So
  `BrowserScraperBuilder::launch_options` and `StealthSessionBuilder::launch_options` take a
  `LaunchOptions` (add `.build()?` to the chain you passed), the scraper and the session give
  their fingerprint to a copy of it with `with_fingerprint` (a rotation replaces the previous
  fingerprint and nothing else), and `MitmProxy::configure_launch` takes built `LaunchOptions`
  and returns `Result<LaunchOptions, SeleniumBaseError>`: it reads a start page already set
  with `LaunchOptions::url()` instead of building a copy, and a start page set after it is
  `with_url`. Before and after:

  ```rust
  // Before
  let options = mitm.configure_launch(LaunchOptions::builder().headless(true)).build()?;
  // After
  let options = mitm.configure_launch(LaunchOptions::builder().headless(true).build()?)?;
  ```


- **The stealth types build on core's** (design note decisions 1 and 8; built against
  seleniumbase-rs PR #40 and on top of PR #6 here):
  - `ClientHeaders::from_fingerprint(&Fingerprint)` (codec) is the identity a fingerprint claims:
    its user agent, languages and client hints. The hints are the fingerprint's own when it sets
    them, otherwise the ones its Chrome major sends, as core computes them (`chromium_hints`).
    The captured values stay the other way (`ClientHeaders::from_captured`, measured profiles).
    `ClientHeaders::with_client_hints_from(&ClientHints)` and `header_spec::chrome_major` are new.
  - `WireFormat::from_fingerprint` uses it: a fingerprint without its own hints now sends the
    computed ones, not the captured ones. `WireFormat::with_locale` is removed; localize the
    fingerprint (`LocaleExt::localize`) before building the profile.
  - `Identity` holds its cookies (and local storage) as a core `Session` (`identity.session`), in
    place of the `cookies` jar. `Identity::cookie_jar(now)` gives an HTTP cookie jar and
    `Identity::replace_cookies(&jar, now)` keeps one. The identity file layout is version 2
    (`IDENTITY_SCHEMA`); a version 1 file is refused.

- **The stealth API is named after seleniumbase-rs, not after the project it was ported
  from** (design note `docs/design/stealth_names.md`, PR #4). The features stay; the names
  and shapes that were copied with them change. No shims.
  - The `mimic` crate is `seleniumbase-rs-wire` (folder `crates/wire`, facade feature and
    path `wire`).
  - codec: the `emulation` module and `Emulation` are `measurement` and `WireMeasurement`
    (`WireMeasurementError`; the lookups are called through the module:
    `measurement::all`, `measurement::for_kind`, `measurement::get`, and the root aliases are
    gone); the spec errors are `H2SpecError` and `TlsSpecError` everywhere
    (the aliases `emulation::SpecError` and `Http2Spec` are gone); `Pseudo` ->
    `PseudoHeader`, `Extension` -> `TlsExtension`, `PeetField` -> `PeetprintField`, `Slot`
    -> `PeetprintSlot`, `HeaderValue` -> `HeaderSource`, `HeaderIdentity` -> `ClientHeaders`.
  - scrape: egress becomes proxy (`ProxyRoute`, `ProxyKey`, `ProxyRouteError`,
    `ProxyOutcome`, `ProxySwitch` in module `proxy_switch`, `ProxyLocale`, `proxy_route()`,
    the `proxy` fields, `rotate_proxy`, `ScrapeError::Proxy`, `NoProxyLeft`); `Mode` ->
    `FetchKind` (`fetch_kind`); `Transition` -> `Escalation`; `SessionPolicy` ->
    `EscalationPolicy`; `Action` -> `Mitigation` (`RotateFingerprint`, `RotateProxy`); the
    `StateStore` family -> `Ledger`, `InMemoryLedger`, `JsonLedger`, `LedgerError`,
    `DomainState` -> `SiteRecord`; `StealthIdentity` -> `Identity` (`wire_measurement`, `verify` -> `validate`); `CookieJar::store` -> `receive`;
    `Evidence` -> `ChallengeEvidence`; `Vendor` -> `ProtectionVendor`;
    `ChallengeKind::None` -> `Clear`; `ScraperEvent` -> `ScrapeEvent` with the event names
    `fetch_kind_changed`, `proxy_rotated`, `fingerprint_rotated`; builder setters without
    `with_` (`geo_proxies`, `max_challenge_attempts`, `ledger`, `event_sink`),
    `per_site_rate` -> `rate_limit`, `rotate_profile` -> `rotate_fingerprint`.
  - wire: `ImpersonationProfile` -> `WireFormat` (`WireFormat::builder()`, `h2_spec()`,
    `client_headers()`), `CustomProfileBuilder` -> `WireFormatBuilder`, `ImpersonateError` ->
    `WireFormatError`, the free function `impersonation_client` -> the method `WireFormat::client_builder`; `HttpReply` ->
    `HttpResponse`, `HttpOptions` -> `HttpSessionOptions` (`rate_limit`), the
    `http_session` types under their exported names (`HttpAttempt`, `HttpFetch`,
    `ResponseHeaders`, `HttpRules`, `HttpVerdict`, fields `escalation`); `MitmProxy`:
    `proxy_url`, `launch_args`, `swap_proxy`, `swap_wire_format`; `spki_launch_arg`;
    `LeafCert`; `StealthSession::http_session()`, `fetch_kind()`, and on its builder
    `escalation_policy`, `identity`, `http_session_options`.
  - Removed as copies: the facade's root re-export of `evasion::*` (use
    `evasion::fingerprint::...`), wire's `ReplyProtocol` (`HttpResponse::protocol` returns
    `WireProtocol`) and wire's own `Clock` (it re-exports scrape's).
  - Serialized names follow the renames (identity files, ledger files, event JSON).
  - Rust API naming review: `wire_client` is the method `WireFormat::client_builder()` (a
    function with an obvious receiver is a method, and it returns a builder); the codec root
    aliases are gone (`measurement::all`, `measurement::for_kind`, `measurement::get`;
    `measured` and `try_measured` are `all` and `try_all`); `Identity::verify` is `validate`;
    `CookieJar::store` is `receive`; `ProxyOutcome::ConnectError` is `ConnectFailed`.
    `WireProtocol`, `KnownGap`, `SetCookieOutcome` and `ProxyRouteError` are
    `#[non_exhaustive]`: each will grow (HTTP/3, newly found gaps, new outcomes).

- **The core module `seleniumbase_rs::stealth` is now `seleniumbase_rs::evasion`.** The crates
  import it under the new name, and the facade re-exports it as
  `seleniumbase_rs_stealth::evasion` (it was `seleniumbase_rs_stealth::stealth`) and, as before,
  at its root (`seleniumbase_rs_stealth::fingerprint`). The crate names and the modules
  `codec`, `scrape` and `mimic` are unchanged. `Cargo.lock` still pins the core before the
  rename; bump it with the core release that has `evasion`.

- **`LocaleExt::apply_to` and `EgressLocale::apply_to` are now `localize` and return the
  next fingerprint.** They wrote into a `&mut Fingerprint`, and a built fingerprint has
  no setters now. The fingerprint they are given is left as it was. The result is the same one the
  old call left behind: the locale, the language list, `Accept-Language`, the time
  zone (the one the egress reported, for `EgressLocale`) and a position near the
  city, a function of the fingerprint's seed. Every other setting is kept.

  ```rust
  // before
  let mut fingerprint = Fingerprint::randomized(OsType::Macos, 7);
  locale.apply_to(&mut fingerprint);
  // after
  let fingerprint = locale.localize(&Fingerprint::randomized(OsType::Macos, 7))?;
  ```

  `LocaleExt::localize` fails with the core's `FingerprintError`, `EgressLocale::localize`
  with `ScrapeError::Fingerprint`. A fingerprint that was built before does not make
  either fail. The old name is gone on purpose: a call to `apply_to(&mut fingerprint)`
  would still have compiled (a mutable reference coerces to a shared one), dropped the
  `Result` with a mere warning and left the fingerprint in its real locale. Now it is a
  compile error.
- **`ScrapeError::Fingerprint(FingerprintError)`** is a new variant (the enum is
  `#[non_exhaustive]`). `rotate_egress`, `rotate_profile` and `build` of the browser
  scraper return it when a fingerprint cannot be built, and so do the rotations and
  `build` of `StealthSession`.
- **Identity files written by an earlier version no longer load.** Their fingerprint is
  in the flat layout of the old core (`screen_width`, `flags`, ...), which the core
  refuses with an error that names no value. `identity_file::load` reports it as a
  corrupt file. Make a new identity.

### Changed

- Docs: the user docs of these crates live on the core site (`docs/stealth` in seleniumbase-rs),
  which builds only the core's `docs/`; this repository's `docs/` holds design and contributor
  notes. `README.md` and a new `CLAUDE.md` say so, and both have a Scope section: these crates
  cover only what the core lacks, are built on the core's types and names, and keep another
  algorithm for the same job as another way of doing it. `docs/http3.md` is now also the core
  site's HTTP/3 page; `docs/http3.md`, `docs/tutorial.md` and `docs/examples.md` each name their
  site page. The README's site links point to live routes, not to redirects.
- `docs/contributing/boringssl.md` and `scripts/boringssl-prebuilt.sh` name the facade feature
  `wire` (`--features seleniumbase-rs-stealth/wire`), not the removed `mimic`.

- A fingerprint that denies geolocation (`Spoof::Off`) keeps denying it when it is moved
  to a locale. The old code left the popup mode alone, so a blocked popup kept denying
  the request; the position is not written now, so the denial stays.
- The seed of a restored or imported identity is `Fingerprint::seed()`. A built
  fingerprint always has one: the one given, else fresh entropy when a setting was drawn
  at random, else a value derived from its user agent (so a preset has the same seed
  every time). The old code fell back to the seed of the builder or of the session when
  the fingerprint had none. For an identity of a persona made by these crates the seed
  is the explicit one, as before. An imported identity whose fingerprint is a preset
  now continues from that derived seed, so two sessions that import it draw the same
  next profile on `rotate_profile`.
- `StealthSession` starts from the seed of its builder (`.seed(..)`, else a random one)
  whatever fingerprint it is given, as `BrowserScraper` does. Before this change a
  fingerprint of its own with a seed lent that seed to the session; with the v2 core a
  preset would lend a constant one, and every session on the same preset would then draw
  the same next profile on `rotate_profile`. A restored identity still brings its own
  seed.
- `StealthIdentity::new` clears the proxy by building the fingerprint again with the
  proxy `Natural`, and serialization does the same on a copy. `verify` asks
  `proxy().is_set()`.
- The test that a fingerprint with an infinite battery time cannot be saved is replaced:
  the core now writes that time as `null` and reads it back, so the default battery
  saves. A device memory of infinity, which does not come back equal, is still refused.
- `ImpersonationProfile::from_fingerprint` reads the accessors. A fingerprint whose user
  agent is `Natural` is refused as one with no user agent, as before.
- A challenge with a widget is attempted through the new `scrape::runtime::cdp::solve_widget`,
  which `BrowserScraper::solve_challenge` and `StealthSession` call. It uses the core's CAPTCHA
  solver (`Page::solve_captcha_with`), which presses the widget along a human pointer path, reads
  the page for a result and presses again, up to three times, and fails with
  `SeleniumBaseError::Captcha` when the page never shows it cleared. That error does not end a
  fetch: it is one failed attempt, and the wait for the clearance and the mitigation policy judge
  it, as they judge a script challenge that stands (`ScrapeError::Unsolved` once the attempts are
  used). Only a browser that cannot be read or refuses the input is `ScrapeError::Browser`. The
  scripted browsers of the tests now answer the solver's page scripts, which replaced the single
  locate script they used to match.


### Added

- HTTP/3, experimental and off by default (`docs/http3.md`). The new helper program `sbrs-h3d`
  (`crates/h3d`, a workspace of its own) sends requests with phantom-http `=0.6.0` and its
  Chrome 156 profile. It talks to the wire crate over stdin and stdout, because the two
  BoringSSL builds cannot share one binary. The wire crate's feature `http3` (facade feature
  `http3`) adds `wire::http3::{Http3Client, Http3Options, Http3Request, Http3Response,
  Http3Error}`. Requests go over HTTP/3 only, never falling back, and a missing helper is a typed
  error. The helper's tests drive it against a local quinn/h3 server; the docs page lists what
  matches Chrome and what does not.
- Unified root facade `seleniumbase-rs-stealth`: re-exports the core public API,
  including `sb_cdp`, `stealth` and `fingerprint`, plus default `codec` and
  `scrape` modules. `mimic` is opt-in for BoringSSL-backed TLS/HTTP2 impersonation.
- Single-dependency README examples with valid Git URLs and feature-gated
  combined imports; removed split-dependency setup instructions.
- Facade rustdoc uses feature-safe module references, so documentation with
  default features no longer fails on the disabled `mimic` module link.
- Tests for what the migration decided: a locale move leaves the given fingerprint as
  it was and keeps every other setting, keeps a denied geolocation denied and takes the
  time zone of the egress; an identity file in the old flat layout is refused without
  echoing it; a fingerprint with the natural position gets the position of the locale;
  sessions on the same fingerprint start from the seeds of their builders, and a restored
  identity brings its own.
- `README.md` and `docs/tutorial.md` describe the fingerprint API v2 where these crates
  use it (the locale move, the proxy of an identity, the new error).
