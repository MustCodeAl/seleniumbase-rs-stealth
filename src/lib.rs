//! Layered stealth module for [`seleniumbase_rs`].
//!
//! Import this crate when core's lightweight undetected mode
//! (`undetected::patcher`, `sb_cdp::human`) is not enough and you need
//! coherent browser identity, client-side JS/CDP masking, wire-level
//! TLS/HTTP2/HTTP3 impersonation, or resilient anti-bot sessions.
//!
//! Re-exports all of [`seleniumbase_rs`] alongside a curated [`prelude`] and
//! four strictly separated layers, each shipping with sensible defaults and
//! deep controls underneath:
//!
//! 1. [`identity`] *(always enabled, `--no-default-features`, zero BoringSSL)*:
//!    pure persona and fingerprint modeling: unified [`identity::fingerprint`]
//!    module ([`identity::Fingerprint`], `ProfileFingerprint`,
//!    `FingerprintGenerator`, `FingerprintOptions`, `BayesianSampler`,
//!    `HeaderGenerator`, `FingerprintConverter`, `audit_coherence`, `compare`,
//!    `consistency`, `schema`, plus submodules `spoof`, `policy`, `settings`,
//!    `mimic`, and `randomize`), `profile_payloads`, and probe `capture`.
//! 2. `client` *(feature `client`, pure Rust, zero BoringSSL)*: client-side
//!    browser masking (`StealthLayer` with `Default`, `balanced`, `strict`,
//!    `minimal`), 42-surface `StealthScriptBundle` / `StealthScriptOptions`,
//!    32 modular JS `EvasionProvider` passes, `StealthPlan` CDP overrides,
//!    engine extension traits (`LaunchOptions`, `BrowserConfig`, `Page`, and
//!    `BaseCase` behind `webdriver`), and core Layer-0 re-exports.
//! 3. `network` *(feature `network-spec` zero BoringSSL; feature `network`
//!    opts into unified `rama 0.6` + BoringSSL HTTP/1.1, HTTP/2, HTTP/3, QUIC,
//!    and MITM transport)*: pure wire `spec` tables (TLS `ClientHello`,
//!    JA3/JA4, H2, H3, headers, measured browsers), `proxy` pools & geo
//!    routing, auto-defaulting policies (`Http3Policy`, `QuicMitmPolicy`,
//!    `NetworkAccess`, `StealthPreset`), wire `capture`, `WireFormat`,
//!    `WireClient`, `MitmProxy`, and `EphemeralCa`.
//! 4. `session` *(feature `session`, default, zero BoringSSL; `StealthSession`,
//!    `HttpSession`, and `HybridSession` unlock with `network`)*: stateful
//!    anti-bot sessions (`session::StealthSession` progressive-disclosure front
//!    door, `session::CdpSession` for pure CDP, `session::HttpSession` for wire
//!    HTTP/1.1+2+3, and `session::HybridSession` for dual-mode HTTP and a real
//!    browser behind `MitmProxy`), backed by `challenge` detection &
//!    `MitigationPolicy`, `CookieJar`, `Ledger`, and `Passport`
//!    (`EscalationMode` / `EscalationPolicy`).
//!
//! Everyday imports live in [`prelude`]; power-user building blocks across all
//! four layers live in [`advanced`].

#![forbid(unsafe_code)]
#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

#[doc(hidden)]
pub use seleniumbase_rs::sb_test_options;
#[cfg(feature = "webdriver")]
#[doc(inline)]
pub use seleniumbase_rs::{
    Alert, BaseCase, BiDi, BidiNetworkEvent, BrowserSession, CdpNode, Chart, ChartType,
    CookieExpiry, DEFAULT_BIDI_BUFFER_SIZE, DriverId, Element, PolicyHandle, Select, TourTheme,
    drivers, run_browser_test, run_browser_test_with_report, sb_test, shutdown_reused_sessions,
};
#[doc(inline)]
pub use seleniumbase_rs::{
    AssertionApi, BinaryFormat, BinaryMarkerReport, BinaryPatchRule, Browser, BrowserApi,
    BrowserConfig, BrowserConfigBuilder, BrowserKind, By, CaptchaApi, ChromeBinaryPatcher,
    ChromedriverPatcher, Color, Cookie, DriverError, DriverErrorKind, DriverMode, ElementApi,
    EnginePatch, ErrorKind, ErrorRemediation, Key, Keys, LogFormat, MarkerCounts, NetworkState,
    NetworkThrottle, PatchPreset, PauseKind, Proxy, ProxyPreset, ResilientLocator, Result,
    ResultExt, RetryPolicy, RunSettings, RunSettingsBuilder, RuntimeConfig, SameSite,
    ScreenshotApi, SelectBy, Selector, SelectorRef, SeleniumBaseError, Settings, SettingsOverrides,
    TlsSettings, UPSTREAM_SELENIUMBASE_VERSION, WebRtcPolicy, api, artifacts, browser, cli, common,
    config, core, error, firefox_bidi, init_tracing, init_tracing_from_runtime, init_tracing_json,
    init_tracing_json_with_filter, init_tracing_with_filter, install_panic_hook,
    install_tls_provider, is_loopback_host, is_public_ip, js_code, json, patch_chromedriver,
    plugin_host, plugins, resources, run_cdp_test, run_cdp_test_with_report, sb_cdp, selector,
    tracing_util, undetected, utilities, utils,
};
#[cfg(feature = "webdriver")]
pub use seleniumbase_rs::{
    AuthAction, AuthCredentials, ForcedColorsModeTheme, GeolocationCoordinates, InterceptGuard,
    InterceptPhase, PreloadScriptId, RequestId, WebDriverBidiPolicyHandle,
};
pub use seleniumbase_rs::{plugin_api, tokio};

pub mod advanced;
pub mod prelude;

#[cfg(feature = "session")]
pub use session::EscalationMode;
#[cfg(feature = "network")]
pub use session::{StealthSession, StealthSessionBuilder};

#[cfg(any(feature = "client", feature = "session"))]
pub(crate) mod sync;

pub mod identity;

#[cfg(feature = "network-spec")]
#[warn(
    clippy::pedantic,
    clippy::allow_attributes_without_reason,
    clippy::clone_on_ref_ptr,
    clippy::map_err_ignore,
    clippy::semicolon_outside_block,
    clippy::unused_result_ok,
    clippy::too_long_first_doc_paragraph
)]
pub(crate) mod domain;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "network-spec")]
#[warn(
    clippy::pedantic,
    clippy::allow_attributes_without_reason,
    clippy::clone_on_ref_ptr,
    clippy::map_err_ignore,
    clippy::semicolon_outside_block,
    clippy::unused_result_ok,
    clippy::too_long_first_doc_paragraph
)]
pub mod network;

#[cfg(feature = "session")]
#[warn(
    clippy::pedantic,
    clippy::allow_attributes_without_reason,
    clippy::clone_on_ref_ptr,
    clippy::map_err_ignore,
    clippy::semicolon_outside_block,
    clippy::unused_result_ok,
    clippy::too_long_first_doc_paragraph
)]
pub mod session;
