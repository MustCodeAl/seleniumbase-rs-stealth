//! Curated, progressive-disclosure prelude for everyday stealth automation.
//!
//! Power users needing low-level `TlsSpec`/`H2Spec`, standalone `MitmProxy`/`EphemeralCa`,
//! raw JS `StealthScriptBundle`s, or manual `CookieJar` / `EscalationPolicy` wiring can
//! import from `seleniumbase_rs_stealth::advanced::*`.

#[doc(inline)]
pub use seleniumbase_rs::prelude::{
    AccessibilityImpact, AccessibilityOptions, AccessibilityOptionsBuilder, AccessibilityReport,
    AccessibilitySource, AccessibilityViolation, AssertionApi, Browser, BrowserApi, BrowserConfig,
    BrowserConfigBuilder, BrowserKind, By, Captcha, CaptchaApi, CdpBrowser, ColorScheme, Cookie,
    Cookies, DriverError, DriverErrorKind, DriverMode, ElementApi, Emulation, ErrorKind,
    ErrorRemediation, FirefoxBidiBrowser, FirefoxBidiOptions, FirefoxBidiOptionsBuilder,
    HarExportFormat, ImageFormat, Key, Keys, LaunchOptions, LaunchOptionsBuilder, LoadState,
    Locator, MediaOptions, MediaType, NetworkResponseEvent, NetworkState, NetworkThrottle, Page,
    PdfOptions, Proxy, ProxyPreset, ReducedMotion, ResilientLocator, Result, ResultExt,
    RetryPolicy, RoleOptions, RunSettings, RunSettingsBuilder, SameSite, ScreenshotApi,
    ScreenshotOptions, SelectBy, Selector, SelectorRef, SeleniumBaseError, SolveOptions, Solved,
    Storage, TextMatch, TlsSettings, WcagLevel, Window, install_panic_hook, run_cdp_test, tokio,
};
#[cfg(feature = "webdriver")]
#[doc(inline)]
pub use seleniumbase_rs::prelude::{BaseCase, BrowserSession, Element, run_browser_test};

#[doc(inline)]
pub use crate::fingerprint;
#[doc(inline)]
pub use crate::identity::fingerprint::randomize::Locale;
#[doc(inline)]
pub use crate::identity::{
    BrowserVersion, Fingerprint, FingerprintBuilder, OsType, Spoof, StealthPolicy, UserAgentInfo,
    audit_coherence,
};

#[cfg(all(feature = "client", feature = "webdriver"))]
#[doc(inline)]
pub use crate::client::BaseCaseFingerprintExt;
#[cfg(feature = "client")]
#[doc(inline)]
pub use crate::client::{
    BrowserConfigFingerprintExt, LaunchOptionsFingerprintExt, PageFingerprintExt, StealthLayer,
};

#[cfg(feature = "network-spec")]
#[doc(inline)]
pub use crate::network::{CountryCode, LocaleExt, ProxyPool, ProxyRoute};

#[cfg(feature = "session")]
#[doc(inline)]
pub use crate::session::{CdpSession, EscalationMode, Identity, SessionError, SessionEvent};

#[cfg(feature = "network")]
#[doc(inline)]
pub use crate::network::{Http3Policy, NetworkAccess, QuicMitmPolicy, StealthPreset, WireProtocol};
#[cfg(feature = "network")]
#[doc(inline)]
pub use crate::session::{
    HttpError, HttpResponse, HybridError, StealthSession, StealthSessionBuilder,
};
