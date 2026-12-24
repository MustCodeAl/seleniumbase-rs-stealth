//! The launch closure, and what the scraper reads from the browser it launched.

use std::fmt;

use std::pin::Pin;
use std::sync::Arc;

use serde_json::json;

use crate::identity::fingerprint::{BrowserBrand, BrowserVersion, Fingerprint, OsType};
use crate::session::error::SessionError;
use seleniumbase_rs::browser::config::Browser as BrowserName;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};

/// The protocol command that names the browser product and version.
pub(crate) const VERSION_COMMAND: &str = "Browser.getVersion";

/// Starts a browser for a [`CdpSession`](super::CdpSession) or a stealth session: a
/// launch closure, as core's `BrowserPool::with_launcher` takes.
///
/// The scraper starts a browser when it is built and again when it rotates its fingerprint. The
/// default is core's [`Browser::launch`]; another closure can start a different build,
/// reuse a browser, or hand out a scripted one in a test.
#[derive(Clone)]
pub struct Launcher(Arc<LaunchFn>);

/// The closure a [`Launcher`] holds, its future boxed.
type LaunchFn = dyn Fn(LaunchOptions) -> Pin<Box<dyn Future<Output = Result<Browser, SeleniumBaseError>> + Send>>
    + Send
    + Sync;

impl Launcher {
    /// A launcher that calls `launch`, a closure from the launch options to a browser.
    pub fn new<F, Fut>(launch: F) -> Self
    where
        F: Fn(LaunchOptions) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Browser, SeleniumBaseError>> + Send + 'static,
    {
        Self(Arc::new(move |options| Box::pin(launch(options))))
    }

    /// Starts a browser with `options`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when no browser can be started or controlled.
    pub async fn launch(&self, options: LaunchOptions) -> Result<Browser, SessionError> {
        Ok((self.0)(options).await?)
    }
}

impl Default for Launcher {
    /// Core's [`Browser::launch`].
    fn default() -> Self {
        Self::new(|options: LaunchOptions| async move { Browser::launch(options).await })
    }
}

impl fmt::Debug for Launcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Launcher")
    }
}

/// The operating system this machine runs, as the persona of a real browser on it.
pub(super) fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

/// The version of the browser, from `Browser.getVersion`, when it reports one.
pub(super) async fn browser_version(browser: &Browser) -> Option<BrowserVersion> {
    let version = browser.execute(VERSION_COMMAND, json!({})).await.ok()?;
    BrowserVersion::from_cdp_version(&version)
}

/// Maps core's [`Browser`](BrowserName) selection to the corresponding [`BrowserBrand`].
pub(crate) const fn brand_for_browser(browser: BrowserName) -> BrowserBrand {
    match browser {
        BrowserName::Edge => BrowserBrand::Edge,
        BrowserName::Brave => BrowserBrand::Brave,
        BrowserName::Opera => BrowserBrand::Opera,
        BrowserName::Vivaldi => BrowserBrand::Vivaldi,
        BrowserName::Firefox => BrowserBrand::Firefox,
        BrowserName::Safari => BrowserBrand::Safari,
        _ => BrowserBrand::Chrome,
    }
}

/// Maps a [`BrowserBrand`] to the measured wire [`Browser`](BrowserName) catalog key.
pub(crate) const fn wire_browser_for_brand(brand: BrowserBrand) -> BrowserName {
    match brand {
        BrowserBrand::Edge => BrowserName::Edge,
        BrowserBrand::Brave => BrowserName::Brave,
        BrowserBrand::Opera => BrowserName::Opera,
        BrowserBrand::Firefox => BrowserName::Firefox,
        BrowserBrand::Safari => BrowserName::Safari,
        BrowserBrand::Chrome | BrowserBrand::Vivaldi => BrowserName::Chrome,
    }
}

/// The major version in a `Chrome/155.0.8059.40`, `HeadlessChrome/155.0.8059.40`, `Edg/...`,
/// `OPR/...`, `Vivaldi/...`, or `Chromium/...` token.
#[cfg(test)]
pub(super) fn major_of(text: &str) -> Option<u32> {
    BrowserVersion::parse(text).map(|version| version.major)
}

/// The major version a fingerprint claims in its user agent.
pub(super) fn claimed_major(fingerprint: &Fingerprint) -> Option<u32> {
    let agent = fingerprint.user_agent().as_str()?;
    BrowserVersion::parse(agent).map(|version| version.major)
}

/// A fresh persona for `os` and `seed`: claiming the running browser's live version when known.
pub(super) fn persona_for_version(
    os: OsType,
    seed: u64,
    version: Option<&BrowserVersion>,
) -> Fingerprint {
    match version {
        Some(version) => {
            Fingerprint::randomized_with_major(os, seed, version.major).align_to_version(version)
        }
        None => Fingerprint::randomized(os, seed),
    }
}

/// A fresh persona for `brand`, `os`, and `seed`, aligned to the running browser's `version` when
/// known.
pub(super) fn persona_for_brand_and_version(
    brand: BrowserBrand,
    os: OsType,
    seed: u64,
    version: Option<&BrowserVersion>,
) -> Fingerprint {
    if brand == BrowserBrand::Chrome {
        return persona_for_version(os, seed, version);
    }
    if brand == BrowserBrand::Opera {
        return match version {
            Some(version) => Fingerprint::randomized_for_brand_with_major(
                BrowserBrand::Opera,
                os,
                seed,
                version.major,
            ),
            None => Fingerprint::randomized_for_brand(BrowserBrand::Opera, os, seed),
        };
    }
    let fingerprint = Fingerprint::randomized_for_brand(brand, os, seed);
    match version {
        Some(version) => fingerprint.align_to_version(version),
        None => fingerprint,
    }
}

/// A fresh persona for `os` and `seed`: claiming the running browser's major when it is known.
#[cfg(test)]
pub(super) fn persona_for(os: OsType, seed: u64, major: Option<u32>) -> Fingerprint {
    let version = major.map(BrowserVersion::new);
    persona_for_version(os, seed, version.as_ref())
}
