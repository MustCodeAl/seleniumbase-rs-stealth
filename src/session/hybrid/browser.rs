//! The browser leg: one real browser behind the MITM proxy.
//!
//! The leg is started with the fingerprint of the identity and the proxy and switches the MITM
//! proxy needs, so everything the browser sends leaves with the measured TLS and HTTP/2. Chromium-family
//! browsers (`Chrome`, `Edge`, `Brave`, `Opera`, `Vivaldi`, `Chromium`, `Comet`,
//! `ChromeForTesting`, `ChromeHeadlessShell`) run over CDP; Firefox runs over WebDriver `BiDi` when
//! the default `webdriver` feature is enabled. It only does what a single browser does: load a
//! page, wait for a clearance, read the cookies. Deciding what to do about what it found is the
//! session's work.

use std::fmt;
#[cfg(feature = "webdriver")]
use std::pin::Pin;
use std::sync::Arc;

use serde_json::json;

#[cfg(feature = "webdriver")]
use super::browser_webdriver;
use super::{HybridError, Wiring};
#[cfg(feature = "webdriver")]
use crate::client::BrowserConfigFingerprintExt;
use crate::client::{
    EvasionContext, EvasionProvider, EvasionRegistry, LaunchOptionsFingerprintExt,
    PageScriptTarget, StealthLayer,
};
use crate::identity::fingerprint::{BrowserVersion, Fingerprint};
use crate::network::mitm::MitmProxy;
use crate::network::wire::WireFormatError;
use crate::session::cdp::{self, NavResponse, PageSnapshot};
use crate::session::cdp_session::VERSION_COMMAND;
use crate::session::challenge::detect::{ChallengeKind, Detection};
#[cfg(feature = "webdriver")]
use crate::session::challenge::detect::{ResponseView, detect};
use crate::session::error::SessionError;
use crate::session::jar::store::CookieJar;
use crate::session::passport::identity::Identity;
use crate::session::solver::{CaptchaPuzzleSolver, PuzzleChallenge, PuzzleTarget};
use seleniumbase_rs::browser::config::Browser as BrowserName;
#[cfg(feature = "webdriver")]
use seleniumbase_rs::browser::options::FirefoxPreference;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Browser, Page, SolveOptions};
#[cfg(feature = "webdriver")]
use seleniumbase_rs::utils::urls::normalize_page_url;
#[cfg(feature = "webdriver")]
use seleniumbase_rs::{BrowserConfig, BrowserSession, InterceptGuard};

#[cfg(feature = "webdriver")]
const INVALID_URL: &str = "the address is not a valid page URL";

/// Closure launching a WebDriver/`BiDi` [`BrowserSession`] for [`Browser::Firefox`](BrowserName::Firefox).
#[cfg(feature = "webdriver")]
type WebDriverLaunchFn = dyn Fn(
        BrowserConfig,
    ) -> Pin<Box<dyn Future<Output = Result<BrowserSession, SeleniumBaseError>> + Send>>
    + Send
    + Sync;

/// Starts a WebDriver/`BiDi` session for Firefox behind the MITM proxy.
#[cfg(feature = "webdriver")]
#[derive(Clone)]
pub(super) struct WebDriverLauncher(Arc<WebDriverLaunchFn>);

#[cfg(feature = "webdriver")]
impl WebDriverLauncher {
    pub(super) fn new<F, Fut>(launch: F) -> Self
    where
        F: Fn(BrowserConfig) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<BrowserSession, SeleniumBaseError>> + Send + 'static,
    {
        Self(Arc::new(move |config| Box::pin(launch(config))))
    }

    async fn launch(&self, config: BrowserConfig) -> Result<BrowserSession, SessionError> {
        Ok((self.0)(config).await?)
    }
}

#[cfg(feature = "webdriver")]
impl Default for WebDriverLauncher {
    fn default() -> Self {
        Self::new(BrowserSession::connect)
    }
}

/// Background task handle for `BiDi` proxy authentication that aborts on drop.
#[cfg(feature = "webdriver")]
pub(super) struct BidiAuthTask(Option<tokio::task::JoinHandle<()>>);

#[cfg(feature = "webdriver")]
impl BidiAuthTask {
    async fn stop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
            if let Err(error) = handle.await
                && !error.is_cancelled()
            {
                tracing::debug!(%error, "BiDi proxy auth intercept task stopped with error");
            }
        }
    }
}

#[cfg(feature = "webdriver")]
impl Drop for BidiAuthTask {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// One real browser behind the MITM proxy.
pub(super) enum BrowserLeg {
    Cdp {
        browser: Browser,
        page: Page,
        /// The answer to the navigation that led to the page now open.
        last: Option<NavResponse>,
    },
    #[cfg(feature = "webdriver")]
    WebDriver {
        session: Arc<BrowserSession>,
        /// Keeps the `BiDi` `AuthRequired` intercept alive for the session's lifetime.
        auth_intercept: Option<InterceptGuard>,
        /// Background `BiDi` proxy-auth responder task; aborted cleanly on close or drop.
        auth_task: Option<BidiAuthTask>,
        /// Temporary directory holding Firefox `policies.json` + ephemeral CA PEM.
        _policy_dir: Option<tempfile::TempDir>,
        /// Cookies awaiting an active matching origin (WebDriver rejects domain cookies on `about:blank`).
        pending: CookieJar,
        /// The answer to the navigation that led to the page now open.
        last: Option<NavResponse>,
    },
}

impl fmt::Debug for BrowserLeg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cdp { last, .. } => f
                .debug_struct("BrowserLeg::Cdp")
                .field("has_last", &last.is_some())
                .finish_non_exhaustive(),
            #[cfg(feature = "webdriver")]
            Self::WebDriver { last, pending, .. } => f
                .debug_struct("BrowserLeg::WebDriver")
                .field("has_last", &last.is_some())
                .field("pending_cookies", &pending.len())
                .finish_non_exhaustive(),
        }
    }
}

impl BrowserLeg {
    /// Starts a browser with the fingerprint of `identity` behind `mitm`, checks that it matches
    /// the measured major `measured`, and imports the identity's cookies.
    ///
    /// On an error the browser that was started is closed.
    pub(super) async fn launch(
        wiring: &Wiring,
        mitm: &MitmProxy,
        identity: &Identity,
        measured: u32,
    ) -> Result<Self, HybridError> {
        if wiring.driver.browser == BrowserName::Firefox {
            #[cfg(feature = "webdriver")]
            return Self::launch_firefox(wiring, mitm, identity, measured).await;
            #[cfg(not(feature = "webdriver"))]
            return Err(SeleniumBaseError::unsupported(
                "Firefox HybridSession requires the default `webdriver` feature",
            )
            .into());
        }
        if wiring.driver.browser == BrowserName::Safari {
            return Err(SeleniumBaseError::unsupported(
                "Safari lacks CDP/BiDi MITM hybrid support in HybridSession",
            )
            .into());
        }
        if !wiring.driver.browser.is_chromium_based() {
            return Err(SeleniumBaseError::unsupported(format!(
                "HybridSession does not support browser `{}`",
                wiring.driver.browser
            ))
            .into());
        }
        let launch_with_stealth = match &wiring.script_options {
            Some(opts) => {
                let layer =
                    StealthLayer::new(identity.fingerprint.clone()).with_script_options(opts);
                wiring.driver.launch.with_stealth(&layer)?
            }
            None => wiring
                .driver
                .launch
                .with_fingerprint(&identity.fingerprint)?,
        };
        let options = mitm.configure_launch(launch_with_stealth)?;
        let browser = wiring.driver.launcher.launch(options).await?;
        match Self::settle_cdp(
            &browser,
            wiring.driver.browser,
            identity,
            measured,
            wiring.driver.now(),
            &wiring.evasion_providers,
        )
        .await
        {
            Ok(page) => Ok(Self::Cdp {
                browser,
                page,
                last: None,
            }),
            Err(error) => {
                close_quietly(&browser).await;
                Err(error)
            }
        }
    }

    /// Checks the version of a CDP browser that just started, opens its tab, and sets the cookies.
    async fn settle_cdp(
        browser: &Browser,
        kind: BrowserName,
        identity: &Identity,
        measured: u32,
        now: u64,
        evasion_providers: &[Arc<dyn EvasionProvider>],
    ) -> Result<Page, HybridError> {
        if let Some((found, product)) = cdp_browser_version(browser).await {
            let expected = expected_cdp_major(
                kind,
                &product,
                measured,
                identity.fingerprint.core_version(),
            );
            if found != expected {
                return Err(WireFormatError::VersionMismatch {
                    browser: found,
                    measured: expected,
                }
                .into());
            }
        }
        let page = browser.default_page().await?;
        if let Some(script) = custom_evasion_script(evasion_providers, &identity.fingerprint) {
            PageScriptTarget::add_init_script(&page, &script).await?;
        }
        cdp::import_cookies(&page, &identity.cookie_jar(now), now).await?;
        Ok(page)
    }

    #[cfg(feature = "webdriver")]
    async fn launch_firefox(
        wiring: &Wiring,
        mitm: &MitmProxy,
        identity: &Identity,
        measured: u32,
    ) -> Result<Self, HybridError> {
        let mitm_policy = mitm.firefox_mitm_policy()?;
        let policy_dir = tempfile::tempdir().map_err(SeleniumBaseError::from)?;
        let policy_files = mitm_policy
            .write_to_dir(policy_dir.path())
            .map_err(SeleniumBaseError::from)?;

        let mut config = mitm.configure_firefox_browser_config(wiring.browser_config.clone());
        config.browser.kind = BrowserName::Firefox;
        config.browser.tls.ca_cert = Some(policy_files.ca_cert_path);
        config.browser.tls.accept_insecure_certs = true;
        if config
            .session
            .firefox
            .preferences()
            .get("network.proxy.allow_hijacking_localhost")
            != Some(&FirefoxPreference::Bool(true))
        {
            config
                .session
                .firefox
                .add_preferences("network.proxy.allow_hijacking_localhost:true")?;
        }
        let config = match &wiring.script_options {
            Some(opts) => {
                let layer =
                    StealthLayer::new(identity.fingerprint.clone()).with_script_options(opts);
                config.with_stealth(&layer)?
            }
            None => config.with_fingerprint(&identity.fingerprint)?,
        };
        let session = Arc::new(wiring.webdriver_launcher.launch(config).await?);

        let setup = async {
            if let Some(found) = browser_webdriver::firefox_major(&session).await
                && found != measured
            {
                return Err(WireFormatError::VersionMismatch {
                    browser: found,
                    measured,
                }
                .into());
            }
            if let Some(script) =
                custom_evasion_script(&wiring.evasion_providers, &identity.fingerprint)
            {
                let declaration = format!("() => {{\n{script}\n}}");
                let _ = session.bidi_add_preload_script(&declaration).await?;
            }
            let (auth_intercept, mut auth_events) =
                mitm.register_firefox_bidi_auth_intercept(&session).await?;
            let auth_mitm = mitm.clone();
            let auth_session = Arc::clone(&session);
            let auth_task = tokio::spawn(async move {
                while let Some(event) = auth_events.recv().await {
                    if let Err(error) = auth_mitm
                        .handle_bidi_auth_event(&auth_session, &event)
                        .await
                    {
                        tracing::debug!(%error, "Firefox BiDi proxy auth response failed");
                    }
                }
            });
            let pending = identity.cookie_jar(wiring.driver.now());
            Ok::<_, HybridError>((auth_intercept, BidiAuthTask(Some(auth_task)), pending))
        }
        .await;

        match setup {
            Ok((auth_intercept, auth_task, pending)) => Ok(Self::WebDriver {
                session,
                auth_intercept: Some(auth_intercept),
                auth_task: Some(auth_task),
                _policy_dir: Some(policy_dir),
                pending,
                last: None,
            }),
            Err(error) => {
                if let Err(quit_error) = browser_webdriver::quit_arc_session(session).await {
                    tracing::debug!(%quit_error, "a Firefox browser did not close cleanly");
                }
                Err(error)
            }
        }
    }

    /// The open CDP page when this leg is a Chromium-family browser.
    pub(super) fn page(&self) -> Option<&Page> {
        match self {
            Self::Cdp { page, .. } => Some(page),
            #[cfg(feature = "webdriver")]
            Self::WebDriver { .. } => None,
        }
    }

    /// The open WebDriver/`BiDi` session when this leg is Firefox.
    #[cfg(feature = "webdriver")]
    pub(super) fn browser_session(&self) -> Option<&BrowserSession> {
        match self {
            Self::Cdp { .. } => None,
            Self::WebDriver { session, .. } => Some(session),
        }
    }

    /// Loads `url`, reads the page and judges it with the answer that led to it.
    pub(super) async fn load(
        &mut self,
        url: &str,
    ) -> Result<(NavResponse, PageSnapshot), SessionError> {
        match self {
            Self::Cdp { page, last, .. } => {
                let response = cdp::goto_with_response(page, url).await?;
                let snapshot = cdp::detect_page(page, &response).await?;
                *last = Some(response.clone());
                Ok((response, snapshot))
            }
            #[cfg(feature = "webdriver")]
            Self::WebDriver {
                session,
                pending,
                last,
                ..
            } => {
                let normalized =
                    normalize_page_url(url).map_err(|_error| SessionError::Navigation {
                        url: crate::network::proxy::redact::RedactedUrl::new(url),
                        reason: INVALID_URL.to_owned(),
                    })?;
                let mut responses = session.bidi_listen_network().await.ok();
                session
                    .webdriver()?
                    .goto(&normalized)
                    .await
                    .map_err(SeleniumBaseError::from)?;
                let mut current_url = session.current_url().await.unwrap_or(normalized.clone());
                let (mut status, mut headers) = browser_webdriver::drain_matching_response(
                    responses.as_mut(),
                    &normalized,
                    &current_url,
                );
                if browser_webdriver::flush_matching_cookies(session, pending, &current_url).await?
                    > 0
                {
                    session.refresh().await?;
                    current_url = session.current_url().await.unwrap_or(current_url);
                    let (refreshed_status, refreshed_headers) =
                        browser_webdriver::drain_matching_response(
                            responses.as_mut(),
                            &normalized,
                            &current_url,
                        );
                    if refreshed_status != 0 {
                        status = refreshed_status;
                    }
                    if !refreshed_headers.is_empty() {
                        headers = refreshed_headers;
                    }
                }
                let body = session.page_source().await?;
                let response = NavResponse {
                    url: current_url,
                    status,
                    headers,
                };
                let detection = detect(&ResponseView {
                    url: &response.url,
                    status: response.status,
                    headers: &response.headers,
                    body: &body,
                });
                *last = Some(response.clone());
                Ok((response, PageSnapshot { detection, body }))
            }
        }
    }

    /// Solves the challenge `detection` describes and waits for the browser to show the
    /// clearance, for at most the verify timeout of `options`. Returns whether it showed in time.
    pub(super) async fn solve(
        &mut self,
        detection: &Detection,
        seed: u64,
        options: &SolveOptions,
        puzzle_solver: Option<&dyn CaptchaPuzzleSolver>,
    ) -> Result<bool, SessionError> {
        match self {
            Self::Cdp { page, last, .. } => {
                let vendor = detection.evidence.vendor;
                let stale = cdp::clearance_value(page, vendor).await?;
                let has_widget = detection.evidence.widget.is_some();
                if has_widget || detection.kind == ChallengeKind::Interactive {
                    cdp::human_warm_up(page, seed).await;
                    cdp::solve_widget_with_seed(page, seed, options).await?;
                    if let Some(solver) = puzzle_solver
                        && !cdp::is_cleared(page, vendor, stale.as_deref()).await?
                    {
                        let url = match last {
                            Some(response) => response.url.clone(),
                            None => page.url().await?,
                        };
                        let challenge = PuzzleChallenge::new(url, detection.clone(), seed);
                        let outcome = solver
                            .solve_puzzle(PuzzleTarget::Cdp(page), &challenge)
                            .await?;
                        tracing::debug!(?outcome, "custom CAPTCHA puzzle solver finished");
                    }
                }
                let timeout = options.verify_timeout_allowed();
                cdp::wait_for_clearance(page, vendor, stale.as_deref(), timeout).await
            }
            #[cfg(feature = "webdriver")]
            Self::WebDriver { session, last, .. } => {
                let vendor = detection.evidence.vendor;
                let stale = browser_webdriver::clearance_value(session, vendor).await?;
                if detection.evidence.widget.is_some()
                    || detection.kind == ChallengeKind::Interactive
                {
                    browser_webdriver::solve_widget(session, seed, options).await?;
                    if let Some(solver) = puzzle_solver
                        && !browser_webdriver::is_cleared(session, vendor, stale.as_deref()).await?
                    {
                        let url = match last {
                            Some(response) => response.url.clone(),
                            None => session.current_url().await.unwrap_or_default(),
                        };
                        let challenge = PuzzleChallenge::new(url, detection.clone(), seed);
                        let outcome = solver
                            .solve_puzzle(PuzzleTarget::WebDriver(session), &challenge)
                            .await?;
                        tracing::debug!(?outcome, "custom CAPTCHA puzzle solver finished");
                    }
                }
                let timeout = options.verify_timeout_allowed();
                browser_webdriver::wait_for_clearance(session, vendor, stale.as_deref(), timeout)
                    .await
            }
        }
    }

    /// The cookies of the browser, as a jar.
    pub(super) async fn cookies(&self, now: u64) -> Result<CookieJar, SessionError> {
        match self {
            Self::Cdp { page, .. } => cdp::export_cookies(page, now).await,
            #[cfg(feature = "webdriver")]
            Self::WebDriver {
                session, pending, ..
            } => {
                let mut merged = pending.to_cdp(now);
                merged.extend(session.cookies().await?);
                Ok(CookieJar::from_cdp(&merged, now))
            }
        }
    }

    /// Closes the browser. If it will not close, that is only logged.
    pub(super) async fn close(self) {
        match self {
            Self::Cdp { browser, .. } => close_quietly(&browser).await,
            #[cfg(feature = "webdriver")]
            Self::WebDriver {
                session,
                mut auth_intercept,
                mut auth_task,
                ..
            } => {
                if let Some(mut task) = auth_task.take() {
                    task.stop().await;
                }
                if let Some(guard) = auth_intercept.take()
                    && let Err(error) = guard.remove().await
                {
                    tracing::debug!(%error, "could not remove Firefox BiDi auth intercept");
                }
                if let Err(error) = browser_webdriver::quit_arc_session(session).await {
                    tracing::debug!(%error, "a Firefox session did not close cleanly");
                }
            }
        }
    }

    /// Closes the browser and says how it went.
    pub(super) async fn close_checked(self) -> Result<(), SessionError> {
        match self {
            Self::Cdp { browser, .. } => {
                browser.close().await?;
                Ok(())
            }
            #[cfg(feature = "webdriver")]
            Self::WebDriver {
                session,
                mut auth_intercept,
                mut auth_task,
                ..
            } => {
                if let Some(mut task) = auth_task.take() {
                    task.stop().await;
                }
                if let Some(guard) = auth_intercept.take()
                    && let Err(error) = guard.remove().await
                {
                    tracing::debug!(%error, "could not remove Firefox BiDi auth intercept");
                }
                browser_webdriver::quit_arc_session(session).await?;
                Ok(())
            }
        }
    }
}

struct SharedEvasionProvider(Arc<dyn EvasionProvider>);

impl EvasionProvider for SharedEvasionProvider {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn priority(&self) -> i32 {
        self.0.priority()
    }

    fn applies(&self, fingerprint: &Fingerprint) -> bool {
        self.0.applies(fingerprint)
    }

    fn script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.0.script(ctx)
    }

    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.0.worker_script(ctx)
    }
}

fn custom_evasion_script(
    providers: &[Arc<dyn EvasionProvider>],
    fingerprint: &Fingerprint,
) -> Option<String> {
    if providers.is_empty() {
        return None;
    }
    let mut registry = EvasionRegistry::empty();
    for provider in providers {
        registry.register_provider(Box::new(SharedEvasionProvider(Arc::clone(provider))));
    }
    let ctx = EvasionContext::new(fingerprint);
    let script = registry.bootstrap(&ctx);
    (!script.trim().is_empty()).then_some(script)
}

/// Closes a browser that is no longer wanted. If it will not close, that is only logged.
async fn close_quietly(browser: &Browser) {
    if let Err(error) = browser.close().await {
        tracing::debug!(%error, "a browser did not close cleanly");
    }
}

/// Reads the live browser major version and raw `product` (or `userAgent`) from `Browser.getVersion`.
async fn cdp_browser_version(browser: &Browser) -> Option<(u32, String)> {
    let version = browser.execute(VERSION_COMMAND, json!({})).await.ok()?;
    let parsed = BrowserVersion::from_cdp_version(&version)?;
    let raw = version["product"]
        .as_str()
        .or_else(|| version["userAgent"].as_str())
        .unwrap_or_default()
        .to_owned();
    Some((parsed.major, raw))
}

/// Expected major version reported over CDP for `kind`, accounting for Opera binaries that report
/// their Chromium core major (`Chrome/<n>`) rather than `OPR/<n>`.
fn expected_cdp_major(
    kind: BrowserName,
    product_or_ua: &str,
    measured: u32,
    core_version: Option<u32>,
) -> u32 {
    if kind == BrowserName::Opera
        && !product_or_ua.contains("OPR/")
        && !product_or_ua.contains("OPT/")
    {
        return core_version.unwrap_or(measured);
    }
    measured
}

#[cfg(test)]
/// The major version in a `Chrome/155.0.8059.40`, `HeadlessChrome/155.0.8059.40`, `Edg/...`,
/// `OPR/...`, `Vivaldi/...`, or `Chromium/...` token.
fn major_of(text: &str) -> Option<u32> {
    BrowserVersion::parse(text).map(|version| version.major)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_major_is_read_from_the_product_a_browser_reports() {
        assert_eq!(major_of("Chrome/155.0.8059.40"), Some(155));
        assert_eq!(major_of("HeadlessChrome/155.0.8059.40"), Some(155));
        assert_eq!(major_of("Edg/157.0.3200.12"), Some(157));
        assert_eq!(major_of("HeadlessEdg/157.0.3200.12"), Some(157));
        assert_eq!(major_of("OPR/139.0.0.0"), Some(139));
        assert_eq!(major_of("Vivaldi/7.3.3635.9"), Some(7));
        assert_eq!(major_of("Chromium/9.1"), Some(9));
        assert_eq!(major_of("Chrome"), None);
        assert_eq!(major_of("Chrome/x.1"), None);
        assert_eq!(major_of(""), None);
    }

    #[test]
    fn opera_cdp_version_check_accepts_chromium_core_or_opr_major() {
        assert_eq!(
            expected_cdp_major(BrowserName::Opera, "Chrome/155.0.0.0", 139, Some(155)),
            155
        );
        assert_eq!(
            expected_cdp_major(BrowserName::Opera, "OPR/139.0.0.0", 139, Some(155)),
            139
        );
        assert_eq!(
            expected_cdp_major(BrowserName::Edge, "Edg/157.0.0.0", 157, None),
            157
        );
    }
}
