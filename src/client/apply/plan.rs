use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::plugin_api::{BrowserFamily, ContextId, PageHandle, Result as PluginResult};
use seleniumbase_rs::sb_cdp::{Page, Rule, WorkerOverrides};
use serde_json::{Value, json};

use crate::client::evasions::{safe_cdp_overrides, session_script};
use crate::client::script::StealthScriptBundle;
use crate::identity::fingerprint::Fingerprint;

/// The override that grants permissions. It is browser-wide, so it needs the
/// context of the tab it is for and is sent separately.
const PERMISSIONS: &str = "Browser.grantPermissions";

/// The command that installs a script to run in every new document before
/// the page's own scripts.
pub(super) const INIT_SCRIPT_COMMAND: &str = "Page.addScriptToEvaluateOnNewDocument";

/// Standard legacy unprefixed `Accept-CH` request headers removed alongside
/// `sec-ch-*` when [`Spoof::Off`](crate::identity::Spoof::Off) disables Client Hints.
const LEGACY_CLIENT_HINT_HEADERS: &[&str] = &[
    "viewport-width",
    "viewport-height",
    "dpr",
    "device-memory",
    "width",
    "rtt",
    "downlink",
    "ect",
    "save-data",
];

/// Returns a [`Rule`] that strips `sec-ch-*` and legacy `Accept-CH` wire headers
/// (case-insensitive) when emulating browsers without Client Hints (Firefox, Safari)
/// on Chromium.
#[must_use]
pub fn client_hints_strip_rule() -> Rule {
    Rule::modify()
        .remove_header_prefix("sec-ch-")
        .remove_headers(LEGACY_CLIENT_HINT_HEADERS.iter().copied())
}

/// Returns browser-wide fallback rules that strip Client Hints wire headers.
#[must_use]
pub fn client_hints_strip_rules() -> Vec<Rule> {
    vec![client_hints_strip_rule()]
}

/// What it takes to give a page the identity of a [`Fingerprint`], worked out
/// once, whatever carries the commands to the browser.
#[derive(Clone)]
pub struct StealthPlan {
    /// Commands for the page's own session, in the order they are sent: the
    /// init script first, as `Page.addScriptToEvaluateOnNewDocument`.
    tab: Vec<(String, Value)>,
    /// `WorkerGlobalScope`-safe bootstrap script for dedicated/shared workers.
    worker_script: String,
    /// Permissions to grant in the page's browser context, if any.
    permissions: Option<Vec<String>>,
}

impl fmt::Debug for StealthPlan {
    /// Counts instead of printing: the bootstrap script is thousands of lines.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StealthPlan")
            .field("tab_commands", &self.tab.len())
            .field("permissions", &self.permissions.as_ref().map(Vec::len))
            .finish()
    }
}

impl StealthPlan {
    /// Works out the plan for `fingerprint`: the same script and commands
    /// whether a WebSocket or an in-process channel carries them.
    ///
    /// Enables `Network` before overrides because commands such as blocked URLs
    /// only take effect once the network domain is active, and omits
    /// `Proxy-Authorization` headers so credentials are answered through the
    /// proxy challenge instead of reaching visited origins.
    #[must_use]
    pub fn new(fingerprint: &Fingerprint) -> Self {
        let resolved = fingerprint.resolved_mimics_cow();
        let fingerprint = resolved.as_ref();
        let mut tab = vec![
            (
                INIT_SCRIPT_COMMAND.to_owned(),
                json!({ "source": session_script(fingerprint) }),
            ),
            ("Network.enable".to_owned(), json!({})),
        ];
        let mut permissions = None;
        for (method, params) in safe_cdp_overrides(fingerprint) {
            if method == PERMISSIONS {
                permissions = params["permissions"].as_array().map(|names| {
                    names
                        .iter()
                        .filter_map(|name| name.as_str().map(str::to_owned))
                        .collect()
                });
            } else {
                tab.push((method, params));
            }
        }
        let worker_script = StealthScriptBundle::worker_script_for_session(fingerprint);
        Self {
            tab,
            worker_script,
            permissions,
        }
    }

    /// The script that makes the page's own scripts read the fingerprint.
    #[must_use]
    pub fn init_script(&self) -> &str {
        self.tab
            .first()
            .and_then(|(_, params)| params["source"].as_str())
            .unwrap_or_default()
    }

    /// The `WorkerGlobalScope`-safe script for dedicated and shared workers.
    #[must_use]
    pub fn worker_script(&self) -> &str {
        &self.worker_script
    }

    /// Every command for the page's own protocol session, in order.
    pub fn commands(&self) -> impl ExactSizeIterator<Item = (&str, &Value)> + '_ {
        self.tab
            .iter()
            .map(|(method, params)| (method.as_str(), params))
    }

    /// The commands after the init script, in order: `Network.enable`, then
    /// the overrides sorted by command name.
    pub fn overrides(&self) -> impl ExactSizeIterator<Item = (&str, &Value)> + '_ {
        self.commands().skip(1)
    }

    /// The commands for the tab's own protocol session, in order.
    #[cfg(test)]
    pub(crate) fn tab_commands(&self) -> &[(String, Value)] {
        &self.tab
    }

    /// The parameters of `Browser.grantPermissions` for a page in the browser
    /// context `context` (`None` for the default one), if the fingerprint
    /// grants any.
    #[must_use]
    pub fn permission_grant(&self, context: Option<&str>) -> Option<Value> {
        let names = self
            .permissions
            .as_ref()
            .filter(|names| !names.is_empty())?;
        let mut params = json!({ "permissions": names });
        if let Some(context) = context {
            params["browserContextId"] = json!(context);
        }
        Some(params)
    }
}

/// Target interface for installing initialization scripts on a page.
pub trait PageScriptTarget {
    /// Installs an initialization script that runs on every new document.
    fn add_init_script(
        &self,
        script: &str,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;
}

impl PageScriptTarget for Page {
    async fn add_init_script(&self, script: &str) -> Result<(), SeleniumBaseError> {
        self.execute(INIT_SCRIPT_COMMAND, json!({ "source": script }))
            .await?;
        Ok(())
    }
}

/// Polls all futures concurrently until every one returns `Ok(())` or the first fails.
///
/// Implemented directly with `std::future::poll_fn` so the `client` feature tier builds with zero
/// extra crate dependencies (such as `futures-util`).
async fn try_join_all_unit<F, E>(futures: Vec<F>) -> Result<(), E>
where
    F: Future<Output = Result<(), E>>,
{
    let mut pending: Vec<Option<Pin<Box<F>>>> = futures
        .into_iter()
        .map(|future| Some(Box::pin(future)))
        .collect();
    let mut remaining = pending.len();
    poll_fn(|context| {
        for slot in &mut pending {
            let Some(future) = slot.as_mut() else {
                continue;
            };
            match future.as_mut().poll(context) {
                Poll::Ready(Ok(())) => {
                    *slot = None;
                    remaining -= 1;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        if remaining == 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Applies a [`StealthPlan`]'s runtime overrides and context permissions to a live CDP [`Page`]
/// without registering the plan's own init script (for callers that already inject a
/// [`StealthScriptBundle`]).
pub(super) async fn apply_plan_overrides(
    page: &Page,
    plan: &StealthPlan,
) -> Result<(), SeleniumBaseError> {
    let mut overrides = plan.overrides();
    if let Some((method, params)) = overrides.next() {
        page.execute(method, params.clone())
            .await
            .map_err(|error| refused(method, &error))?;
    }
    let concurrent: Vec<_> = overrides
        .map(|(method, params)| async move {
            page.execute(method, params.clone())
                .await
                .map(|_| ())
                .map_err(|error| refused(method, &error))
        })
        .collect();
    try_join_all_unit(concurrent).await?;
    grant_plan_permissions(page, plan).await
}

/// Applies a precomputed [`StealthPlan`] to a live CDP [`Page`], pipelining independent overrides
/// after the init script and `Network.enable` complete.
pub(super) async fn apply_plan(page: &Page, plan: &StealthPlan) -> Result<(), SeleniumBaseError> {
    if let Some((method, params)) = plan.commands().next() {
        page.execute(method, params.clone())
            .await
            .map_err(|error| refused(method, &error))?;
    }
    apply_plan_overrides(page, plan).await
}

async fn grant_plan_permissions(page: &Page, plan: &StealthPlan) -> Result<(), SeleniumBaseError> {
    if plan.permission_grant(None).is_none() {
        return Ok(());
    }
    let info = page
        .browser()
        .execute("Target.getTargetInfo", json!({ "targetId": page.id() }))
        .await?;
    let context = info["targetInfo"]["browserContextId"]
        .as_str()
        .map(str::to_owned);
    if let Some(grant) = plan.permission_grant(context.as_deref()) {
        page.browser()
            .execute(PERMISSIONS, grant)
            .await
            .map_err(|error| refused(PERMISSIONS, &error))?;
    }
    Ok(())
}

/// Sends a [`StealthPlan`]'s `Network.enable` followed by its remaining overrides concurrently.
pub(super) async fn send_plan_overrides(
    page: &dyn PageHandle,
    plan: &StealthPlan,
    failure_message: &'static str,
) -> PluginResult<()> {
    let mut overrides = plan.overrides();
    if let Some((method, params)) = overrides.next() {
        page.send(method, params.clone())
            .await
            .inspect_err(|error| {
                tracing::debug!(method, %error, "{failure_message}");
            })?;
    }
    let concurrent: Vec<_> = overrides
        .map(|(method, params)| async move {
            page.send(method, params.clone())
                .await
                .map(|_| ())
                .inspect_err(|error| {
                    tracing::debug!(method, %error, "{failure_message}");
                })
        })
        .collect();
    try_join_all_unit(concurrent).await?;
    let context_id = page.context();
    if let Some(grant) = plan.permission_grant(context_id.as_ref().map(ContextId::as_str)) {
        page.send(PERMISSIONS, grant).await.inspect_err(|error| {
            tracing::debug!(method = PERMISSIONS, %error, "{failure_message}");
        })?;
    }
    Ok(())
}

pub(super) fn family_for_browser(browser: Browser) -> BrowserFamily {
    match browser {
        Browser::Firefox => BrowserFamily::Firefox,
        Browser::Safari => BrowserFamily::Safari,
        _ => BrowserFamily::Chromium,
    }
}

#[cfg(test)]
pub(super) fn family_for_fingerprint(fingerprint: &Fingerprint) -> BrowserFamily {
    let browser_type = fingerprint.browser_type();
    if browser_type.is_gecko() {
        BrowserFamily::Firefox
    } else if browser_type.is_webkit() {
        BrowserFamily::Safari
    } else {
        BrowserFamily::Chromium
    }
}

pub(super) fn worker_overrides_for_fingerprint(fp: &Fingerprint) -> WorkerOverrides {
    let mut ov = WorkerOverrides::new();
    if let Some(ua) = fp.user_agent().as_str() {
        ov = ov.user_agent(ua);
    }
    if let Some(accept_lang) = fp
        .accept_languages()
        .as_str()
        .filter(|langs| !langs.is_empty())
        .or_else(|| fp.languages().as_str().filter(|langs| !langs.is_empty()))
        .or_else(|| fp.locale().as_str())
    {
        ov = ov.accept_language(accept_lang);
    }
    if let Some(lang) = fp.locale().as_str() {
        ov = ov.locale(lang);
    }
    if let Some(platform) = fp.platform().as_str() {
        ov = ov.platform(platform);
    }
    if let Some(cores) = fp.hardware_concurrency().value() {
        ov = ov.hardware_concurrency(*cores);
    }
    if let Some(tz) = fp.timezone().as_str() {
        ov = ov.timezone_id(tz);
    }
    ov
}

/// The error for a command the browser refused while applying an identity.
fn refused(method: &str, error: &SeleniumBaseError) -> SeleniumBaseError {
    SeleniumBaseError::cdp_driver(format!(
        "applying the fingerprint failed at {method}: {error}"
    ))
}
