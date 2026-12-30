//! WebDriver / `BiDi` helpers for the Firefox browser leg behind the MITM proxy.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::SolveOptions;
use seleniumbase_rs::utilities::retry::{RetryPolicy, poll_until};
use seleniumbase_rs::{BidiNetworkEvent, BrowserSession};
use tokio::sync::mpsc::Receiver;

use crate::identity::fingerprint::BrowserVersion;
use crate::session::cdp;
use crate::session::challenge::detect::{
    ChallengeKind, ProtectionVendor, ResponseView, clearance_cookie, detect,
};
use crate::session::error::SessionError;
use crate::session::http::to_webdriver_cookie;
use crate::session::jar::store::{CookieJar, StoredCookie};

const WEBDRIVER_WIDGET_LOCATE_SCRIPT: &str = r#"
function* roots(root, depth) {
  yield root;
  if (depth > 6) return;
  for (const el of root.querySelectorAll('*')) {
    if (el.shadowRoot) yield* roots(el.shadowRoot, depth + 1);
    if (el.tagName === 'IFRAME') {
      try {
        if (el.contentDocument && el.contentDocument.documentElement) {
          yield* roots(el.contentDocument, depth + 1);
        }
      } catch (_) {}
    }
  }
}
function shown(el) {
  const view = el.ownerDocument && el.ownerDocument.defaultView;
  if (!view) return false;
  const style = view.getComputedStyle(el);
  const r = el.getBoundingClientRect();
  return style.display !== 'none' && style.visibility !== 'hidden' && r.width > 0 && r.height > 0;
}
function viewportRect(el) {
  const b = el.getBoundingClientRect();
  let x = b.left, y = b.top;
  let win = el.ownerDocument.defaultView;
  while (win && win !== win.top && win.frameElement) {
    const f = win.frameElement.getBoundingClientRect();
    x += f.left + win.frameElement.clientLeft;
    y += f.top + win.frameElement.clientTop;
    win = win.parent;
  }
  return { x, y, width: b.width, height: b.height };
}
const groups = [
  ['turnstile', [
    'iframe[src*="challenges.cloudflare.com"]',
    'iframe[id^="cf-chl-widget"]',
    'iframe[title*="Cloudflare security challenge"]',
    '.cf-turnstile', '.cf-turnstile-wrapper', '#turnstile-widget'
  ]],
  ['recaptcha', ['iframe[src*="recaptcha/api2/anchor"]', 'iframe[src*="recaptcha/enterprise/anchor"]']],
  ['hcaptcha', ['iframe[src*="hcaptcha.com"][src*="checkbox"]', 'iframe[data-hcaptcha-widget-id]']],
  ['friendly', ['iframe[src*="friendlycaptcha"]', 'iframe[data--frc-frame-id]', '.frc-captcha']],
  ['datadome', ['iframe[src*="captcha-delivery.com"]']],
  ['perimeterx', ['#px-captcha', '.px-captcha-container']]
];
const all = [...roots(document, 0)];
for (const [kind, sels] of groups) {
  const sel = sels.join(',');
  for (const root of all) {
    for (const el of root.querySelectorAll(sel)) {
      if (!shown(el)) continue;
      if (kind === 'recaptcha' && el.closest && el.closest('.grecaptcha-badge')) continue;
      el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
      const r = viewportRect(el);
      return { kind, x: r.x, y: r.y, width: r.width, height: r.height };
    }
  }
}
return null;
"#;

#[derive(Debug, PartialEq)]
enum WebDriverWidgetKind {
    Checkbox,
    Slider,
    PressHold,
}

#[derive(Debug, PartialEq)]
struct LocatedWidget {
    kind: WebDriverWidgetKind,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

pub(super) async fn firefox_major(session: &BrowserSession) -> Option<u32> {
    let value = session
        .execute_script("return navigator.userAgent;")
        .await
        .ok()?;
    let ua = value.as_str()?;
    BrowserVersion::parse(ua).map(|version| version.major)
}

pub(super) async fn quit_arc_session(
    session: Arc<BrowserSession>,
) -> Result<(), SeleniumBaseError> {
    if let Ok(mut owned) = Arc::try_unwrap(session) {
        owned.quit().await?;
    }
    Ok(())
}

fn urls_match_document(candidate: &str, expected: &str) -> bool {
    candidate == expected || candidate.trim_end_matches('/') == expected.trim_end_matches('/')
}

fn extract_bidi_headers(raw_headers: &[serde_json::Value]) -> Vec<(String, String)> {
    raw_headers
        .iter()
        .filter_map(|entry| {
            let name = entry.get("name")?.as_str()?.to_owned();
            let value_obj = entry.get("value")?;
            let value = match value_obj.get("type").and_then(serde_json::Value::as_str) {
                Some("base64") => {
                    let encoded = value_obj.get("value")?.as_str()?;
                    let decoded = match base64::engine::general_purpose::STANDARD.decode(encoded) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            tracing::debug!(
                                %name,
                                %error,
                                "ignoring invalid base64 BiDi response header value"
                            );
                            return None;
                        }
                    };
                    String::from_utf8_lossy(&decoded).into_owned()
                }
                _ => value_obj
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| value_obj.as_str())?
                    .to_owned(),
            };
            Some((name, value))
        })
        .collect()
}

pub(super) fn drain_matching_response(
    responses: Option<&mut Receiver<BidiNetworkEvent>>,
    target_url: &str,
    current_url: &str,
) -> (u16, Vec<(String, String)>) {
    let Some(rx) = responses else {
        return (0, Vec::new());
    };
    let mut status = 0;
    let mut headers = Vec::new();
    while let Ok(event) = rx.try_recv() {
        let url = event.url();
        if !urls_match_document(url, target_url) && !urls_match_document(url, current_url) {
            continue;
        }
        match &event {
            BidiNetworkEvent::ResponseCompleted(completed) => {
                status = completed.response.status;
                let parsed = extract_bidi_headers(&completed.response.headers);
                if !parsed.is_empty() || headers.is_empty() {
                    headers = parsed;
                }
            }
            BidiNetworkEvent::ResponseStarted(started) => {
                if status == 0 {
                    status = started.response.status;
                }
                if headers.is_empty() {
                    headers = extract_bidi_headers(&started.response.headers);
                }
            }
            _ => {}
        }
    }
    (status, headers)
}

fn parse_located_widget(value: &serde_json::Value) -> Option<LocatedWidget> {
    let kind = match value.get("kind")?.as_str()? {
        "datadome" => WebDriverWidgetKind::Slider,
        "perimeterx" => WebDriverWidgetKind::PressHold,
        "turnstile" | "recaptcha" | "hcaptcha" | "friendly" => WebDriverWidgetKind::Checkbox,
        _ => return None,
    };
    let x = value.get("x")?.as_f64()?;
    let y = value.get("y")?.as_f64()?;
    let width = value.get("width")?.as_f64()?;
    let height = value.get("height")?.as_f64()?;
    if width <= 0.0 || height <= 0.0 || !x.is_finite() || !y.is_finite() {
        return None;
    }
    Some(LocatedWidget {
        kind,
        x,
        y,
        width,
        height,
    })
}

fn round_coord(v: f64) -> i64 {
    if !v.is_finite() {
        return 0;
    }
    let rounded = v.round();
    let mag = Duration::try_from_secs_f64(rounded.abs())
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(i64::MAX);
    if rounded.is_sign_negative() {
        -mag
    } else {
        mag
    }
}

pub(super) async fn solve_widget(
    session: &BrowserSession,
    seed: u64,
    options: &SolveOptions,
) -> Result<(), SessionError> {
    let delta = 80 + (seed % 80);
    if let Err(error) = session
        .execute_script(&format!("window.scrollBy(0, {delta});"))
        .await
    {
        tracing::debug!(%error, "Firefox warm-up scroll failed");
    }

    let raw_widget = match session.execute_script(WEBDRIVER_WIDGET_LOCATE_SCRIPT).await {
        Ok(val) => val,
        Err(error) => {
            tracing::debug!(%error, "WebDriver CAPTCHA probe failed");
            return Ok(());
        }
    };
    let Some(widget) = parse_located_widget(&raw_widget) else {
        return Ok(());
    };
    let Ok(driver) = session.webdriver() else {
        return Ok(());
    };

    let step_ms = 25 + (seed % 25);
    match widget.kind {
        WebDriverWidgetKind::Checkbox => {
            let target_x = round_coord(widget.x + (widget.width * 0.5).min(28.0));
            let target_y = round_coord(widget.y + widget.height * 0.5);
            let pre_x = (target_x - 35).max(1);
            let pre_y = (target_y - 18).max(1);
            if let Err(error) = driver
                .action_chain_with_delay(None, Some(Duration::from_millis(step_ms)))
                .move_to(pre_x, pre_y)
                .move_to(target_x, target_y)
                .click()
                .perform()
                .await
            {
                tracing::debug!(%error, "WebDriver checkbox click failed");
            }
        }
        WebDriverWidgetKind::Slider => {
            let start_x = round_coord(widget.x + (widget.width * 0.5).min(30.0));
            let start_y = round_coord(widget.y + widget.height * 0.5);
            let drag = round_coord((widget.width - 60.0).max(20.0));
            let quarter = drag / 4;
            let remainder = drag - quarter * 3;
            if let Err(error) = driver
                .action_chain_with_delay(None, Some(Duration::from_millis(step_ms + 30)))
                .move_to(start_x, start_y)
                .click_and_hold()
                .move_by_offset(quarter, 1)
                .move_by_offset(quarter, -1)
                .move_by_offset(quarter, 0)
                .move_by_offset(remainder, 0)
                .release()
                .perform()
                .await
            {
                tracing::debug!(%error, "WebDriver slider drag failed");
            }
        }
        WebDriverWidgetKind::PressHold => {
            let center_x = round_coord(widget.x + widget.width * 0.5);
            let center_y = round_coord(widget.y + widget.height * 0.5);
            let pre_x = (center_x - 24).max(1);
            let pre_y = (center_y - 16).max(1);
            let max_hold = options.verify_timeout_allowed() / 2;
            let desired_hold = Duration::from_millis(4200 + (seed % 1800));
            let hold = desired_hold.min(max_hold);
            if let Err(error) = driver
                .action_chain_with_delay(None, Some(Duration::from_millis(step_ms)))
                .move_to(pre_x, pre_y)
                .move_to(center_x, center_y)
                .click_and_hold()
                .perform()
                .await
            {
                tracing::debug!(%error, "WebDriver press-and-hold start failed");
                return Ok(());
            }
            tokio::time::sleep(hold).await;
            if let Err(error) = driver.action_chain().release().perform().await {
                tracing::debug!(%error, "WebDriver press-and-hold release failed");
            }
        }
    }
    Ok(())
}

pub(super) async fn flush_matching_cookies(
    session: &BrowserSession,
    pending: &mut CookieJar,
    current_url: &str,
) -> Result<usize, SessionError> {
    if pending.is_empty() {
        return Ok(0);
    }
    let Ok(parsed) = url::Url::parse(current_url) else {
        return Ok(0);
    };
    let Some(host) = parsed.host_str() else {
        return Ok(0);
    };
    let host_lower = host.to_ascii_lowercase();
    let mut applied = 0_usize;
    for cookie in pending.cookies() {
        if cookie_matches_host(cookie, &host_lower) {
            let wd_cookie = to_webdriver_cookie(cookie);
            session.add_cookie(&wd_cookie).await?;
            applied += 1;
        }
    }
    if applied > 0 {
        pending.retain(|cookie| !cookie_matches_host(cookie, &host_lower));
    }
    Ok(applied)
}

fn cookie_matches_host(cookie: &StoredCookie, host_lower: &str) -> bool {
    if cookie.host_only {
        host_lower == cookie.domain
    } else {
        host_lower == cookie.domain
            || host_lower
                .strip_suffix(&cookie.domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

pub(super) async fn clearance_value(
    session: &BrowserSession,
    vendor: Option<ProtectionVendor>,
) -> Result<Option<String>, SessionError> {
    let Some(name) = vendor.and_then(clearance_cookie) else {
        return Ok(None);
    };
    let cookies = session.cookies().await?;
    Ok(cookies
        .into_iter()
        .find(|cookie| cookie.name == name && !cookie.value.is_empty())
        .map(|cookie| cookie.value))
}

pub(super) async fn wait_for_clearance(
    session: &BrowserSession,
    vendor: Option<ProtectionVendor>,
    stale: Option<&str>,
    timeout: Duration,
) -> Result<bool, SessionError> {
    let polled = poll_until(
        timeout,
        RetryPolicy::every(cdp::CLEARANCE_POLL_INTERVAL),
        || async {
            match is_cleared(session, vendor, stale).await {
                Ok(false) => None,
                Ok(true) => Some(Ok(())),
                Err(error) => Some(Err(error)),
            }
        },
    )
    .await;
    polled.transpose().map(|done| done.is_some())
}

pub(super) async fn is_cleared(
    session: &BrowserSession,
    vendor: Option<ProtectionVendor>,
    stale: Option<&str>,
) -> Result<bool, SessionError> {
    if vendor.and_then(clearance_cookie).is_some() {
        let Some(fresh) = clearance_value(session, vendor).await? else {
            return Ok(false);
        };
        if stale != Some(fresh.as_str()) {
            return Ok(true);
        }
    }
    let body = session.page_source().await?;
    let seen = detect(&ResponseView {
        url: "",
        status: 0,
        headers: &[],
        body: &body,
    });
    Ok(seen.kind == ChallengeKind::Clear)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extract_bidi_headers_decodes_string_and_base64_headers() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("challenge");
        let raw = vec![
            json!({
                "name": "cf-mitigated",
                "value": { "type": "base64", "value": encoded }
            }),
            json!({
                "name": "x-datadome",
                "value": { "type": "string", "value": "protected" }
            }),
            json!({
                "name": "x-iinfo",
                "value": { "type": "string", "value": "12-3456" }
            }),
        ];
        assert_eq!(
            extract_bidi_headers(&raw),
            vec![
                ("cf-mitigated".to_owned(), "challenge".to_owned()),
                ("x-datadome".to_owned(), "protected".to_owned()),
                ("x-iinfo".to_owned(), "12-3456".to_owned()),
            ]
        );
    }

    #[test]
    fn parse_located_widget_maps_kinds_and_rejects_empty_boxes() {
        assert_eq!(
            parse_located_widget(&json!({
                "kind": "perimeterx",
                "x": 100.0,
                "y": 200.0,
                "width": 260.0,
                "height": 60.0
            })),
            Some(LocatedWidget {
                kind: WebDriverWidgetKind::PressHold,
                x: 100.0,
                y: 200.0,
                width: 260.0,
                height: 60.0,
            })
        );
        assert_eq!(
            parse_located_widget(&json!({
                "kind": "datadome",
                "x": 10.0,
                "y": 20.0,
                "width": 220.0,
                "height": 40.0
            }))
            .map(|w| w.kind),
            Some(WebDriverWidgetKind::Slider)
        );
        assert_eq!(
            parse_located_widget(&json!({
                "kind": "turnstile",
                "x": 10.0,
                "y": 20.0,
                "width": 0.0,
                "height": 40.0
            })),
            None
        );
    }
}
