//! Helpers over `sb_cdp` that navigate, detect the page, apply the locale, and move cookies and clearances.
//!
//! Each helper takes the [`Page`] it works on and nothing else, and reads no clock: a function that
//! needs the time takes `now` in seconds since the Unix epoch. They never switch on a protocol
//! domain a page can feel (see `tests/sb_cdp_domain_hygiene.rs`); the one domain they enable is
//! `Network`, which the fingerprint of the browser enables as well.
//!
//! - [`goto_with_response`] navigates and returns what the server answered the main frame.
//! - [`detect_page`] reads the rendered page and decides whether it is a challenge.
//! - [`ProxyLocale`] and [`apply_locale`] make a tab speak the language and keep the time zone of
//!   the country its egress is in.
//! - [`export_cookies`] and [`import_cookies`] move cookies between the browser and a
//!   [`CookieJar`]; [`capture_session`] and [`restore_session`] do the same for a whole login.
//! - [`solve_widget`] attempts the CAPTCHA widget of a page; [`wait_for_clearance`] waits for a
//!   solved challenge to show in the browser.

use std::time::Duration;

use serde_json::{Value, json};

use crate::identity::fingerprint::Fingerprint;
use crate::network::proxy::geo::{GeoError, GeoResolver, Locale, LocaleExt, placed_in};
use crate::network::proxy::redact::RedactedUrl;
use crate::network::proxy::route::ProxyRoute;
use crate::session::challenge::detect::{
    ChallengeKind, Detection, ProtectionVendor, ResponseView, clearance_cookie, detect,
};
use crate::session::error::SessionError;
use crate::session::jar::store::{CookieJar, site_of};
use seleniumbase_rs::ErrorKind;
use seleniumbase_rs::sb_cdp::human::behavior::Behavior;
use seleniumbase_rs::sb_cdp::{Button, CdpEvent, Page, Point, Session, SolveOptions};
use seleniumbase_rs::utilities::retry::{RetryPolicy, poll_until};
use seleniumbase_rs::utils::urls::normalize_page_url;

#[cfg(test)]
pub(crate) mod testkit;
#[cfg(test)]
mod tests;

/// How often a wait for a clearance looks at the browser again.
pub const CLEARANCE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// How far the pointer warm-up scrolls the page, in CSS pixels.
const WARM_UP_SCROLL_PIXELS: f64 = 60.0;

/// The protocol event that carries the answer to a request.
const RESPONSE_EVENT: &str = "Network.responseReceived";

/// The resource type of a navigation, as the protocol names it.
const DOCUMENT_TYPE: &str = "Document";

/// Why a URL the browser cannot load is refused, without echoing it.
const INVALID_URL: &str = "the URL is not valid";

/// What the server answered the main frame of a navigation.
#[derive(Clone, PartialEq, Eq)]
pub struct NavResponse {
    /// The URL that answered, after redirects.
    pub url: String,
    /// The HTTP status, or `0` when the browser reported no response (a download, say).
    pub status: u16,
    /// The response headers as (name, value) pairs; a header sent twice appears twice.
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for NavResponse {
    /// The URL redacted and the headers counted: a header can carry a cookie.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NavResponse")
            .field("url", &RedactedUrl::new(&self.url))
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .finish()
    }
}

/// The page as the browser rendered it, with the verdict on it.
#[derive(Clone, Debug)]
pub struct PageSnapshot {
    /// Whether the page is a challenge, and the evidence.
    pub detection: Detection,
    /// The page HTML, scripts' changes included.
    pub body: String,
}

/// Navigates `page` to `url` and returns what the server answered the main frame.
///
/// The load is awaited as [`Page::goto`] awaits it. Of the `Document` responses of the page's own
/// frame the last one is kept, so a redirect chain gives its end. When the browser reports none, the
/// result has status `0` and the URL asked for.
///
/// # Errors
///
/// Returns [`SessionError::Navigation`] (the URL redacted) when the browser cannot load the page, and
/// [`SessionError::Browser`] for any other protocol failure.
pub async fn goto_with_response(page: &Page, url: &str) -> Result<NavResponse, SessionError> {
    let url = normalize_page_url(url).map_err(|_error| SessionError::Navigation {
        url: RedactedUrl::new(url),
        reason: INVALID_URL.to_owned(),
    })?;
    page.execute("Network.enable", json!({})).await?;
    let mut events = page.events();
    let mut seen = None;
    {
        let navigation = page.goto(&url);
        tokio::pin!(navigation);
        loop {
            tokio::select! {
                biased;
                result = &mut navigation => {
                    result?;
                    break;
                }
                Some(event) = events.next() => note_response(page.id(), &event, &mut seen),
            }
        }
    }
    while let Ok(Some(event)) = tokio::time::timeout(Duration::ZERO, events.next()).await {
        note_response(page.id(), &event, &mut seen);
    }
    Ok(seen.unwrap_or(NavResponse {
        url,
        status: 0,
        headers: Vec::new(),
    }))
}

/// Reads the rendered page and decides whether it is a challenge, using the status and headers of
/// `response`.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the page cannot be read.
pub async fn detect_page(
    page: &Page,
    response: &NavResponse,
) -> Result<PageSnapshot, SessionError> {
    let body = page.content().await?;
    let detection = detect(&ResponseView {
        url: &response.url,
        status: response.status,
        headers: &response.headers,
        body: &body,
    });
    Ok(PageSnapshot { detection, body })
}

/// The locale and time zone an egress puts a tab in.
#[derive(Clone, Debug)]
pub struct ProxyLocale {
    /// The locale of the egress country.
    pub locale: &'static Locale,
    /// The IANA time zone: the resolver's when it knew one, else the locale's.
    pub timezone: String,
}

impl ProxyLocale {
    /// Asks `resolver` where `egress` is and finds the locale of that country.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Geo`] when the egress has no country or the country has no locale.
    pub async fn resolve(
        resolver: &dyn GeoResolver,
        egress: &ProxyRoute,
    ) -> Result<Self, SessionError> {
        let info = resolver.resolve(egress).await?;
        let locale = Locale::for_country(info.country).ok_or(GeoError::NoLocale(info.country))?;
        Ok(Self {
            locale,
            timezone: info.timezone.unwrap_or_else(|| locale.timezone.to_owned()),
        })
    }

    /// The fingerprint `fingerprint` becomes in this locale: its language, `Accept-Language`,
    /// time zone and position are this locale's, with the time zone this egress reported, and
    /// every other setting is kept. `fingerprint` is left as it was. See
    /// [`LocaleExt::localize`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Fingerprint`] when the changed settings do not build into a
    /// fingerprint, which a fingerprint that was built before does not cause.
    pub fn localize(&self, fingerprint: &Fingerprint) -> Result<Fingerprint, SessionError> {
        Ok(placed_in(
            self.locale.tag,
            self.locale.accept_language(),
            self.locale.latitude,
            self.locale.longitude,
            &self.timezone,
            fingerprint,
        )?)
    }
}

/// Makes `page` report the locale and time zone of `placed` over the protocol, for the documents it
/// loads from now on.
///
/// This changes `Intl` and the time zone as the browser reports them. The `Accept-Language` header
/// and `navigator.languages` of a tab come from the fingerprint the browser was launched with. A
/// tab of a browser launched with a fingerprint also has a script written into each document that
/// sets the time zone itself, and that script runs after this override: such a tab keeps the time
/// zone of its fingerprint. The browser scraper therefore starts the browser again for an egress in
/// another country; this function serves a tab that has no fingerprint script.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser refuses an override.
pub async fn apply_locale(page: &Page, placed: &ProxyLocale) -> Result<(), SessionError> {
    let emulation = page.emulation();
    tokio::try_join!(
        emulation.locale(placed.locale.tag),
        emulation.timezone(&placed.timezone),
    )?;
    Ok(())
}

/// The cookies of the tab's browser context, as a jar. Cookies the jar would refuse are left out.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be queried.
pub async fn export_cookies(page: &Page, now: u64) -> Result<CookieJar, SessionError> {
    Ok(CookieJar::from_cdp(&page.cookies().all().await?, now))
}

/// Sets the unexpired cookies of `jar` in the tab's browser context and returns how many.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser refuses them.
pub async fn import_cookies(page: &Page, jar: &CookieJar, now: u64) -> Result<usize, SessionError> {
    let cookies = jar.to_cdp(now);
    if !cookies.is_empty() {
        page.cookies().set(&cookies).await?;
    }
    Ok(cookies.len())
}

/// The value of the clearance cookie of `vendor` in the tab's browser context, when there is one.
/// A vendor without such a cookie gives `None`.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be queried.
pub async fn clearance_value(
    page: &Page,
    vendor: Option<ProtectionVendor>,
) -> Result<Option<String>, SessionError> {
    let Some(name) = vendor.and_then(clearance_cookie) else {
        return Ok(None);
    };
    let cookies = page.cookies().all().await?;
    Ok(cookies
        .into_iter()
        .find(|cookie| cookie.name == name && !cookie.value.is_empty())
        .map(|cookie| cookie.value))
}

/// Waits until a solved challenge shows in the browser, for at most `timeout`.
///
/// For a vendor with a clearance cookie the wait ends when that cookie holds a value other than
/// `stale` (the value read before the solve), or holds the same value while the page no longer
/// shows a challenge (a script that set the cookie while the page loaded). A vendor without a
/// clearance cookie ends when the page no longer shows a challenge. Returns whether that
/// happened in time.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be queried.
pub async fn wait_for_clearance(
    page: &Page,
    vendor: Option<ProtectionVendor>,
    stale: Option<&str>,
    timeout: Duration,
) -> Result<bool, SessionError> {
    let polled = poll_until(
        timeout,
        RetryPolicy::every(CLEARANCE_POLL_INTERVAL),
        || async {
            match is_cleared(page, vendor, stale).await {
                Ok(false) => None,
                Ok(true) => Some(Ok(())),
                Err(error) => Some(Err(error)),
            }
        },
    )
    .await;
    polled.transpose().map(|done| done.is_some())
}

/// Whether one look at the browser shows a solved challenge. See [`wait_for_clearance`].
pub(crate) async fn is_cleared(
    page: &Page,
    vendor: Option<ProtectionVendor>,
    stale: Option<&str>,
) -> Result<bool, SessionError> {
    if vendor.and_then(clearance_cookie).is_some() {
        let Some(fresh) = clearance_value(page, vendor).await? else {
            return Ok(false);
        };
        if stale != Some(fresh.as_str()) {
            return Ok(true);
        }
        // A challenge script that ran while the page loaded sets its cookie before the caller
        // reads the "stale" value, so an unchanged cookie is cleared too once the page no longer
        // shows a challenge.
    }
    let body = page.content().await?;
    let seen = detect(&ResponseView {
        url: "",
        status: 0,
        headers: &[],
        body: &body,
    });
    Ok(seen.kind == ChallengeKind::Clear)
}

/// Captures the cookies of the tab's browser context and the local storage of the tab's origin as a
/// [`Session`], the way a pool lease saves its login.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be queried.
pub async fn capture_session(page: &Page) -> Result<Session, SessionError> {
    let cookies_handle = page.cookies();
    let (cookies, origin): (_, String) =
        tokio::try_join!(cookies_handle.all(), page.evaluate_as("location.origin"),)?;
    let mut session = Session::new(cookies);
    if origin.starts_with("http") {
        let entries = page.local_storage().entries().await?;
        if !entries.is_empty() {
            session = session
                .into_builder()
                .local_storage(origin, entries)
                .build();
        }
    }
    Ok(session)
}

/// Puts a [`Session`] into the tab: its unexpired cookies, and its local storage when the tab is on
/// the origin it was captured from.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser refuses.
pub async fn restore_session(page: &Page, session: Session, now: f64) -> Result<(), SessionError> {
    let session = session.without_expired(now);
    page.cookies().set(session.cookies()).await?;
    if let Some(origin) = session.origin()
        && !session.local_storage().is_empty()
    {
        let here: String = page.evaluate_as("location.origin").await?;
        if here == origin {
            let entries: Vec<(&str, &str)> = session
                .local_storage()
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            let payload = serde_json::to_string(&entries)
                .map_err(seleniumbase_rs::SeleniumBaseError::from)?;
            let script = format!(
                "(() => {{ for (const [key, value] of {payload}) {{ window.localStorage.setItem(key, value); }} }})()"
            );
            page.evaluate(&script).await?;
        }
    }
    Ok(())
}

/// Lets the pointer arrive on the page the way a person's would.
///
/// The pointer is placed somewhere plausible and the page is scrolled a little, with the pace of
/// [`Page::human`]. It is cosmetic, so a failure is logged and does not stop the caller.
pub async fn human_warm_up(page: &Page, seed: u64) {
    let behavior = match Behavior::builder().seed(seed).build() {
        Ok(behavior) => behavior,
        Err(error) => {
            tracing::debug!(%error, "no human behavior could be built for the warm-up");
            return;
        }
    };
    if let Err(error) = page.human(behavior).scroll_by(WARM_UP_SCROLL_PIXELS).await {
        tracing::debug!(%error, "the pointer warm-up failed");
    }
}

const DEFAULT_PRESS_HOLD_SEED: u64 = 0x5058_484F_4C44_0001;
const PX_HOLD_BASE_MS: u64 = 4200;
const PX_HOLD_JITTER_MS: u64 = 1800;

const PERIMETERX_LOCATE_SCRIPT: &str = r"
(() => {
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
  for (const root of roots(document, 0)) {
    for (const el of root.querySelectorAll('#px-captcha, .px-captcha-container')) {
      const view = el.ownerDocument && el.ownerDocument.defaultView;
      if (!view) continue;
      const style = view.getComputedStyle(el);
      const r = el.getBoundingClientRect();
      if (style.display === 'none' || style.visibility === 'hidden' || r.width <= 0 || r.height <= 0) {
        continue;
      }
      el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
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
  }
  return null;
})()
";

fn px_press_target(value: &Value, seed: u64) -> Option<(Point, f64)> {
    let x = value.get("x")?.as_f64()?;
    let y = value.get("y")?.as_f64()?;
    let width = value.get("width")?.as_f64()?;
    let height = value.get("height")?.as_f64()?;
    if width <= 0.0 || height <= 0.0 || !x.is_finite() || !y.is_finite() {
        return None;
    }
    let jitter_x =
        (f64::from(u8::try_from(seed & 0x0f).unwrap_or(0)) - 7.5).clamp(-width * 0.2, width * 0.2);
    let jitter_y = (f64::from(u8::try_from((seed >> 4) & 0x0f).unwrap_or(0)) - 7.5)
        .clamp(-height * 0.2, height * 0.2);
    let target = Point {
        x: (x + width * 0.5 + jitter_x).clamp(x + 2.0, x + width - 2.0),
        y: (y + height * 0.5 + jitter_y).clamp(y + 2.0, y + height - 2.0),
    };
    Some((target, width.min(height)))
}

/// Attempts a `PerimeterX` `#px-captcha` press-and-hold interaction along a humanized pointer
/// path when the container is present on `page`.
///
/// Returns `Ok(true)` if `#px-captcha` was located and held, or `Ok(false)` when no visible
/// `PerimeterX` container exists.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be read or refuses mouse input.
pub async fn solve_perimeterx_press_and_hold(
    page: &Page,
    seed: u64,
    options: &SolveOptions,
) -> Result<bool, SessionError> {
    let located = page.evaluate(PERIMETERX_LOCATE_SCRIPT).await?;
    let Some((target, tolerance)) = px_press_target(&located, seed) else {
        return Ok(false);
    };
    if let Ok(behavior) = Behavior::builder().seed(seed).build()
        && let Err(error) = page.human(behavior).move_to(target, tolerance).await
    {
        tracing::debug!(%error, "PerimeterX human pointer approach failed");
    }
    let max_hold = options.verify_timeout_allowed() / 2;
    let desired = Duration::from_millis(PX_HOLD_BASE_MS + (seed % PX_HOLD_JITTER_MS));
    let hold = desired.min(max_hold);
    let mouse = page.mouse();
    mouse.down(target, Button::Left).await?;
    tokio::time::sleep(hold).await;
    mouse.up(target, Button::Left).await?;
    Ok(true)
}

/// Attempts the CAPTCHA widget the page shows, including `PerimeterX` `#px-captcha` press-and-hold
/// when no core checkbox/slider widget matched.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be read or refuses the input.
pub async fn solve_widget(page: &Page, options: &SolveOptions) -> Result<(), SessionError> {
    solve_widget_with_seed(page, DEFAULT_PRESS_HOLD_SEED, options).await
}

/// Like [`solve_widget`], using `seed` to humanize pointer timing and landing offsets for
/// `PerimeterX` press-and-hold gestures.
///
/// # Errors
///
/// Returns [`SessionError::Browser`] when the browser cannot be read or refuses the input.
pub async fn solve_widget_with_seed(
    page: &Page,
    seed: u64,
    options: &SolveOptions,
) -> Result<(), SessionError> {
    let solved_core = match page.solve_captcha_with(options).await {
        Ok(Some(solved)) => {
            tracing::debug!(%solved, "the CAPTCHA widget was attempted");
            true
        }
        Ok(None) => false,
        Err(error) => match error.kind() {
            ErrorKind::Captcha {
                captcha,
                attempts,
                reason,
            } => {
                tracing::debug!(
                    %captcha,
                    attempts = *attempts,
                    %reason,
                    "the CAPTCHA widget did not clear"
                );
                true
            }
            _ => return Err(error.into()),
        },
    };
    if !solved_core {
        if solve_perimeterx_press_and_hold(page, seed, options).await? {
            tracing::debug!("the PerimeterX press-and-hold widget was attempted");
        } else {
            tracing::debug!("the page shows no CAPTCHA widget");
        }
    }
    Ok(())
}

/// Reads the answer to the main-frame navigation out of one protocol event.
///
/// Matches `frameId` against `main_frame` because a tab's main frame shares
/// its target ID.
fn note_response(main_frame: &str, event: &CdpEvent, seen: &mut Option<NavResponse>) {
    if event.method != RESPONSE_EVENT {
        return;
    }
    let params = &event.params;
    let ours = params["frameId"].as_str() == Some(main_frame);
    if !ours || params["type"].as_str() != Some(DOCUMENT_TYPE) {
        return;
    }
    let response = &params["response"];
    *seen = Some(NavResponse {
        url: response["url"].as_str().unwrap_or_default().to_owned(),
        status: response["status"]
            .as_u64()
            .and_then(|status| u16::try_from(status).ok())
            .unwrap_or(0),
        headers: headers_of(&response["headers"]),
    });
}

/// The headers of a protocol `Headers` object as pairs.
///
/// Splits values on `\n` because CDP joins repeated header values with newlines.
fn headers_of(headers: &Value) -> Vec<(String, String)> {
    let Some(map) = headers.as_object() else {
        return Vec::new();
    };
    map.iter()
        .flat_map(|(name, value)| {
            value
                .as_str()
                .unwrap_or_default()
                .split('\n')
                .map(move |part| (name.clone(), part.to_owned()))
        })
        .collect()
}

/// Why a URL with no host is refused.
const NO_HOST: &str = "the URL has no host";

/// A page to fetch: the normalized URL, the site it belongs to, and its redacted form.
pub(in crate::session) struct Target {
    pub(in crate::session) url: String,
    pub(in crate::session) site: String,
    pub(in crate::session) redacted: RedactedUrl,
}

impl Target {
    /// Normalizes `raw` as a navigable page URL and extracts its site key and redacted form.
    pub(in crate::session) fn parse(raw: &str) -> Result<Self, SessionError> {
        let refused = |reason: &str| SessionError::Navigation {
            url: RedactedUrl::new(raw),
            reason: reason.to_owned(),
        };
        let url = normalize_page_url(raw).map_err(|_error| refused(INVALID_URL))?;
        let parsed = url::Url::parse(&url).map_err(|_error| refused(INVALID_URL))?;
        let host = parsed.host_str().ok_or_else(|| refused(NO_HOST))?;
        let site = site_of(host).unwrap_or_else(|| host.to_ascii_lowercase());
        Ok(Self {
            redacted: RedactedUrl::new(&url),
            url,
            site,
        })
    }
}
