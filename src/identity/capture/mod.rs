//! Capture: what a real browser shows a page, kept as a [`Fingerprint`].
//!
//! One script ([`CAPTURE_JS`]) reads, inside a page, what a detection
//! script could read: the navigator, the Client Hints, the screen, the time
//! zone, the WebGL strings, the media devices, the battery, the connection, the
//! speech voices, Bluetooth, and a few readings that no setting holds. The two
//! engines run it ([`Page::capture_fingerprint`](seleniumbase_rs::sb_cdp::Page) for the pure
//! CDP engine, `BaseCaseFingerprintExt::capture_fingerprint` for WebDriver with feature `webdriver`)
//! and hand the answer to [`CapturedFingerprint::from_probe`], which maps it in
//! one place, so both engines give the same fingerprint for the same browser.
//!
//! A setting the page answered is a [`Value`](crate::identity::fingerprint::spoof::Spoof::Value),
//! or [`Off`](crate::identity::fingerprint::spoof::Spoof::Off) for an API that is not there. A
//! setting it could not answer stays [`Natural`](crate::identity::fingerprint::spoof::Spoof::Natural),
//! and says why in [`CapturedFingerprint::unmapped`] under `unanswered`. The
//! result is the ordinary v2 [`Fingerprint`], so
//! [`save`](Fingerprint::save) writes the one file format every tool reads.
//!
//! # Examples
//!
//! ```
//! use seleniumbase_rs_stealth::identity::capture::CapturedFingerprint;
//! use serde_json::json;
//!
//! // What the script returned for a page (shortened).
//! let readings = json!({
//!     "version": 1,
//!     "url": "https://example.test/",
//!     "secureContext": true,
//!     "navigator": {
//!         "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
//!         "platform": "Win32",
//!         "language": "en-US",
//!         "languages": ["en-US", "en"],
//!         "hardwareConcurrency": 8,
//!     },
//!     "screen": { "width": 1920, "height": 1080, "devicePixelRatio": 1 },
//!     "intl": { "timeZone": "Europe/Berlin" },
//! });
//!
//! let captured = CapturedFingerprint::from_probe(&readings, "2026-10-18T12:00:00Z")?;
//! assert_eq!(captured.fingerprint.timezone().as_str(), Some("Europe/Berlin"));
//! assert_eq!(captured.fingerprint.core_version(), Some(155));
//! assert_eq!(captured.probe.url, "https://example.test/");
//! # Ok::<(), seleniumbase_rs::SeleniumBaseError>(())
//! ```

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use self::probe::{ProbeMapper, RawProbe};
use super::fingerprint::{Contradiction, Fingerprint, StealthPolicy};
use super::js::capture_js::CAPTURE_JS;
use seleniumbase_rs::error::SeleniumBaseError;

mod probe;
mod raw;
#[cfg(test)]
mod tests;

/// The version of the readings the capture script returns. A reading of another
/// version is refused, not guessed at.
pub const PROBE_VERSION: u64 = 1;

/// The capture script as an expression, for an engine that evaluates one and
/// awaits the promise it gives back (the pure CDP engine).
#[must_use]
pub fn capture_expression() -> String {
    format!("(async function () {{\n{CAPTURE_JS}\n}})()")
}

/// The capture script as WebDriver's *Execute Async Script* takes it: it calls
/// the callback WebDriver hands over as the last argument, with the readings, or
/// with `{ version, failure }` when the script itself threw.
#[must_use]
pub fn capture_async_script() -> String {
    format!(
        "var sbrsDone = arguments[arguments.length - 1];\n\
         (async function () {{\n{CAPTURE_JS}\n}})().then(sbrsDone, function (error) {{\n\
         sbrsDone({{ version: {PROBE_VERSION}, failure: String((error && error.message) || error) }});\n\
         }});",
    )
}

/// The time to record for a capture taken now: RFC 3339, UTC, whole seconds.
#[cfg(any(feature = "client", test))]
pub(crate) fn timestamp() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Where and when a capture was taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeInfo {
    /// The address of the page, as the page itself reports it (after redirects).
    pub url: String,
    /// When the capture was taken, as an RFC 3339 time in UTC.
    pub captured_at: String,
    /// The version of the browser: the full version from the Client Hints when
    /// the browser has them, else the version in its user agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_version: Option<String>,
}

/// What one capture read: the [`Fingerprint`] it maps to, the readings that no
/// setting holds, and where the capture was taken.
///
/// This is a Rust value, not a file format. The file is the fingerprint:
/// [`Fingerprint::save`] writes it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapturedFingerprint {
    /// Every setting the page answered, as a value; the rest stay `Natural`.
    pub fingerprint: Fingerprint,
    /// The readings no setting holds, and the raw readings the consistency rules compare (`media_features` also makes the setting of that name), as the capture script returned them
    /// (their nested keys keep the script's spelling): `secure_context`,
    /// `webdriver`, `plugins_length`, `mime_types_length`, `cookie_enabled`,
    /// `do_not_track`, `pdf_viewer_enabled`, `pixel_depth`, `orientation`, `window`,
    /// `time_zone_offset_minutes`, `intl_locale`, `webgl_info`, `connection_type`,
    /// `permissions`, `canvas_hash`, `audio_hash`, `headless_markers`, and the
    /// surfaces the consistency rules read ([`contradictions`](Self::contradictions)):
    /// `global_privacy_control`, `screen_is_extended`, `time_zone_offsets`,
    /// `intl_locales`, `intl_samples`, `webgl_extensions`, `webgl_limits`, `engine`,
    /// `notification_permission`, `media_features`, `css_media`, `codecs`, `webgpu`,
    /// `keyboard`, `storage`, `features`, `worker`, `frame` and `fonts_seen`. Two more
    /// say what went wrong: `errors` (a reading that threw) and `unanswered`
    /// (a setting the page could not answer, with the reason).
    pub unmapped: Map<String, Value>,
    /// Where and when the capture was taken.
    pub probe: ProbeInfo,
}

struct RawProbeMeta {
    raw: RawProbe,
    browser_version: Option<String>,
    unanswered: Map<String, Value>,
}

impl Fingerprint {
    fn parse_raw_probe(raw: &Value) -> Result<(Self, RawProbeMeta), SeleniumBaseError> {
        if let Some(reason) = raw.get("failure").and_then(Value::as_str) {
            return Err(stealth(format!(
                "the capture script failed in the page: {reason}"
            )));
        }
        match raw.get("version").and_then(Value::as_u64) {
            Some(PROBE_VERSION) => {}
            other => {
                return Err(stealth(format!(
                    "the capture readings are of version {other:?}, and this build reads \
                     version {PROBE_VERSION}"
                )));
            }
        }
        let mut probe = RawProbe::deserialize(raw).map_err(|error| {
            SeleniumBaseError::new(
                seleniumbase_rs::ErrorKind::Stealth {
                    reason: "the capture readings are malformed".to_owned(),
                },
                error,
            )
        })?;
        let browser_version = probe.browser_version();
        let mut unanswered = Map::new();
        let builder = Self::builder().policy(StealthPolicy::balanced());
        let fingerprint = ProbeMapper::new(&mut probe)
            .apply(builder, &mut unanswered)
            .build()?;
        Ok((
            fingerprint,
            RawProbeMeta {
                raw: probe,
                browser_version,
                unanswered,
            },
        ))
    }

    /// Builds a [`Fingerprint`] from a JSON probe captured inside a live browser page.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if `probe` is malformed or cannot be converted into a
    /// coherent [`Fingerprint`].
    pub fn from_capture(probe: &Value) -> Result<Self, SeleniumBaseError> {
        let (fingerprint, _meta) = Self::parse_raw_probe(probe)?;
        Ok(fingerprint)
    }
}

impl CapturedFingerprint {
    /// Maps the readings of the capture script to a fingerprint.
    ///
    /// `captured_at` is the time to record, an RFC 3339 string. The readings are
    /// what [`capture_expression`] or [`capture_async_script`] returned.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Stealth`](seleniumbase_rs::ErrorKind::Stealth) when the script itself failed,
    /// when the readings are of another version than [`PROBE_VERSION`], or when they are not
    /// shaped as the script returns them.
    pub fn from_probe(
        raw: &Value,
        captured_at: impl Into<String>,
    ) -> Result<Self, SeleniumBaseError> {
        let (fingerprint, mut meta) = Fingerprint::parse_raw_probe(raw)?;
        let info = ProbeInfo {
            url: std::mem::take(&mut meta.raw.url),
            captured_at: captured_at.into(),
            browser_version: meta.browser_version,
        };
        Ok(Self {
            fingerprint,
            unmapped: meta.raw.into_unmapped(meta.unanswered),
            probe: info,
        })
    }

    /// The names of the settings the page could not answer, each with the reason.
    ///
    /// A setting that is not in this list and is `Natural` is one that no page
    /// can read (the position, the fonts, the proxy, the WebRTC addresses).
    #[must_use]
    pub fn unanswered(&self) -> Vec<(&str, &str)> {
        self.unmapped
            .get("unanswered")
            .and_then(Value::as_object)
            .map(|reasons| {
                reasons
                    .iter()
                    .map(|(setting, reason)| (setting.as_str(), reason.as_str().unwrap_or("")))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every pair of surfaces of this capture that disagree with each other,
    /// loudest first: the rule, the two surfaces, their two values, the persona
    /// rule they break and why (see [`Contradiction`]).
    ///
    /// The persona is the one this capture's own user agent names, so the
    /// browser is asked whether it agrees with itself, not whether it matches a
    /// fingerprint: [`compare_to`](Fingerprint::compare_to) answers that. A rule
    /// whose readings the capture lacks (a worker a page's policy blocked, an
    /// older reading) says nothing. The rules and the detectors that apply them
    /// are listed in `docs/design/fingerprint_consistency.md`.
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_stealth::identity::capture::CapturedFingerprint;
    /// use serde_json::json;
    ///
    /// // A Windows persona whose WebGPU adapter is Apple's: the GPU gives the Mac away.
    /// let readings = json!({
    ///     "version": 1,
    ///     "url": "https://example.test/",
    ///     "navigator": {
    ///         "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
    ///     },
    ///     "webgl": {
    ///         "supported": true,
    ///         "unmaskedVendor": "Google Inc. (NVIDIA)",
    ///         "unmaskedRenderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ///     },
    ///     "webgpu": { "supported": true, "adapter": true, "vendor": "apple", "architecture": "metal-3" },
    /// });
    /// let captured = CapturedFingerprint::from_probe(&readings, "2026-11-06T12:00:00Z")?;
    ///
    /// let found = captured.contradictions();
    /// assert_eq!(found[0].rule, "webgpu_vs_webgl");
    /// assert_eq!(found[0].severity.as_str(), "high");
    /// assert_eq!(found[0].surfaces, ["webgl.renderer", "webgpu.vendor"]);
    /// # Ok::<(), seleniumbase_rs::SeleniumBaseError>(())
    /// ```
    #[must_use]
    pub fn contradictions(&self) -> Vec<Contradiction> {
        super::fingerprint::consistency::check(&self.fingerprint, &self.unmapped)
    }
}

fn stealth(reason: String) -> SeleniumBaseError {
    SeleniumBaseError::stealth(reason)
}
