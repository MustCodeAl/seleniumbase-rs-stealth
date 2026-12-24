use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::identity::fingerprint::{BrowserType, Fingerprint, OsType};

/// How loudly a detector reacts to a contradiction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// A quiet preference or a value few detectors read.
    Low,
    /// A value several detectors read, or one that only sometimes differs.
    Medium,
    /// A value that names the other machine, or that every detector reads.
    High,
}

impl Severity {
    /// The word a report prints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Two surfaces of one capture that disagree.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Contradiction {
    /// The rule, a short stable name such as `webgpu_vs_webgl`.
    pub rule: &'static str,
    /// How loudly a detector reacts.
    pub severity: Severity,
    /// The two surfaces, as a page reads them (`webgl.renderer`, `webgpu.vendor`).
    pub surfaces: [String; 2],
    /// What each surface says.
    pub values: [Value; 2],
    /// The persona rule the two break.
    pub persona: String,
    /// Why that is a contradiction, in one sentence.
    pub reason: String,
}

impl Contradiction {
    /// Every rule [`CapturedFingerprint::contradictions`](crate::identity::capture::CapturedFingerprint::contradictions) applies, by the name a
    /// `Contradiction` carries in [`rule`](Self::rule), grouped by the part of
    /// the capture each one reads.
    ///
    /// A test keeps the list equal to the rules the checker fires, so a client
    /// that wants to list the rules, or to know which ones it has handled, can
    /// rely on it. `api_present_vs_persona` is an API the persona never has
    /// that the page shows (the evasions remove it); `api_missing_vs_persona`
    /// is an API the persona always has that the host's browser lacks (a limit
    /// of the host).
    pub const RULES: [&'static str; 38] = [
        "webgpu_vs_webgl",
        "webgpu_vs_os",
        "webgl_vs_os",
        "worker_vs_window",
        "frame_vs_window",
        "headless_screen",
        "window_vs_screen",
        "no_taskbar",
        "viewport_is_screen",
        "pixel_ratio_vs_device",
        "media_pointer_vs_device",
        "color_gamut_vs_os",
        "forced_colors_vs_os",
        "media_query_lie",
        "codecs_disagree",
        "codecs_vs_browser",
        "fonts_vs_os",
        "api_present_vs_persona",
        "api_missing_vs_persona",
        "plugins_vs_device",
        "pdf_viewer_vs_plugins",
        "touch_vs_device",
        "language_vs_languages",
        "intl_vs_language",
        "offset_vs_zone",
        "platform_vs_user_agent",
        "client_hints_vs_user_agent",
        "brand_vs_client_hints",
        "voices_vs_os",
        "speech_voices_vs_os",
        "keyboard_vs_locale",
        "webgl_extensions_vs_renderer",
        "storage_quota_vs_device",
        "battery_shape",
        "vendor_vs_user_agent",
        "product_sub_vs_user_agent",
        "engine_vs_user_agent",
        "webdriver",
    ];
}

impl fmt::Display for Contradiction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {} is {} but {} is {}: {}. {}",
            self.rule,
            self.severity,
            self.surfaces[0],
            self.values[0],
            self.surfaces[1],
            self.values[1],
            self.persona,
            self.reason
        )
    }
}

/// The identity a capture claims, read from its own user agent.
pub(super) struct Persona {
    pub(super) os: OsType,
    pub(super) browser: BrowserType,
    pub(super) mobile: bool,
    pub(super) chrome_major: Option<u32>,
    pub(super) user_agent: String,
}

impl Persona {
    pub(super) fn of(fp: &Fingerprint) -> Self {
        let user_agent = fp.user_agent().as_str().unwrap_or("").to_owned();
        let os = fp.os_type();
        Self {
            os,
            browser: fp.browser_type(),
            mobile: os.is_mobile() || user_agent.contains(" Mobile"),
            chrome_major: fp.core_version(),
            user_agent,
        }
    }

    pub(super) fn os_name(&self) -> &'static str {
        match self.os {
            OsType::Windows => "Windows",
            OsType::Macos => "macOS",
            OsType::Linux => "Linux",
            OsType::Android => "Android",
            OsType::Ios => "iOS",
        }
    }

    pub(super) fn browser_name(&self) -> &'static str {
        match self.browser {
            BrowserType::Chromium => "Chromium",
            BrowserType::Firefox => "Firefox",
            BrowserType::Safari | BrowserType::MobileSafari => "Safari",
        }
    }

    pub(super) fn describe(&self) -> String {
        format!(
            "a {} {} on {}",
            if self.mobile { "mobile" } else { "desktop" },
            self.browser_name(),
            self.os_name()
        )
    }
}

/// A reading under `unmapped`, followed along `path` (`worker.webgl.vendor`).
pub(super) fn at<'a>(readings: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut current = readings.get(parts.next()?)?;
    for part in parts {
        current = current.get(part)?;
    }
    Some(current)
}

pub(super) fn text<'a>(readings: &'a Map<String, Value>, path: &str) -> Option<&'a str> {
    at(readings, path)?.as_str()
}

pub(super) fn number(readings: &Map<String, Value>, path: &str) -> Option<f64> {
    at(readings, path)?.as_f64()
}

pub(super) fn flag(readings: &Map<String, Value>, path: &str) -> Option<bool> {
    at(readings, path)?.as_bool()
}

/// Whether an optional reading answered (`{ supported: false }` and
/// `{ unknown: ... }` did not).
pub(super) fn answered(readings: &Map<String, Value>, key: &str) -> bool {
    at(readings, key).is_some_and(|value| {
        value.is_object()
            && value.get("supported") != Some(&json!(false))
            && value.get("unknown").is_none()
    })
}

/// The builder of one list of contradictions.
pub(super) struct Findings {
    pub(super) list: Vec<Contradiction>,
}

impl Findings {
    pub(super) fn push(
        &mut self,
        rule: &'static str,
        severity: Severity,
        surfaces: [&str; 2],
        values: [Value; 2],
        persona: impl Into<String>,
        reason: impl Into<String>,
    ) {
        self.list.push(Contradiction {
            rule,
            severity,
            surfaces: [surfaces[0].to_owned(), surfaces[1].to_owned()],
            values,
            persona: persona.into(),
            reason: reason.into(),
        });
    }
}

/// Whether a WebGL renderer string names a phone GPU (`Adreno`, `Mali`,
/// `PowerVR`), which compresses textures with ETC and ASTC and never with the
/// desktop formats (S3TC, BPTC, RGTC).
pub(crate) fn is_mobile_gpu(renderer: &str) -> bool {
    ["Adreno", "Mali", "PowerVR"]
        .iter()
        .any(|needle| renderer.contains(needle))
}

/// The maker a WebGL vendor or renderer string names, in the word WebGPU uses.
pub(crate) fn gpu_maker(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    [
        ("swiftshader", "google"),
        ("apple", "apple"),
        ("nvidia", "nvidia"),
        ("geforce", "nvidia"),
        ("radeon", "amd"),
        ("amd", "amd"),
        ("ati ", "amd"),
        ("intel", "intel"),
        ("adreno", "qualcomm"),
        ("qualcomm", "qualcomm"),
        ("mali", "arm"),
        ("arm", "arm"),
        ("powervr", "imgtec"),
        ("llvmpipe", "mesa"),
        ("mesa", "mesa"),
    ]
    .into_iter()
    .find(|(needle, _)| lower.contains(needle))
    .map(|(_, maker)| maker)
}

/// The WebGPU `architecture` Chrome reports for the GPU a WebGL renderer
/// string names, in the words Dawn uses (`lovelace`, `rdna-3`, `gen-12-lp`,
/// `metal-3`, `adreno-7xx`, `valhall`). Empty for a family this crate cannot
/// place, which is also what Chrome reports for a GPU it cannot.
#[cfg(feature = "client")]
pub(crate) fn gpu_architecture(renderer: &str) -> &'static str {
    let lower = renderer
        .to_ascii_lowercase()
        .replace("(r)", "")
        .replace("(tm)", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let has = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));
    match gpu_maker(renderer) {
        Some("nvidia") => {
            if has(&["rtx 40"]) {
                "lovelace"
            } else if has(&["rtx 30"]) {
                "ampere"
            } else if has(&["rtx 20", "gtx 16"]) {
                "turing"
            } else if has(&["gtx 10"]) {
                "pascal"
            } else {
                ""
            }
        }
        Some("amd") => {
            if has(&["rx 7"]) {
                "rdna-3"
            } else if has(&["rx 6"]) {
                "rdna-2"
            } else if has(&["rx 5"]) {
                "rdna-1"
            } else if has(&["vega"]) {
                "gcn-5"
            } else {
                ""
            }
        }
        Some("intel") => {
            if has(&["arc"]) {
                "gen-12-hp"
            } else if has(&["iris xe", "uhd graphics 7"]) {
                "gen-12-lp"
            } else if has(&["uhd graphics 6", "hd graphics 6", "iris plus"]) {
                "gen-9"
            } else {
                ""
            }
        }
        Some("apple") => "metal-3",
        Some("qualcomm") => {
            if has(&["adreno 7"]) {
                "adreno-7xx"
            } else if has(&["adreno 6"]) {
                "adreno-6xx"
            } else {
                ""
            }
        }
        Some("arm") => {
            if has(&["mali-g7", "immortalis"]) {
                "valhall"
            } else if has(&["mali-g5", "mali-g3"]) {
                "bifrost"
            } else {
                ""
            }
        }
        _ => "",
    }
}

/// The WebGL renderer and vendor of a capture, unmasked when the browser gave
/// them.
pub(super) fn webgl_strings(fp: &Fingerprint) -> Option<(String, String)> {
    let gl = fp.webgl().value()?;
    Some((
        gl.vendor.clone().unwrap_or_default(),
        gl.renderer.clone().unwrap_or_default(),
    ))
}

/// Whether two readings of one value, both present, differ.
pub(super) fn differ(left: Option<&Value>, right: Option<&Value>) -> Option<(Value, Value)> {
    match (left, right) {
        (Some(left), Some(right)) if !left.is_null() && !right.is_null() && !same(left, right) => {
            Some((left.clone(), right.clone()))
        }
        _ => None,
    }
}

/// JSON equality that reads `8` and `8.0` as one number and compares strings
/// without regard to case.
fn same(left: &Value, right: &Value) -> bool {
    const JSON_NUMBER_TOLERANCE: f64 = 1e-9;
    match (left, right) {
        (Value::Number(lhs), Value::Number(rhs)) => match (lhs.as_f64(), rhs.as_f64()) {
            (Some(lhs), Some(rhs)) => (lhs - rhs).abs() < JSON_NUMBER_TOLERANCE,
            _ => lhs == rhs,
        },
        (Value::String(lhs), Value::String(rhs)) => lhs.eq_ignore_ascii_case(rhs),
        _ => left == right,
    }
}
