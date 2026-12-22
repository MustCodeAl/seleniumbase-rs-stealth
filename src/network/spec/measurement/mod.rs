//! The measured browser tables (TLS, HTTP/2, headers, client hints), embedded from JSON and looked up by browser and OS.
//!
//! Every wire value this crate imitates was measured from a real browser by a capture tool
//! (`capture_tls`, `capture_hints`, `capture_h2`) and stored as JSON under `src/measured`.
//! Nothing here is typed by hand. The files are embedded with `include_str!`, parsed once, and
//! looked up by core's [`Browser`] and [`OsType`].
//!
//! Only what was measured exists. [`get`] answers an unmeasured browser and system pair with
//! [`WireMeasurementError::NotMeasured`]; there is no fallback to a different system's values, because
//! a made-up persona is worse than a refusal. Measured tables cover Chrome (macOS, Windows, Linux,
//! Android), Edge (Windows, Android), Brave (Windows, Android), Opera (Windows, Android), Firefox
//! (Windows, Android), and Safari (macOS, iOS). Unmeasured pairs such as Chrome on iOS or Safari
//! on Windows stay refused.
//!
//! A measured file carries its raw evidence under `capture` (the bytes the tools read and the
//! fingerprints computed from them). Parsing ignores that key, so the tables stay small, and a
//! tool that rewrites a file keeps it.
//!
//! Custom tables are first-class: [`WireMeasurement::from_json`] reads any file in the same format,
//! for a version or system the crate does not ship.
//!
//! ```
//! use seleniumbase_rs_stealth::identity::fingerprint::OsType;
//! use seleniumbase_rs_stealth::network::spec::measurement::{self, WireMeasurementError};
//! use seleniumbase_rs::browser::config::Browser;
//!
//! let chrome = measurement::get(Browser::Chrome, OsType::Macos)?;
//! assert!(chrome.user_agent.contains(&format!("Chrome/{}", chrome.major)));
//!
//! let firefox = measurement::get(Browser::Firefox, OsType::Windows)?;
//! assert!(firefox.user_agent.contains(&format!("Firefox/{}", firefox.major)));
//!
//! let ios_chrome = measurement::get(Browser::Chrome, OsType::Ios);
//! assert!(matches!(ios_chrome, Err(WireMeasurementError::NotMeasured { .. })));
//! # Ok::<(), WireMeasurementError>(())
//! ```

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, OnceLock};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::h2_spec::H2Spec;
use super::header_spec::{HeaderSpec, HeaderSpecError};
pub use super::tls_spec::KnownGap;
use super::tls_spec::TlsSpec;
use crate::identity::fingerprint::{ClientHints, OsType};
use seleniumbase_rs::browser::config::Browser;

/// The measured files this crate ships: the file name and its text.
///
/// Add a file to `src/measured` and to this list together. The test
/// `tests/wire_measurement.rs` fails when a file there is missing from here.
const SOURCES: [(&str, &str); 14] = [
    (
        "chrome-155-macos.json",
        include_str!("../measured/chrome-155-macos.json"),
    ),
    (
        "chrome-155-windows.json",
        include_str!("../measured/chrome-155-windows.json"),
    ),
    (
        "chrome-155-linux.json",
        include_str!("../measured/chrome-155-linux.json"),
    ),
    (
        "chrome-154-android.json",
        include_str!("../measured/chrome-154-android.json"),
    ),
    (
        "edge-157-windows.json",
        include_str!("../measured/edge-157-windows.json"),
    ),
    (
        "edge-153-android.json",
        include_str!("../measured/edge-153-android.json"),
    ),
    (
        "brave-158-windows.json",
        include_str!("../measured/brave-158-windows.json"),
    ),
    (
        "brave-153-android.json",
        include_str!("../measured/brave-153-android.json"),
    ),
    (
        "opera-139-windows.json",
        include_str!("../measured/opera-139-windows.json"),
    ),
    (
        "opera-102-android.json",
        include_str!("../measured/opera-102-android.json"),
    ),
    (
        "firefox-157-windows.json",
        include_str!("../measured/firefox-157-windows.json"),
    ),
    (
        "firefox-156-android.json",
        include_str!("../measured/firefox-156-android.json"),
    ),
    (
        "safari-26-macos.json",
        include_str!("../measured/safari-26-macos.json"),
    ),
    (
        "safari-26-ios.json",
        include_str!("../measured/safari-26-ios.json"),
    ),
];

/// The largest measured file [`WireMeasurement::from_json`] reads, in bytes.
pub const MAX_MEASURED_JSON_BYTES: usize = 16 * 1024 * 1024;

/// Shared JSON error wrapper preserving [`serde_json::Error`] across [`Clone`] and [`Eq`].
#[derive(Clone)]
pub struct MeasuredJsonError(Arc<serde_json::Error>);

impl MeasuredJsonError {
    fn new(error: serde_json::Error) -> Self {
        Self(Arc::new(error))
    }
}

impl fmt::Debug for MeasuredJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for MeasuredJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl PartialEq for MeasuredJsonError {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_string() == other.0.to_string()
    }
}

impl Eq for MeasuredJsonError {}

impl std::error::Error for MeasuredJsonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

/// Why a measured table could not be read or looked up.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum WireMeasurementError {
    /// No capture exists for this browser on this operating system.
    #[error(
        "{kind:?} on {os:?} has not been measured; run the capture tools on that system to add it"
    )]
    NotMeasured {
        /// The browser that was asked for.
        kind: Browser,
        /// The operating system that was asked for.
        os: OsType,
    },
    /// The browser is measured on this system, but not in this major version.
    #[error("{kind:?} {major} on {os:?} has not been measured")]
    VersionNotMeasured {
        /// The browser that was asked for.
        kind: Browser,
        /// The major version that was asked for.
        major: u32,
        /// The operating system that was asked for.
        os: OsType,
    },
    /// A measured file is not valid JSON of the expected shape.
    #[error("measured file `{name}` cannot be read: {reason}")]
    Parse {
        /// The file.
        name: String,
        /// What the JSON parser said.
        reason: String,
        /// The underlying JSON codec failure when one was produced.
        #[source]
        source: Option<MeasuredJsonError>,
    },
    /// A measured file is larger than [`MAX_MEASURED_JSON_BYTES`].
    #[error("measured file `{name}` is larger than {MAX_MEASURED_JSON_BYTES} bytes")]
    TooLarge {
        /// The file.
        name: String,
    },
    /// A measured file contradicts itself.
    #[error("measured file `{name}` is inconsistent: {reason}")]
    Inconsistent {
        /// The file.
        name: String,
        /// What disagrees.
        reason: &'static str,
    },
    /// The header spec of a measured file is invalid.
    #[error("measured file `{name}` has an invalid header spec: {source}")]
    Headers {
        /// The file.
        name: String,
        /// Why the header spec was refused.
        #[source]
        source: HeaderSpecError,
    },
    /// Two measured files describe the same browser, major version and system.
    #[error(
        "measured files `{first}` and `{second}` describe the same browser, version and system"
    )]
    Duplicate {
        /// The earlier file.
        first: String,
        /// The later file.
        second: String,
    },
}

/// Where and how a measured entry was captured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// The date of the last capture, `YYYY-MM-DD`.
    pub captured_on: String,
    /// The tools that wrote the entry, such as `capture_h2 0.1.0; capture_tls 0.1.0`.
    pub tool: String,
    /// The browser that was measured, such as `Chrome 155.0.8059.40`.
    pub browser: String,
    /// What a `BoringSSL` client cannot reproduce of this browser's hello.
    #[serde(default)]
    pub known_gaps: Vec<KnownGap>,
}

/// One measured browser on one operating system: everything a client must send to look like it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireMeasurement {
    pub kind: Browser,
    /// The major version, such as `155`.
    pub major: u32,
    /// The full version, such as `155.0.8059.40`.
    pub full_version: String,
    /// The operating system the browser ran on.
    pub os: OsType,
    /// The `User-Agent` header the browser sends.
    pub user_agent: String,
    /// The `ClientHello` of its ordinary HTTPS connections.
    pub tls: TlsSpec,
    /// The `ClientHello` of its WebSocket connections, which offer only HTTP/1.1.
    pub tls_websocket: Option<TlsSpec>,
    /// The start of its HTTP/2 connections, when the HTTP/2 capture has run.
    pub http2: Option<H2Spec>,
    /// The header names, order and values of its requests; empty until the HTTP/2 and
    /// header capture has run.
    pub headers: HeaderSpec,
    /// The client hints it reports, when the hints capture has run.
    pub client_hints: Option<ClientHints>,
    /// Where the entry came from.
    pub provenance: Provenance,
}

/// Whether this crate measures wire profiles for `kind`.
const fn is_measured_browser(kind: Browser) -> bool {
    matches!(
        kind,
        Browser::Chrome
            | Browser::Edge
            | Browser::Brave
            | Browser::Opera
            | Browser::Firefox
            | Browser::Safari
    )
}

/// Whether `user_agent` names `kind` at `major`.
fn user_agent_matches(kind: Browser, major: u32, user_agent: &str) -> bool {
    match kind {
        Browser::Chrome | Browser::Brave => user_agent.contains(&format!("Chrome/{major}")),
        Browser::Edge => {
            user_agent.contains(&format!("Edg/{major}"))
                || user_agent.contains(&format!("EdgA/{major}"))
        }
        Browser::Opera => user_agent.contains(&format!("OPR/{major}")),
        Browser::Firefox => user_agent.contains(&format!("Firefox/{major}")),
        Browser::Safari => {
            user_agent.contains(&format!("Version/{major}")) && user_agent.contains("Safari/")
        }
        _ => false,
    }
}

/// The JSON shape of a measured file, read strictly: an unknown key is an error, except the
/// raw evidence under `capture`, which is skipped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileIn {
    kind: Browser,
    major: u32,
    full_version: String,
    os: OsType,
    user_agent: String,
    tls: TlsSpec,
    #[serde(default)]
    tls_websocket: Option<TlsSpec>,
    #[serde(default)]
    http2: Option<H2Spec>,
    #[serde(default)]
    headers: HeaderSpec,
    #[serde(default)]
    client_hints: Option<ClientHints>,
    provenance: Provenance,
    #[serde(default)]
    #[allow(dead_code, reason = "the raw evidence is skipped on purpose")]
    capture: Option<IgnoredAny>,
}

/// The JSON shape [`WireMeasurement::to_json`] writes.
#[derive(Serialize)]
struct FileOut<'a> {
    kind: Browser,
    major: u32,
    full_version: &'a str,
    os: OsType,
    user_agent: &'a str,
    tls: &'a TlsSpec,
    tls_websocket: Option<&'a TlsSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http2: Option<&'a H2Spec>,
    headers: &'a HeaderSpec,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_hints: Option<&'a ClientHints>,
    provenance: &'a Provenance,
}

impl WireMeasurementError {
    fn from_json(name: impl Into<String>, error: serde_json::Error) -> Self {
        Self::Parse {
            name: name.into(),
            reason: error.to_string(),
            source: Some(MeasuredJsonError::new(error)),
        }
    }
}

impl WireMeasurement {
    /// Reads one measured file. `name` only labels errors.
    ///
    /// The raw evidence under `capture` is skipped. The entry is checked to agree with itself:
    /// the full version starts with the major version, the user agent names the browser at that
    /// major version, and the header spec is valid.
    ///
    /// # Errors
    ///
    /// Returns [`WireMeasurementError::Parse`] when the text is not a measured file,
    /// [`WireMeasurementError::TooLarge`] above [`MAX_MEASURED_JSON_BYTES`],
    /// [`WireMeasurementError::Inconsistent`] when the entry contradicts itself and
    /// [`WireMeasurementError::Headers`] when the header spec is invalid.
    pub fn from_json(name: &str, json: &str) -> Result<Self, WireMeasurementError> {
        if json.len() > MAX_MEASURED_JSON_BYTES {
            return Err(WireMeasurementError::TooLarge {
                name: name.to_owned(),
            });
        }
        let file: FileIn = serde_json::from_str(json)
            .map_err(|error| WireMeasurementError::from_json(name, error))?;
        let entry = Self {
            kind: file.kind,
            major: file.major,
            full_version: file.full_version,
            os: file.os,
            user_agent: file.user_agent,
            tls: file.tls,
            tls_websocket: file.tls_websocket,
            http2: file.http2,
            headers: file.headers,
            client_hints: file.client_hints,
            provenance: file.provenance,
        };
        entry.validate(name)?;
        Ok(entry)
    }

    /// The entry as pretty-printed JSON, without the raw evidence.
    ///
    /// # Errors
    ///
    /// Returns [`WireMeasurementError::Parse`] when serialization fails, which a valid entry never does.
    pub fn to_json(&self) -> Result<String, WireMeasurementError> {
        let out = FileOut {
            kind: self.kind,
            major: self.major,
            full_version: &self.full_version,
            os: self.os,
            user_agent: &self.user_agent,
            tls: &self.tls,
            tls_websocket: self.tls_websocket.as_ref(),
            http2: self.http2.as_ref(),
            headers: &self.headers,
            client_hints: self.client_hints.as_ref(),
            provenance: &self.provenance,
        };
        serde_json::to_string_pretty(&out)
            .map_err(|error| WireMeasurementError::from_json(self.file_stem(), error))
    }

    /// The stem the capture tools give this entry's files, such as `chrome-155-macos`.
    #[must_use]
    pub fn file_stem(&self) -> String {
        let browser = self.kind.as_str();
        format!("{browser}-{}-{}", self.major, os_slug(self.os))
    }

    /// Checks that the entry agrees with itself.
    fn validate(&self, name: &str) -> Result<(), WireMeasurementError> {
        let inconsistent = |reason| WireMeasurementError::Inconsistent {
            name: name.to_owned(),
            reason,
        };
        let major_prefix = format!("{}.", self.major);
        if !self.full_version.starts_with(&major_prefix) {
            return Err(inconsistent("full_version does not start with major"));
        }
        if !is_measured_browser(self.kind) {
            return Err(inconsistent("kind is not a browser this crate measures"));
        }
        if !user_agent_matches(self.kind, self.major, &self.user_agent) {
            return Err(inconsistent(
                "user_agent does not name the browser at major",
            ));
        }
        self.headers
            .validate()
            .map_err(|source| WireMeasurementError::Headers {
                name: name.to_owned(),
                source,
            })
    }
}

/// The lowercase word the capture tools use for an operating system in file names.
fn os_slug(os: OsType) -> &'static str {
    match os {
        OsType::Windows => "windows",
        OsType::Macos => "macos",
        OsType::Linux => "linux",
        OsType::Android => "android",
        OsType::Ios => "ios",
    }
}

/// Reads every embedded file and checks that no two describe the same entry.
fn parse_all(sources: &[(&str, &str)]) -> Result<Vec<WireMeasurement>, WireMeasurementError> {
    let mut entries: Vec<(&str, WireMeasurement)> = Vec::with_capacity(sources.len());
    for (name, text) in sources {
        let entry = WireMeasurement::from_json(name, text)?;
        if let Some((first, _)) = entries.iter().find(|(_, known)| {
            known.kind == entry.kind && known.major == entry.major && known.os == entry.os
        }) {
            return Err(WireMeasurementError::Duplicate {
                first: (*first).to_owned(),
                second: (*name).to_owned(),
            });
        }
        entries.push((name, entry));
    }
    Ok(entries.into_iter().map(|(_, entry)| entry).collect())
}

/// The parsed tables, or why the embedded files are broken.
fn table() -> &'static Result<Vec<WireMeasurement>, WireMeasurementError> {
    static TABLE: OnceLock<Result<Vec<WireMeasurement>, WireMeasurementError>> = OnceLock::new();
    TABLE.get_or_init(|| parse_all(&SOURCES))
}

/// The names of the embedded measured files.
#[must_use]
pub fn source_names() -> Vec<&'static str> {
    SOURCES.iter().map(|(name, _)| *name).collect()
}

/// Every measured entry, parsed once from the embedded JSON.
///
/// # Panics
///
/// Panics if an embedded file is broken. The unit tests parse every file, so a broken file
/// cannot reach a release; use [`try_all`] to see the error instead.
#[must_use]
#[expect(
    clippy::expect_used,
    reason = "embedded JSON measurement tables are parsed and verified in unit tests"
)]
pub fn all() -> &'static [WireMeasurement] {
    try_all().expect("the embedded measured files parse; the emulation unit tests prove it")
}

/// Every measured entry, or the reason an embedded file could not be read.
///
/// # Errors
///
/// Returns the first [`WireMeasurementError`] met while parsing the embedded files.
pub fn try_all() -> Result<&'static [WireMeasurement], &'static WireMeasurementError> {
    table().as_ref().map(Vec::as_slice)
}

/// The entry with the highest major version among `candidates`; the first of equals wins.
fn highest_major<'a>(
    candidates: impl Iterator<Item = &'a WireMeasurement>,
) -> Option<&'a WireMeasurement> {
    candidates.fold(None, |best: Option<&WireMeasurement>, entry| match best {
        Some(known) if known.major >= entry.major => Some(known),
        _ => Some(entry),
    })
}

/// The newest entry (highest major version) of `kind` in `entries`; the first of equals wins.
#[must_use]
pub fn newest(entries: &[WireMeasurement], kind: Browser) -> Option<&WireMeasurement> {
    highest_major(entries.iter().filter(|entry| entry.kind == kind))
}

/// The newest entry of `kind` on `os` in `entries`.
#[must_use]
pub fn newest_on(
    entries: &[WireMeasurement],
    kind: Browser,
    os: OsType,
) -> Option<&WireMeasurement> {
    highest_major(
        entries
            .iter()
            .filter(|entry| entry.kind == kind && entry.os == os),
    )
}

/// The newest measured entry of a browser, whatever the system.
///
/// `None` for a browser with no capture on any system: only Chrome has one.
#[must_use]
pub fn for_kind(kind: Browser) -> Option<&'static WireMeasurement> {
    newest(all(), kind)
}

/// The newest measured entry of a browser on an operating system.
///
/// `get` stays a `get` because it is a lookup by key in a table, as `HashMap::get` is, not a
/// getter of a field.
///
/// # Errors
///
/// Returns [`WireMeasurementError::NotMeasured`] when the pair has no capture.
pub fn get(kind: Browser, os: OsType) -> Result<&'static WireMeasurement, WireMeasurementError> {
    newest_on(all(), kind, os).ok_or(WireMeasurementError::NotMeasured { kind, os })
}

/// The measured entry of a browser at one major version on an operating system.
///
/// # Errors
///
/// Returns [`WireMeasurementError::NotMeasured`] when the pair has no capture at all and
/// [`WireMeasurementError::VersionNotMeasured`] when it has captures, but not at `major`.
pub fn version(
    kind: Browser,
    os: OsType,
    major: u32,
) -> Result<&'static WireMeasurement, WireMeasurementError> {
    get(kind, os)?;
    all()
        .iter()
        .find(|entry| entry.kind == kind && entry.os == os && entry.major == major)
        .ok_or(WireMeasurementError::VersionNotMeasured { kind, major, os })
}

/// The operating systems with a measured entry for `kind`, without repeats.
#[must_use]
pub fn measured_systems(kind: Browser) -> Vec<OsType> {
    let mut seen = BTreeSet::new();
    all()
        .iter()
        .filter(|entry| entry.kind == kind)
        .map(|entry| entry.os)
        .filter(|os| seen.insert(os_slug(*os)))
        .collect()
}

#[cfg(test)]
mod tests;
