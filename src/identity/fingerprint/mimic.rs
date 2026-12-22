//! Browser, machine, place and rendering specimens a fingerprint setting may mimic.
//!
//! A [`Specimen`] names a real browser release, device model, locale or recorded
//! output bundle. Settings in a [`Fingerprint`](crate::identity::Fingerprint) can mimic a specimen
//! using [`Spoof::Mimic`](crate::identity::fingerprint::spoof::Spoof::Mimic).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::catalog::{BUILDS, Brand, MACHINES, MachineRow, NamedMachine, PLACES};
use super::settings::WebGl;
use super::{BrowserType, OsType};

/// What a `Spoof::Mimic` names: one real browser build, machine, place or rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Specimen {
    /// A browser release on one system family.
    Build(Build),
    /// A device model or graphics adapter.
    Machine(Machine),
    /// A locale with its city and time zone.
    Place(Place),
    /// One build on one machine, recorded.
    Rendering(Rendering),
}

/// A browser release on one system family, such as `chrome-156-windows`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Build(pub(crate) &'static str);

/// A device model, such as `macbook-13-m1` or `windows-uhd-620`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Machine(pub(crate) &'static str);

/// A locale with its city, such as `de-de-berlin`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Place(pub(crate) &'static str);

/// Uninhabited backing type until recorded renderings ship (prevents unreachable `unimplemented!`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum RenderingId {}

/// One build on one machine, recorded: what the reference drawings return there.
///
/// No recorded renderings are shipped yet, so [`Rendering::all`] is empty and
/// [`Rendering::named`] always returns [`UnknownSpecimen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rendering(pub(crate) RenderingId);

/// Where a recorded rendering comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// The date the recording was taken, ISO 8601.
    pub recorded: String,
    /// The test or binary that recorded the output.
    pub tool: String,
    /// The browser and its full version.
    pub browser: String,
    /// Whether the browser ran headless.
    pub headless: bool,
    /// The host operating system and hardware model.
    pub host: String,
}

/// A specimen name this version does not know.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct UnknownSpecimen {
    name: String,
    kind: Option<&'static str>,
    message: String,
}

impl UnknownSpecimen {
    /// The unknown name that was looked up.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The kind of specimen that was asked for, or `None` if looked up through [`Specimen::named`].
    #[must_use]
    pub fn kind(&self) -> Option<&'static str> {
        self.kind
    }

    pub(crate) fn for_kind(
        name: &str,
        kind: &'static str,
        candidates: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        let list: Vec<&'static str> = candidates.into_iter().collect();
        let plural = match kind {
            "build" => "builds",
            "machine" => "machines",
            "place" => "places",
            "rendering" => "renderings",
            other => other,
        };
        let message = format!(
            "there is no {kind} called \"{name}\"; the {plural} are: {}",
            list.join(", ")
        );
        Self {
            name: name.to_owned(),
            kind: Some(kind),
            message,
        }
    }

    pub(crate) fn for_specimen(name: &str) -> Self {
        let mut lines = vec![
            format!("there is no build, machine, place or rendering called \"{name}\";"),
            format!(
                "builds: {}",
                Build::all()
                    .map(|b| b.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            format!(
                "machines: {}",
                Machine::all()
                    .map(|m| m.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            format!(
                "places: {}",
                Place::all()
                    .map(|p| p.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ];
        let renderings: Vec<_> = Rendering::all().map(|r| r.name()).collect();
        if !renderings.is_empty() {
            lines.push(format!("renderings: {}", renderings.join(", ")));
        }
        let message = lines.join("\n");
        Self {
            name: name.to_owned(),
            kind: None,
            message,
        }
    }
}

impl From<UnknownSpecimen> for seleniumbase_rs::error::SeleniumBaseError {
    fn from(err: UnknownSpecimen) -> Self {
        Self::invalid_config(err.to_string())
    }
}

impl Specimen {
    /// Looks up any specimen by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` matches no known build, machine, place or rendering.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        Build::named(name)
            .map(Self::Build)
            .or_else(|_| Machine::named(name).map(Self::Machine))
            .or_else(|_| Place::named(name).map(Self::Place))
            .or_else(|_| Rendering::named(name).map(Self::Rendering))
            .map_err(|_| UnknownSpecimen::for_specimen(name))
    }

    /// Every known specimen: builds, machines, places and renderings.
    pub fn all() -> impl Iterator<Item = Self> {
        Build::all()
            .map(Self::Build)
            .chain(Machine::all().map(Self::Machine))
            .chain(Place::all().map(Self::Place))
            .chain(Rendering::all().map(Self::Rendering))
    }

    /// The name of this specimen, in lower case with hyphens.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Build(build) => build.name(),
            Self::Machine(machine) => machine.name(),
            Self::Place(place) => place.name(),
            Self::Rendering(rendering) => rendering.name(),
        }
    }

    /// The kind of specimen: `"build"`, `"machine"`, `"place"` or `"rendering"`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Build(_) => "build",
            Self::Machine(_) => "machine",
            Self::Place(_) => "place",
            Self::Rendering(_) => "rendering",
        }
    }
}

impl From<Build> for Specimen {
    fn from(b: Build) -> Self {
        Self::Build(b)
    }
}

impl From<Machine> for Specimen {
    fn from(m: Machine) -> Self {
        Self::Machine(m)
    }
}

impl From<Place> for Specimen {
    fn from(p: Place) -> Self {
        Self::Place(p)
    }
}

impl From<Rendering> for Specimen {
    fn from(r: Rendering) -> Self {
        Self::Rendering(r)
    }
}

impl fmt::Display for Specimen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Specimen {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Serialize for Specimen {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Specimen {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::named(&text).map_err(serde::de::Error::custom)
    }
}

static DYNAMIC_BUILDS: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

impl Build {
    /// Looks up a browser build by name.
    ///
    /// Accepts shipped catalogue builds as well as dynamic builds for any Chrome, Edge,
    /// Firefox, Brave, Vivaldi, or Opera major version on any supported operating system
    /// (e.g. `chrome-160-windows`, `chrome-165-macos`, `firefox-150-linux`).
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known build release or valid pattern.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        const DYNAMIC_BUILD_SEGMENT_COUNT: usize = 3;
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == name) {
            return Ok(Self(&build.name));
        }
        let parts: Vec<&str> = name.split('-').collect();
        if parts.len() == DYNAMIC_BUILD_SEGMENT_COUNT {
            let (brand_str, major_str, os_str) = (parts[0], parts[1], parts[2]);
            let valid_brand = matches!(
                brand_str,
                "chrome" | "edge" | "firefox" | "brave" | "vivaldi" | "opera"
            );
            let valid_os = matches!(os_str, "windows" | "macos" | "linux" | "android");
            if valid_brand && valid_os && major_str.parse::<u32>().is_ok_and(|major| major > 0) {
                if let Ok(mut cache) = DYNAMIC_BUILDS.lock() {
                    if let Some(&existing) = cache.iter().find(|&&s| s == name) {
                        return Ok(Self(existing));
                    }
                    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
                    cache.push(leaked);
                    return Ok(Self(leaked));
                }
                let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
                return Ok(Self(leaked));
            }
        }
        Err(UnknownSpecimen::for_kind(
            name,
            "build",
            BUILDS.iter().map(|b| b.name.as_str()),
        ))
    }

    /// Every known browser build.
    pub fn all() -> impl Iterator<Item = Self> {
        BUILDS.iter().map(|b| Self(&b.name))
    }

    /// The name of this build.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    /// The browser engine this build claims.
    #[must_use]
    pub fn browser(self) -> BrowserType {
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            match build.brand {
                Brand::Chrome | Brand::Edge => BrowserType::Chromium,
                Brand::Safari => BrowserType::MobileSafari,
            }
        } else if self.0.starts_with("safari-") {
            BrowserType::MobileSafari
        } else if self.0.starts_with("firefox-") {
            BrowserType::Firefox
        } else {
            BrowserType::Chromium
        }
    }

    /// The operating system this build runs on.
    #[must_use]
    pub fn os(self) -> OsType {
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            build.os
        } else if let Some(os_part) = self.0.split('-').nth(2) {
            match os_part {
                "windows" => OsType::Windows,
                "macos" => OsType::Macos,
                "linux" => OsType::Linux,
                "android" => OsType::Android,
                _ => OsType::Windows,
            }
        } else {
            OsType::Windows
        }
    }

    /// The major version (e.g. 157 for Chrome, 18 or 26 for Safari).
    #[must_use]
    pub fn major(self) -> u32 {
        const FALLBACK_BUILD_MAJOR: u32 = 157;
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            build.major
        } else {
            self.0
                .split('-')
                .nth(1)
                .and_then(|part| part.parse().ok())
                .unwrap_or(FALLBACK_BUILD_MAJOR)
        }
    }
}

impl fmt::Display for Build {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Build {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Machine {
    /// Looks up a machine model or graphics adapter by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known machine.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        MACHINES
            .iter()
            .find(|m| m.name == name)
            .map(|m| Self(&m.name))
            .ok_or_else(|| {
                UnknownSpecimen::for_kind(name, "machine", MACHINES.iter().map(|m| m.name.as_str()))
            })
    }

    /// Every known machine.
    pub fn all() -> impl Iterator<Item = Self> {
        MACHINES.iter().map(|m| Self(&m.name))
    }

    /// The name of this machine.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    #[expect(
        clippy::expect_used,
        reason = "Machine::0 is only constructed from entries in the static MACHINES table"
    )]
    fn row(self) -> &'static NamedMachine {
        MACHINES
            .iter()
            .find(|m| m.name == self.0)
            .expect("static machine must exist")
    }

    /// The operating system this machine runs.
    #[must_use]
    pub fn os(self) -> OsType {
        match self.row().row {
            MachineRow::Pc(os, _) => os,
            MachineRow::Mac(_) => OsType::Macos,
            MachineRow::Android(_) => OsType::Android,
            MachineRow::Iphone(_) => OsType::Ios,
        }
    }

    /// The unmasked WebGL vendor and renderer this machine reports.
    #[must_use]
    pub fn webgl(self) -> WebGl {
        self.row().row.webgl()
    }
}

impl fmt::Display for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Machine {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Place {
    /// Looks up a place by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known place.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        PLACES
            .iter()
            .find(|p| p.0 == name)
            .map(|p| Self(&p.0))
            .ok_or_else(|| {
                UnknownSpecimen::for_kind(name, "place", PLACES.iter().map(|p| p.0.as_str()))
            })
    }

    /// Every known place.
    pub fn all() -> impl Iterator<Item = Self> {
        PLACES.iter().map(|p| Self(&p.0))
    }

    /// The name of this place.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Place {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Rendering {
    /// Looks up a recorded rendering by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known rendering.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        Err(UnknownSpecimen::for_kind(
            name,
            "rendering",
            std::iter::empty(),
        ))
    }

    /// Every shipped rendering.
    pub fn all() -> impl Iterator<Item = Self> {
        std::iter::empty()
    }

    /// The name of this rendering.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {}
    }

    /// The build of this rendering.
    #[must_use]
    pub const fn build(self) -> Build {
        match self.0 {}
    }

    /// The machine of this rendering.
    #[must_use]
    pub const fn machine(self) -> Machine {
        match self.0 {}
    }

    /// The provenance record for this rendering.
    #[must_use]
    pub const fn provenance(self) -> &'static Provenance {
        match self.0 {}
    }
}

impl fmt::Display for Rendering {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Rendering {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

/// The settings a specimen of each kind records, in file order.
#[cfg(test)]
pub(crate) fn settings_of(specimen: Specimen) -> &'static [&'static str] {
    match specimen {
        Specimen::Build(_) => &[
            "user_agent",
            "platform",
            "vendor",
            "product_sub",
            "app_version",
            "connection",
            "client_hints",
        ],
        Specimen::Machine(_) => &[
            "platform",
            "hardware_concurrency",
            "device_memory",
            "max_touch_points",
            "screen",
            "avail_screen",
            "pixel_ratio",
            "color_depth",
            "webgl",
            "media_devices",
            "fonts",
            "battery",
            "speech_voices",
            "bluetooth",
        ],
        Specimen::Place(_) => &[
            "locale",
            "languages",
            "accept_languages",
            "timezone",
            "geolocation",
        ],
        Specimen::Rendering(_) => &[
            "user_agent",
            "platform",
            "hardware_concurrency",
            "device_memory",
            "max_touch_points",
            "vendor",
            "product_sub",
            "app_version",
            "screen",
            "avail_screen",
            "pixel_ratio",
            "color_depth",
            "webgl",
            "webgl_output",
            "media_devices",
            "fonts",
            "canvas",
            "audio",
            "battery",
            "connection",
            "speech_voices",
            "bluetooth",
            "client_hints",
        ],
    }
}

/// The kinds a setting can mimic; empty for proxy, webrtc, oscpu and build_id.
#[cfg(test)]
pub(crate) fn takes(setting: &str) -> &'static [&'static str] {
    match setting {
        "user_agent" | "app_version" | "vendor" | "product_sub" | "client_hints" | "connection" => {
            &["build", "rendering"]
        }
        "platform" => &["build", "machine", "rendering"],
        "hardware_concurrency"
        | "device_memory"
        | "max_touch_points"
        | "screen"
        | "avail_screen"
        | "pixel_ratio"
        | "color_depth"
        | "webgl"
        | "fonts"
        | "media_devices"
        | "speech_voices"
        | "battery"
        | "bluetooth" => &["machine", "rendering"],
        "locale" | "languages" | "accept_languages" | "timezone" | "geolocation" => &["place"],
        "webgl_output" | "canvas" | "audio" => &["rendering"],
        _ => &[],
    }
}

/// One recorded reference rendering from a real browser build on one host machine.
///
/// Produced by evaluating `recording_script` in a live browser and persisted as JSON
/// with [`Provenance`]. Shipped recordings remain empty until captured on target hardware.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedRendering {
    /// Unique lowercase hyphenated specimen name (for example `chrome-157-macos-macbook-13-m1`).
    pub name: String,
    /// Browser build identifier matching [`Build::name`].
    pub build: String,
    /// Machine identifier matching [`Machine::name`].
    pub machine: String,
    /// Provenance metadata recording when and where the sample was captured.
    pub provenance: Provenance,
    /// FNV-1a hex hash of the fixed 240x48 2D canvas draw sequence.
    pub canvas_hash: Option<String>,
    /// Sum of absolute sample values `[4500..]` from the fixed `OfflineAudioContext` render.
    pub audio_sum: Option<String>,
    /// Unmasked WebGL vendor string reported by the GPU driver.
    pub webgl_vendor: Option<String>,
    /// Unmasked WebGL renderer string reported by the GPU driver.
    pub webgl_renderer: Option<String>,
    /// `navigator.userAgent` observed during recording.
    pub user_agent: Option<String>,
    /// `navigator.platform` observed during recording.
    pub platform: Option<String>,
}

impl RecordedRendering {
    /// Parses a recorded rendering JSON document, rejecting unknown fields.
    ///
    /// # Errors
    ///
    /// Returns a [`serde_json::Error`] if the JSON is malformed or contains unknown fields.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Builds a [`RecordedRendering`] from the JSON object returned by `recording_script`.
    ///
    /// Works across all platforms (`macos`, `linux`, `windows`, `android`, `ios`) and browsers
    /// (Chrome, Edge, Opera, Vivaldi, Firefox, Safari/WebKit) by extracting the browser token
    /// from `user_agent` and recording caller-supplied `recorded_at` and `tool` provenance.
    #[must_use]
    pub fn from_probe_value(
        name: impl Into<String>,
        build: impl Into<String>,
        machine: impl Into<String>,
        headless: bool,
        raw: &serde_json::Value,
        recorded_at: impl Into<String>,
        tool: impl Into<String>,
    ) -> Self {
        let user_agent = raw["user_agent"].as_str().map(str::to_owned);
        let browser = browser_label_from_ua(user_agent.as_deref());
        Self {
            name: name.into(),
            build: build.into(),
            machine: machine.into(),
            provenance: Provenance {
                recorded: recorded_at.into(),
                tool: tool.into(),
                browser,
                headless,
                host: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            },
            canvas_hash: raw["canvas_hash"].as_str().map(str::to_owned),
            audio_sum: raw["audio_sum"].as_str().map(str::to_owned),
            webgl_vendor: raw["webgl_vendor"].as_str().map(str::to_owned),
            webgl_renderer: raw["webgl_renderer"].as_str().map(str::to_owned),
            user_agent,
            platform: raw["platform"].as_str().map(str::to_owned),
        }
    }

    /// Loads a recorded rendering JSON document from `path`.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if reading fails or JSON parsing fails (including unknown fields).
    pub fn from_file(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_json(&text)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    }

    /// Writes this recorded rendering to `path` as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if serialization or writing fails.
    pub fn write_to_file(&self, path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
        let json = self
            .to_json_pretty()
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        std::fs::write(path, json)
    }

    /// Serializes this recorded rendering as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns a [`serde_json::Error`] if serialization fails.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// The record-mode script the rendering recorder installs (test-util only).
///
/// Captures the fixed 240x48 2D canvas FNV-1a hash, 5000-sample `OfflineAudioContext`
/// compressor render sum, unmasked WebGL vendor/renderer, `navigator.userAgent`, and
/// `navigator.platform` as a plain JSON-serializable object.
#[cfg(feature = "test-util")]
#[must_use]
pub fn recording_script() -> String {
    r#"(async () => {
  const fnv = (str) => {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return (h >>> 0).toString(16).padStart(8, '0');
  };
  let canvasHash = null;
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 240;
    canvas.height = 48;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.textBaseline = 'top';
      ctx.font = '14px Arial';
      ctx.fillStyle = '#f60';
      ctx.fillRect(100, 1, 62, 20);
      ctx.fillStyle = '#069';
      ctx.fillText('sbrs fingerprint capture', 2, 15);
      ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
      ctx.fillText('sbrs fingerprint capture', 4, 17);
      canvasHash = fnv(canvas.toDataURL());
    }
  } catch (err) {
    canvasHash = null;
  }
  let audioSum = null;
  try {
    const Offline = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (Offline) {
      const ctx = new Offline(1, 5000, 44100);
      const osc = ctx.createOscillator();
      osc.type = 'triangle';
      osc.frequency.value = 10000;
      const comp = ctx.createDynamicsCompressor();
      const settings = { threshold: -50, knee: 40, ratio: 12, attack: 0, release: 0.25 };
      for (const key of Object.keys(settings)) {
        if (comp[key] && comp[key].setValueAtTime) {
          comp[key].setValueAtTime(settings[key], ctx.currentTime);
        }
      }
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      const rendered = await new Promise((resolve, reject) => {
        try {
          ctx.oncomplete = (ev) => resolve(ev.renderedBuffer);
          const maybePromise = ctx.startRendering();
          if (maybePromise && typeof maybePromise.then === 'function') {
            maybePromise.then(resolve, reject);
          }
        } catch (err) {
          reject(err);
        }
      });
      const samples = rendered.getChannelData(0);
      let sum = 0;
      for (let i = 4500; i < samples.length; i++) {
        sum += Math.abs(samples[i]);
      }
      audioSum = String(sum);
    }
  } catch (err) {
    audioSum = null;
  }
  let webglVendor = null;
  let webglRenderer = null;
  try {
    const glCanvas = document.createElement('canvas');
    const gl = glCanvas.getContext('webgl') || glCanvas.getContext('experimental-webgl');
    if (gl) {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      webglVendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      webglRenderer = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    }
  } catch (err) {
    webglVendor = null;
    webglRenderer = null;
  }
  return {
    canvas_hash: canvasHash,
    audio_sum: audioSum,
    webgl_vendor: webglVendor,
    webgl_renderer: webglRenderer,
    user_agent: navigator.userAgent || null,
    platform: navigator.platform || null,
  };
})()"#
    .to_owned()
}

/// Extracts a normalized `Browser/Version` label from a `User-Agent` header across all engines.
fn browser_label_from_ua(user_agent: Option<&str>) -> String {
    let Some(ua) = user_agent else {
        return "Unknown/unknown".to_owned();
    };
    let version_after = |token: &str| {
        ua.split(token)
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .map(|version| version.trim_end_matches(';'))
    };
    if let Some(version) = version_after("Edg/") {
        format!("Edge/{version}")
    } else if let Some(version) = version_after("OPR/") {
        format!("Opera/{version}")
    } else if let Some(version) = version_after("Firefox/") {
        format!("Firefox/{version}")
    } else if let Some(version) = version_after("Chrome/") {
        format!("Chrome/{version}")
    } else if ua.contains("Safari/")
        && let Some(version) = version_after("Version/")
    {
        format!("Safari/{version}")
    } else {
        "Unknown/unknown".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_specimen_name_is_unique_across_the_four_kinds() {
        let mut seen = std::collections::HashSet::new();
        let mut count = 0;
        for specimen in Specimen::all() {
            count += 1;
            assert!(
                seen.insert(specimen.name()),
                "duplicate specimen name: {}",
                specimen.name()
            );
        }
        assert_eq!(seen.len(), count);
    }

    #[test]
    fn every_name_is_lower_case_with_hyphens() {
        for specimen in Specimen::all() {
            let name = specimen.name();
            assert!(!name.is_empty(), "name cannot be empty");
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "name '{name}' contains illegal characters"
            );
            assert!(
                !name.starts_with('-') && !name.ends_with('-'),
                "name '{name}' cannot start or end with a hyphen"
            );
            assert!(
                !name.contains("--"),
                "name '{name}' cannot contain consecutive hyphens"
            );
        }
    }

    #[test]
    fn a_name_says_its_kind() {
        assert_eq!(Specimen::named("macbook-13-m1").unwrap().kind(), "machine");
        assert_eq!(Specimen::named("chrome-157-macos").unwrap().kind(), "build");
        assert_eq!(Specimen::named("de-de-berlin").unwrap().kind(), "place");
    }

    #[test]
    fn an_unknown_machine_is_refused_with_every_machine_name() {
        let err = Machine::named("nonexistent-machine").unwrap_err();
        assert_eq!(err.name(), "nonexistent-machine");
        assert_eq!(err.kind(), Some("machine"));
        let msg = err.to_string();
        assert!(
            msg.starts_with(
                "there is no machine called \"nonexistent-machine\"; the machines are: "
            ),
            "unexpected message: {msg}"
        );
        assert!(msg.contains("macbook-13-m1"), "missing macbook: {msg}");
        assert!(msg.contains("windows-gtx-1650"), "missing windows: {msg}");
    }

    #[test]
    fn an_unknown_specimen_is_refused_with_the_names_of_each_kind() {
        let err = Specimen::named("nonexistent-specimen").unwrap_err();
        assert_eq!(err.name(), "nonexistent-specimen");
        assert_eq!(err.kind(), None);
        let err_str = err.to_string();
        let lines: Vec<&str> = err_str.lines().collect();
        assert_eq!(lines.len(), 4, "expected 4 lines, got: {lines:?}");
        assert_eq!(
            lines[0],
            "there is no build, machine, place or rendering called \"nonexistent-specimen\";"
        );
        assert!(lines[1].starts_with("builds: "), "line 1 was: {}", lines[1]);
        assert!(
            lines[2].starts_with("machines: "),
            "line 2 was: {}",
            lines[2]
        );
        assert!(lines[3].starts_with("places: "), "line 3 was: {}", lines[3]);
    }

    #[test]
    fn the_builds_are_every_known_major_on_four_systems_edge_and_the_safari_releases() {
        let builds: Vec<_> = Build::all().collect();
        assert_eq!(builds.len(), 34);
        assert!(Build::named("chrome-154-windows").is_ok());
        assert!(Build::named("chrome-157-macos").is_ok());
        assert!(Build::named("chrome-159-macos").is_ok());
        assert!(Build::named("edge-156-windows").is_ok());
        assert!(Build::named("edge-159-windows").is_ok());
        assert!(Build::named("safari-18-1-ios").is_ok());
        assert!(Build::named("safari-26-0-ios").is_ok());
    }

    #[test]
    fn every_mac_phone_and_iphone_row_is_a_named_machine() {
        for mac in MACHINES
            .iter()
            .filter(|m| matches!(m.row, MachineRow::Mac(_)))
        {
            assert!(Machine::named(&mac.name).is_ok());
        }
        for phone in MACHINES
            .iter()
            .filter(|m| matches!(m.row, MachineRow::Android(_)))
        {
            assert!(Machine::named(&phone.name).is_ok());
        }
        for iphone in MACHINES
            .iter()
            .filter(|m| matches!(m.row, MachineRow::Iphone(_)))
        {
            assert!(Machine::named(&iphone.name).is_ok());
        }
        assert!(Machine::named("macbook-13-m1").is_ok());
        assert!(Machine::named("pixel-8").is_ok());
        assert!(Machine::named("iphone-15").is_ok());
    }

    #[test]
    fn every_pc_adapter_is_a_named_machine_of_its_system() {
        let pc_count = MACHINES
            .iter()
            .filter(|m| matches!(m.row, MachineRow::Pc(_, _)))
            .count();
        assert_eq!(pc_count, 26);
        assert!(Machine::named("windows-uhd-620").is_ok());
        assert!(Machine::named("linux-rtx-4070").is_ok());
    }

    #[test]
    fn every_place_is_a_row_of_the_locale_table() {
        assert_eq!(
            Place::all().count(),
            crate::identity::fingerprint::catalog::LOCALES.len()
        );
        assert!(Place::named("en-us-new-york").is_ok());
        assert!(Place::named("de-de-berlin").is_ok());
        assert!(Place::named("pt-br-sao-paulo").is_ok());
    }

    #[test]
    fn takes_and_settings_of_agree() {
        for specimen in [
            Specimen::Build(Build::named("chrome-157-macos").unwrap()),
            Specimen::Machine(Machine::named("macbook-13-m1").unwrap()),
            Specimen::Place(Place::named("de-de-berlin").unwrap()),
        ] {
            let kind = specimen.kind();
            for setting in settings_of(specimen) {
                assert!(
                    takes(setting).contains(&kind),
                    "setting '{setting}' in settings_of({kind}) but takes('{setting}') does not contain '{kind}'"
                );
            }
        }
    }

    #[test]
    fn dynamic_version_parsing_for_arbitrary_majors() {
        let majors = [120, 128, 130, 140, 160];
        let systems = [
            ("windows", OsType::Windows),
            ("macos", OsType::Macos),
            ("linux", OsType::Linux),
            ("android", OsType::Android),
        ];
        let brands = ["chrome", "edge"];

        for brand in brands {
            for &major in &majors {
                for &(os_str, expected_os) in &systems {
                    let name = format!("{brand}-{major}-{os_str}");

                    // Build::named
                    let build = Build::named(&name)
                        .unwrap_or_else(|e| panic!("failed to parse build {name}: {e}"));
                    assert_eq!(build.name(), name);
                    assert_eq!(build.browser(), BrowserType::Chromium);
                    assert_eq!(build.os(), expected_os);
                    assert_eq!(build.major(), major);

                    // Specimen::named
                    let specimen = Specimen::named(&name)
                        .unwrap_or_else(|e| panic!("failed to parse specimen {name}: {e}"));
                    assert_eq!(specimen, Specimen::Build(build));
                    assert_eq!(specimen.kind(), "build");
                    assert_eq!(specimen.name(), name);

                    let json = serde_json::to_string(&specimen).expect("serialize specimen");
                    assert_eq!(json, format!("\"{name}\""));
                    let parsed: Specimen =
                        serde_json::from_str(&json).expect("deserialize specimen");
                    assert_eq!(parsed, specimen);

                    let build_again = Build::named(&name).expect("second lookup must succeed");
                    assert_eq!(build, build_again);
                }
            }
        }

        let firefox_future = Build::named("firefox-150-windows").expect("future firefox build");
        assert_eq!(firefox_future.browser(), BrowserType::Firefox);
        assert_eq!(firefox_future.os(), OsType::Windows);
        assert_eq!(firefox_future.major(), 150);

        let chrome_future = Build::named("chrome-165-macos").expect("future chrome build");
        assert_eq!(chrome_future.browser(), BrowserType::Chromium);
        assert_eq!(chrome_future.os(), OsType::Macos);
        assert_eq!(chrome_future.major(), 165);

        let brave_future = Build::named("brave-165-linux").expect("future brave build");
        assert_eq!(brave_future.browser(), BrowserType::Chromium);
        assert_eq!(brave_future.major(), 165);

        assert!(Build::named("chrome-invalid-windows").is_err());
        assert!(Build::named("chrome-0-windows").is_err());
        assert!(Build::named("unknown-130-windows").is_err());
        assert!(Build::named("chrome-130-solaris").is_err());
        assert!(Build::named("chrome-130").is_err());
        assert!(Build::named("edge--windows").is_err());
        assert!(Specimen::named("chrome-xyz-macos").is_err());
    }

    #[test]
    fn recorded_rendering_round_trips_and_rejects_unknown_fields() {
        let sample = RecordedRendering {
            name: "chrome-157-macos-macbook-13-m1".to_owned(),
            build: "chrome-157-macos".to_owned(),
            machine: "macbook-13-m1".to_owned(),
            provenance: Provenance {
                recorded: "2026-12-19T00:00:00Z".to_owned(),
                tool: "rendering_recorder_chrome".to_owned(),
                browser: "Chrome/157.0.0.0".to_owned(),
                headless: true,
                host: "macos-aarch64".to_owned(),
            },
            canvas_hash: Some("deadbeef".to_owned()),
            audio_sum: Some("124.043475".to_owned()),
            webgl_vendor: Some("Google Inc. (Apple)".to_owned()),
            webgl_renderer: Some("ANGLE (Apple, Apple M1)".to_owned()),
            user_agent: Some("Mozilla/5.0".to_owned()),
            platform: Some("MacIntel".to_owned()),
        };
        let encoded = sample.to_json_pretty().expect("serializes");
        let decoded = RecordedRendering::from_json(&encoded).expect("deserializes");
        assert_eq!(decoded, sample);

        let mut extra: serde_json::Value = serde_json::from_str(&encoded).expect("value");
        extra["unexpected"] = serde_json::Value::Bool(true);
        assert!(RecordedRendering::from_json(&extra.to_string()).is_err());
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn recording_script_probes_canvas_audio_and_webgl() {
        let script = recording_script();
        assert!(!script.is_empty());
        assert!(script.contains("sbrs fingerprint capture"));
        assert!(script.contains("OfflineAudioContext"));
        assert!(script.contains("webkitOfflineAudioContext"));
        assert!(script.contains("oncomplete"));
        assert!(script.contains("WEBGL_debug_renderer_info"));
    }

    #[test]
    fn from_probe_value_recognizes_all_major_browsers() {
        for (ua, expected) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0",
                "Edge/157.0.0.0",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36",
                "Chrome/157.0.0.0",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
                "Firefox/140.0",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
                "Safari/18.0",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36 OPR/120.0.0.0",
                "Opera/120.0.0.0",
            ),
        ] {
            let raw = serde_json::json!({
                "canvas_hash": "abcd1234",
                "audio_sum": "124.0",
                "webgl_vendor": "Vendor",
                "webgl_renderer": "Renderer",
                "user_agent": ua,
                "platform": "TestOS",
            });
            let rec = RecordedRendering::from_probe_value(
                "test-name",
                "test-build",
                "test-machine",
                true,
                &raw,
                "2026-12-19T00:00:00Z",
                "unit-test",
            );
            assert_eq!(rec.provenance.browser, expected, "ua={ua}");
            assert_eq!(
                rec.provenance.host,
                format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
            );
        }
    }

    #[test]
    fn recorded_rendering_applies_to_fingerprint_builder() {
        let ff_raw = serde_json::json!({
            "canvas_hash": "abcd1234",
            "audio_sum": "124.0",
            "webgl_vendor": "Mozilla",
            "webgl_renderer": "ANGLE (Apple, Apple M1)",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
            "platform": "Win32",
        });
        let rec = RecordedRendering::from_probe_value(
            "ff-win",
            "firefox-140-windows",
            "windows-m1",
            true,
            &ff_raw,
            "2026-12-19T00:00:00Z",
            "unit-test",
        );
        let fp = super::super::Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Windows)
            .apply_recording(&rec)
            .build()
            .expect("build fingerprint from recorded rendering");
        assert_eq!(
            fp.user_agent().as_str(),
            Some(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
            )
        );
        assert_eq!(fp.platform().as_str(), Some("Win32"));
        assert!(fp.client_hints().is_off());
    }

    #[test]
    fn bundled_chrome_159_macos_recording_loads() {
        let raw = include_str!("recordings/chrome-159-macos-aarch64.json");
        let rec = RecordedRendering::from_json(raw).expect("parse bundled chrome-159 recording");
        assert_eq!(rec.name, "macos-aarch64");
        assert_eq!(rec.build, "chromium-macos-aarch64");
        assert_eq!(rec.provenance.browser, "Chrome/159.0.0.0");
        assert_eq!(rec.platform.as_deref(), Some("MacIntel"));
    }
}
