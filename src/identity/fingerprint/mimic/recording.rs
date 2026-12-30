use serde::{Deserialize, Serialize};

use super::metadata::Provenance;

/// One recorded reference rendering from a real browser build on one host machine.
///
/// Produced by evaluating `recording_script` in a live browser and persisted as JSON
/// with [`Provenance`]. Shipped recordings (such as `chrome-159-macos-aarch64`) are
/// bundled under `src/identity/fingerprint/recordings/` and exposed through [`Rendering`](super::Rendering).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedRendering {
    /// Unique lowercase hyphenated specimen name (for example `chrome-157-macos-macbook-13-m1`).
    pub name: String,
    /// Browser build identifier matching [`Build::name`](super::Build::name).
    pub build: String,
    /// Machine identifier matching [`Machine::name`](super::Machine::name).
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
    use super::super::super::catalog::{MACHINES, MachineRow};
    use super::super::super::{AudioNoise, BrowserType, CanvasNoise, Fingerprint, OsType};
    use super::super::{Build, Machine, Place, Rendering, Specimen, settings_of, takes};
    use super::*;

    #[test]
    fn every_specimen_name_is_unique_across_the_four_kinds() {
        let mut seen = std::collections::HashSet::new();
        let mut count = 0;
        for specimen in Specimen::all() {
            count += 1;
            assert!(
                seen.insert(specimen.name().to_owned()),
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
        assert_eq!(
            Specimen::named("macbook-13-m1")
                .expect("shipped machine specimen exists")
                .kind(),
            "machine"
        );
        assert_eq!(
            Specimen::named("chrome-157-macos")
                .expect("shipped build specimen exists")
                .kind(),
            "build"
        );
        assert_eq!(
            Specimen::named("de-de-berlin")
                .expect("shipped place specimen exists")
                .kind(),
            "place"
        );
        assert_eq!(
            Specimen::named("chrome-159-macos-aarch64")
                .expect("shipped rendering specimen exists")
                .kind(),
            "rendering"
        );
    }

    #[test]
    fn an_unknown_machine_is_refused_with_every_machine_name() {
        let err = Machine::named("nonexistent-machine").expect_err("unknown machine fails");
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
        let err = Specimen::named("nonexistent-specimen").expect_err("unknown specimen fails");
        assert_eq!(err.name(), "nonexistent-specimen");
        assert_eq!(err.kind(), None);
        let err_str = err.to_string();
        let lines: Vec<&str> = err_str.lines().collect();
        assert_eq!(lines.len(), 5, "expected 5 lines, got: {lines:?}");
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
        assert!(
            lines[4].starts_with("renderings: "),
            "line 4 was: {}",
            lines[4]
        );
        assert!(
            lines[4].contains("chrome-159-macos-aarch64"),
            "missing rendering: {}",
            lines[4]
        );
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
            Specimen::Build(Build::named("chrome-157-macos").expect("build exists")),
            Specimen::Machine(Machine::named("macbook-13-m1").expect("machine exists")),
            Specimen::Place(Place::named("de-de-berlin").expect("place exists")),
            Specimen::Rendering(
                Rendering::named("chrome-159-macos-aarch64").expect("rendering exists"),
            ),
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
        let fp = Fingerprint::builder()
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
        assert_eq!(fp.canvas_noise(), CanvasNoise::Persistent);
        assert_eq!(fp.audio_noise(), AudioNoise::Persistent);

        let mut rec_other = rec.clone();
        rec_other.canvas_hash = Some("deadbeef".to_owned());
        let fp_other = Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Windows)
            .apply_recording(&rec_other)
            .build()
            .expect("build second fingerprint from recorded rendering");
        assert_ne!(
            fp.seed(),
            fp_other.seed(),
            "different canvas hashes must derive distinct deterministic seeds"
        );

        let fp_same = Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Windows)
            .apply_recording(&rec)
            .build()
            .expect("build deterministic fingerprint");
        assert_eq!(fp.seed(), fp_same.seed());

        let rendering = Rendering::named("chrome-159-macos-aarch64").expect("shipped rendering");
        let mimicked = Fingerprint::from_specimen(rendering).expect("rendering mimic");
        assert_eq!(
            mimicked.mimic_of("webgl_output"),
            Some(Specimen::Rendering(rendering))
        );
        assert_eq!(
            mimicked.mimic_of("canvas"),
            Some(Specimen::Rendering(rendering))
        );
        assert_eq!(
            mimicked.mimic_of("audio"),
            Some(Specimen::Rendering(rendering))
        );
    }

    #[test]
    fn bundled_chrome_159_macos_recording_loads() {
        let raw = include_str!("../recordings/chrome-159-macos-aarch64.json");
        let rec = RecordedRendering::from_json(raw).expect("parse bundled chrome-159 recording");
        assert_eq!(rec.name, "macos-aarch64");
        assert_eq!(rec.build, "chromium-macos-aarch64");
        assert_eq!(rec.provenance.browser, "Chrome/159.0.0.0");
        assert_eq!(rec.platform.as_deref(), Some("MacIntel"));
        assert_eq!(
            &rec,
            Rendering::named("chrome-159-macos-aarch64")
                .expect("shipped chrome-159-macos-aarch64 rendering exists")
                .recording(),
            "shipped rendering static definition must match bundled JSON"
        );
    }

    #[test]
    fn shipped_rendering_exposes_recording_build_machine_and_provenance() {
        let renderings: Vec<_> = Rendering::all().collect();
        assert_eq!(renderings.len(), 1);
        let rendering = renderings[0];
        assert_eq!(rendering.name(), "chrome-159-macos-aarch64");
        assert_eq!(
            Rendering::named("chrome-159-macos-aarch64").expect("rendering by full name"),
            rendering
        );
        assert_eq!(
            Rendering::named("macos-aarch64").expect("rendering by alias"),
            rendering
        );
        assert_eq!(
            rendering.build(),
            Build::named("chrome-159-macos").expect("chrome-159-macos build exists")
        );
        assert_eq!(
            rendering.machine(),
            Machine::named("macbook-13-m1").expect("macbook-13-m1 machine exists")
        );
        assert_eq!(rendering.provenance().browser, "Chrome/159.0.0.0");
        assert_eq!(rendering.provenance().host, "macos-aarch64");
        assert_eq!(
            rendering.recording().canvas_hash.as_deref(),
            Some("a2d4d738")
        );
        assert_eq!(
            rendering.recording().audio_sum.as_deref(),
            Some("124.0434748024636")
        );
        assert_eq!(
            rendering.recording().webgl_vendor.as_deref(),
            Some("Google Inc. (Apple)")
        );
        assert!(Rendering::named("unknown-rendering").is_err());
    }
}
