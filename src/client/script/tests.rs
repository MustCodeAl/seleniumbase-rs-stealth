use super::*;
use crate::identity::fingerprint::{
    AudioNoise, BrandVersion, BrowserBrand, BrowserType, CanvasNoise, ClientHintsHighEntropy,
    Fingerprint, FingerprintGenerator, FingerprintOptions, OsType, ProfileFingerprint,
    WebRtcPolicy,
};
use crate::identity::ua::UserAgentInfo;

#[test]
fn bundle_generates_native_webdriver_and_tostring_wrapper() {
    assert_eq!(
        StealthScriptOptions::default(),
        StealthScriptOptions::balanced()
    );
    let fp = Fingerprint::randomized(OsType::Windows, 42);
    let bundle = StealthScriptBundle::new(&fp);
    let script = bundle.script();

    assert!(script.contains("Function.prototype"));
    assert!(script.contains("[native code]"));
    assert!(script.contains("new WeakMap()"));
    assert!(script.contains("sb.getter(Object.getPrototypeOf(navigator), 'webdriver'"));
    assert!(script.contains("return false;"));
    assert!(script.contains("window.chrome"));
    assert!(!script.contains("HTMLCanvasElement.prototype.toDataURL"));
}

#[test]
fn bundle_generates_native_grade_dom_canvas_audio_webgl2_webgpu_and_stack_patches() {
    let generator = FingerprintGenerator::new(88).os(OsType::Macos).major(159);
    let generated = generator.generate();
    let bundle = StealthScriptBundle::from_generated_with(&generated, &StealthScriptOptions::all());
    let script = bundle.script();

    assert!(script.contains(&generated.gpu.renderer));

    assert!(script.contains("proto.getBoundingClientRect"));
    assert!(script.contains("proto.getClientRects"));

    assert!(script.contains("HTMLCanvasElement.prototype.toDataURL"));
    assert!(script.contains("HTMLCanvasElement.prototype.toBlob"));
    assert!(script.contains("CanvasRenderingContext2D.prototype.getImageData"));
    assert!(script.contains("CanvasRenderingContext2D.prototype.measureText"));

    assert!(script.contains("AudioBuffer.prototype.getChannelData"));
    assert!(script.contains("AudioBuffer.prototype.copyFromChannel"));
    assert!(script.contains("AnalyserNode.prototype.getFloatFrequencyData"));
    assert!(script.contains("AnalyserNode.prototype.getByteFrequencyData"));
    assert!(script.contains("AnalyserNode.prototype.getFloatTimeDomainData"));
    assert!(script.contains("AnalyserNode.prototype.getByteTimeDomainData"));
    assert!(script.contains("AudioDestinationNode.prototype"));

    assert!(script.contains("parameter === 35071"));
    assert!(script.contains("parameter === 35376"));
    assert!(script.contains("parameter === 35375"));
    assert!(script.contains("parameter === 34076"));
    assert!(script.contains("parameter === 3414"));
    assert!(script.contains("parameter === 3415"));
    assert!(script.contains("context.prototype.readPixels"));

    assert!(script.contains("GPUAdapter.prototype, 'info'"));
    assert!(script.contains("GPUAdapterInfo.prototype"));

    assert!(script.contains("defs.availTop = 0"));
    assert!(script.contains("defs.availLeft = 0"));
    assert!(script.contains("defs.isExtended = false"));

    assert!(script.contains("Notification.permission"));
    assert!(script.contains("Permissions.prototype.query"));

    assert!(script.contains("Error.prototype, 'stack'"));
    assert!(script.contains("UtilityScript."));
    assert!(script.contains("__webdriver_evaluate"));
    assert!(script.contains("evaluate (at <anonymous>:"));
    assert!(script.contains("devtools://"));
    assert!(script.contains("ExecutionContext.evaluate"));
    assert!(script.contains("InjectedScript."));
    assert!(!script.contains("prepareStackTrace"));

    assert!(script.contains("159.0.8154.59"));
    assert!(!script.contains("7163"));
    assert!(script.contains("OfflineAudioContext.prototype.startRendering"));
}

#[test]
fn bundle_differentiates_webgl_caps_and_noise_policies() {
    let desktop = FingerprintGenerator::new(11)
        .os(OsType::Windows)
        .canvas_noise(CanvasNoise::Low)
        .audio_noise(AudioNoise::Natural)
        .generate();
    let desktop_js =
        StealthScriptBundle::from_generated_with(&desktop, &StealthScriptOptions::all())
            .into_script();
    assert!(desktop_js.contains("const density = 8;"));
    assert!(!desktop_js.contains("AudioBuffer.prototype.getChannelData"));
    assert!(!desktop_js.contains("AnalyserNode.prototype"));
    assert!(desktop_js.contains("const maxVertexUniformVectors = 4096;"));
    assert!(desktop_js.contains("const maxCombinedTexUnits = 80;"));

    let android = FingerprintGenerator::new(11)
        .os(OsType::Android)
        .canvas_noise(CanvasNoise::Natural)
        .generate();
    let android_js =
        StealthScriptBundle::from_generated_with(&android, &StealthScriptOptions::all())
            .into_script();
    assert!(!android_js.contains("HTMLCanvasElement.prototype.toDataURL"));
    assert!(android_js.contains("AudioBuffer.prototype.getChannelData"));
    assert!(android_js.contains("const maxVertexUniformVectors = 1024;"));
    assert!(android_js.contains("const maxCombinedTexUnits = 32;"));
    assert!(android_js.contains("const maxTex = 8192;"));
    assert!(!android_js.contains(": inf,"));
    if !android.battery.charging {
        assert!(android_js.contains("chargingTime: Infinity"));
    }
}

#[test]
fn bundle_omits_client_hints_and_chrome_for_ios_safari() {
    let generator = FingerprintGenerator::new(12).os(OsType::Ios).generate();
    let script = StealthScriptBundle::from_generated(&generator).into_script();

    assert!(script.contains("delete proto.userAgentData"));
    assert!(!script.contains("window.chrome = {"));
    assert!(!script.contains("function getBattery"));
    assert!(script.contains("'getBattery'"));
    assert!(script.contains("delete proto.connection"));
}

#[test]
fn selective_script_options_omit_disabled_evasions() {
    let profile = ProfileFingerprint::default();
    let minimal = StealthScriptOptions::minimal();
    let js = StealthScriptBundle::from_profile_with(&profile, &minimal).into_script();
    assert!(js.contains("navigator"));
    assert!(js.contains("webdriver"));
    assert!(!js.contains("WebGLRenderingContext"));
    assert!(!js.contains("AudioBuffer.prototype"));
    assert!(!js.contains("enumerateDevices"));
    assert!(!js.contains("speechSynthesis"));
    assert!(!js.contains("StorageManager.prototype"));
}

#[test]
fn expanded_fingerprint_options_and_script_surfaces_render_coherently() {
    use crate::identity::fingerprint::settings::ColorGamut;
    use crate::identity::fingerprint::{
        AudioDynamicsCompressor, BatteryOverride, ColorScheme, HdrMode, ReducedMotion, SpeechVoice,
    };

    let opts = FingerprintOptions::builder()
        .os(OsType::Macos)
        .fonts(vec!["SF Pro".to_owned(), "Menlo".to_owned()])
        .battery(BatteryOverride::new(false, 0.72))
        .speech_voices(vec![SpeechVoice::new("Samantha", "en-US")])
        .max_touch_points(0)
        .do_not_track("1")
        .pdf_viewer_enabled(true)
        .color_scheme(ColorScheme::Dark)
        .reduced_motion(ReducedMotion::Reduce)
        .color_gamut(ColorGamut::P3)
        .hdr_mode(HdrMode::High)
        .performance_jitter_ms(0.12)
        .worker_spoofing(true)
        .audio_compressor(AudioDynamicsCompressor {
            threshold: -48.0,
            knee: 36.0,
            ratio: 10.0,
            attack: 0.002,
            release: 0.2,
        })
        .seed(9090)
        .build()
        .expect("valid expanded fingerprint options");

    let generated = FingerprintGenerator::generate_with(&opts);
    assert_eq!(generated.fonts, vec!["SF Pro", "Menlo"]);
    assert!(!generated.battery.charging);
    assert!((generated.battery.level - 0.72).abs() < 1e-9);
    assert_eq!(generated.audio.compressor.threshold, -48.0);
    assert_eq!(generated.profile.do_not_track.as_deref(), Some("1"));
    assert_eq!(generated.profile.color_scheme, Some(ColorScheme::Dark));
    assert_eq!(
        generated.profile.reduced_motion,
        Some(ReducedMotion::Reduce)
    );

    let js = StealthScriptBundle::from_generated_with(&generated, &StealthScriptOptions::all())
        .into_script();
    assert!(js.contains("Samantha"));
    assert!(js.contains("SF Pro"));
    assert!(js.contains("Intl.DateTimeFormat"));
    assert!(js.contains("RTCPeerConnection"));
    assert!(js.contains("outerHeight"));
    assert!(js.contains("StorageManager.prototype.estimate"));
    assert!(js.contains("getGamepads"));
    assert!(js.contains("visibilityState"));
    assert!(js.contains("HTMLMediaElement.prototype.canPlayType"));
    assert!(js.contains("Date.prototype") && js.contains("replace('getTimezoneOffset'"));
    assert!(js.contains("HTMLIFrameElement.prototype, 'contentWindow'"));
    assert!(js.contains("HTMLCanvasElement.prototype.toBlob"));
    assert!(js.contains("getShaderPrecisionFormat"));
    assert!(js.contains("MediaCapabilities.prototype.decodingInfo"));

    assert!(
        FingerprintOptions::builder()
            .battery(BatteryOverride {
                charging: true,
                level: 1.5,
                charging_time: 0.0,
                discharging_time: f64::INFINITY,
            })
            .build()
            .is_err()
    );
    assert!(
        FingerprintOptions::builder()
            .performance_jitter_ms(-0.1)
            .build()
            .is_err()
    );
}

const V8_STEALTH_HARNESS: &str = r"
const vm = require('vm');
const chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', () => {
  const cases = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  for (const c of cases) {
    const compiled = new vm.Script(c.js, { filename: c.label + '.js' });
    const runCase = (initialWebdriver) => {
      function Navigator() {}
      const navigator = Object.create(Navigator.prototype);
      const origWebdriverGetter = function webdriver() { return initialWebdriver; };
      Object.defineProperty(origWebdriverGetter, 'toString', {
        value: () => 'function get webdriver() { [native code] }',
        configurable: true,
      });
      Object.defineProperty(Navigator.prototype, 'webdriver', {
        get: origWebdriverGetter,
        configurable: true,
        enumerable: true,
      });
      function Screen() {}
      const screen = Object.create(Screen.prototype);
      function Document() {}
      Document.prototype.createElement = () => ({});
      const document = Object.create(Document.prototype);
      document.visibilityState = 'visible';
      document.hidden = false;
      document.fonts = { check: () => true };
      const ctx = {
        Navigator, navigator, Screen, screen, Document, document,
        console: { debug: () => {}, log: () => {}, warn: () => {}, error: () => {} },
        outerWidth: 1920, outerHeight: 1080, innerWidth: 1920, innerHeight: 1000, devicePixelRatio: 1,
        Intl, Date, Error, Function, Object, Proxy, Reflect, WeakMap, WeakSet, Map, Set, Symbol, Promise, Array, Uint8Array, Uint8ClampedArray, Int32Array, Float32Array, Number, String, Boolean, Math, RegExp, JSON,
        Notification: { permission: 'default' },
        Permissions: { prototype: { query: async () => ({ state: 'prompt' }) } },
        RTCPeerConnection: class RTCPeerConnection { addIceCandidate() { return Promise.resolve(); } },
        StorageManager: { prototype: { estimate: async () => ({ quota: 1e9, usage: 0 }), persisted: async () => false } },
        MediaCapabilities: { prototype: { decodingInfo: async () => ({ supported: true, smooth: true, powerEfficient: true }) } },
        HTMLIFrameElement: { prototype: {} },
        HTMLCanvasElement: { prototype: { getContext: () => null, toDataURL: () => 'data:image/png;base64,', toBlob: (cb) => cb(null) } },
        CanvasRenderingContext2D: { prototype: { getImageData: () => ({ data: new Uint8ClampedArray(16) }), putImageData: () => {}, measureText: () => ({ width: 10 }) } },
        Element: { prototype: { getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10, top: 0, right: 10, bottom: 10, left: 0 }), getClientRects: () => [] } },
        Range: { prototype: { getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10, top: 0, right: 10, bottom: 10, left: 0 }), getClientRects: () => [] } },
        AudioBuffer: { prototype: { getChannelData: () => new Float32Array(4), copyFromChannel: () => {} } },
        AnalyserNode: { prototype: { getFloatFrequencyData: () => {}, getByteFrequencyData: () => {}, getFloatTimeDomainData: () => {}, getByteTimeDomainData: () => {} } },
        AudioDestinationNode: { prototype: {} },
        HTMLMediaElement: { prototype: { canPlayType: () => 'probably' } },
        setTimeout, clearTimeout,
      };
      ctx.window = ctx;
      ctx.self = ctx;
      ctx.globalThis = ctx;
      vm.createContext(ctx);
      compiled.runInContext(ctx);
      if (ctx.navigator.webdriver !== false) {
        throw new Error(c.label + ': navigator.webdriver was ' + ctx.navigator.webdriver);
      }
      const desc = Object.getOwnPropertyDescriptor(ctx.Navigator.prototype, 'webdriver');
      if (initialWebdriver === false) {
        if (desc.get !== origWebdriverGetter) {
          throw new Error(c.label + ': native webdriver=false getter was unnecessarily replaced');
        }
      } else {
        const toStr = ctx.Function.prototype.toString.call(desc.get);
        if (!toStr.includes('[native code]')) {
          throw new Error(c.label + ': webdriver getter toString leaked: ' + toStr);
        }
      }
      if (c.expected_platform && ctx.navigator.platform !== c.expected_platform) {
        throw new Error(c.label + ': platform mismatch ' + ctx.navigator.platform + ' != ' + c.expected_platform);
      }
      if (c.expected_cores && ctx.navigator.hardwareConcurrency !== c.expected_cores) {
        throw new Error(c.label + ': cores mismatch ' + ctx.navigator.hardwareConcurrency + ' != ' + c.expected_cores);
      }
      if (c.expected_width && ctx.screen.width !== c.expected_width) {
        throw new Error(c.label + ': screen.width mismatch ' + ctx.screen.width + ' != ' + c.expected_width);
      }
    };
    runCase(true);
    runCase(false);
  }
});
";

#[test]
fn generated_stealth_scripts_parse_and_execute_cleanly_in_v8() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let os_presets = [
        ("windows_chrome", FingerprintOptions::windows_chrome()),
        ("macos_chrome", FingerprintOptions::macos_chrome()),
        ("linux_chrome", FingerprintOptions::linux_chrome()),
        ("android_chrome", FingerprintOptions::android_chrome()),
        ("ios_safari", FingerprintOptions::ios_safari()),
    ];
    let script_presets = [
        ("all", StealthScriptOptions::all()),
        ("strict", StealthScriptOptions::strict()),
        ("balanced", StealthScriptOptions::balanced()),
        ("minimal", StealthScriptOptions::minimal()),
    ];

    let mut payload = Vec::new();
    for (os_name, opts) in &os_presets {
        let generated = FingerprintGenerator::generate_with(opts);
        for (preset_name, script_opts) in &script_presets {
            let js =
                StealthScriptBundle::from_generated_with(&generated, script_opts).into_script();
            assert!(
                !js.is_empty(),
                "empty stealth script for {os_name}/{preset_name}"
            );
            assert!(
                js.contains("'use strict'") && js.contains("Function.prototype"),
                "missing preamble for {os_name}/{preset_name}"
            );
            payload.push(serde_json::json!({
                "label": format!("{os_name}/{preset_name}"),
                "js": js,
                "expected_platform": &generated.profile.platform,
                "expected_cores": generated.profile.hardware_concurrency,
                "expected_width": script_opts.screen_geometry.then_some(generated.display.width),
            }));
        }
    }

    match Command::new("node").arg("--version").output() {
        Ok(version) if version.status.success() => {
            let mut child = Command::new("node")
                .arg("-e")
                .arg(V8_STEALTH_HARNESS)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn node");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(serde_json::to_string(&payload).expect("json").as_bytes())
                .expect("write payload");
            let output = child.wait_with_output().expect("wait node");
            assert!(
                output.status.success(),
                "V8 validation failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        _ => {
            assert_eq!(payload.len(), os_presets.len() * script_presets.len());
        }
    }
}

#[test]
fn plugins_mime_option_toggles_plugin_and_mime_array_spoofing() {
    let generated = FingerprintGenerator::new(7)
        .os(OsType::Windows)
        .major(157)
        .generate();
    let enabled = StealthScriptBundle::from_generated_with(
        &generated,
        &StealthScriptOptions::minimal().plugins_mime(true),
    );
    assert!(enabled.script().contains("PluginArray.prototype"));
    assert!(enabled.script().contains("MimeTypeArray.prototype"));

    let disabled = StealthScriptBundle::from_generated_with(
        &generated,
        &StealthScriptOptions::default().plugins_mime(false),
    );
    assert!(!disabled.script().contains("PluginArray.prototype"));
    assert!(!disabled.script().contains("MimeTypeArray.prototype"));
}

#[test]
fn bundle_generates_multi_browser_gecko_webkit_and_fork_js_surfaces() {
    let ff = StealthScriptBundle::new(&Fingerprint::firefox_desktop()).into_script();
    assert!(ff.contains("'oscpu'") && ff.contains("Windows NT 10.0; Win64; x64"));
    assert!(ff.contains("'buildID'") && ff.contains("20181001000000"));
    assert!(ff.contains("delete window.chrome"));
    assert!(ff.contains("delete proto.deviceMemory"));
    assert!(ff.contains("delete proto.userAgentData"));
    assert!(!ff.contains("window.chrome = {"));
    assert!(!ff.contains("OpenGL ES GLSL ES 3.0 Chromium"));
    assert!(ff.contains("WebGL GLSL ES 3.00"));

    let safari = StealthScriptBundle::new(&Fingerprint::safari_macos()).into_script();
    assert!(safari.contains("window.safari"));
    assert!(safari.contains("Apple Computer, Inc."));
    assert!(safari.contains("20030107"));
    assert!(safari.contains("delete window.chrome"));
    assert!(safari.contains("delete proto.deviceMemory"));
    assert!(safari.contains("delete proto.userAgentData"));
    assert!(!safari.contains("OpenGL ES GLSL ES 3.0 Chromium"));

    let brave = StealthScriptBundle::new(&Fingerprint::brave_desktop()).into_script();
    assert!(brave.contains("isBrave") && brave.contains("Brave"));

    let opera = StealthScriptBundle::new(&Fingerprint::opera_desktop()).into_script();
    assert!(opera.contains("Opera") && opera.contains("136"));
    assert!(!opera.contains("isBrave"));

    let edge = StealthScriptBundle::new(&Fingerprint::edge_desktop()).into_script();
    assert!(edge.contains("Microsoft Edge"));
    assert!(!edge.contains("isBrave"));

    let vivaldi = StealthScriptBundle::new(&Fingerprint::vivaldi_desktop()).into_script();
    assert!(vivaldi.contains("Vivaldi"));
    assert!(vivaldi.contains("window.chrome") && !vivaldi.contains("isBrave"));
}

#[test]
fn worker_script_patches_navigator_webgl_and_timezone_without_window_or_document() {
    let fp = Fingerprint::randomized(OsType::Windows, 42);
    let bundle = StealthScriptBundle::new(&fp);
    let worker = bundle.worker_script();

    assert!(worker.contains("WorkerNavigator"));
    assert!(worker.contains("hardwareConcurrency"));
    assert!(worker.contains("deviceMemory"));
    assert!(worker.contains("WebGLRenderingContext"));
    assert!(worker.contains("Date.prototype") && worker.contains("replace('getTimezoneOffset'"));
    assert!(!worker.contains("window."));
    assert!(!worker.contains("document."));
}

#[test]
fn bundle_infers_vivaldi_edge_and_opera_from_user_agent_and_client_hints() {
    let vivaldi_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                      (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Vivaldi/7.3.3635.9";
    assert_eq!(
        UserAgentInfo::infer_brand(BrowserType::Chromium, Some(vivaldi_ua), &[]),
        BrowserBrand::Vivaldi
    );
    let ua_profile = ProfileFingerprint {
        user_agent: Some(vivaldi_ua.to_owned()),
        browser_brand: None,
        client_hints: None,
        ..ProfileFingerprint::default()
    };
    let ua_script = StealthScriptBundle::from_profile(&ua_profile).into_script();
    assert!(ua_script.contains(vivaldi_ua));
    assert!(ua_script.contains("brand: 'Chromium'"));
    assert!(ua_script.contains("brand: 'Vivaldi'"));
    assert!(ua_script.contains("version: '155'"));
    assert!(ua_script.contains("window.chrome"));
    assert!(!ua_script.contains("isBrave"));

    let mut vivaldi_hints =
        ClientHintsHighEntropy::for_brand(OsType::Windows, BrowserBrand::Vivaldi, 155);
    vivaldi_hints.brands = vec![
        BrandVersion {
            brand: "Chromium".to_owned(),
            version: "155".to_owned(),
        },
        BrandVersion {
            brand: "Vivaldi".to_owned(),
            version: "7".to_owned(),
        },
    ];
    assert_eq!(
        UserAgentInfo::infer_brand(BrowserType::Chromium, None, &vivaldi_hints.brands),
        BrowserBrand::Vivaldi
    );
    let hints_profile = ProfileFingerprint {
        user_agent: Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                .to_owned(),
        ),
        browser_brand: None,
        client_hints: Some(vivaldi_hints),
        ..ProfileFingerprint::default()
    };
    let hints_script = StealthScriptBundle::from_profile(&hints_profile).into_script();
    assert!(hints_script.contains("brand: 'Vivaldi'"));
    assert!(hints_script.contains("brand: 'Chromium'"));
    assert!(!hints_script.contains("isBrave"));

    let headless_edge_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                            (KHTML, like Gecko) HeadlessChrome/157.0.0.0 Safari/537.36 HeadlessEdg/157.0.0.0";
    assert_eq!(
        UserAgentInfo::infer_brand(BrowserType::Chromium, Some(headless_edge_ua), &[]),
        BrowserBrand::Edge
    );
}

#[test]
fn safari_codec_support_blocks_ogg_vorbis_theora_and_handles_managed_media_source() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let safari = StealthScriptBundle::new(&Fingerprint::safari_macos()).into_script();
    assert!(safari.contains("ManagedMediaSource"));
    assert!(safari.contains("vorbis|theora"));
    assert!(!safari.contains("vp9"));

    let ios = StealthScriptBundle::new(&Fingerprint::safari_ios()).into_script();
    assert!(ios.contains("ManagedMediaSource"));
    assert!(!ios.contains("vp9"));

    let chromium =
        StealthScriptBundle::new(&Fingerprint::randomized(OsType::Windows, 9)).into_script();
    assert!(chromium.contains("vp9") && chromium.contains("const blocked = null;"));

    if Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let probe = r#"
const vm = require('vm');
const chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', () => {
  const js = Buffer.concat(chunks).toString('utf8');
  function Navigator() {}
  const navigator = Object.create(Navigator.prototype);
  function MediaSource() {}
  MediaSource.isTypeSupported = (t) => String(t).includes('ogg') || String(t).includes('avc1');
  function ManagedMediaSource() {}
  ManagedMediaSource.isTypeSupported = (t) => String(t).includes('ogg');
  const ctx = {
    Navigator, navigator, Screen: function() {}, screen: {},
    Document: function() {}, document: { visibilityState: 'visible', hidden: false, createElement: () => ({}), fonts: { check: () => true } },
    console, Intl, Date, Error, Function, Object, Proxy, Reflect, WeakMap, WeakSet, Map, Set, Symbol, Promise, Array, Uint8Array, Float32Array, Number, String, Boolean, Math, RegExp, JSON,
    HTMLMediaElement: { prototype: { canPlayType: () => 'probably' } },
    MediaSource, ManagedMediaSource, setTimeout, clearTimeout,
  };
  ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
  vm.createContext(ctx);
  new vm.Script(js).runInContext(ctx);
  const cpt = ctx.HTMLMediaElement.prototype.canPlayType;
  if (cpt('video/ogg; codecs="theora, vorbis"') !== '') throw new Error('leaked ogg canPlayType');
  if (cpt('video/mp4; codecs="avc1.42E01E"') !== 'probably') throw new Error('lost h264 canPlayType');
  if (ctx.MediaSource.isTypeSupported('audio/ogg; codecs="vorbis"') !== false) throw new Error('leaked MediaSource ogg');
  if (ctx.ManagedMediaSource.isTypeSupported('video/ogg') !== false) throw new Error('leaked ManagedMediaSource ogg');
  if (ctx.ManagedMediaSource.isTypeSupported('video/mp4; codecs="avc1.42E01E"') !== true) throw new Error('lost ManagedMediaSource h264');
});"#;
        let mut child = Command::new("node")
            .arg("-e")
            .arg(probe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn node");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(safari.as_bytes())
            .expect("write script");
        let output = child.wait_with_output().expect("wait node");
        assert!(
            output.status.success(),
            "Safari codec V8 probe failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn webrtc_and_multi_persona_surfaces_match_registry_contract() {
    let disabled = ProfileFingerprint {
        webrtc_policy: Some(WebRtcPolicy::DisableNonProxiedUdp),
        ..ProfileFingerprint::default()
    };
    assert!(
        StealthScriptBundle::from_profile(&disabled)
            .script()
            .contains("RTCPeerConnection")
    );

    let unrestricted = ProfileFingerprint {
        webrtc_policy: Some(WebRtcPolicy::PublicAndPrivateInterfaces),
        ..ProfileFingerprint::default()
    };
    assert!(
        !StealthScriptBundle::from_profile(&unrestricted)
            .script()
            .contains("RTCPeerConnection")
    );

    let win_chrome =
        StealthScriptBundle::new(&Fingerprint::randomized(OsType::Windows, 5)).into_script();
    for needle in [
        "'appCodeName'",
        "'globalPrivacyControl'",
        "'devicePosture'",
        "type: 'continuous'",
        "'locks'",
        "'credentials'",
        "'serviceWorker'",
        "'wakeLock'",
        "'mediaSession'",
        "window.queryLocalFonts = sb.native",
        "DeviceOrientationEvent.prototype",
        "DeviceMotionEvent.prototype",
        "StorageManager.prototype.persisted",
        "[null, null, null, null]",
        "GPUAdapter.prototype",
    ] {
        assert!(
            win_chrome.contains(needle),
            "chrome desktop missing {needle}"
        );
    }

    let android = StealthScriptBundle::new(&Fingerprint::android_mobile()).into_script();
    assert!(android.contains("emptyPlugins") && android.contains("length: { value: 0 }"));
    assert!(
        android.contains("sb.getter(proto, 'pdfViewerEnabled', function () { return false; })")
    );
    assert!(android.contains("delete window.queryLocalFonts"));

    let firefox = StealthScriptBundle::new(&Fingerprint::firefox_desktop()).into_script();
    for needle in [
        "proto.taintEnabled = sb.native",
        "delete proto.setAppBadge",
        "delete proto.share",
        "delete window.queryLocalFonts",
        "'bluetooth'",
        "'EyeDropper'",
        "'AmbientLightSensor'",
        "delete GPUAdapter.prototype.requestAdapterInfo",
    ] {
        assert!(firefox.contains(needle), "firefox desktop missing {needle}");
    }

    let ios = StealthScriptBundle::new(&Fingerprint::ios_mobile_safari()).into_script();
    assert!(ios.contains("sb.getter(proto, 'standalone', function () { return false; })"));
    assert!(ios.contains("'audioSession'"));
    assert!(ios.contains("delete proto.login"));

    let gpc_profile = ProfileFingerprint {
        global_privacy_control: Some(true),
        webgpu_enabled: false,
        ..ProfileFingerprint::default()
    };
    let gpc_js = StealthScriptBundle::from_profile(&gpc_profile).into_script();
    assert!(
        gpc_js.contains("sb.getter(proto, 'globalPrivacyControl', function () { return true; })")
    );
    assert!(!gpc_js.contains("GPUAdapter.prototype"));
}

#[test]
fn v8_runtime_verifies_window_iframe_eme_orientation_and_worker_parity() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let has_node = Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let edge_fp = Fingerprint::edge_desktop()
        .to_builder()
        .do_not_track("1")
        .global_privacy_control(true)
        .build()
        .expect("edge dnt fp");
    let android_fp = Fingerprint::android_mobile();
    let firefox_fp = Fingerprint::firefox_desktop();
    let ios_fp = Fingerprint::ios_mobile_safari();

    let edge_bundle = StealthScriptBundle::new(&edge_fp);
    let android_bundle = StealthScriptBundle::new(&android_fp);
    let firefox_bundle = StealthScriptBundle::new(&firefox_fp);
    let ios_bundle = StealthScriptBundle::new(&ios_fp);

    let payload = serde_json::json!({
        "edgeWindow": edge_bundle.script(),
        "edgeWorker": edge_bundle.worker_script(),
        "androidWindow": android_bundle.script(),
        "firefoxWindow": firefox_bundle.script(),
        "firefoxWorker": firefox_bundle.worker_script(),
        "iosWindow": ios_bundle.script(),
    });

    let harness = r#"
const vm = require('vm');
const chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', () => { (async () => {
  const scripts = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const assert = (cond, msg) => { if (!cond) throw new Error(msg); };

  function runWindow(js) {
    function Navigator() {}
    Navigator.prototype.webdriver = true;
    Navigator.prototype.vibrate = () => true;
    Navigator.prototype.requestMIDIAccess = () => Promise.resolve({});
    Navigator.prototype.registerProtocolHandler = () => {};
    Navigator.prototype.setAppBadge = () => Promise.resolve();
    Navigator.prototype.getBattery = () => Promise.resolve({});
    Navigator.prototype.connection = { effectiveType: '4g' };
    Navigator.prototype.brave = { isBrave: () => Promise.resolve(true) };
    Navigator.prototype.oscpu = 'Leak';
    Navigator.prototype.buildID = 'Leak';
    Navigator.prototype.standalone = true;
    Navigator.prototype.requestMediaKeySystemAccess = (ks) => Promise.resolve({ keySystem: ks });
    const navigator = Object.create(Navigator.prototype);

    function Screen() {}
    function ScreenOrientation() {}
    const screen = Object.create(Screen.prototype);
    screen.orientation = Object.create(ScreenOrientation.prototype);
    function Plugin() {}
    function PluginArray() {}
    function MimeType() {}
    function MimeTypeArray() {}

    function ChildNavigator() {}
    ChildNavigator.prototype.webdriver = true;
    ChildNavigator.prototype.deviceMemory = 8;
    const childWin = {
      Navigator: ChildNavigator,
      navigator: Object.create(ChildNavigator.prototype),
      chrome: { leaked: true },
    };
    const childDoc = { defaultView: childWin };
    function HTMLIFrameElement() {}
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
      get() { return childWin; }, configurable: true, enumerable: true
    });
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentDocument', {
      get() { return childDoc; }, configurable: true, enumerable: true
    });
    const iframe = Object.create(HTMLIFrameElement.prototype);

    class DOMException extends Error {
      constructor(message, name) { super(message); this.name = name; }
    }
    const ctx = {
      Navigator, navigator, Screen, ScreenOrientation, screen,
      Plugin, PluginArray, MimeType, MimeTypeArray, HTMLIFrameElement, iframe,
      Document: function() {}, document: { visibilityState: 'visible', hidden: false, createElement: () => ({}), fonts: { check: () => true } },
      DOMException, isSecureContext: true, innerWidth: 1280, innerHeight: 800,
      chrome: { host: true }, safari: { host: true },
      console, Intl, Date, Error, Function, Object, Proxy, Reflect, WeakMap, WeakSet,
      Map, Set, Symbol, Promise, Array, Uint8Array, Float32Array, Number, String, Boolean, Math, RegExp, JSON,
      setTimeout, clearTimeout,
    };
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.createContext(ctx);
    new vm.Script(js).runInContext(ctx);
    return ctx;
  }

  function runWorker(js) {
    function WorkerNavigator() {}
    WorkerNavigator.prototype.webdriver = true;
    WorkerNavigator.prototype.usb = {};
    WorkerNavigator.prototype.hid = {};
    WorkerNavigator.prototype.serial = {};
    WorkerNavigator.prototype.bluetooth = {};
    WorkerNavigator.prototype.deviceMemory = 8;
    WorkerNavigator.prototype.userAgentData = {};
    WorkerNavigator.prototype.connection = {};
    function GPUAdapterInfo() {}
    function GPUAdapter() {}
    const adapter = Object.create(GPUAdapter.prototype);
    const gpuProto = { requestAdapter() { return Promise.resolve(adapter); } };
    WorkerNavigator.prototype.gpu = Object.create(gpuProto);
    function StorageManager() {}
    StorageManager.prototype.estimate = () => Promise.resolve({ usage: 123, quota: 999 });
    StorageManager.prototype.persisted = () => Promise.resolve(true);
    const navigator = Object.create(WorkerNavigator.prototype);
    navigator.storage = Object.create(StorageManager.prototype);

    const ctx = {
      WorkerNavigator, navigator, GPUAdapter, GPUAdapterInfo, StorageManager,
      isSecureContext: true,
      console, Intl, Date, Error, Function, Object, Proxy, Reflect, WeakMap, WeakSet,
      Map, Set, Symbol, Promise, Array, Uint8Array, Float32Array, Number, String, Boolean, Math, RegExp, JSON,
      setTimeout, clearTimeout,
    };
    ctx.self = ctx; ctx.globalThis = ctx;
    vm.createContext(ctx);
    new vm.Script(js).runInContext(ctx);
    return ctx;
  }

  // 1. Edge Windows: DNT=1, GPC=true, PlayReady allowed, FairPlay rejected, plugins iterable.
  const edge = runWindow(scripts.edgeWindow);
  assert(edge.navigator.doNotTrack === '1', 'edge doNotTrack');
  assert(edge.navigator.globalPrivacyControl === true, 'edge gpc');
  assert(edge.navigator.brave === undefined, 'edge deletes brave');
  assert(edge.navigator.oscpu === undefined, 'edge deletes oscpu');
  assert(edge.navigator.standalone === undefined, 'edge deletes standalone');
  assert(Array.from(edge.navigator.plugins).length === 5, 'edge plugins iterable');
  assert(Array.from(edge.navigator.mimeTypes).length === 2, 'edge mimeTypes iterable');
  const pr = await edge.navigator.requestMediaKeySystemAccess('com.microsoft.playready', []);
  assert(pr.keySystem === 'com.microsoft.playready', 'edge allows PlayReady');
  let edgeFairPlayRejected = false;
  try { await edge.navigator.requestMediaKeySystemAccess('com.apple.fps.3_0', []); } catch (e) { edgeFairPlayRejected = e.name === 'NotSupportedError'; }
  assert(edgeFairPlayRejected, 'edge rejects FairPlay');
  assert(edge.iframe.contentWindow.navigator.doNotTrack === '1', 'edge iframe syncs doNotTrack');

  // 2. Android Chrome: portrait orientation despite desktop innerWidth/innerHeight.
  const android = runWindow(scripts.androidWindow);
  assert(android.screen.orientation.type === 'portrait-primary', 'android portrait orientation');
  assert(android.navigator.plugins.length === 0, 'android empty plugins');
  assert(android.navigator.pdfViewerEnabled === false, 'android pdfViewerEnabled false');
  assert(android.navigator.setAppBadge === undefined, 'android deletes setAppBadge');
  assert(android.navigator.registerProtocolHandler === undefined, 'android deletes registerProtocolHandler');
  assert(typeof android.navigator.vibrate === 'function', 'android keeps vibrate');

  // 3. Firefox Desktop: unspecified DNT, deletes Blink/Chrome/Safari/vibrate, iframe cleans chrome.
  const ff = runWindow(scripts.firefoxWindow);
  assert(ff.navigator.doNotTrack === 'unspecified', 'firefox doNotTrack');
  assert(ff.navigator.vibrate === undefined, 'firefox desktop deletes vibrate');
  assert(ff.navigator.getBattery === undefined, 'firefox deletes getBattery');
  assert(ff.navigator.connection === undefined, 'firefox deletes connection');
  assert(ff.chrome === undefined, 'firefox deletes window.chrome');
  assert(ff.safari === undefined, 'firefox deletes window.safari');
  assert(ff.iframe.contentDocument.defaultView.chrome === undefined, 'firefox iframe deletes chrome');
  assert(ff.iframe.contentWindow.navigator.doNotTrack === 'unspecified', 'firefox iframe syncs doNotTrack');

  // 4. iOS Safari: standalone=false, rejects Widevine, deletes vibrate/MIDI/getBattery/connection.
  const ios = runWindow(scripts.iosWindow);
  assert(ios.navigator.standalone === false, 'ios standalone false');
  assert(ios.navigator.vibrate === undefined, 'ios deletes vibrate');
  assert(ios.navigator.requestMIDIAccess === undefined, 'ios deletes requestMIDIAccess');
  assert(ios.navigator.getBattery === undefined, 'ios deletes getBattery');
  assert(ios.navigator.connection === undefined, 'ios deletes connection');
  assert(ios.chrome === undefined, 'ios deletes chrome');
  assert(ios.iframe.contentWindow.chrome === undefined, 'ios iframe deletes chrome');
  assert(ios.iframe.contentWindow.safari !== undefined, 'ios iframe syncs safari');
  let iosWidevineRejected = false;
  try { await ios.navigator.requestMediaKeySystemAccess('com.widevine.alpha', []); } catch (e) { iosWidevineRejected = e.name === 'NotSupportedError'; }
  assert(iosWidevineRejected, 'ios rejects Widevine');

  // 5. Workers: Edge & Firefox worker parity with zero DOM globals.
  const edgeW = runWorker(scripts.edgeWorker);
  assert(edgeW.navigator.doNotTrack === '1', 'edge worker doNotTrack');
  assert(edgeW.navigator.globalPrivacyControl === true, 'edge worker gpc');
  const adapter = await edgeW.navigator.gpu.requestAdapter();
  assert(adapter && adapter.info && typeof adapter.info.vendor === 'string' && adapter.info.vendor.length > 0, 'edge worker webgpu vendor');
  assert(await edgeW.navigator.storage.persisted() === false, 'edge worker storage persisted');

  const ffW = runWorker(scripts.firefoxWorker);
  assert(ffW.navigator.doNotTrack === 'unspecified', 'firefox worker doNotTrack');
  assert(ffW.navigator.usb === undefined, 'firefox worker deletes usb');
  assert(ffW.navigator.hid === undefined, 'firefox worker deletes hid');
  assert(ffW.navigator.serial === undefined, 'firefox worker deletes serial');
  assert(ffW.navigator.bluetooth === undefined, 'firefox worker deletes bluetooth');
  assert(ffW.navigator.deviceMemory === undefined, 'firefox worker deletes deviceMemory');
  assert(ffW.navigator.userAgentData === undefined, 'firefox worker deletes userAgentData');
  assert(ffW.navigator.connection === undefined, 'firefox worker deletes connection');
})().catch(err => { console.error(err); process.exit(1); }); });
"#;

    if has_node {
        let mut child = Command::new("node")
            .arg("-e")
            .arg(harness)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn node");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("write payload");
        let output = child.wait_with_output().expect("wait node");
        assert!(
            output.status.success(),
            "V8 cross-layer parity harness failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        assert!(edge_bundle.script().contains("'doNotTrack'"));
        assert!(edge_bundle.worker_script().contains("'doNotTrack'"));
        assert!(android_bundle.script().contains("screen.width"));
        assert!(firefox_bundle.worker_script().contains("'usb'"));
        assert!(ios_bundle.script().contains("'standalone'"));
    }
}
