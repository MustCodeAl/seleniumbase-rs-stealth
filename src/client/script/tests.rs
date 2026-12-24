use super::*;
use crate::identity::fingerprint::{
    AudioNoise, CanvasNoise, Fingerprint, FingerprintGenerator, OsType, ProfileFingerprint,
};

#[test]
fn bundle_generates_native_webdriver_and_tostring_wrapper() {
    let fp = Fingerprint::randomized(OsType::Windows, 42);
    let bundle = StealthScriptBundle::new(&fp);
    let script = bundle.script();

    assert!(script.contains("Function.prototype"));
    assert!(script.contains("[native code]"));
    assert!(script.contains("new WeakMap()"));
    assert!(script.contains("defineGetter(navProto, 'webdriver', () => false)"));
    assert!(!script.contains("defineGetter(navProto, 'webdriver', () => undefined)"));
    assert!(script.contains("window.chrome"));
}

#[test]
fn bundle_generates_native_grade_dom_canvas_audio_webgl2_webgpu_and_stack_patches() {
    let generator = FingerprintGenerator::new(88).os(OsType::Macos).major(159);
    let generated = generator.generate();
    let bundle = StealthScriptBundle::from_generated(&generated);
    let script = bundle.script();

    assert!(script.contains(&generated.gpu.renderer));

    assert!(script.contains("Element.prototype.getBoundingClientRect"));
    assert!(script.contains("Element.prototype.getClientRects"));
    assert!(script.contains("Range.prototype.getBoundingClientRect"));
    assert!(script.contains("Range.prototype.getClientRects"));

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

    assert!(script.contains("case 35071:"));
    assert!(script.contains("case 35376:"));
    assert!(script.contains("case 35375:"));
    assert!(script.contains("case 34076:"));
    assert!(script.contains("case 3414:"));
    assert!(script.contains("case 3415:"));
    assert!(script.contains("proto.readPixels"));

    assert!(script.contains("GPUAdapter.prototype, 'info'"));
    assert!(script.contains("GPUAdapterInfo.prototype"));

    assert!(script.contains("defineGetter(Screen.prototype, 'availTop'"));
    assert!(script.contains("defineGetter(Screen.prototype, 'availLeft'"));
    assert!(script.contains("defineGetter(Screen.prototype, 'isExtended'"));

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

    // OfflineAudioContext must preserve explicit constructor sampleRate
    assert!(script.contains("patchAudioContext(AudioContext, true)"));
    assert!(script.contains("patchAudioContext(OfflineAudioContext, false)"));
}

#[test]
fn bundle_differentiates_webgl_caps_and_noise_policies() {
    let desktop = FingerprintGenerator::new(11)
        .os(OsType::Windows)
        .canvas_noise(CanvasNoise::Low)
        .audio_noise(AudioNoise::Natural)
        .generate();
    let desktop_js = StealthScriptBundle::from_generated(&desktop).into_script();
    assert!(desktop_js.contains("const canvasDensity = 8;"));
    assert!(!desktop_js.contains("AudioBuffer.prototype.getChannelData"));
    assert!(!desktop_js.contains("AnalyserNode.prototype"));
    assert!(desktop_js.contains("case 36347: return 4096;"));
    assert!(desktop_js.contains("case 35661: return 80;"));

    let android = FingerprintGenerator::new(11)
        .os(OsType::Android)
        .canvas_noise(CanvasNoise::Natural)
        .generate();
    let android_js = StealthScriptBundle::from_generated(&android).into_script();
    assert!(android_js.contains("const canvasDensity = 0;"));
    assert!(android_js.contains("AudioBuffer.prototype.getChannelData"));
    assert!(android_js.contains("case 36347: return 1024;"));
    assert!(android_js.contains("case 35661: return 32;"));
    assert!(android_js.contains("case 3379: return 8192;"));
    assert!(!android_js.contains(": inf,"));
    if !android.battery.charging {
        assert!(android_js.contains("chargingTime: Infinity"));
    }
}

#[test]
fn bundle_omits_client_hints_and_chrome_for_ios_safari() {
    let generator = FingerprintGenerator::new(12).os(OsType::Ios).generate();
    let script = StealthScriptBundle::from_generated(&generator).into_script();

    assert!(script.contains("delete navProto.userAgentData"));
    assert!(!script.contains("window.chrome = {"));
    assert!(script.contains("delete Object.getPrototypeOf(navigator).getBattery"));
    assert!(script.contains("delete Object.getPrototypeOf(navigator).connection"));
}

#[test]
fn selective_script_options_omit_disabled_evasions() {
    let profile = ProfileFingerprint::default();
    let minimal = StealthScriptOptions::minimal();
    let js = StealthScriptBundle::from_profile_with(&profile, &minimal).into_script();
    assert!(js.contains("navigator"));
    assert!(js.contains("webdriver"));
    assert!(!js.contains("patchWebGLParams"));
    assert!(!js.contains("AudioBuffer.prototype"));
    assert!(!js.contains("enumerateDevices"));
    assert!(!js.contains("speechSynthesis"));
    assert!(!js.contains("window.matchMedia"));
    assert!(!js.contains("Performance.prototype.now"));
    assert!(!js.contains("wrapWorkerCtor"));
}

#[test]
fn expanded_fingerprint_options_and_script_surfaces_render_coherently() {
    use crate::identity::fingerprint::settings::ColorGamut;
    use crate::identity::fingerprint::{
        AudioDynamicsCompressor, BatteryOverride, ColorScheme, FingerprintOptions, HdrMode,
        ReducedMotion, SpeechVoice,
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

    let js = StealthScriptBundle::from_generated(&generated).into_script();
    assert!(js.contains("defineGetter(navProto, 'doNotTrack', () => \"1\")"));
    assert!(js.contains("defineGetter(navProto, 'pdfViewerEnabled', () => true)"));
    assert!(js.contains("Samantha"));
    assert!(js.contains("prefers-color-scheme"));
    assert!(js.contains("prefers-reduced-motion"));
    assert!(js.contains("Performance.prototype.now"));
    assert!(js.contains("wrapWorkerCtor"));
    assert!(js.contains("SF Pro"));
    assert!(js.contains("Intl.DateTimeFormat"));
    assert!(js.contains("RTCPeerConnection"));
    assert!(js.contains("SVGTextContentElement"));
    assert!(js.contains("outerHeight"));
    assert!(js.contains("StorageManager.prototype.estimate"));
    assert!(js.contains("getGamepads"));
    assert!(js.contains("visibilityState"));
    assert!(js.contains("hasGetterTrap"));
    assert!(js.contains("MouseEvent.prototype, 'screenX'"));
    assert!(js.contains("HTMLMediaElement.prototype.canPlayType"));
    assert!(js.contains("Date.prototype.getTimezoneOffset"));
    assert!(js.contains("HTMLIFrameElement.prototype, 'contentWindow'"));
    assert!(js.contains("History.prototype, 'length'"));
    assert!(js.contains("HTMLCanvasElement.prototype.toBlob"));
    assert!(js.contains("getShaderPrecisionFormat"));
    assert!(js.contains("MediaCapabilities.prototype.decodingInfo"));
    assert!(js.contains("Keyboard.prototype.getLayoutMap"));
    assert!(js.contains("'clipboard' in navigator"));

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
// 1. Parse strictly as JS script in V8.
const compiled = new vm.Script(c.js, { filename: c.label + '.js' });
// 2. Execute inside a realistic browser-like global sandbox.
const runCase = (initialWebdriver) => {
  function Navigator() {}
  const navigator = Object.create(Navigator.prototype);
  const origWebdriverGetter = function webdriver() { return initialWebdriver; };
  Object.defineProperty(Navigator.prototype, 'webdriver', { get: origWebdriverGetter, configurable: true, enumerable: true });
  function Screen() {}
  const screen = Object.create(Screen.prototype);
  function History() {}
  const history = Object.create(History.prototype);
  Object.defineProperty(History.prototype, 'length', { get() { return 1; }, configurable: true });
  function Performance() {}
  Performance.prototype.now = () => 100.0;
  const performance = Object.create(Performance.prototype);
  const ctx = {
    Navigator, navigator, Screen, screen, History, history, Performance, performance,
    document: { visibilityState: 'visible', hidden: false, createElement: () => ({}), fonts: { check: () => true } },
    console: { debug: () => {}, log: () => {}, warn: () => {}, error: () => {} },
    matchMedia: (q) => ({ matches: false, media: q, onchange: null, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent() { return false; } }),
    outerWidth: 1920, outerHeight: 1080, innerWidth: 1920, innerHeight: 1000, devicePixelRatio: 1,
    Intl, Date, Error, Function, Object, Proxy, Reflect, WeakMap, Map, Set, Symbol, Promise, Array, Uint8Array, Float32Array, Number, String, Boolean, Math, RegExp, JSON,
    URL: { createObjectURL: () => 'blob:mock' },
    Blob: class Blob { constructor(p) { this.parts = p; } },
    Worker: class Worker { constructor(u) { this.url = u; } },
    SharedWorker: class SharedWorker { constructor(u) { this.url = u; } },
    Notification: { permission: 'default' },
    Permissions: { prototype: { query: async () => ({ state: 'prompt' }) } },
    RTCPeerConnection: class RTCPeerConnection { addIceCandidate() { return Promise.resolve(); } },
    StorageManager: { prototype: { estimate: async () => ({ quota: 1e9, usage: 0 }) } },
    MediaCapabilities: { prototype: { decodingInfo: async () => ({ supported: true, smooth: true, powerEfficient: true }) } },
    Keyboard: { prototype: { getLayoutMap: async () => new Map() } },
    MouseEvent: { prototype: {} },
    HTMLIFrameElement: { prototype: {} },
    HTMLCanvasElement: { prototype: { toDataURL: () => 'data:image/png;base64,', toBlob: (cb) => cb(null) } },
    CanvasRenderingContext2D: { prototype: { getImageData: () => ({ data: new Uint8ClampedArray(16) }), measureText: () => ({ width: 10 }) } },
    Element: { prototype: { getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10, top: 0, right: 10, bottom: 10, left: 0 }), getClientRects: () => [] } },
    Range: { prototype: { getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10, top: 0, right: 10, bottom: 10, left: 0 }), getClientRects: () => [] } },
    AudioBuffer: { prototype: { getChannelData: () => new Float32Array(4), copyFromChannel: () => {} } },
    AnalyserNode: { prototype: { getFloatFrequencyData: () => {}, getByteFrequencyData: () => {}, getFloatTimeDomainData: () => {}, getByteTimeDomainData: () => {} } },
    AudioDestinationNode: { prototype: {} },
    SVGTextContentElement: { prototype: { getComputedTextLength: () => 10 } },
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
  console.log('VERIFIED ' + cases.length + ' STEALTH BUNDLES IN V8 (both webdriver=true and native webdriver=false)');
});
";

#[test]
fn generated_stealth_scripts_parse_and_execute_cleanly_in_v8() {
    use crate::identity::fingerprint::FingerprintOptions;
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
    assert!(ff.contains("delete navProto.deviceMemory"));
    assert!(ff.contains("delete navProto.userAgentData"));
    assert!(!ff.contains("window.chrome = {"));
    assert!(!ff.contains("OpenGL ES GLSL ES 3.0 Chromium"));
    assert!(ff.contains("WebGL GLSL ES 3.00"));

    let safari = StealthScriptBundle::new(&Fingerprint::safari_macos()).into_script();
    assert!(safari.contains("window.safari"));
    assert!(safari.contains("Apple Computer, Inc."));
    assert!(safari.contains("20030107"));
    assert!(safari.contains("delete window.chrome"));
    assert!(safari.contains("delete navProto.deviceMemory"));
    assert!(safari.contains("delete navProto.userAgentData"));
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
    assert!(worker.contains("Date.prototype.getTimezoneOffset"));
    assert!(!worker.contains("window."));
    assert!(!worker.contains("document."));
}

#[test]
fn script_params_infers_vivaldi_brand_from_user_agent_and_client_hints() {
    use crate::identity::fingerprint::{BrandVersion, BrowserBrand, ClientHintsHighEntropy};

    let vivaldi_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                      (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Vivaldi/7.3.3635.9";
    let ua_profile = ProfileFingerprint {
        user_agent: Some(vivaldi_ua.to_owned()),
        browser_brand: None,
        client_hints: None,
        ..ProfileFingerprint::default()
    };
    assert_eq!(
        params::resolve_profile_brand(&ua_profile),
        BrowserBrand::Vivaldi
    );
    let ua_bundle = StealthScriptBundle::from_profile(&ua_profile);
    let ua_script = ua_bundle.script();
    assert!(ua_script.contains(vivaldi_ua));
    assert!(ua_script.contains("\"brand\":\"Chromium\""));
    assert!(ua_script.contains("\"version\":\"155\""));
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
    assert_eq!(
        params::resolve_profile_brand(&hints_profile),
        BrowserBrand::Vivaldi
    );
    let hints_script = StealthScriptBundle::from_profile(&hints_profile).into_script();
    assert!(hints_script.contains("\"brand\":\"Vivaldi\""));
    assert!(hints_script.contains("\"brand\":\"Chromium\""));
    assert!(!hints_script.contains("isBrave"));

    let mut edge_hints =
        ClientHintsHighEntropy::for_brand(OsType::Windows, BrowserBrand::Edge, 157);
    edge_hints.brands = vec![BrandVersion {
        brand: "Microsoft Edge".to_owned(),
        version: "157".to_owned(),
    }];
    let edge_hints_profile = ProfileFingerprint {
        user_agent: None,
        browser_brand: None,
        client_hints: Some(edge_hints),
        ..ProfileFingerprint::default()
    };
    assert_eq!(
        params::resolve_profile_brand(&edge_hints_profile),
        BrowserBrand::Edge
    );

    let mut opera_hints =
        ClientHintsHighEntropy::for_brand(OsType::Windows, BrowserBrand::Opera, 155);
    opera_hints.brands = vec![BrandVersion {
        brand: "Opera".to_owned(),
        version: "139".to_owned(),
    }];
    let opera_hints_profile = ProfileFingerprint {
        user_agent: None,
        browser_brand: None,
        client_hints: Some(opera_hints),
        ..ProfileFingerprint::default()
    };
    assert_eq!(
        params::resolve_profile_brand(&opera_hints_profile),
        BrowserBrand::Opera
    );

    let headless_edge_profile = ProfileFingerprint {
        user_agent: Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) HeadlessChrome/157.0.0.0 Safari/537.36 HeadlessEdg/157.0.0.0"
                .to_owned(),
        ),
        browser_brand: None,
        client_hints: None,
        ..ProfileFingerprint::default()
    };
    assert_eq!(
        params::resolve_profile_brand(&headless_edge_profile),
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
    assert!(!safari.contains("'vp9'"));
    assert!(!safari.contains("'video/webm'"));

    let ios = StealthScriptBundle::new(&Fingerprint::safari_ios()).into_script();
    assert!(ios.contains("ManagedMediaSource"));
    assert!(!ios.contains("'vp9'"));

    let chromium =
        StealthScriptBundle::new(&Fingerprint::randomized(OsType::Windows, 9)).into_script();
    assert!(chromium.contains("'vp9'") && chromium.contains("'video/webm'"));
    assert!(chromium.contains("const blocked = null;"));

    let firefox = StealthScriptBundle::new(&Fingerprint::firefox_desktop()).into_script();
    assert!(firefox.contains("'vp9'") && firefox.contains("'video/webm'"));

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
  const ctx = {
    Navigator, navigator, Screen: function() {}, screen: {}, History: function() {}, history: {},
    Performance: { prototype: { now: () => 1 } }, performance: { now: () => 1 },
    document: { visibilityState: 'visible', hidden: false, createElement: () => ({}), fonts: { check: () => true } },
    console, matchMedia: () => ({ matches: false }),
    Intl, Date, Error, Function, Object, Proxy, Reflect, WeakMap, Map, Set, Symbol, Promise, Array, Uint8Array, Float32Array, Number, String, Boolean, Math, RegExp, JSON,
    HTMLMediaElement: { prototype: { canPlayType: () => 'probably' } },
    MediaSource: { isTypeSupported: (t) => String(t).includes('ogg') || String(t).includes('avc1') },
    ManagedMediaSource: { isTypeSupported: (t) => String(t).includes('ogg') },
    setTimeout, clearTimeout,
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
fn chromium_and_desktop_only_guards_are_gated_by_browser_and_os() {
    let win_chrome =
        StealthScriptBundle::new(&Fingerprint::randomized(OsType::Windows, 5)).into_script();
    assert!(
        win_chrome.contains("Navigator.prototype : Object.getPrototypeOf(navigator)")
            && win_chrome.contains("getGamepads")
    );
    assert!(win_chrome.contains("Keyboard.prototype.getLayoutMap"));
    assert!(win_chrome.contains("GPUAdapter.prototype"));

    let android_chrome =
        StealthScriptBundle::new(&Fingerprint::randomized(OsType::Android, 5)).into_script();
    assert!(!android_chrome.contains("getGamepads"));
    assert!(!android_chrome.contains("Keyboard.prototype.getLayoutMap"));
    assert!(android_chrome.contains("GPUAdapter.prototype"));

    let firefox = StealthScriptBundle::new(&Fingerprint::firefox_desktop()).into_script();
    assert!(!firefox.contains("getGamepads"));
    assert!(!firefox.contains("Keyboard.prototype.getLayoutMap"));
    assert!(!firefox.contains("GPUAdapter.prototype"));

    let safari = StealthScriptBundle::new(&Fingerprint::safari_macos()).into_script();
    assert!(!safari.contains("getGamepads"));
    assert!(!safari.contains("Keyboard.prototype.getLayoutMap"));
    assert!(!safari.contains("GPUAdapter.prototype"));

    let ios = StealthScriptBundle::new(&Fingerprint::safari_ios()).into_script();
    assert!(!ios.contains("getGamepads"));
    assert!(!ios.contains("Keyboard.prototype.getLayoutMap"));
    assert!(!ios.contains("GPUAdapter.prototype"));
}

#[test]
fn webrtc_guard_wires_policy_variants_to_block_all_or_ice_stripping() {
    use crate::identity::fingerprint::WebRtcPolicy;

    let disabled = ProfileFingerprint {
        webrtc_policy: Some(WebRtcPolicy::DisableNonProxiedUdp),
        ..ProfileFingerprint::default()
    };
    let disabled_js = StealthScriptBundle::from_profile(&disabled).into_script();
    assert!(disabled_js.contains("const blockAllRtc = true;"));

    let public_only = ProfileFingerprint {
        webrtc_policy: Some(WebRtcPolicy::PublicInterfaceOnly),
        ..ProfileFingerprint::default()
    };
    let public_only_js = StealthScriptBundle::from_profile(&public_only).into_script();
    assert!(public_only_js.contains("const blockAllRtc = false;"));
    assert!(public_only_js.contains("stripHostLines"));

    let unrestricted = ProfileFingerprint {
        webrtc_policy: Some(WebRtcPolicy::PublicAndPrivateInterfaces),
        ..ProfileFingerprint::default()
    };
    let unrestricted_js = StealthScriptBundle::from_profile(&unrestricted).into_script();
    assert!(!unrestricted_js.contains("blockAllRtc"));
}
