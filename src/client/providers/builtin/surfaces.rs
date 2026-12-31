use std::fmt::Write as _;

use super::shared::quoted;
use crate::client::shared::{
    BLINK_ONLY_NAVIGATOR_APIS, BLINK_ONLY_WINDOW_APIS, BLINK_ONLY_WORKER_NAVIGATOR_APIS,
    GENERIC_SENSOR_CTORS,
};
use crate::identity::fingerprint::{BrowserBrand, BrowserType, Fingerprint, OsType};

/// Appends standard and platform-specific `Navigator.prototype` surfaces, Blink-only API
/// deletions on non-Chromium personas, browser-accurate `getGamepads()`, Generic Sensor API
/// guards, and `DeviceOrientationEvent`/`DeviceMotionEvent` quantization to `body`.
pub(super) fn append_navigator_surfaces(fp: &Fingerprint, native: bool, body: &mut String) {
    let browser = fp.browser_type();
    let brand = fp.browser_brand();
    let os = fp.os_type();
    append_standard_props(fp, browser, os, native, body);
    append_platform_surfaces(browser, brand, os, body);
    append_secure_context_guards(body);
    append_gamepads_and_sensors(browser, os, body);
}

/// Appends `WorkerGlobalScope`-safe `WorkerNavigator.prototype` surfaces and Blink-only
/// worker API deletions so Workers match `Window.navigator`.
pub(super) fn append_worker_navigator_surfaces(fp: &Fingerprint, body: &mut String) {
    let browser = fp.browser_type();
    let brand = fp.browser_brand();
    let os = fp.os_type();
    let gpc_value = resolved_gpc(fp).unwrap_or(false);
    let dnt_expr = do_not_track_js_expr(fp);
    let _ = write!(
        body,
        r##"  try {{ sb.getter(proto, 'appCodeName', function () {{ return 'Mozilla'; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'appName', function () {{ return 'Netscape'; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'product', function () {{ return 'Gecko'; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'vendorSub', function () {{ return ''; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'onLine', function () {{ return true; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'globalPrivacyControl', function () {{ return {gpc_value}; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'doNotTrack', function () {{ return {dnt_expr}; }}); }} catch (e) {{}}
"##,
    );
    if !browser.is_gecko() || os == OsType::Ios {
        body.push_str(
            "  try { delete proto.oscpu; } catch (e) {}\n  try { delete proto.buildID; } catch (e) {}\n",
        );
    }
    if brand != BrowserBrand::Brave {
        body.push_str("  try { delete proto.brave; } catch (e) {}\n");
    }
    if !browser.is_chromium() || os == OsType::Ios {
        let removed = BLINK_ONLY_WORKER_NAVIGATOR_APIS
            .iter()
            .map(|api| format!("'{api}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            body,
            "  [{removed}].forEach(function (api) {{ try {{ delete proto[api]; }} catch (e) {{}} }});",
        );
    }
}

fn resolved_gpc(fp: &Fingerprint) -> Option<bool> {
    if let Some(&enabled) = fp.global_privacy_control().value() {
        Some(enabled)
    } else if fp.browser_brand() == BrowserBrand::Brave {
        Some(true)
    } else {
        None
    }
}

fn do_not_track_js_expr(fp: &Fingerprint) -> String {
    if let Some(value) = fp.do_not_track().as_str() {
        if value.eq_ignore_ascii_case("null") {
            "null".to_owned()
        } else {
            quoted(value)
        }
    } else if fp.browser_type().is_gecko() && fp.os_type() != OsType::Ios {
        quoted("unspecified")
    } else {
        "null".to_owned()
    }
}

fn append_standard_props(
    fp: &Fingerprint,
    browser: BrowserType,
    os: OsType,
    native: bool,
    body: &mut String,
) {
    let gpc = resolved_gpc(fp);
    let dnt_expr = do_not_track_js_expr(fp);
    if !(native && browser.is_chromium()) {
        let gpc_value = gpc.unwrap_or(false);
        let _ = write!(
            body,
            r##"  try {{ sb.getter(proto, 'appCodeName', function () {{ return 'Mozilla'; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'appName', function () {{ return 'Netscape'; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'product', function () {{ return 'Gecko'; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'vendorSub', function () {{ return ''; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'cookieEnabled', function () {{ return true; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'onLine', function () {{ return true; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'globalPrivacyControl', function () {{ return {gpc_value}; }}); }} catch (e) {{}}
  try {{ sb.getter(proto, 'doNotTrack', function () {{ return {dnt_expr}; }}); }} catch (e) {{}}
  try {{ proto.javaEnabled = sb.native(function javaEnabled() {{ return false; }}, 'javaEnabled', proto.javaEnabled); }} catch (e) {{}}
"##,
        );
        if browser.is_gecko() && os != OsType::Ios {
            body.push_str(
                "  try { proto.taintEnabled = sb.native(function taintEnabled() { return false; }, 'taintEnabled', proto.taintEnabled); } catch (e) {}\n",
            );
        } else {
            body.push_str("  try { delete proto.taintEnabled; } catch (e) {}\n");
        }
    } else {
        if let Some(gpc_value) = gpc {
            let _ = writeln!(
                body,
                "  try {{ sb.getter(proto, 'globalPrivacyControl', function () {{ return {gpc_value}; }}); }} catch (e) {{}}",
            );
        }
        let _ = writeln!(
            body,
            "  try {{ sb.getter(proto, 'doNotTrack', function () {{ return {dnt_expr}; }}); }} catch (e) {{}}",
        );
    }
}

fn append_platform_surfaces(
    browser: BrowserType,
    brand: BrowserBrand,
    os: OsType,
    body: &mut String,
) {
    if !browser.is_chromium() || os == OsType::Ios {
        let mut removed: Vec<String> = BLINK_ONLY_NAVIGATOR_APIS
            .iter()
            .map(|api| format!("'{api}'"))
            .collect();
        removed.push("'serial'".to_owned());
        removed.push("'connection'".to_owned());
        let win_removed = BLINK_ONLY_WINDOW_APIS
            .iter()
            .map(|api| format!("'{api}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            body,
            "  [{apis}].forEach(function (api) {{ try {{ delete proto[api]; }} catch (e) {{}} }});\n  [{win_apis}].forEach(function (api) {{ try {{ delete window[api]; }} catch (e) {{}} }});",
            apis = removed.join(", "),
            win_apis = win_removed,
        );
    }
    if brand != BrowserBrand::Brave {
        body.push_str("  try { delete proto.brave; } catch (e) {}\n");
    }
    if !browser.is_gecko() || os == OsType::Ios {
        body.push_str(
            "  try { delete proto.oscpu; } catch (e) {}\n  try { delete proto.buildID; } catch (e) {}\n",
        );
    }
    if !browser.is_chromium() || os.is_mobile() {
        body.push_str("  try { delete window.queryLocalFonts; } catch (e) {}\n");
    }
    if browser.is_webkit() || os == OsType::Ios || (browser.is_gecko() && !os.is_mobile()) {
        body.push_str("  try { delete proto.vibrate; } catch (e) {}\n");
    }
    if browser.is_webkit() || os == OsType::Ios || (browser.is_gecko() && os.is_mobile()) {
        body.push_str("  try { delete proto.requestMIDIAccess; } catch (e) {}\n");
    }
    if browser.is_webkit() || os.is_mobile() {
        body.push_str(
            "  try { delete proto.registerProtocolHandler; } catch (e) {}\n  try { delete proto.unregisterProtocolHandler; } catch (e) {}\n",
        );
    }
    if browser.is_gecko() || (browser.is_chromium() && os.is_mobile()) {
        body.push_str(
            "  try { delete proto.setAppBadge; } catch (e) {}\n  try { delete proto.clearAppBadge; } catch (e) {}\n",
        );
    }
    if browser.is_gecko() && !os.is_mobile() {
        body.push_str(
            "  try { delete proto.share; } catch (e) {}\n  try { delete proto.canShare; } catch (e) {}\n",
        );
    }
    if browser.is_webkit() {
        body.push_str(
            r##"  try { delete proto.login; } catch (e) {}
  if (!('audioSession' in navigator)) {
    const audioSessionObj = {
      type: 'auto', state: 'inactive',
      addEventListener: sb.native(function addEventListener() {}, 'addEventListener'),
      removeEventListener: sb.native(function removeEventListener() {}, 'removeEventListener'),
      dispatchEvent: sb.native(function dispatchEvent() { return false; }, 'dispatchEvent')
    };
    try { sb.getter(proto, 'audioSession', function () { return audioSessionObj; }); } catch (e) {}
  }
"##,
        );
    } else {
        body.push_str("  try { delete proto.audioSession; } catch (e) {}\n");
    }
    if os == OsType::Ios {
        body.push_str(
            "  try { sb.getter(proto, 'standalone', function () { return false; }); } catch (e) {}\n",
        );
    } else {
        body.push_str("  try { delete proto.standalone; } catch (e) {}\n");
    }
    if browser.is_chromium() && !os.is_mobile() {
        body.push_str(
            r##"  if (!('devicePosture' in navigator)) {
    const postureObj = {
      type: 'continuous', onchange: null,
      addEventListener: sb.native(function addEventListener() {}, 'addEventListener'),
      removeEventListener: sb.native(function removeEventListener() {}, 'removeEventListener'),
      dispatchEvent: sb.native(function dispatchEvent() { return false; }, 'dispatchEvent')
    };
    try { sb.getter(proto, 'devicePosture', function () { return postureObj; }); } catch (e) {}
  }
"##,
        );
    }
    body.push_str(
        r##"  if (!('userActivation' in navigator)) {
    const activationObj = { hasBeenActive: false, isActive: false };
    try { sb.getter(proto, 'userActivation', function () { return activationObj; }); } catch (e) {}
  }
"##,
    );
    let is_webkit_drm = browser.is_webkit() || os == OsType::Ios;
    let allow_playready = brand == BrowserBrand::Edge && os == OsType::Windows;
    let _ = write!(
        body,
        r##"  if (proto && typeof proto.requestMediaKeySystemAccess === 'function') {{
    const origEme = proto.requestMediaKeySystemAccess;
    proto.requestMediaKeySystemAccess = sb.native(function requestMediaKeySystemAccess(keySystem, configs) {{
      const ks = String(keySystem || '').toLowerCase();
      if (({is_webkit_drm} && (ks.indexOf('widevine') !== -1 || ks.indexOf('playready') !== -1))
        || (!{is_webkit_drm} && ks.indexOf('apple.fps') !== -1)
        || (!{allow_playready} && ks.indexOf('playready') !== -1)) {{
        return Promise.reject(new DOMException('Unsupported keySystem or supportedConfigurations.', 'NotSupportedError'));
      }}
      return origEme.apply(this, arguments);
    }}, 'requestMediaKeySystemAccess', origEme);
  }}
"##,
    );
}

fn append_secure_context_guards(body: &mut String) {
    body.push_str(
        r##"  if (globalThis.isSecureContext) {
    if (!('locks' in navigator)) {
      const locksObj = {
        query: sb.native(function query() { return Promise.resolve({ held: [], pending: [] }); }, 'query'),
        request: sb.native(function request(name, optsOrCb, maybeCb) {
          const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
          const mode = (typeof optsOrCb === 'object' && optsOrCb && optsOrCb.mode) || 'exclusive';
          return Promise.resolve(typeof cb === 'function' ? cb({ name: String(name || ''), mode: mode }) : undefined);
        }, 'request')
      };
      try { sb.getter(proto, 'locks', function () { return locksObj; }); } catch (e) {}
    }
    if (!('credentials' in navigator)) {
      const credsObj = {
        get: sb.native(function get() { return Promise.resolve(null); }, 'get'),
        store: sb.native(function store(c) { return Promise.resolve(c); }, 'store'),
        create: sb.native(function create() { return Promise.resolve(null); }, 'create'),
        preventSilentAccess: sb.native(function preventSilentAccess() { return Promise.resolve(); }, 'preventSilentAccess')
      };
      try { sb.getter(proto, 'credentials', function () { return credsObj; }); } catch (e) {}
    }
    if (!('serviceWorker' in navigator)) {
      const swObj = {
        controller: null,
        ready: new Promise(function () {}),
        register: sb.native(function register() { return Promise.reject(new DOMException('Service worker unavailable', 'SecurityError')); }, 'register'),
        getRegistration: sb.native(function getRegistration() { return Promise.resolve(undefined); }, 'getRegistration'),
        getRegistrations: sb.native(function getRegistrations() { return Promise.resolve([]); }, 'getRegistrations'),
        addEventListener: sb.native(function addEventListener() {}, 'addEventListener'),
        removeEventListener: sb.native(function removeEventListener() {}, 'removeEventListener'),
        dispatchEvent: sb.native(function dispatchEvent() { return false; }, 'dispatchEvent')
      };
      try { sb.getter(proto, 'serviceWorker', function () { return swObj; }); } catch (e) {}
    }
    if (!('wakeLock' in navigator)) {
      const wakeObj = {
        request: sb.native(function request() { return Promise.reject(new DOMException('Wake lock not allowed', 'NotAllowedError')); }, 'request')
      };
      try { sb.getter(proto, 'wakeLock', function () { return wakeObj; }); } catch (e) {}
    }
    if (!('mediaSession' in navigator)) {
      const mediaSessionObj = {
        metadata: null,
        playbackState: 'none',
        setActionHandler: sb.native(function setActionHandler() {}, 'setActionHandler'),
        setPositionState: sb.native(function setPositionState() {}, 'setPositionState'),
        setMicrophoneActive: sb.native(function setMicrophoneActive() {}, 'setMicrophoneActive'),
        setCameraActive: sb.native(function setCameraActive() {}, 'setCameraActive')
      };
      try { sb.getter(proto, 'mediaSession', function () { return mediaSessionObj; }); } catch (e) {}
    }
    if (!('clipboard' in navigator)) {
      const clipboardObj = {
        read: sb.native(function read() { return Promise.reject(new DOMException('Read permission denied.', 'NotAllowedError')); }, 'read'),
        readText: sb.native(function readText() { return Promise.reject(new DOMException('Read permission denied.', 'NotAllowedError')); }, 'readText'),
        write: sb.native(function write() { return Promise.reject(new DOMException('Write permission denied.', 'NotAllowedError')); }, 'write'),
        writeText: sb.native(function writeText() { return Promise.reject(new DOMException('Write permission denied.', 'NotAllowedError')); }, 'writeText')
      };
      try { sb.getter(proto, 'clipboard', function () { return clipboardObj; }); } catch (e) {}
    }
  }
"##,
    );
}

fn append_gamepads_and_sensors(browser: BrowserType, os: OsType, body: &mut String) {
    let desktop_chromium = browser.is_chromium() && !os.is_mobile();
    let is_chromium = browser.is_chromium() && os != OsType::Ios;
    let is_mobile = os.is_mobile();
    let sensors_js = GENERIC_SENSOR_CTORS
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        body,
        r##"  if (proto && proto.getGamepads) {{
    const origGamepads = proto.getGamepads;
    proto.getGamepads = sb.native(function getGamepads() {{
      if ({desktop_chromium}) {{
        const pads = origGamepads.apply(this, arguments);
        return (!pads || pads.length === 0) ? [null, null, null, null] : pads;
      }}
      return [];
    }}, 'getGamepads', origGamepads);
  }}
  (function () {{
    const isMobile = {is_mobile};
    const q1 = function (v) {{ return (typeof v === 'number' && Number.isFinite(v)) ? Math.round(v * 10) / 10 : null; }};
    const quantizeGetter = function (targetProto, prop) {{
      if (!targetProto) return;
      const desc = Object.getOwnPropertyDescriptor(targetProto, prop);
      if (!desc || typeof desc.get !== 'function') return;
      const origGet = desc.get;
      try {{
        sb.getter(targetProto, prop, function () {{
          if (!isMobile) return null;
          return q1(origGet.call(this));
        }});
      }} catch (e) {{}}
    }};
    if (!{is_chromium}) {{
      [{sensors_js}].forEach(function (sName) {{ try {{ delete window[sName]; }} catch (e) {{}} }});
    }} else {{
      ['Accelerometer', 'LinearAccelerationSensor', 'GravitySensor', 'Gyroscope', 'Magnetometer'].forEach(function (sName) {{
        const Ctor = window[sName];
        if (Ctor && Ctor.prototype) {{
          ['x', 'y', 'z'].forEach(function (axis) {{ quantizeGetter(Ctor.prototype, axis); }});
        }}
      }});
      ['AbsoluteOrientationSensor', 'RelativeOrientationSensor'].forEach(function (oName) {{
        const Ctor = window[oName];
        const desc = Ctor && Ctor.prototype && Object.getOwnPropertyDescriptor(Ctor.prototype, 'quaternion');
        if (desc && typeof desc.get === 'function') {{
          const origQ = desc.get;
          try {{
            sb.getter(Ctor.prototype, 'quaternion', function () {{
              if (!isMobile) return null;
              const arr = origQ.call(this);
              return Array.isArray(arr) ? arr.map(q1) : null;
            }});
          }} catch (e) {{}}
        }}
      }});
      if (window.AmbientLightSensor && window.AmbientLightSensor.prototype) {{
        quantizeGetter(window.AmbientLightSensor.prototype, 'illuminance');
      }}
    }}
    if (typeof DeviceOrientationEvent !== 'undefined' && DeviceOrientationEvent.prototype) {{
      ['alpha', 'beta', 'gamma'].forEach(function (prop) {{ quantizeGetter(DeviceOrientationEvent.prototype, prop); }});
    }}
    if (typeof DeviceMotionEvent !== 'undefined' && DeviceMotionEvent.prototype) {{
      const quantizeAxis = function (targetProto, prop, keys) {{
        const desc = Object.getOwnPropertyDescriptor(targetProto, prop);
        if (!desc || typeof desc.get !== 'function') return;
        const origGet = desc.get;
        try {{
          sb.getter(targetProto, prop, function () {{
            if (!isMobile) return null;
            const raw = origGet.call(this);
            if (!raw) return null;
            const res = {{}};
            keys.forEach(function (k) {{ res[k] = q1(raw[k]); }});
            return res;
          }});
        }} catch (e) {{}}
      }};
      quantizeAxis(DeviceMotionEvent.prototype, 'acceleration', ['x', 'y', 'z']);
      quantizeAxis(DeviceMotionEvent.prototype, 'accelerationIncludingGravity', ['x', 'y', 'z']);
      quantizeAxis(DeviceMotionEvent.prototype, 'rotationRate', ['alpha', 'beta', 'gamma']);
    }}
  }})();"##,
    );
}

/// Emits `window.queryLocalFonts()` wrapper (Chromium desktop) or deletion (non-Chromium / mobile)
/// for [`FontsProvider`](super::FontsProvider).
pub(super) fn query_local_fonts_snippet(browser: BrowserType, os: OsType) -> &'static str {
    if browser.is_chromium() && !os.is_mobile() {
        r##"  if (allowed.size > 0 && typeof window !== 'undefined') {
    const origQueryLocalFonts = window.queryLocalFonts;
    const syntheticFonts = Array.from(allowed).map(function (family) {
      const postscript = family.replace(/\s+/g, '');
      const entry = typeof FontData !== 'undefined' ? Object.create(FontData.prototype) : {};
      Object.defineProperties(entry, {
        family: { value: family, enumerable: true, configurable: true },
        fullName: { value: family, enumerable: true, configurable: true },
        postscriptName: { value: postscript, enumerable: true, configurable: true },
        style: { value: 'Regular', enumerable: true, configurable: true },
        blob: { value: sb.native(function blob() { return Promise.resolve(new Blob([])); }, 'blob'), enumerable: true, configurable: true }
      });
      return entry;
    });
    window.queryLocalFonts = sb.native(function queryLocalFonts(opts) {
      if (opts && Array.isArray(opts.postscriptNames)) {
        const wanted = new Set(opts.postscriptNames);
        return Promise.resolve(syntheticFonts.filter(function (f) { return wanted.has(f.postscriptName); }));
      }
      return Promise.resolve(syntheticFonts.slice());
    }, 'queryLocalFonts', origQueryLocalFonts);
  }"##
    } else {
        "  try { delete window.queryLocalFonts; } catch (e) {}"
    }
}
