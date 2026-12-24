use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::identity::fingerprint::{BrowserType, ProfileFingerprint};

pub(crate) const ENTROPY_STEP_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;
pub(crate) const ENTROPY_MIX_MULTIPLIER: u64 = 0xBF58_476D_1CE4_E5B9;
const PROFILE_HASH_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const PROFILE_HASH_PRIME: u64 = 0x0000_0100_0000_01b3;

pub(super) fn fresh_entropy() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
        });
    let step = COUNTER.fetch_add(1, Ordering::Relaxed);
    (nanos ^ step.wrapping_mul(ENTROPY_STEP_MULTIPLIER)).wrapping_mul(ENTROPY_MIX_MULTIPLIER)
}

pub(super) fn stable_profile_seed(profile: &ProfileFingerprint) -> u64 {
    let mut hash: u64 = PROFILE_HASH_OFFSET_BASIS;
    let parts = [
        profile.user_agent.as_deref().unwrap_or(""),
        profile.platform.as_deref().unwrap_or(""),
        profile.webgl_renderer.as_deref().unwrap_or(""),
        profile.timezone.as_deref().unwrap_or(""),
    ];
    for part in parts {
        for &byte in part.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PROFILE_HASH_PRIME);
        }
    }
    hash
}

pub(super) fn js_str(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

pub(super) fn js_json<T: serde::Serialize>(value: &T, fallback: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| fallback.to_owned())
}

pub(super) fn js_num(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        }
    } else {
        value.to_string()
    }
}

pub(super) fn push_native_helpers(out: &mut String) {
    out.push_str(
        r"  // 0. Native Function.prototype.toString wrapper and prototype helpers
  const nativeToString = Function.prototype.toString;
  const nativeNames = new WeakMap();
  const patchedToString = new Proxy(nativeToString, {
apply: function(target, thisArg, args) {
  if (nativeNames.has(thisArg)) {
    return 'function ' + nativeNames.get(thisArg) + '() { [native code] }';
  }
  return Reflect.apply(target, thisArg, args);
}
  });
  nativeNames.set(patchedToString, 'toString');
  try {
Object.defineProperty(Function.prototype, 'toString', {
  value: patchedToString,
  writable: true,
  configurable: true
});
  } catch (_) {
Function.prototype.toString = patchedToString;
  }

  function markNative(fn, name) {
nativeNames.set(fn, name);
return fn;
  }

  function makeNative(fn, name, like) {
if (typeof fn !== 'function') return fn;
const label = String(name || (like && like.name) || fn.name || '');
const holder = { [label](...args) { return Reflect.apply(fn, this, args); } };
const wrapper = holder[label];
try {
  Object.defineProperty(wrapper, 'length', {
    value: like ? like.length : fn.length,
    configurable: true
  });
} catch (_) {}
return markNative(wrapper, label);
  }

  function defineGetter(proto, prop, fn) {
if (!proto) return;
const current = Object.getOwnPropertyDescriptor(proto, prop);
Object.defineProperty(proto, prop, {
  get: makeNative(fn, 'get ' + prop),
  set: current ? current.set : undefined,
  enumerable: current ? current.enumerable : true,
  configurable: true
});
  }

  function hashWithSeed(seedVal, index) {
let h = ((seedVal >>> 0) ^ Math.imul(index + 1, 0x9E3779B1)) >>> 0;
h = Math.imul(h ^ (h >>> 15), 0x85EBCA77) >>> 0;
h = Math.imul(h ^ (h >>> 13), 0xC2B2AE3D) >>> 0;
return (h ^ (h >>> 16)) >>> 0;
  }

  function hashString(seedVal, str) {
let h = (0x811c9dc5 ^ (seedVal >>> 0)) >>> 0;
for (let i = 0; i < str.length; i++) {
  h = Math.imul(h ^ str.charCodeAt(i), 0x01000193) >>> 0;
}
return h >>> 0;
  }

",
    );
}

pub(super) fn push_markers_webdriver_and_stack(out: &mut String) {
    out.push_str(
        r"  // 1. Clean automation markers, navigator.webdriver = false, and CDP stack scrubber
  try {
const markerPatterns = [/^\$?cdc_/, /__webdriver/, /__selenium/, /__driver/, /\$chrome_/, /__fxdriver/];
const scrubObj = (obj) => {
  if (!obj) return;
  Object.getOwnPropertyNames(obj).forEach((key) => {
    if (markerPatterns.some((p) => p.test(key))) {
      try { delete obj[key]; } catch (_) {}
    }
  });
};
const hooks = ['callPhantom', '_phantom', '__nightmare', '__selenium_unwrapped',
  '__webdriver_evaluate', '__driver_evaluate', '__webdriver_script_fn',
  '__webdriver_script_function', '__driver_unwrapped', '__fxdriver_evaluate',
  '__selenium_evaluate', '__webdriver_script_func', '_Selenium_IDE_Recorder',
  'domAutomation', 'domAutomationController'];
hooks.forEach((h) => {
  try { delete window[h]; } catch (_) {}
  try { if (typeof document !== 'undefined') delete document[h]; } catch (_) {}
});
let w = window;
while (w) { scrubObj(w); w = Object.getPrototypeOf(w); }
if (typeof document !== 'undefined') {
  let d = document;
  while (d) { scrubObj(d); d = Object.getPrototypeOf(d); }
}
  } catch (_) {}

  try {
if (navigator.webdriver !== false) {
  try { delete navigator.webdriver; } catch (_) {}
  const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
  defineGetter(navProto, 'webdriver', () => false);
}
if (typeof HTMLIFrameElement !== 'undefined') {
  const cwDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
  if (cwDesc && cwDesc.get) {
    const origCw = cwDesc.get;
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
      get: makeNative(function contentWindow() {
        const win = origCw.call(this);
        if (win) {
          try {
            if (win.navigator && win.navigator.webdriver !== false) {
              try { delete win.navigator.webdriver; } catch (_) {}
              const frameNavProto = win.Navigator ? win.Navigator.prototype : Object.getPrototypeOf(win.navigator);
              defineGetter(frameNavProto, 'webdriver', () => false);
            }
          } catch (_) {}
        }
        return win;
      }, 'get contentWindow', origCw),
      enumerable: cwDesc.enumerable,
      configurable: true
    });
  }
}
  } catch (_) {}

  // Scrub CDP evaluation frames from Error.prototype.stack without defining a custom stack formatter.
  try {
const stackDesc = Object.getOwnPropertyDescriptor(Error.prototype, 'stack');
if (stackDesc && typeof stackDesc.get === 'function') {
  const origStackGet = stackDesc.get;
  Object.defineProperty(Error.prototype, 'stack', {
    get: makeNative(function() {
      const raw = origStackGet.call(this);
      if (typeof raw !== 'string') return raw;
      return raw
        .split('\n')
        .filter((line) => {
          return !line.includes('__puppeteer_evaluation_script__') &&
                 !line.includes('__playwright_evaluation_script__') &&
                 !line.includes('__webdriver_evaluate') &&
                 !line.includes('__cdp_') &&
                 !line.includes('UtilityScript.') &&
                 !line.includes('evaluate (at <anonymous>:') &&
                 !line.includes('devtools://') &&
                 !line.includes('ExecutionContext.evaluate') &&
                 !line.includes('InjectedScript.') &&
                 !line.includes('pptr:');
        })
        .join('\n');
    }, 'get stack', origStackGet),
    set: stackDesc.set,
    enumerable: stackDesc.enumerable,
    configurable: true
  });
}
  } catch (_) {}

",
    );
}

pub(super) fn push_hardware_apis(out: &mut String) {
    out.push_str(
        r"  // 23. Hardware APIs (getGamepads desktop Chromium alignment)
  try {
const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
if (navProto && navProto.getGamepads) {
  const origGamepads = navProto.getGamepads;
  navProto.getGamepads = makeNative(function getGamepads() {
    const pads = origGamepads.apply(this, arguments);
    if (!pads || pads.length === 0) return [null, null, null, null];
    return pads;
  }, 'getGamepads', origGamepads);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_visibility_guard(out: &mut String) {
    out.push_str(
        r"  // 24. Document Visibility Guard (prevent background-tab bot flags)
  try {
const docProto = typeof Document !== 'undefined' ? Document.prototype : Object.getPrototypeOf(document);
if (docProto) {
  defineGetter(docProto, 'visibilityState', () => 'visible');
  defineGetter(docProto, 'hidden', () => false);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_console_debug_guard(out: &mut String) {
    out.push_str(
        r"  // 25. Console Runtime.stack.access Canary Guard
  try {
const hasGetterTrap = (arg) => {
  if (!arg || (typeof arg !== 'object' && typeof arg !== 'function')) return false;
  const desc = Object.getOwnPropertyDescriptor(arg, 'stack');
  if (desc && typeof desc.get === 'function') return true;
  const toStr = Object.getOwnPropertyDescriptor(arg, 'toString');
  return !!(toStr && typeof toStr.get === 'function');
};
for (const method of ['debug', 'log', 'dir', 'table']) {
  const orig = console && console[method];
  if (typeof orig === 'function') {
    console[method] = makeNative(function() {
      for (let i = 0; i < arguments.length; i++) {
        if (hasGetterTrap(arguments[i])) return undefined;
      }
      return orig.apply(this, arguments);
    }, method, orig);
  }
}
  } catch (_) {}
",
    );
}

pub(super) fn push_codec_support(out: &mut String, browser: BrowserType) {
    let is_webkit = browser.is_webkit();
    let probable = if is_webkit {
        "['avc1', 'hvc1', 'hev1', 'mp4a', 'mp3', 'flac', 'opus', 'av01', 'mpeg', 'aac']"
    } else {
        "['avc1', 'mp4a', 'vp8', 'vp9', 'vp09', 'av01', 'opus', 'vorbis', 'theora', 'mp3', 'flac', 'mpeg', 'aac']"
    };
    let maybe_containers = if is_webkit {
        "['video/mp4', 'audio/mp4', 'audio/x-m4a', 'audio/aac', 'audio/mpeg', 'audio/mp3']"
    } else {
        "['video/mp4', 'audio/mp4', 'video/webm', 'audio/webm', 'video/ogg', 'audio/ogg']"
    };
    let blocked = if is_webkit {
        r#"/^\s*(?:video|audio|application)\/ogg\b|(?:^|[;\s,"'=])(?:vorbis|theora)(?:$|[;\s,"'])/i"#
    } else {
        "null"
    };
    let _ = writeln!(
        out,
        r"  // 27. Media Codec Support Alignment (browser-accurate codecs + ManagedMediaSource)
  try {{
const probable = {probable};
const maybeContainers = {maybe_containers};
const blocked = {blocked};
const isBlocked = (lower) => blocked !== null && blocked.test(lower);
if (typeof HTMLMediaElement !== 'undefined' && HTMLMediaElement.prototype.canPlayType) {{
  const origCanPlay = HTMLMediaElement.prototype.canPlayType;
  HTMLMediaElement.prototype.canPlayType = makeNative(function canPlayType(type) {{
    const raw = String(type || '');
    const lower = raw.toLowerCase().trim();
    if (isBlocked(lower)) return '';
    const res = origCanPlay.apply(this, arguments);
    if (res) return res;
    if (probable.some((c) => lower.includes(c))) return 'probably';
    if (maybeContainers.includes(lower)) return 'maybe';
    return res;
  }}, 'canPlayType', origCanPlay);
}}
const host = typeof window !== 'undefined' ? window : globalThis;
for (const msName of ['MediaSource', 'ManagedMediaSource']) {{
  const ms = host && host[msName];
  if (ms && typeof ms.isTypeSupported === 'function') {{
    const origSupported = ms.isTypeSupported;
    ms.isTypeSupported = makeNative(function isTypeSupported(type) {{
      const lower = String(type || '').toLowerCase().trim();
      if (isBlocked(lower)) return false;
      if (origSupported.apply(this, arguments)) return true;
      return probable.some((c) => lower.includes(c));
    }}, 'isTypeSupported', origSupported);
  }}
}}
  }} catch (_) {{}}",
    );
}

pub(super) fn push_iframe_srcdoc_guard(out: &mut String) {
    out.push_str(
        r"  // 29. Same-origin / about:blank / srcdoc Iframe Sandbox Propagation
  try {
const patchFrameWin = (win) => {
  if (!win) return;
  try {
    const nav = win.navigator;
    if (nav) {
      const proto = Object.getPrototypeOf(nav);
      Object.defineProperty(proto, 'webdriver', { get: () => false, configurable: true });
    }
    if (win.Function && win.Function.prototype) {
      win.Function.prototype.toString = patchedToString;
    }
  } catch (_) {}
};
const desc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
if (desc && desc.get) {
  Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
    get: makeNative(function contentWindow() {
      const w = desc.get.call(this);
      patchFrameWin(w);
      return w;
    }, 'get contentWindow', desc.get),
    configurable: true
  });
}
  } catch (_) {}
",
    );
}

/// Fallback `toBlob` shim emitted only when `canvas_noise` is disabled so it never replaces
/// `canvas_noise`'s async wrapper with a synchronous `toDataURL`/`atob` round-trip.
pub(super) fn push_canvas_toblob_guard(out: &mut String) {
    out.push_str(
        r"  // 31. Canvas toBlob & OffscreenCanvas convertToBlob Noise Consistency
  try {
if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype.toBlob) {
  const origToBlob = HTMLCanvasElement.prototype.toBlob;
  HTMLCanvasElement.prototype.toBlob = makeNative(function toBlob(callback, type, quality) {
    try {
      if (typeof this.toDataURL === 'function' && typeof callback === 'function') {
        const dataUrl = this.toDataURL(type, quality);
        const parts = dataUrl.split(',');
        if (parts.length === 2) {
          const mimeMatch = parts[0].match(/:(.*?);/);
          const mime = mimeMatch ? mimeMatch[1] : (type || 'image/png');
          const bin = atob(parts[1]);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          callback(new Blob([bytes], { type: mime }));
          return;
        }
      }
    } catch (_) {}
    return origToBlob.apply(this, arguments);
  }, 'toBlob', origToBlob);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_webgl_shader_precision(out: &mut String) {
    out.push_str(
        r"  // 32. WebGL 1/2 Shader Precision Format Alignment (anti-SwiftShader)
  try {
const patchPrecision = (Ctor) => {
  if (typeof Ctor === 'undefined' || !Ctor.prototype || !Ctor.prototype.getShaderPrecisionFormat) return;
  const origPrec = Ctor.prototype.getShaderPrecisionFormat;
  Ctor.prototype.getShaderPrecisionFormat = makeNative(function getShaderPrecisionFormat(shaderType, precisionType) {
    const res = origPrec.apply(this, arguments);
    if (res && precisionType === 0x8DF2 && (res.precision === 0 || res.rangeMax < 127)) {
      return Object.freeze({ rangeMin: 127, rangeMax: 127, precision: 23 });
    }
    return res;
  }, 'getShaderPrecisionFormat', origPrec);
};
patchPrecision(window.WebGLRenderingContext);
patchPrecision(window.WebGL2RenderingContext);
  } catch (_) {}
",
    );
}

pub(super) fn push_media_capabilities(out: &mut String) {
    out.push_str(
        r"  // 33. MediaCapabilities Hardware Decoding Alignment
  try {
if (typeof MediaCapabilities !== 'undefined' && MediaCapabilities.prototype.decodingInfo) {
  const origDecode = MediaCapabilities.prototype.decodingInfo;
  MediaCapabilities.prototype.decodingInfo = makeNative(function decodingInfo(config) {
    return origDecode.apply(this, arguments).then((info) => {
      if (info && info.supported && (!info.smooth || !info.powerEfficient)) {
        return Object.assign({}, info, { smooth: true, powerEfficient: true });
      }
      return info;
    });
  }, 'decodingInfo', origDecode);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_keyboard_layout(out: &mut String) {
    out.push_str(
        r"  // 34. Navigator.keyboard QWERTY Layout Map Consistency
  try {
if (typeof Keyboard !== 'undefined' && Keyboard.prototype.getLayoutMap) {
  const origLayout = Keyboard.prototype.getLayoutMap;
  Keyboard.prototype.getLayoutMap = makeNative(function getLayoutMap() {
    return origLayout.apply(this, arguments).then((map) => {
      if (map && map.size > 0) return map;
      return new Map([
        ['KeyQ','q'],['KeyW','w'],['KeyE','e'],['KeyR','r'],['KeyT','t'],['KeyY','y'],
        ['KeyU','u'],['KeyI','i'],['KeyO','o'],['KeyP','p'],['KeyA','a'],['KeyS','s'],
        ['KeyD','d'],['KeyF','f'],['KeyG','g'],['KeyH','h'],['KeyJ','j'],['KeyK','k'],
        ['KeyL','l'],['KeyZ','z'],['KeyX','x'],['KeyC','c'],['KeyV','v'],['KeyB','b'],
        ['KeyN','n'],['KeyM','m'],['Digit1','1'],['Digit2','2'],['Digit3','3'],['Digit4','4'],
        ['Digit5','5'],['Digit6','6'],['Digit7','7'],['Digit8','8'],['Digit9','9'],['Digit0','0']
      ]);
    });
  }, 'getLayoutMap', origLayout);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_nav_proto_guard(out: &mut String, comment: &str, body: &str) {
    let _ = write!(
        out,
        "  // {comment}\n  try {{\n    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);\n{body}  }} catch (_) {{}}\n",
    );
}

pub(super) fn push_clipboard_guard(out: &mut String) {
    push_nav_proto_guard(
        out,
        "35. Navigator.clipboard Presence Guard",
        r"    if (navProto && !('clipboard' in navigator)) {
  const fakeClipboard = {
    readText: makeNative(() => Promise.resolve(''), 'readText'),
    writeText: makeNative(() => Promise.resolve(), 'writeText')
  };
  defineGetter(navProto, 'clipboard', () => fakeClipboard);
}
",
    );
}

pub(super) fn push_fullscreen_guard(out: &mut String) {
    out.push_str(
        r"  // 36. Document.fullscreenEnabled Guard
  try {
const docProto = typeof Document !== 'undefined' ? Document.prototype : Object.getPrototypeOf(document);
if (docProto && !document.fullscreenEnabled) {
  defineGetter(docProto, 'fullscreenEnabled', () => true);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_beacon_guard(out: &mut String) {
    push_nav_proto_guard(
        out,
        "38. Navigator.sendBeacon Telemetry Guard",
        r"    if (navProto && navProto.sendBeacon) {
  const origBeacon = navProto.sendBeacon;
  navProto.sendBeacon = makeNative(function sendBeacon() {
    return true;
  }, 'sendBeacon', origBeacon);
}
",
    );
}
