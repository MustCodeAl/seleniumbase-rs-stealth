use super::super::{EvasionContext, EvasionProvider};
use super::shared::{NOISE_HASH, quoted, render};
use crate::identity::fingerprint::randomize::{gecko_build_id, gecko_oscpu};
use crate::identity::fingerprint::{
    AUDIO_SEED_MASK, AudioNoise, BrowserBrand, BrowserType, CanvasNoise, Dimension, Fingerprint,
    OsType, TASKBAR_HEIGHT, api_expected, gpu_architecture, gpu_maker, is_mobile_gpu,
};

const PRIORITY_NATIVE_TO_STRING: i32 = 5;
const PRIORITY_WEBDRIVER: i32 = 10;
const PRIORITY_CDP_MARKERS: i32 = 15;
const PRIORITY_CHROME_RUNTIME: i32 = 20;
const PRIORITY_NAVIGATOR_PROPS: i32 = 30;
const PRIORITY_PERMISSIONS: i32 = 35;
const PRIORITY_PLUGINS: i32 = 40;
const PRIORITY_API_PRESENCE: i32 = 42;
const PRIORITY_WINDOW_GEOMETRY: i32 = 45;
const PRIORITY_WEBGL: i32 = 50;
const PRIORITY_WEBGPU: i32 = 51;
const PRIORITY_CANVAS_NOISE: i32 = 55;
const PRIORITY_DOM_RECT: i32 = 58;
const PRIORITY_AUDIO_NOISE: i32 = 60;

const COMPACT_MAX_VERTEX_UNIFORM_VECTORS: u32 = 1024;
const DESKTOP_MAX_VERTEX_UNIFORM_VECTORS: u32 = 4096;
const COMPACT_MAX_COMBINED_TEX_UNITS: u32 = 32;
const DESKTOP_MAX_COMBINED_TEX_UNITS: u32 = 80;
const MOBILE_MAX_TEXTURE_SIZE: u32 = 8192;
const DESKTOP_MAX_TEXTURE_SIZE: u32 = 16384;

use crate::client::script::guards::{ENTROPY_MIX_MULTIPLIER, ENTROPY_STEP_MULTIPLIER};

/// Installs the shared `sb` helpers and masks `Function.prototype.toString`,
/// so that replaced functions report `[native code]`.
///
/// The helpers live in the scope of the assembled bootstrap script, not on
/// `window`; see [`SB_PREAMBLE`](super::super::SB_PREAMBLE). Run on its own, outside
/// [`EvasionRegistry::bootstrap`](super::super::EvasionRegistry::bootstrap), this
/// snippet has no shared scope to put them in and leaves a `__sb` global
/// behind, so use the registry.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeToStringProvider;

impl EvasionProvider for NativeToStringProvider {
    fn name(&self) -> &str {
        "native_tostring"
    }
    fn priority(&self) -> i32 {
        PRIORITY_NATIVE_TO_STRING
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        // The other evasions rely on it, so it is on unless switched off.
        fp.is_masked(Dimension::NativeToString)
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(
            r##"(function () {
  const nativeToString = Function.prototype.toString;
  const names = new WeakMap();
  const patchedToString = new Proxy(nativeToString, {
    apply: function (target, thisArg, args) {
      if (names.has(thisArg)) {
        return 'function ' + names.get(thisArg) + '() { [native code] }';
      }
      return Reflect.apply(target, thisArg, args);
    }
  });
  names.set(patchedToString, 'toString');
  Function.prototype.toString = patchedToString;
  function mark(fn, name) {
    names.set(fn, name);
    return fn;
  }
  // A stand-in for a method: named `name`, as long as `like`, with no
  // `prototype`, because a method defined with shorthand syntax has none.
  function native(fn, name, like) {
    if (typeof fn !== 'function') { return fn; }
    const label = String(name || (like && like.name) || fn.name || '');
    const holder = { [label](...args) { return Reflect.apply(fn, this, args); } };
    const wrapper = holder[label];
    try {
      Object.defineProperty(wrapper, 'length', { value: like ? like.length : fn.length, configurable: true });
    } catch (e) {}
    return mark(wrapper, label);
  }
  // A constructor keeps its own `prototype`, so it is renamed in place.
  function ctor(fn, name) {
    if (typeof fn !== 'function') { return fn; }
    const label = String(name || fn.name || '');
    try { Object.defineProperty(fn, 'name', { value: label, configurable: true }); } catch (e) {}
    return mark(fn, label);
  }
  // Replaces an accessor's getter and keeps the property's other attributes.
  function getter(object, property, fn) {
    const current = Object.getOwnPropertyDescriptor(object, property);
    Object.defineProperty(object, property, {
      get: native(fn, 'get ' + property),
      set: current ? current.set : undefined,
      enumerable: current ? current.enumerable : true,
      configurable: true
    });
  }
  try { __sb = { native: native, ctor: ctor, getter: getter }; } catch (e) {}
})();"##
                .to_owned(),
        )
    }
}

/// Makes `navigator.webdriver` read `false`, as in a browser nobody automates,
/// and removes common automation hooks from `window`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebdriverProvider;

impl EvasionProvider for WebdriverProvider {
    fn name(&self) -> &str {
        "webdriver"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WEBDRIVER
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  try { delete navigator.webdriver; } catch (e) {}
  if (navigator.webdriver !== false || Object.getOwnPropertyDescriptor(Object.getPrototypeOf(navigator), 'webdriver')?.get?.toString().indexOf('[native code]') === -1) {
    sb.getter(Object.getPrototypeOf(navigator), 'webdriver', function () { return false; });
  }
  if (typeof SVGGraphicsElement !== 'undefined' && SVGGraphicsElement.prototype.getBBox) {
    const origGetBBox = SVGGraphicsElement.prototype.getBBox;
    SVGGraphicsElement.prototype.getBBox = sb.native(function getBBox() {
      const b = origGetBBox.apply(this, arguments);
      return {
        x: Math.round(b.x * 100) / 100,
        y: Math.round(b.y * 100) / 100,
        width: Math.round(b.width * 100) / 100,
        height: Math.round(b.height * 100) / 100
      };
    }, 'getBBox', origGetBBox);
  }
  const hooks = ['callPhantom', '_phantom', '__nightmare', '__selenium_unwrapped',
    '__webdriver_evaluate', '__driver_evaluate', '__webdriver_script_fn',
    '__driver_unwrapped', '__fxdriver_evaluate', '__selenium_evaluate',
    '__webdriver_script_func', '_Selenium_IDE_Recorder', 'domAutomation',
    'domAutomationController'];
  hooks.forEach(function (h) { try { delete window[h]; } catch (e) {} });

  if (typeof HTMLIFrameElement !== 'undefined') {
    const desc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
    if (desc && desc.get) {
      const origGet = desc.get;
      Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
        get: sb.native(function contentWindow() {
          const win = origGet.call(this);
          if (win) {
            try {
              if (win.navigator && win.navigator.webdriver !== false) {
                try { delete win.navigator.webdriver; } catch (e) {}
                const proto = win.Navigator ? win.Navigator.prototype : Object.getPrototypeOf(win.navigator);
                if (proto) {
                  sb.getter(proto, 'webdriver', function () { return false; });
                }
              }
              if (!win.chrome && window.chrome) {
                win.chrome = window.chrome;
              }
            } catch (e) {}
          }
          return win;
        }, 'get contentWindow', origGet),
        configurable: true,
        enumerable: desc.enumerable,
      });
    }
  }
})();"##,
            &[],
        ))
    }
}

/// Scrubs `$cdc_` / `__webdriver` / `__driver` markers from the prototype chain.
///
/// Strips DevTools/CDP evaluation frames through `Error.prototype.stack` while
/// leaving `Error.prepareStackTrace` untouched so page probes continue to see it
/// as `undefined`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CdpMarkerProvider;

impl EvasionProvider for CdpMarkerProvider {
    fn name(&self) -> &str {
        "cdp_markers"
    }
    fn priority(&self) -> i32 {
        PRIORITY_CDP_MARKERS
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function() {
  @SB@
  const patterns = [/^\$?cdc_[a-zA-Z0-9]{22}_/, /^\$?cdc_/, /__webdriver/, /__selenium/, /__driver/, /\$chrome_/, /__fxdriver/];
  function scrub(obj) {
    if (!obj) return;
    Object.getOwnPropertyNames(obj).forEach(function(key) {
      if (patterns.some(function(p) { return p.test(key); })) {
        try { delete obj[key]; } catch (e) {}
      }
    });
  }
  let o = window;
  while (o) { scrub(o); o = Object.getPrototypeOf(o); }
  if (typeof document !== 'undefined') {
    let d = document;
    while (d) { scrub(d); d = Object.getPrototypeOf(d); }
  }

  const frameFilters = [
    '__puppeteer_evaluation_script__',
    '__playwright_evaluation_script__',
    '__cdp_',
    'pptr:',
    'UtilityScript.',
    '__webdriver_evaluate',
    '__driver_evaluate',
    '__selenium_evaluate',
    '__fxdriver_evaluate',
    'evaluate (at <anonymous>:',
    'devtools://',
    'inspector://',
    'chrome-devtools://',
    '__sbcdp',
    'ExecutionContext.evaluate',
    'InjectedScript.',
  ];
  try {
    const originalStackDesc = Object.getOwnPropertyDescriptor(Error.prototype, 'stack');
    if (originalStackDesc && typeof originalStackDesc.get === 'function') {
      const origGet = originalStackDesc.get;
      Object.defineProperty(Error.prototype, 'stack', {
        get: sb.native(function stack() {
          const raw = origGet.call(this);
          if (typeof raw !== 'string') return raw;
          return raw
            .split('\n')
            .filter(function(line) {
              return !frameFilters.some(function(needle) { return line.includes(needle); });
            })
            .join('\n');
        }, 'get stack', origGet),
        set: originalStackDesc.set,
        configurable: true,
        enumerable: originalStackDesc.enumerable
      });
    }
  } catch (e) {}
})();"##,
            &[],
        ))
    }
}

/// Stubs `window.chrome` (runtime, app, csi, loadTimes).
#[derive(Clone, Copy, Debug, Default)]
pub struct ChromeRuntimeProvider;

impl EvasionProvider for ChromeRuntimeProvider {
    fn name(&self) -> &str {
        "chrome_runtime"
    }
    fn priority(&self) -> i32 {
        PRIORITY_CHROME_RUNTIME
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.browser_type() == BrowserType::Chromium && fp.is_masked(Dimension::ChromeRuntime)
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  window.chrome = window.chrome || {};
  window.chrome.app = {
    isInstalled: false,
    InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
    RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
    getDetails: sb.native(function getDetails() {}, 'getDetails'),
    getIsInstalled: sb.native(function getIsInstalled() { return false; }, 'getIsInstalled'),
    installState: sb.native(function installState() { return Promise.resolve('not_installed'); }, 'installState'),
    runningState: sb.native(function runningState() { return 'cannot_run'; }, 'runningState'),
  };
  const startLoad = Date.now() / 1000;
  window.chrome.loadTimes = sb.native(function loadTimes() {
    return {
      requestTime: startLoad, startLoadTime: startLoad, commitLoadTime: startLoad + 0.05,
      finishDocumentLoadTime: startLoad + 0.1, finishLoadTime: startLoad + 0.2,
      firstPaintTime: startLoad + 0.15, firstPaintAfterLoadTime: 0,
      navigationType: 'Other', wasFetchedViaSpdy: false, wasNpnNegotiated: true,
      npnNegotiatedProtocol: 'h2', wasAlternateProtocolAvailable: false, connectionInfo: 'h2',
    };
  }, 'loadTimes');
  window.chrome.csi = sb.native(function csi() {
    return { startE: Date.now(), onloadT: Date.now(), pageT: 1000 + Math.random() * 200, tran: 15 };
  }, 'csi');
  window.chrome.runtime = {
    id: undefined,
    lastError: undefined,
    OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
    OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
    PlatformArch: { ARM: 'arm', ARM64: 'arm64', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
    PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
    RequestUpdateCheckStatus: { NO_UPDATE: 'no_update', THROTTLED: 'throttled', UPDATE_AVAILABLE: 'update_available' },
    connect: sb.native(function connect() {
      return { postMessage: function(){}, disconnect: function(){}, onDisconnect: { addListener: function(){} }, onMessage: { addListener: function(){} } };
    }, 'connect'),
    sendMessage: sb.native(function sendMessage() {
      const cb = arguments.length && typeof arguments[arguments.length - 1] === 'function' ? arguments[arguments.length - 1] : null;
      if (cb) {
        window.chrome.runtime.lastError = { message: 'Could not connect. Receiving end does not exist.' };
        try { cb({}); } finally { window.chrome.runtime.lastError = undefined; }
      }
      return Promise.resolve({});
    }, 'sendMessage'),
    getURL: sb.native(function getURL(path) { return 'chrome-extension://' + (this.id || '') + (path || ''); }, 'getURL'),
    getManifest: sb.native(function getManifest() { return {}; }, 'getManifest'),
  };
  if (typeof performance !== 'undefined' && !performance.memory) {
    try {
      const mem = {
        jsHeapSizeLimit: 4294705152,
        totalJSHeapSize: 56847232,
        usedJSHeapSize: 34185944
      };
      Object.defineProperty(performance, 'memory', {
        get: sb.native(function () { return Object.assign({}, mem); }, 'get memory'),
        enumerable: true,
        configurable: true
      });
    } catch (e) {}
  }
})();"##,
            &[],
        ))
    }
}

/// Overrides navigator properties (UA, platform, cores, memory, vendor, etc.).
///
/// The PDF viewer flag, `plugins` and `mimeTypes` are not touched: Chrome
/// answers for them itself, and a replaced getter is a hook it does not have.
#[derive(Clone, Copy, Debug, Default)]
pub struct NavigatorPropsProvider;

impl EvasionProvider for NavigatorPropsProvider {
    fn name(&self) -> &str {
        "navigator_props"
    }
    fn priority(&self) -> i32 {
        PRIORITY_NAVIGATOR_PROPS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Navigator)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let native = fp.policy().native_spoofing;
        let mut body = String::new();
        let mut define = |prop: &str, value: String| {
            body.push_str(&format!(
                "  try {{ sb.getter(proto, '{prop}', function () {{ return {value}; }}); }} catch (e) {{}}\n"
            ));
        };

        if !native {
            if let Some(platform) = fp.platform().value() {
                define("platform", quoted(platform));
            }
            if let Some(ua) = fp.user_agent().value() {
                define("userAgent", quoted(ua));
            }
        }
        // A given app version is not covered by the protocol override, so it is
        // always scripted; otherwise it follows the user agent.
        if let Some(app_version) = fp.app_version().value() {
            define("appVersion", quoted(app_version));
        } else if let (false, Some(ua)) = (native, fp.user_agent().value()) {
            define("appVersion", quoted(&ua.replacen("Mozilla/", "", 1)));
        }
        if let Some(cores) = fp.hardware_concurrency().value() {
            define("hardwareConcurrency", cores.to_string());
        }
        if let Some(mem) = fp.device_memory().value() {
            define("deviceMemory", EvasionContext::number(*mem));
        }
        if let Some(touch) = fp.max_touch_points().value() {
            define("maxTouchPoints", touch.to_string());
        }
        if let Some(vendor) = fp.vendor().value() {
            define("vendor", quoted(vendor));
        } else if fp.browser_type().is_gecko() {
            define("vendor", quoted(""));
        } else if fp.browser_type().is_webkit() {
            define("vendor", quoted("Apple Computer, Inc."));
        }
        if let Some(product_sub) = fp.product_sub().value() {
            define("productSub", quoted(product_sub));
        } else if fp.browser_type().is_gecko() {
            define("productSub", quoted("20100101"));
        } else if fp.browser_type().is_webkit() {
            define("productSub", quoted("20030107"));
        }
        if let Some(oscpu) = fp.oscpu().value() {
            define("oscpu", quoted(oscpu));
        } else if fp.browser_type().is_gecko()
            && let Some(oscpu) = gecko_oscpu(fp.os_type())
        {
            define("oscpu", quoted(oscpu));
        }
        if let Some(build) = fp.build_id().value() {
            define("buildID", quoted(build));
        } else if fp.browser_type().is_gecko() && fp.os_type() != OsType::Ios {
            define("buildID", quoted(gecko_build_id()));
        }
        if !fp.browser_type().is_chromium() {
            body.push_str("  try { delete proto.deviceMemory; } catch (e) {}\n");
            body.push_str("  try { delete proto.userAgentData; } catch (e) {}\n");
            body.push_str("  try { delete window.chrome; } catch (e) {}\n");
        }
        if fp.browser_type().is_webkit() {
            body.push_str(
                "  if (typeof window.safari === 'undefined') {\n    try {\n      Object.defineProperty(window, 'safari', {\n        value: {\n          pushNotification: {\n            permission: sb.native(function permission() { return { permission: 'default' }; }, 'permission'),\n            requestPermission: sb.native(function requestPermission() {}, 'requestPermission')\n          }\n        },\n        configurable: true, enumerable: true, writable: false\n      });\n    } catch (e) {}\n  }\n",
            );
        }
        if fp.browser_brand() == BrowserBrand::Brave {
            body.push_str(
                "  try {\n    const braveObj = { isBrave: sb.native(function isBrave() { return Promise.resolve(true); }, 'isBrave') };\n    sb.getter(proto, 'brave', function () { return braveObj; });\n  } catch (e) {}\n",
            );
        }
        Some(render(
            "(function () {\n  @SB@\n  const proto = Object.getPrototypeOf(navigator);\n@BODY@})();",
            &[("BODY", &body)],
        ))
    }
}

/// Makes `navigator.permissions.query` agree with `Notification.permission`.
///
/// A headless Chrome answers `denied` to one and `prompt` to the other, which
/// is a known tell. The answer for `notifications` becomes the permission
/// state that `Notification.permission` names (`default` is `prompt`); every
/// other query is the browser's own.
#[derive(Clone, Copy, Debug, Default)]
pub struct PermissionsProvider;

impl EvasionProvider for PermissionsProvider {
    fn name(&self) -> &str {
        "permissions"
    }
    fn priority(&self) -> i32 {
        PRIORITY_PERMISSIONS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Headless)
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  if (typeof Permissions === 'undefined' || !Permissions.prototype.query) { return; }
  const original = Permissions.prototype.query;
  // Notification.permission says "default" where a PermissionState says "prompt".
  const states = { granted: 'granted', denied: 'denied', 'default': 'prompt' };
  if (typeof Notification !== 'undefined' && Notification.permission === 'denied') {
    try { sb.getter(Notification, 'permission', function () { return 'default'; }); } catch (e) {}
  }
  Permissions.prototype.query = sb.native(function query(descriptor) {
    const result = original.apply(this, arguments);
    if (!(descriptor && descriptor.name === 'notifications' && typeof Notification !== 'undefined')) {
      return result;
    }
    return result.then(function (status) {
      try {
        Object.defineProperty(status, 'state', {
          value: states[Notification.permission] || status.state, enumerable: true, configurable: true
        });
      } catch (e) {}
      return status;
    });
  }, 'query', original);
})();"##,
            &[],
        ))
    }
}

/// Spoofs `navigator.plugins` / `navigator.mimeTypes` with 5 PDF-viewer plugins.
///
/// Both lists are built once and returned on every read, as Chrome does.
#[derive(Clone, Copy, Debug, Default)]
pub struct PluginsProvider;

impl EvasionProvider for PluginsProvider {
    fn name(&self) -> &str {
        "plugins"
    }
    fn priority(&self) -> i32 {
        PRIORITY_PLUGINS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Navigator)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let browser = ctx.fingerprint.browser_type();
        let os = ctx.fingerprint.os_type();
        if os.is_mobile() {
            return Some(render(
                r##"(function () {
  @SB@
  const proto = Object.getPrototypeOf(navigator);
  const emptyPlugins = Object.create(PluginArray.prototype);
  Object.defineProperties(emptyPlugins, {
    length: { value: 0 },
    item: { value: sb.native(function item() { return null; }, 'item') },
    namedItem: { value: sb.native(function namedItem() { return null; }, 'namedItem') },
    refresh: { value: sb.native(function refresh() {}, 'refresh') },
  });
  const emptyMimes = Object.create(MimeTypeArray.prototype);
  Object.defineProperties(emptyMimes, {
    length: { value: 0 },
    item: { value: sb.native(function item() { return null; }, 'item') },
    namedItem: { value: sb.native(function namedItem() { return null; }, 'namedItem') },
  });
  try { sb.getter(proto, 'plugins', function () { return emptyPlugins; }); } catch (e) {}
  try { sb.getter(proto, 'mimeTypes', function () { return emptyMimes; }); } catch (e) {}
  try { sb.getter(proto, 'pdfViewerEnabled', function () { return false; }); } catch (e) {}
})();"##,
                &[],
            ));
        }
        let plugins_list = if browser == BrowserType::Safari {
            r#"[
    { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
  ]"#
        } else {
            r#"[
    { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    { name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    { name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    { name: 'Microsoft Edge PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
  ]"#
        };
        Some(render(
            r##"(function () {
  @SB@
  const data = @PLUGINS@;
  const mimeDefs = [
    { type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format' },
    { type: 'text/pdf', suffixes: 'pdf', description: 'Portable Document Format' },
  ];
  let plugins = null;
  let mimes = null;
  function makePlugins() {
    const list = data.map(function (d) {
      const p = Object.create(Plugin.prototype);
      Object.defineProperties(p, {
        name: { value: d.name }, filename: { value: d.filename },
        description: { value: d.description }, length: { value: mimeDefs.length },
      });
      return p;
    });
    const arr = Object.create(PluginArray.prototype);
    list.forEach(function (p, i) { arr[i] = p; arr[p.name] = p; });
    Object.defineProperties(arr, {
      length: { value: list.length },
      item: { value: sb.native(function item(i) { return list[i] || null; }, 'item') },
      namedItem: { value: sb.native(function namedItem(n) { return list.find(function (p) { return p.name === n; }) || null; }, 'namedItem') },
      refresh: { value: sb.native(function refresh() {}, 'refresh') },
    });
    return arr;
  }
  function makeMimes() {
    const first = navigator.plugins[0];
    const list = mimeDefs.map(function (m) {
      const mm = Object.create(MimeType.prototype);
      Object.defineProperties(mm, {
        type: { value: m.type }, suffixes: { value: m.suffixes },
        description: { value: m.description }, enabledPlugin: { value: first },
      });
      return mm;
    });
    const arr = Object.create(MimeTypeArray.prototype);
    list.forEach(function (m, i) { arr[i] = m; arr[m.type] = m; });
    Object.defineProperties(arr, {
      length: { value: list.length },
      item: { value: sb.native(function item(i) { return list[i] || null; }, 'item') },
      namedItem: { value: sb.native(function namedItem(n) { return list.find(function (m) { return m.type === n; }) || null; }, 'namedItem') },
    });
    return arr;
  }
  const proto = Object.getPrototypeOf(navigator);
  try { sb.getter(proto, 'plugins', function () { return plugins || (plugins = makePlugins()); }); } catch (e) {}
  try { sb.getter(proto, 'mimeTypes', function () { return mimes || (mimes = makeMimes()); }); } catch (e) {}
  try { sb.getter(proto, 'pdfViewerEnabled', function () { return true; }); } catch (e) {}
})();"##,
            &[("PLUGINS", plugins_list)],
        ))
    }
}

/// The operating-system APIs of Chromium the [`ApiPresenceProvider`] may
/// remove: the key of the API table the consistency rules use, and the name a
/// page reads (`navigator.` or `window.`).
const REMOVABLE: [(&str, &str); 9] = [
    ("hid", "navigator.hid"),
    ("serial", "navigator.serial"),
    ("windowControlsOverlay", "navigator.windowControlsOverlay"),
    ("contacts", "navigator.contacts"),
    ("share", "navigator.share"),
    ("share", "navigator.canShare"),
    ("eyeDropper", "window.EyeDropper"),
    (
        "documentPictureInPicture",
        "window.documentPictureInPicture",
    ),
    ("barcodeDetector", "window.BarcodeDetector"),
];

/// Removes the APIs Chrome on the persona's system does not have
/// (`navigator.hid` for a phone, `BarcodeDetector` for Windows and Linux, ...),
/// from the object that owns each one. It never adds an API: a stub a page can
/// call is a lie the call reveals.
///
/// Which APIs go is decided by the same table the consistency checker uses
/// (`api_expected`), so what the provider removes is what the checker reports
/// as present on a persona that never has it. A persona with no user agent of
/// its own is the host's browser, and a Firefox or Safari persona is left
/// alone: its engine-level APIs cannot be removed honestly.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApiPresenceProvider;

impl EvasionProvider for ApiPresenceProvider {
    fn name(&self) -> &str {
        "api_presence"
    }
    fn priority(&self) -> i32 {
        PRIORITY_API_PRESENCE
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.browser_type() == BrowserType::Chromium && fp.user_agent().is_value()
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let gone: Vec<String> = REMOVABLE
            .iter()
            .filter(|(key, _)| {
                api_expected(fp.browser_type(), fp.os_type(), fp.core_version(), key) == Some(false)
            })
            .map(|(_, name)| quoted(name))
            .collect();
        Some(render(
            r##"(function () {
  const names = [@NAMES@];
  names.forEach(function (path) {
    try {
      const dot = path.indexOf('.');
      const key = path.slice(dot + 1);
      let owner = path.slice(0, dot) === 'navigator' ? navigator : window;
      while (owner && !Object.prototype.hasOwnProperty.call(owner, key)) { owner = Object.getPrototypeOf(owner); }
      if (owner) { delete owner[key]; }
    } catch (e) {}
  });
})();"##,
            &[("NAMES", &gone.join(", "))],
        ))
    }
}

/// Spoofs `screen.*`, `window.outer*`, and `devicePixelRatio`.
///
/// This provider owns the outer window size; the
/// [headless](super::HeadlessProvider) fixes leave it alone, so the two cannot undo
/// each other. Under native spoofing, width/height/scale come from CDP
/// `Emulation.setDeviceMetricsOverride` and only color depth, screen bounds,
/// `isExtended`, and orientation are patched in JS. On mobile, outer dimensions
/// report screen width and available height regardless of layout viewport; on
/// desktop, a window is as large as the persona's screen and never smaller than
/// the viewport it really has.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowGeometryProvider;

impl EvasionProvider for WindowGeometryProvider {
    fn name(&self) -> &str {
        "window_geometry"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WINDOW_GEOMETRY
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Screen)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let native = fp.policy().native_spoofing;
        let size = fp.screen().value().map(|s| (s.width, s.height));
        let depth = fp.color_depth().value().copied();
        let ratio = fp.pixel_ratio().value().copied();
        if native {
            let depth_lines = depth.map_or_else(String::new, |d| {
                format!(
                    "  try {{ sb.getter(Screen.prototype, 'colorDepth', function () {{ return {d}; }}); }} catch (e) {{}}\n\
                     \x20 try {{ sb.getter(Screen.prototype, 'pixelDepth', function () {{ return {d}; }}); }} catch (e) {{}}\n"
                )
            });
            return Some(render(
                r##"(function () {
  @SB@
@DEPTH_LINES@  try { sb.getter(Screen.prototype, 'availTop', function () { return 0; }); } catch (e) {}
  try { sb.getter(Screen.prototype, 'availLeft', function () { return 0; }); } catch (e) {}
  try { sb.getter(Screen.prototype, 'isExtended', function () { return false; }); } catch (e) {}
  try {
    if (typeof ScreenOrientation !== 'undefined') {
      sb.getter(ScreenOrientation.prototype, 'type', function () {
        return window.innerWidth >= window.innerHeight ? 'landscape-primary' : 'portrait-primary';
      });
      sb.getter(ScreenOrientation.prototype, 'angle', function () { return 0; });
    }
  } catch (e) {}
})();"##,
                &[("DEPTH_LINES", &depth_lines)],
            ));
        }
        let mut defs = Vec::new();
        let mut replaceables = String::new();
        if let Some((width, height)) = size {
            let avail = fp.avail_screen().value();
            let avail_w = avail.map_or(width, |a| a.width);
            let avail_h = avail.map_or_else(|| height.saturating_sub(TASKBAR_HEIGHT), |a| a.height);
            defs.push(format!(
                "width: {width}, height: {height}, availWidth: {avail_w}, availHeight: {avail_h}"
            ));
            let (outer_w, outer_h) = if fp.os_type().is_mobile() {
                (width.to_string(), avail_h.to_string())
            } else {
                (
                    format!("Math.max({width}, window.innerWidth)"),
                    format!("Math.max({avail_h}, window.innerHeight)"),
                )
            };
            replaceables.push_str(&format!(
                "  try {{ replaceable('outerWidth', function () {{ return {outer_w}; }}); }} catch (e) {{}}\n\
                 \x20 try {{ replaceable('outerHeight', function () {{ return {outer_h}; }}); }} catch (e) {{}}\n"
            ));
        }
        if let Some(depth) = depth {
            defs.push(format!("colorDepth: {depth}, pixelDepth: {depth}"));
        }
        if let Some(ratio) = ratio {
            replaceables.push_str(&format!(
                "  try {{ replaceable('devicePixelRatio', function () {{ return {}; }}); }} catch (e) {{}}\n",
                EvasionContext::number(ratio)
            ));
        }
        if defs.is_empty() && replaceables.is_empty() {
            return None;
        }
        Some(render(
            r##"(function () {
  @SB@
  const defs = { @DEFS@ };
  if (!('availTop' in defs)) { defs.availTop = 0; }
  if (!('availLeft' in defs)) { defs.availLeft = 0; }
  if (!('isExtended' in defs)) { defs.isExtended = false; }
  Object.keys(defs).forEach(function (k) {
    try { sb.getter(Screen.prototype, k, function () { return defs[k]; }); } catch (e) {}
  });
  try {
    if (typeof ScreenOrientation !== 'undefined') {
      sb.getter(ScreenOrientation.prototype, 'type', function () {
        return window.innerWidth >= window.innerHeight ? 'landscape-primary' : 'portrait-primary';
      });
      sb.getter(ScreenOrientation.prototype, 'angle', function () { return 0; });
    }
  } catch (e) {}
  // outerWidth, outerHeight and devicePixelRatio are replaceable accessors that
  // live on window itself; keep their setter and enumerability.
  function replaceable(property, read) {
    const current = Object.getOwnPropertyDescriptor(window, property);
    Object.defineProperty(window, property, {
      get: sb.native(read, 'get ' + property),
      set: current ? current.set : undefined,
      enumerable: current ? current.enumerable : true,
      configurable: true
    });
  }
@REPLACEABLES@})();"##,
            &[("DEFS", &defs.join(", ")), ("REPLACEABLES", &replaceables)],
        ))
    }
}

/// The WebGL extensions of the desktop texture-compression formats. A phone GPU
/// compresses textures with ETC and ASTC, so a persona that names one lists none
/// of these (Chrome also lists the S3TC one under its `WEBKIT_` alias).
const DESKTOP_COMPRESSION_EXTENSIONS: [&str; 5] = [
    "WEBGL_compressed_texture_s3tc",
    "WEBKIT_WEBGL_compressed_texture_s3tc",
    "WEBGL_compressed_texture_s3tc_srgb",
    "EXT_texture_compression_bptc",
    "EXT_texture_compression_rgtc",
];

/// What `WebglProvider` adds to its `patch` function for a phone GPU: the
/// extension list without the names in `@HIDDEN@`, and `null` from
/// `getExtension` for them (the name match is case-insensitive, as the
/// browser's).
const HIDE_EXTENSIONS_JS: &str = r##"
    const hidden = @HIDDEN@;
    const hiddenLower = hidden.map(function (name) { return name.toLowerCase(); });
    const listed = context.prototype.getSupportedExtensions;
    context.prototype.getSupportedExtensions = sb.native(function getSupportedExtensions() {
      const list = listed.apply(this, arguments);
      return Array.isArray(list) ? list.filter(function (name) { return hidden.indexOf(name) === -1; }) : list;
    }, 'getSupportedExtensions', listed);
    const asked = context.prototype.getExtension;
    context.prototype.getExtension = sb.native(function getExtension(name) {
      if (hiddenLower.indexOf(String(name).toLowerCase()) !== -1) { return null; }
      return asked.apply(this, arguments);
    }, 'getExtension', asked);"##;

/// Overrides WebGL `UNMASKED_VENDOR_WEBGL` / `UNMASKED_RENDERER_WEBGL`.
///
/// The fingerprint's optional GPU vendor and renderer ids are not emitted: no
/// browser API shows them to a page, and a property to carry them would only
/// be one more thing to find.
///
/// When the renderer names a phone GPU (`Adreno`, `Mali`, `PowerVR`), the
/// provider also drops the desktop texture-compression extensions (S3TC, BPTC,
/// RGTC) from `getSupportedExtensions()` and makes `getExtension` answer `null`
/// for them, so the extension list agrees with the renderer.

#[derive(Clone, Copy, Debug, Default)]
pub struct WebglProvider;

impl EvasionProvider for WebglProvider {
    fn name(&self) -> &str {
        "webgl"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WEBGL
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Graphics)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let webgl = ctx.fingerprint.webgl().value();
        let literal = |given: Option<&str>| given.map_or_else(|| "null".to_owned(), quoted);
        let vendor = literal(webgl.and_then(|gl| gl.vendor.as_deref()));
        let renderer = literal(webgl.and_then(|gl| gl.renderer.as_deref()));
        let phone = webgl
            .and_then(|gl| gl.renderer.as_deref())
            .is_some_and(is_mobile_gpu);
        let is_apple_gpu = webgl.is_some_and(|gl| {
            gl.renderer
                .as_deref()
                .is_some_and(|r| gpu_maker(r) == Some("apple"))
                || gl
                    .vendor
                    .as_deref()
                    .is_some_and(|v| gpu_maker(v) == Some("apple"))
        });
        let compact_caps = phone || is_apple_gpu || ctx.fingerprint.os_type().is_mobile();
        let max_vertex_uniform_vectors: u32 = if compact_caps {
            COMPACT_MAX_VERTEX_UNIFORM_VECTORS
        } else {
            DESKTOP_MAX_VERTEX_UNIFORM_VECTORS
        };
        let max_combined_tex_units: u32 = if compact_caps {
            COMPACT_MAX_COMBINED_TEX_UNITS
        } else {
            DESKTOP_MAX_COMBINED_TEX_UNITS
        };
        let default_max_tex = if phone {
            MOBILE_MAX_TEXTURE_SIZE
        } else {
            DESKTOP_MAX_TEXTURE_SIZE
        };
        let max_tex = webgl
            .and_then(|gl| gl.max_texture_size)
            .unwrap_or(default_max_tex);
        let custom_extensions = webgl.map(|gl| gl.extensions.as_slice()).unwrap_or_default();
        let extensions = webgl_extensions_js(custom_extensions, phone);
        let (gl_vendor, gl_renderer, glsl1, glsl2) = match ctx.fingerprint.browser_type() {
            BrowserType::Firefox => (
                quoted("Mozilla"),
                quoted("Mozilla"),
                quoted("WebGL GLSL ES 1.0"),
                quoted("WebGL GLSL ES 3.00"),
            ),
            BrowserType::Safari | BrowserType::MobileSafari => (
                quoted("WebKit"),
                quoted("WebKit WebGL"),
                quoted("WebGL GLSL ES 1.0"),
                quoted("WebGL GLSL ES 3.00"),
            ),
            BrowserType::Chromium => (
                quoted("WebKit"),
                quoted("WebKit WebGL"),
                quoted("WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)"),
                quoted("WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.00 Chromium)"),
            ),
        };
        let (noise_setup, read_pixels_patch) = webgl_read_pixels_js(ctx);

        Some(render(
            r##"(function () {
  @SB@
  const vendor = @VENDOR@;
  const renderer = @RENDERER@;
  const maxTex = @MAX_TEX@;
  const maxVertexUniformVectors = @MAX_VERTEX_UNIFORM_VECTORS@;
  const maxCombinedTexUnits = @MAX_COMBINED_TEX_UNITS@;
@NOISE_SETUP@
  function patch(context, isWebGL2) {
    if (!context || !context.prototype) { return; }
    const original = context.prototype.getParameter;
    context.prototype.getParameter = sb.native(function getParameter(parameter) {
      if (parameter === 37445 && vendor !== null) { return vendor; }
      if (parameter === 37446 && renderer !== null) { return renderer; }
      if (parameter === 7936) { return @GL_VENDOR@; }
      if (parameter === 7937) { return @GL_RENDERER@; }
      if (parameter === 35724) {
        return isWebGL2 ? @GLSL2@ : @GLSL1@;
      }
      if (parameter === 3379 || parameter === 34024 || parameter === 34076) { return maxTex; }
      if (parameter === 3386) { return new Int32Array([maxTex, maxTex]); }
      if (parameter === 34921) { return 16; }
      if (parameter === 34930) { return 32; }
      if (parameter === 34929 || parameter === 34931) { return 16; }
      if (parameter === 35661) { return maxCombinedTexUnits; }
      if (parameter === 36347) { return maxVertexUniformVectors; }
      if (parameter === 36348) { return 30; }
      if (parameter === 36349) { return 1024; }
      if (parameter === 33902) { return new Float32Array([1, 1]); }
      if (parameter === 33901) { return new Float32Array([1, 1024]); }
      if (parameter === 3414) { return 24; }
      if (parameter === 3415) { return 8; }
      if (parameter === 34047) { return 4294967295; }
      if (isWebGL2) {
        if (parameter === 32883 || parameter === 35071) { return 2048; }
        if (parameter === 36063 || parameter === 34852) { return 8; }
        if (parameter === 35380) { return 256; }
        if (parameter === 35376 || parameter === 35377) { return 65536; }
        if (parameter === 35375) { return 84; }
        if (parameter === 37154 || parameter === 37157) { return 64; }
        if (parameter === 35076) { return -8; }
        if (parameter === 35077) { return 7; }
      }
      return original.apply(this, arguments);
    }, 'getParameter', original);
    const origPrecision = context.prototype.getShaderPrecisionFormat;
    context.prototype.getShaderPrecisionFormat = sb.native(function getShaderPrecisionFormat(shaderType, precisionType) {
      const res = origPrecision.apply(this, arguments);
      if (res && res.precision !== undefined) {
        return { rangeMin: res.rangeMin, rangeMax: res.rangeMax, precision: res.precision };
      }
      return { rangeMin: 127, rangeMax: 127, precision: 23 };
    }, 'getShaderPrecisionFormat', origPrecision);@READ_PIXELS@@EXTENSIONS@
  }
  patch(window.WebGLRenderingContext, false);
  patch(window.WebGL2RenderingContext, true);
})();"##,
            &[
                ("VENDOR", &vendor),
                ("RENDERER", &renderer),
                ("GL_VENDOR", &gl_vendor),
                ("GL_RENDERER", &gl_renderer),
                ("GLSL1", &glsl1),
                ("GLSL2", &glsl2),
                ("MAX_TEX", &max_tex.to_string()),
                (
                    "MAX_VERTEX_UNIFORM_VECTORS",
                    &max_vertex_uniform_vectors.to_string(),
                ),
                (
                    "MAX_COMBINED_TEX_UNITS",
                    &max_combined_tex_units.to_string(),
                ),
                ("NOISE_SETUP", &noise_setup),
                ("READ_PIXELS", read_pixels_patch),
                ("EXTENSIONS", &extensions),
            ],
        ))
    }
}

fn webgl_extensions_js(custom_extensions: &[String], phone: bool) -> String {
    if !custom_extensions.is_empty() {
        let list = custom_extensions
            .iter()
            .map(|n| quoted(n))
            .collect::<Vec<_>>()
            .join(", ");
        return format!(
            r#"
    const allowedExts = [{list}];
    const allowedLower = allowedExts.map(function (n) {{ return n.toLowerCase(); }});
    context.prototype.getSupportedExtensions = sb.native(function getSupportedExtensions() {{
      return allowedExts.slice();
    }}, 'getSupportedExtensions');
    const askedExt = context.prototype.getExtension;
    context.prototype.getExtension = sb.native(function getExtension(name) {{
      if (allowedLower.indexOf(String(name).toLowerCase()) === -1) {{ return null; }}
      return askedExt.apply(this, arguments);
    }}, 'getExtension', askedExt);"#
        );
    }
    if phone {
        let hidden = DESKTOP_COMPRESSION_EXTENSIONS
            .iter()
            .map(|name| quoted(name))
            .collect::<Vec<_>>()
            .join(", ");
        return render(HIDE_EXTENSIONS_JS, &[("HIDDEN", &format!("[{hidden}]"))]);
    }
    String::new()
}

fn webgl_read_pixels_js(ctx: &EvasionContext) -> (String, &'static str) {
    let canvas_mode = ctx.fingerprint.policy().canvas_noise;
    if !ctx.fingerprint.is_masked(Dimension::Canvas) || !canvas_mode.adds_noise() {
        return (String::new(), "");
    }
    let seed = if canvas_mode == CanvasNoise::Random {
        ctx.seed ^ fresh_entropy()
    } else {
        ctx.seed
    };
    let setup = render(
        "  const seed = @SEED@ >>> 0;\n  const density = @DENSITY@;\n  @HASH@",
        &[
            ("SEED", &seed.to_string()),
            ("DENSITY", &canvas_mode.density().to_string()),
            ("HASH", NOISE_HASH),
        ],
    );
    let patch = r#"
    const origReadPixels = context.prototype.readPixels;
    if (origReadPixels) {
      context.prototype.readPixels = sb.native(function readPixels(x, y, w, h, format, type, pixels, dstOffset) {
        origReadPixels.apply(this, arguments);
        if (!pixels || !ArrayBuffer.isView(pixels)) { return; }
        if (!(pixels instanceof Uint8Array || pixels instanceof Uint8ClampedArray)) { return; }
        const width = Math.max(0, Math.floor(Number(w)) || 0);
        const height = Math.max(0, Math.floor(Number(h)) || 0);
        if (!width || !height) { return; }
        const x0 = Math.floor(Number(x)) || 0;
        const y0 = Math.floor(Number(y)) || 0;
        const stride = format === 6407 ? 3 : (format === 6406 || format === 6409) ? 1 : format === 6410 ? 2 : 4;
        const channels = stride === 4 ? 3 : stride;
        const start = Math.max(0, Math.floor(Number(dstOffset)) || 0);
        const total = width * height;
        for (let p = 0; p < total; p++) {
          const base = start + p * stride;
          if (base + stride > pixels.length) { break; }
          const col = p % width;
          const row = (p - col) / width;
          const key = (y0 + row) * 65536 + x0 + col;
          if (density > 1 && hash(key + 7919) % density !== 0) { continue; }
          const bits = hash(key);
          for (let c = 0; c < channels; c++) {
            if ((bits >>> c) & 1) { pixels[base + c] ^= 1; }
          }
        }
      }, 'readPixels', origReadPixels);
    }"#;
    (setup, patch)
}

/// Makes the WebGPU adapter name the GPU the WebGL renderer names.
///
/// `GPUAdapterInfo.vendor` and `architecture` are what a page reads from
/// `navigator.gpu.requestAdapter()`; browser consistency detectors hold
/// them against the WebGL renderer, and one machine has one GPU. The vendor is
/// the maker the `WebGl` value names (`nvidia`, `apple`, `qualcomm`), the
/// architecture the family Dawn reports for it (`lovelace`, `metal-3`,
/// `adreno-7xx`; empty when the family is not known, as Chrome reports it for
/// a GPU it cannot place). A Linux persona whose GPU is not Intel's gets no
/// adapter at all: Chrome on Linux has WebGPU for Intel Gen 12 and later only.
/// A renderer that names no maker leaves the browser's adapter alone.
///
/// The init script does not reach workers, so an `OffscreenCanvas` in a worker
/// still reports the host's adapter (the `worker_vs_window` contradiction).
#[derive(Clone, Copy, Debug, Default)]
pub struct WebGpuProvider;

impl EvasionProvider for WebGpuProvider {
    fn name(&self) -> &str {
        "webgpu"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WEBGPU
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Graphics)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let gl = fp.webgl().value()?;
        let renderer = gl.renderer.as_deref().unwrap_or("");
        let vendor = gl.vendor.as_deref().unwrap_or("");
        let maker = gpu_maker(renderer).or_else(|| gpu_maker(vendor))?;
        let adapterless = fp.os_type() == OsType::Linux && maker != "intel";
        Some(render(
            r##"(function () {
  @SB@
  const vendor = @VENDOR@;
  const architecture = @ARCHITECTURE@;
  const adapterless = @ADAPTERLESS@;
  if (!navigator.gpu) { return; }
  if (adapterless) {
    const gpu = Object.getPrototypeOf(navigator.gpu);
    const original = gpu.requestAdapter;
    gpu.requestAdapter = sb.native(function requestAdapter() { return Promise.resolve(null); }, 'requestAdapter', original);
    return;
  }
  if (typeof GPUAdapterInfo !== 'undefined') {
    try { sb.getter(GPUAdapterInfo.prototype, 'vendor', function () { return vendor; }); } catch (e) {}
    try { sb.getter(GPUAdapterInfo.prototype, 'architecture', function () { return architecture; }); } catch (e) {}
  }
  if (typeof GPUAdapter !== 'undefined') {
    try {
      sb.getter(GPUAdapter.prototype, 'info', function () {
        return { vendor: vendor, architecture: architecture, device: '', description: '' };
      });
    } catch (e) {}
    if (GPUAdapter.prototype.requestAdapterInfo) {
      const origReq = GPUAdapter.prototype.requestAdapterInfo;
      GPUAdapter.prototype.requestAdapterInfo = sb.native(function requestAdapterInfo() {
        return Promise.resolve(this.info || { vendor: vendor, architecture: architecture, device: '', description: '' });
      }, 'requestAdapterInfo', origReq);
    }
  }
})();"##,
            &[
                ("VENDOR", &quoted(maker)),
                ("ARCHITECTURE", &quoted(gpu_architecture(renderer))),
                ("ADAPTERLESS", if adapterless { "true" } else { "false" }),
            ],
        ))
    }
}

/// Canvas noise on `toDataURL`, `toBlob`, `getImageData`, `measureText`, and
/// `OffscreenCanvas` readback APIs.
///
/// Runs for every [`CanvasNoise`]
/// of the policy that adds noise: `Persistent` uses the profile seed, `Random`
/// a fresh seed for each generated script, and `Low` touches about one pixel in
/// eight.
///
/// The noise is a function of the seed and the pixel's position, so reading
/// the same canvas twice gives the same bytes, and a sub-rectangle carries the
/// noise of the same pixels as the whole canvas. `toDataURL`, `toBlob`, and
/// `OffscreenCanvas.convertToBlob` read a noisy copy: the canvas itself is
/// never changed.
#[derive(Clone, Copy, Debug, Default)]
pub struct CanvasNoiseProvider;

impl EvasionProvider for CanvasNoiseProvider {
    fn name(&self) -> &str {
        "canvas_noise"
    }
    fn priority(&self) -> i32 {
        PRIORITY_CANVAS_NOISE
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Canvas)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let mode = ctx.fingerprint.policy().canvas_noise;
        let seed = if mode == CanvasNoise::Random {
            ctx.seed ^ fresh_entropy()
        } else {
            ctx.seed
        };
        Some(render(
            r##"(function () {
  @SB@
  const seed = @SEED@ >>> 0;
  const density = @DENSITY@;
  @HASH@
  // Nudges the red channel of each pixel by -1, 0 or +1. The pixel at
  // (x0 + column, y0 + row) always gets the same nudge. With a density above
  // one, only the pixels whose own hash lands on zero are touched.
  function perturb(data, width, x0, y0) {
    for (let i = 0; i < data.length; i += 4) {
      const pixel = i / 4;
      const column = pixel % width;
      const row = (pixel - column) / width;
      const key = (y0 + row) * 65536 + x0 + column;
      if (density > 1 && hash(key + 7919) % density !== 0) { continue; }
      const nudge = (hash(key) % 3) - 1;
      if (nudge !== 0) { data[i] = Math.max(0, Math.min(255, data[i] + nudge)); }
    }
  }
  function textKey(font, text) {
    const input = String(font || '') + '|' + String(text);
    let h = (seed ^ 0x811c9dc5) >>> 0;
    for (let i = 0; i < input.length; i++) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h >>> 0;
  }
  function microJitter(key) {
    return ((hash(key) / 4294967296) - 0.5) * 2e-4;
  }
  function wrapTextMetrics(tm, font, text) {
    if (!tm || typeof tm.width !== 'number' || tm.width === 0 || String(text).length === 0) {
      return tm;
    }
    const k = textKey(font, text);
    const width = tm.width + microJitter(k);
    const hasLeft = typeof tm.actualBoundingBoxLeft === 'number';
    const hasRight = typeof tm.actualBoundingBoxRight === 'number';
    const left = hasLeft ? tm.actualBoundingBoxLeft + microJitter(k + 1) : undefined;
    const right = hasRight ? tm.actualBoundingBoxRight + microJitter(k + 2) : undefined;
    return new Proxy(tm, {
      get: function (target, prop) {
        if (prop === 'width') { return width; }
        if (prop === 'actualBoundingBoxLeft' && hasLeft) { return left; }
        if (prop === 'actualBoundingBoxRight' && hasRight) { return right; }
        const val = Reflect.get(target, prop, target);
        return typeof val === 'function' ? val.bind(target) : val;
      }
    });
  }
  function patchMeasureText(proto) {
    if (!proto || typeof proto.measureText !== 'function') { return; }
    const origMeasure = proto.measureText;
    proto.measureText = sb.native(function measureText(text) {
      const tm = origMeasure.apply(this, arguments);
      return wrapTextMetrics(tm, this.font, text);
    }, 'measureText', origMeasure);
  }
  if (typeof HTMLCanvasElement !== 'undefined' && typeof CanvasRenderingContext2D !== 'undefined' && typeof Document !== 'undefined') {
    const createElement = Document.prototype.createElement;
    const getContext = HTMLCanvasElement.prototype.getContext;
    const originalGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    const putImageData = CanvasRenderingContext2D.prototype.putImageData;
    const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const originalToBlob = HTMLCanvasElement.prototype.toBlob;
    // A noisy copy of a canvas, or null when it cannot be read (empty, or tainted
    // by another origin); then the genuine canvas answers, or throws, as it would.
    function noisyCopy(canvas) {
      try {
        if (!canvas.width || !canvas.height) { return null; }
        const copy = createElement.call(document, 'canvas');
        copy.width = canvas.width;
        copy.height = canvas.height;
        const context = getContext.call(copy, '2d');
        context.drawImage(canvas, 0, 0);
        const image = originalGetImageData.call(context, 0, 0, copy.width, copy.height);
        perturb(image.data, image.width, 0, 0);
        putImageData.call(context, image, 0, 0);
        return copy;
      } catch (e) {
        return null;
      }
    }
    HTMLCanvasElement.prototype.toDataURL = sb.native(function toDataURL() {
      return originalToDataURL.apply(noisyCopy(this) || this, arguments);
    }, 'toDataURL', originalToDataURL);
    if (originalToBlob) {
      HTMLCanvasElement.prototype.toBlob = sb.native(function toBlob() {
        return originalToBlob.apply(noisyCopy(this) || this, arguments);
      }, 'toBlob', originalToBlob);
    }
    CanvasRenderingContext2D.prototype.getImageData = sb.native(function getImageData(sx, sy) {
      const image = originalGetImageData.apply(this, arguments);
      perturb(image.data, image.width, Math.floor(Number(sx)) || 0, Math.floor(Number(sy)) || 0);
      return image;
    }, 'getImageData', originalGetImageData);
    patchMeasureText(CanvasRenderingContext2D.prototype);
  }
  const origOffscreenGetImageData = typeof OffscreenCanvasRenderingContext2D !== 'undefined'
    ? OffscreenCanvasRenderingContext2D.prototype.getImageData
    : null;
  const origOffscreenPutImageData = typeof OffscreenCanvasRenderingContext2D !== 'undefined'
    ? OffscreenCanvasRenderingContext2D.prototype.putImageData
    : null;
  if (typeof OffscreenCanvasRenderingContext2D !== 'undefined' && origOffscreenGetImageData) {
    OffscreenCanvasRenderingContext2D.prototype.getImageData = sb.native(function getImageData(sx, sy) {
      const image = origOffscreenGetImageData.apply(this, arguments);
      perturb(image.data, image.width, Math.floor(Number(sx)) || 0, Math.floor(Number(sy)) || 0);
      return image;
    }, 'getImageData', origOffscreenGetImageData);
    patchMeasureText(OffscreenCanvasRenderingContext2D.prototype);
  }
  if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype.convertToBlob) {
    const originalConvertToBlob = OffscreenCanvas.prototype.convertToBlob;
    const offscreenGetContext = OffscreenCanvas.prototype.getContext;
    function noisyOffscreenCopy(offscreen) {
      try {
        if (!offscreen.width || !offscreen.height || !origOffscreenGetImageData || !origOffscreenPutImageData) { return null; }
        const copy = new OffscreenCanvas(offscreen.width, offscreen.height);
        const context = offscreenGetContext.call(copy, '2d');
        if (!context) { return null; }
        context.drawImage(offscreen, 0, 0);
        const image = origOffscreenGetImageData.call(context, 0, 0, copy.width, copy.height);
        perturb(image.data, image.width, 0, 0);
        origOffscreenPutImageData.call(context, image, 0, 0);
        return copy;
      } catch (e) {
        return null;
      }
    }
    OffscreenCanvas.prototype.convertToBlob = sb.native(function convertToBlob() {
      return originalConvertToBlob.apply(noisyOffscreenCopy(this) || this, arguments);
    }, 'convertToBlob', originalConvertToBlob);
  }
})();"##,
            &[
                ("SEED", &seed.to_string()),
                ("DENSITY", &mode.density().to_string()),
                ("HASH", NOISE_HASH),
            ],
        ))
    }
}

/// Deterministic micro-jitter on `DOMRect` geometry (`getBoundingClientRect` and
/// `getClientRects` on `Element` and `Range`).
///
/// Perturbs coordinates by ~`1e-4` CSS pixels derived from the session seed and
/// rect geometry while keeping `right = left + width` and `bottom = top + height`
/// exact, preserving >0.1px font measurement deltas and click hit-testing.
#[derive(Clone, Copy, Debug, Default)]
pub struct DomRectProvider;

impl EvasionProvider for DomRectProvider {
    fn name(&self) -> &str {
        "dom_rect"
    }
    fn priority(&self) -> i32 {
        PRIORITY_DOM_RECT
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Canvas) || fp.is_masked(Dimension::Fonts)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let seed = if ctx.fingerprint.policy().canvas_noise == CanvasNoise::Random {
            ctx.seed ^ fresh_entropy()
        } else {
            ctx.seed
        };
        Some(render(
            r##"(function () {
  @SB@
  const seed = @SEED@ >>> 0;
  @HASH@
  function mixRect(r) {
    const a = Math.round(r.left * 4096) | 0;
    const b = Math.round(r.top * 4096) | 0;
    const c = Math.round(r.width * 4096) | 0;
    const d = Math.round(r.height * 4096) | 0;
    let k = seed;
    k = (Math.imul(k ^ a, 0x9E3779B1) + 0x85EBCA77) >>> 0;
    k = (Math.imul(k ^ b, 0x85EBCA77) + 0xC2B2AE3D) >>> 0;
    k = (Math.imul(k ^ c, 0xC2B2AE3D) + 0x27D4EB2F) >>> 0;
    k = (Math.imul(k ^ d, 0x165667B1) + 0x9E3779B1) >>> 0;
    return k >>> 0;
  }
  function jitter(index) {
    return ((hash(index) / 4294967296) - 0.5) * 2e-4;
  }
  function jitterRect(r) {
    if (!r || (r.left === 0 && r.top === 0 && r.width === 0 && r.height === 0)) {
      return r;
    }
    const k = mixRect(r);
    const x = r.left + jitter(k);
    const y = r.top + jitter(k + 1);
    const w = r.width === 0 ? 0 : r.width + jitter(k + 2);
    const h = r.height === 0 ? 0 : r.height + jitter(k + 3);
    if (typeof DOMRect === 'function') {
      return new DOMRect(x, y, w, h);
    }
    const plain = {
      x: x, y: y, width: w, height: h,
      top: y, left: x, right: x + w, bottom: y + h
    };
    plain.toJSON = function () { return plain; };
    return plain;
  }
  function wrapRectList(list) {
    if (!list || typeof list.length !== 'number') { return list; }
    const rects = [];
    for (let i = 0; i < list.length; i++) {
      rects.push(jitterRect(list[i]));
    }
    return new Proxy(list, {
      get: function (target, prop) {
        if (typeof prop === 'string' && /^(?:0|[1-9]\d*)$/.test(prop)) {
          const idx = Number(prop);
          if (idx < rects.length) { return rects[idx]; }
        }
        if (prop === 'item') {
          return sb.native(function item(index) {
            const origRes = target.item.apply(target, arguments);
            if (!origRes) { return null; }
            const idx = Number(index) >>> 0;
            return idx < rects.length ? rects[idx] : jitterRect(origRes);
          }, 'item', target.item);
        }
        if (prop === Symbol.iterator) {
          return sb.native(function values() {
            return rects.values();
          }, 'values', target[Symbol.iterator]);
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === 'function' ? val.bind(target) : val;
      },
      getOwnPropertyDescriptor: function (target, prop) {
        if (typeof prop === 'string' && /^(?:0|[1-9]\d*)$/.test(prop)) {
          const idx = Number(prop);
          if (idx < rects.length) {
            return { value: rects[idx], writable: false, enumerable: true, configurable: true };
          }
        }
        return Reflect.getOwnPropertyDescriptor(target, prop);
      }
    });
  }
  function patchProto(proto) {
    if (!proto) { return; }
    if (typeof proto.getBoundingClientRect === 'function') {
      const origRect = proto.getBoundingClientRect;
      proto.getBoundingClientRect = sb.native(function getBoundingClientRect() {
        return jitterRect(origRect.apply(this, arguments));
      }, 'getBoundingClientRect', origRect);
    }
    if (typeof proto.getClientRects === 'function') {
      const origRects = proto.getClientRects;
      proto.getClientRects = sb.native(function getClientRects() {
        return wrapRectList(origRects.apply(this, arguments));
      }, 'getClientRects', origRects);
    }
  }
  if (typeof Element !== 'undefined') { patchProto(Element.prototype); }
  if (typeof Range !== 'undefined') { patchProto(Range.prototype); }
})();"##,
            &[("SEED", &seed.to_string()), ("HASH", NOISE_HASH)],
        ))
    }
}

/// A value that differs on every call, for the noise that must not repeat.
fn fresh_entropy() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64);
    let step = COUNTER.fetch_add(1, Ordering::Relaxed);
    (nanos ^ step.wrapping_mul(ENTROPY_STEP_MULTIPLIER)).wrapping_mul(ENTROPY_MIX_MULTIPLIER)
}

/// Deterministic audio noise on `AudioBuffer.getChannelData`,
/// `AudioBuffer.copyFromChannel`, `AnalyserNode` readouts, and audio latency/channel
/// properties on prototypes.
///
/// A buffer's samples are perturbed once, the first time any of them is read,
/// so later reads see the same values; the analyser's noise depends only on the
/// seed and the bin. All overrides live on prototypes so instance own-property
/// checks (e.g. on an `AnalyserNode`) remain empty.
#[derive(Clone, Copy, Debug, Default)]
pub struct AudioNoiseProvider;

impl EvasionProvider for AudioNoiseProvider {
    fn name(&self) -> &str {
        "audio_noise"
    }
    fn priority(&self) -> i32 {
        PRIORITY_AUDIO_NOISE
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Audio) || fp.audio_sample_rate().is_some()
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        // The canvas seed's partner, so the two noises differ.
        let seed = ctx.seed ^ AUDIO_SEED_MASK;
        let seed = if ctx.fingerprint.policy().audio_noise == AudioNoise::Random {
            seed ^ fresh_entropy()
        } else {
            seed
        };
        let sample_rate = ctx
            .fingerprint
            .audio_sample_rate()
            .map_or_else(|| "null".to_owned(), |sr| sr.to_string());
        Some(render(
            r##"(function () {
  @SB@
  const seed = @SEED@ >>> 0;
  const sampleRate = @SAMPLE_RATE@;
  @HASH@
  function noise(index) { return hash(index) / 4294967296 - 0.5; }
  if (window.AudioContext) {
    if (sampleRate) {
      try { sb.getter(AudioContext.prototype, 'sampleRate', function () { return sampleRate; }); } catch (e) {}
    }
    try {
      const baseDesc = Object.getOwnPropertyDescriptor(AudioContext.prototype, 'baseLatency');
      if (baseDesc && baseDesc.get) {
        const origBase = baseDesc.get;
        sb.getter(AudioContext.prototype, 'baseLatency', function () {
          origBase.call(this);
          const sr = sampleRate || this.sampleRate || 48000;
          return Math.round(((256 + (hash(41) % 3) * 128) / sr) * 1e6) / 1e6;
        });
      }
    } catch (e) {}
    try {
      const outDesc = Object.getOwnPropertyDescriptor(AudioContext.prototype, 'outputLatency');
      if (outDesc && outDesc.get) {
        const origOut = outDesc.get;
        sb.getter(AudioContext.prototype, 'outputLatency', function () {
          origOut.call(this);
          const sr = sampleRate || this.sampleRate || 48000;
          return Math.round(((512 + (hash(42) % 3) * 256) / sr) * 1e6) / 1e6;
        });
      }
    } catch (e) {}
  }
  if (window.AudioDestinationNode) {
    try {
      const chDesc = Object.getOwnPropertyDescriptor(AudioDestinationNode.prototype, 'maxChannelCount');
      if (chDesc && chDesc.get) {
        const origCh = chDesc.get;
        sb.getter(AudioDestinationNode.prototype, 'maxChannelCount', function () {
          origCh.call(this);
          return 2;
        });
      }
    } catch (e) {}
  }
  if (window.OfflineAudioContext) {
    const originalStartRendering = OfflineAudioContext.prototype.startRendering;
    OfflineAudioContext.prototype.startRendering = sb.native(function startRendering() {
      return originalStartRendering.apply(this, arguments).then(function (buffer) {
        if (buffer && buffer.getChannelData) {
          buffer.getChannelData(0);
        }
        return buffer;
      });
    }, 'startRendering', originalStartRendering);
  }
  if (window.AudioBuffer) {
    const originalGetChannelData = AudioBuffer.prototype.getChannelData;
    const originalCopyFromChannel = AudioBuffer.prototype.copyFromChannel;
    const done = new WeakSet();
    AudioBuffer.prototype.getChannelData = sb.native(function getChannelData(channel) {
      const data = originalGetChannelData.apply(this, arguments);
      if (!done.has(data.buffer)) {
        done.add(data.buffer);
        const offset = (Number(channel) || 0) * 100003;
        for (let i = 0; i < data.length; i += 100) { data[i] += noise(i + offset) * 1e-7; }
      }
      return data;
    }, 'getChannelData', originalGetChannelData);
    if (originalCopyFromChannel) {
      AudioBuffer.prototype.copyFromChannel = sb.native(function copyFromChannel(destination, channel) {
        this.getChannelData(channel);
        return originalCopyFromChannel.apply(this, arguments);
      }, 'copyFromChannel', originalCopyFromChannel);
    }
  }
  if (window.AnalyserNode) {
    const originalFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
    if (originalFloatFreq) {
      AnalyserNode.prototype.getFloatFrequencyData = sb.native(function getFloatFrequencyData(array) {
        originalFloatFreq.apply(this, arguments);
        for (let i = 0; i < array.length; i++) { array[i] += noise(i) * 0.0002; }
      }, 'getFloatFrequencyData', originalFloatFreq);
    }
    const originalByteFreq = AnalyserNode.prototype.getByteFrequencyData;
    if (originalByteFreq) {
      AnalyserNode.prototype.getByteFrequencyData = sb.native(function getByteFrequencyData(array) {
        originalByteFreq.apply(this, arguments);
        for (let i = 0; i < array.length; i++) {
          const delta = (hash(i + 131072) % 3) - 1;
          if (delta !== 0) { array[i] = Math.max(0, Math.min(255, array[i] + delta)); }
        }
      }, 'getByteFrequencyData', originalByteFreq);
    }
    const originalFloatTime = AnalyserNode.prototype.getFloatTimeDomainData;
    if (originalFloatTime) {
      AnalyserNode.prototype.getFloatTimeDomainData = sb.native(function getFloatTimeDomainData(array) {
        originalFloatTime.apply(this, arguments);
        for (let i = 0; i < array.length; i++) { array[i] += noise(i + 262144) * 1e-7; }
      }, 'getFloatTimeDomainData', originalFloatTime);
    }
    const originalByteTime = AnalyserNode.prototype.getByteTimeDomainData;
    if (originalByteTime) {
      AnalyserNode.prototype.getByteTimeDomainData = sb.native(function getByteTimeDomainData(array) {
        originalByteTime.apply(this, arguments);
        for (let i = 0; i < array.length; i++) {
          const delta = (hash(i + 393216) % 3) - 1;
          if (delta !== 0) { array[i] = Math.max(0, Math.min(255, array[i] + delta)); }
        }
      }, 'getByteTimeDomainData', originalByteTime);
    }
  }
})();"##,
            &[
                ("SEED", &seed.to_string()),
                ("SAMPLE_RATE", &sample_rate),
                ("HASH", NOISE_HASH),
            ],
        ))
    }
}
