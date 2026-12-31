use super::super::{EvasionContext, EvasionProvider};
use super::shared::render;
use crate::identity::fingerprint::{BrowserType, Dimension, Fingerprint, OsType};

const PRIORITY_NATIVE_TO_STRING: i32 = 5;
const PRIORITY_WEBDRIVER: i32 = 10;
const PRIORITY_CDP_MARKERS: i32 = 15;
const PRIORITY_CHROME_RUNTIME: i32 = 20;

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
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.script(ctx)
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
    fn worker_script(&self, _ctx: &EvasionContext<'_>) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  const proto = typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator);
  if (proto && navigator.webdriver !== false) {
    try { sb.getter(proto, 'webdriver', function () { return false; }); } catch (e) {}
  }
})();"##,
            &[],
        ))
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
              } else if (!window.chrome && win.chrome) {
                try { delete win.chrome; } catch (e) {}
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
    fn worker_script(&self, _ctx: &EvasionContext<'_>) -> Option<String> {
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
  let o = globalThis;
  while (o) { scrub(o); o = Object.getPrototypeOf(o); }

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
        fp.browser_type() == BrowserType::Chromium
            && fp.os_type() != OsType::Ios
            && fp.is_masked(Dimension::ChromeRuntime)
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
