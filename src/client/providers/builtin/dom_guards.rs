use super::super::{EvasionContext, EvasionProvider};
use super::shared::{quoted, render};
use crate::identity::fingerprint::{BrowserType, Dimension, Fingerprint, MediaFeatures, OsType};

const PRIORITY_HEADLESS: i32 = 85;
const PRIORITY_PREPARE_STACK_TRACE: i32 = 88;
const PRIORITY_KEYBOARD_LAYOUT: i32 = 97;
const PRIORITY_STORAGE_QUOTA: i32 = 98;
const PRIORITY_HAIRLINE: i32 = 99;
const PRIORITY_POINTER_CAPABILITIES: i32 = 99;
const PRIORITY_IFRAME: i32 = 100;
const PRIORITY_ATTACH_SHADOW: i32 = 101;
const PRIORITY_TRACKER_BLOCK: i32 = 105;

/// Fixes the headless-mode signal of page visibility. It leaves `matchMedia` to the browser: a patched `matchMedia` next to unpatched `@media` rules is a contradiction, and `media_features` goes through `Emulation.setEmulatedMedia`, which both obey.
///
/// It does not touch `window.outerWidth` or `outerHeight`; the
/// [window geometry](super::WindowGeometryProvider) provider owns those.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeadlessProvider;

impl EvasionProvider for HeadlessProvider {
    fn name(&self) -> &str {
        "headless"
    }
    fn priority(&self) -> i32 {
        PRIORITY_HEADLESS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Headless)
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  // The media features belong to the protocol (Emulation.setEmulatedMedia), which @media rules obey too.
  if (typeof Document !== 'undefined') {
    try { sb.getter(Document.prototype, 'hidden', function () { return false; }); } catch (e) {}
    try { sb.getter(Document.prototype, 'visibilityState', function () { return 'visible'; }); } catch (e) {}
    if (Document.prototype.hasFocus) {
      const origHasFocus = Document.prototype.hasFocus;
      Document.prototype.hasFocus = sb.native(function hasFocus() { return true; }, 'hasFocus', origHasFocus);
    }
  }
})();"##,
            &[],
        ))
    }
}

/// Reserved for hiding `Error.prepareStackTrace`; contributes nothing.
///
/// This provider used to define an accessor for `Error.prepareStackTrace`
/// that stored and returned whatever was assigned, which changes nothing about
/// how stack traces are formatted. It also added an own accessor Chrome does
/// not have (`Object.getOwnPropertyDescriptor(Error, 'prepareStackTrace')` is
/// `undefined` in Chrome), so it made the page easier to spot and no harder to
/// detect as automated. The detection it was meant for, a script that reads a
/// stack getter while the DevTools protocol has `Runtime` enabled, cannot be
/// answered from page JavaScript. The provider stays registered so the name is
/// stable, but it never applies and emits no script.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrepareStackTraceProvider;

impl EvasionProvider for PrepareStackTraceProvider {
    fn name(&self) -> &str {
        "prepare_stack_trace"
    }
    fn priority(&self) -> i32 {
        PRIORITY_PREPARE_STACK_TRACE
    }
    fn applies(&self, _fp: &Fingerprint) -> bool {
        false
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        None
    }
}

/// Answers `navigator.keyboard.getLayoutMap()` with the layout the fingerprint
/// holds.
///
/// A page that asks the keyboard what its writing-system keys type gets the
/// persona's answer: `KeyY` types `z` on a German machine. The methods, the
/// iterator and the `size` getter are replaced on `KeyboardLayoutMap.prototype`
/// and answer from a map of the 48 keys of the
/// [`KeyboardLayout`](crate::identity::fingerprint::KeyboardLayout), so no
/// instance gets a property of its own. Only a Chromium persona runs it: Firefox
/// and Safari have no `navigator.keyboard`.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyboardLayoutProvider;

impl EvasionProvider for KeyboardLayoutProvider {
    fn name(&self) -> &str {
        "keyboard_layout"
    }
    fn priority(&self) -> i32 {
        PRIORITY_KEYBOARD_LAYOUT
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.keyboard_layout().is_value()
            && fp.browser_type() == BrowserType::Chromium
            && fp.os_type() != OsType::Ios
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let layout = ctx.fingerprint.keyboard_layout().value()?;
        let pairs = layout
            .keys()
            .iter()
            .map(|(code, key)| format!("[{}, {}]", quoted(code), quoted(key)))
            .collect::<Vec<_>>()
            .join(", ");
        Some(render(
            r##"(function () {
  @SB@
  if (typeof KeyboardLayoutMap === 'undefined') { return; }
  const proto = KeyboardLayoutMap.prototype;
  const table = new Map([@KEYS@]);
  // What the browser's own methods do with another receiver.
  function brand(self) {
    if (!(self instanceof KeyboardLayoutMap)) { throw new TypeError('Illegal invocation'); }
  }
  function argument(name, count) {
    if (count < 1) {
      throw new TypeError("Failed to execute '" + name + "' on 'KeyboardLayoutMap': 1 argument required, but only 0 present.");
    }
  }
  const entries = sb.native(function entries() { brand(this); return table.entries(); }, 'entries', proto.entries);
  proto.entries = entries;
  // On a maplike the iterator is the very function `entries` is.
  proto[Symbol.iterator] = entries;
  proto.keys = sb.native(function keys() { brand(this); return table.keys(); }, 'keys', proto.keys);
  proto.values = sb.native(function values() { brand(this); return table.values(); }, 'values', proto.values);
  proto.get = sb.native(function get(key) {
    brand(this); argument('get', arguments.length);
    return table.get(String(key));
  }, 'get', proto.get);
  proto.has = sb.native(function has(key) {
    brand(this); argument('has', arguments.length);
    return table.has(String(key));
  }, 'has', proto.has);
  proto.forEach = sb.native(function forEach(callback) {
    brand(this); argument('forEach', arguments.length);
    if (typeof callback !== 'function') {
      throw new TypeError("Failed to execute 'forEach' on 'KeyboardLayoutMap': The callback provided as parameter 1 is not a function.");
    }
    const thisArg = arguments[1];
    const self = this;
    table.forEach(function (value, key) { callback.call(thisArg, value, key, self); });
  }, 'forEach', proto.forEach);
  sb.getter(proto, 'size', function () { brand(this); return table.size; });
})();"##,
            &[("KEYS", &pairs)],
        ))
    }
}

/// Answers the storage quota with the persona's.
///
/// `navigator.storage.estimate()` resolves the browser's own estimate with its
/// `quota` replaced (the usage and `usageDetails` stay the real ones), and
/// `navigator.webkitTemporaryStorage.queryUsageAndQuota` calls back with the real
/// usage and the persona's quota. A Chrome that gives the persistent storage an
/// object of its own keeps its answer; current Chrome hands out one object for
/// both names, and then both answer with the persona's quota.
/// The quota Chrome enforces is not touched: `Storage.overrideQuotaForOrigin`
/// needs every origin before the page loads it and changes what a page can
/// really store.
#[derive(Clone, Copy, Debug, Default)]
pub struct StorageQuotaProvider;

impl EvasionProvider for StorageQuotaProvider {
    fn name(&self) -> &str {
        "storage_quota"
    }
    fn priority(&self) -> i32 {
        PRIORITY_STORAGE_QUOTA
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.storage_quota().is_value()
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        let quota = ctx.fingerprint.storage_quota().value()?;
        Some(render(
            r##"(function () {
  @SB@
  const quota = @QUOTA@;
  if (typeof StorageManager !== 'undefined' && typeof StorageManager.prototype.estimate === 'function') {
    const original = StorageManager.prototype.estimate;
    StorageManager.prototype.estimate = sb.native(function estimate() {
      return original.apply(this, arguments).then(function (estimate) {
        const answer = {};
        Object.keys(estimate).forEach(function (key) { answer[key] = estimate[key]; });
        answer.quota = quota;
        return answer;
      });
    }, 'estimate', original);
  }
  if (typeof StorageManager !== 'undefined' && typeof StorageManager.prototype.persisted === 'function') {
    const originalPersisted = StorageManager.prototype.persisted;
    StorageManager.prototype.persisted = sb.native(function persisted() {
      return Promise.resolve(false);
    }, 'persisted', originalPersisted);
  }
})();"##,
            &[("QUOTA", &quota.to_string())],
        ))
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let quota = ctx.fingerprint.storage_quota().value()?;
        Some(render(
            r##"(function () {
  @SB@
  const quota = @QUOTA@;
  if (typeof StorageManager !== 'undefined' && typeof StorageManager.prototype.estimate === 'function') {
    const original = StorageManager.prototype.estimate;
    StorageManager.prototype.estimate = sb.native(function estimate() {
      return original.apply(this, arguments).then(function (estimate) {
        const answer = {};
        Object.keys(estimate).forEach(function (key) { answer[key] = estimate[key]; });
        answer.quota = quota;
        return answer;
      });
    }, 'estimate', original);
  }
  if (typeof StorageManager !== 'undefined' && typeof StorageManager.prototype.persisted === 'function') {
    const originalPersisted = StorageManager.prototype.persisted;
    StorageManager.prototype.persisted = sb.native(function persisted() {
      return Promise.resolve(false);
    }, 'persisted', originalPersisted);
  }
  // The class of `webkitTemporaryStorage` has no global name, so it is reached through an instance.
  const legacy = navigator.webkitTemporaryStorage ? Object.getPrototypeOf(navigator.webkitTemporaryStorage) : null;
  if (legacy && typeof legacy.queryUsageAndQuota === 'function') {
    const originalQuery = legacy.queryUsageAndQuota;
    legacy.queryUsageAndQuota = sb.native(function queryUsageAndQuota(success, failure) {
      if (this !== navigator.webkitTemporaryStorage || typeof success !== 'function') {
        return originalQuery.apply(this, arguments);
      }
      return originalQuery.call(this, function (used) { success(used, quota); }, failure);
    }, 'queryUsageAndQuota', originalQuery);
  }
})();"##,
            &[("QUOTA", &quota.to_string())],
        ))
    }
}

/// Fixes the Modernizr hairline headless detection.
///
/// It is a headless fix, so it runs when the policy's `headless_fixes` is on;
/// it is not graphics noise.
#[derive(Clone, Copy, Debug, Default)]
pub struct HairlineProvider;

impl EvasionProvider for HairlineProvider {
    fn name(&self) -> &str {
        "hairline"
    }
    fn priority(&self) -> i32 {
        PRIORITY_HAIRLINE
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Headless)
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  const current = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetHeight');
  if (!current || !current.get) { return; }
  sb.getter(HTMLElement.prototype, 'offsetHeight', function () {
    if (this instanceof HTMLElement && this.id === 'modernizr') { return 1; }
    return current.get.call(this);
  });
})();"##,
            &[],
        ))
    }
}

/// Aligns `matchMedia` pointer and hover queries with the persona's device class.
///
/// Chromium's `Emulation.setEmulatedMedia` ignores `pointer` and `hover`, so
/// headless Linux without a physical mouse reports `pointer: none` and
/// `hover: none` for desktop personas. When native Chrome already agrees, the
/// snippet exits without wrapping `window.matchMedia`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PointerCapabilitiesProvider;

impl EvasionProvider for PointerCapabilitiesProvider {
    fn name(&self) -> &str {
        "pointer_capabilities"
    }
    fn priority(&self) -> i32 {
        PRIORITY_POINTER_CAPABILITIES
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::MediaFeatures)
            || fp.is_masked(Dimension::Headless)
            || fp.is_masked(Dimension::Screen)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let (pointer, hover) = fp.media_features().value().map_or_else(
            || {
                let defaults = MediaFeatures::for_os(fp.os_type());
                (defaults.pointer, defaults.hover)
            },
            |media| (media.pointer, media.hover),
        );
        Some(render(
            r"(function () {
  @SB@
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') { return; }
  const origMatchMedia = window.matchMedia;
  const expectedPointer = @EXPECTED_POINTER@;
  const expectedHover = @EXPECTED_HOVER@;
  try {
    if (
      origMatchMedia.call(window, '(pointer: ' + expectedPointer + ')').matches &&
      origMatchMedia.call(window, '(hover: ' + expectedHover + ')').matches &&
      origMatchMedia.call(window, '(any-pointer: ' + expectedPointer + ')').matches &&
      origMatchMedia.call(window, '(any-hover: ' + expectedHover + ')').matches
    ) {
      return;
    }
  } catch (e) { return; }
  function evalClause(clause) {
    const m = /^\(\s*(any-pointer|pointer|any-hover|hover)(?:\s*:\s*([a-z]+))?\s*\)$/.exec(clause);
    if (!m) { return null; }
    const feat = m[1];
    const val = m[2];
    if (feat === 'pointer' || feat === 'any-pointer') {
      if (!val) { return expectedPointer !== 'none'; }
      if (val === 'fine' || val === 'coarse' || val === 'none') { return val === expectedPointer; }
      return null;
    }
    if (!val) { return expectedHover !== 'none'; }
    if (val === 'hover' || val === 'none') { return val === expectedHover; }
    return null;
  }
  function evalQuery(raw) {
    const q = raw.trim().toLowerCase().replace(/^(?:all|screen)\s+and\s+/, '');
    const parts = q.split(/\s+and\s+/);
    let result = true;
    for (let i = 0; i < parts.length; i += 1) {
      const v = evalClause(parts[i].trim());
      if (v === null) { return null; }
      result = result && v;
    }
    return result;
  }
  const overrides = new WeakMap();
  const origMatchesDesc = typeof MediaQueryList !== 'undefined'
    ? Object.getOwnPropertyDescriptor(MediaQueryList.prototype, 'matches')
    : null;
  const origMatchesGet = origMatchesDesc && typeof origMatchesDesc.get === 'function'
    ? origMatchesDesc.get
    : null;
  let patchedProto = false;
  if (origMatchesGet) {
    try {
      sb.getter(MediaQueryList.prototype, 'matches', function () {
        if (overrides.has(this)) { return overrides.get(this); }
        return origMatchesGet.call(this);
      });
      patchedProto = true;
    } catch (e) {}
  }
  window.matchMedia = sb.native(function matchMedia(query) {
    const mql = origMatchMedia.apply(this, arguments);
    if (arguments.length === 0 || !mql) { return mql; }
    const overridden = evalQuery(String(query));
    if (overridden === null) { return mql; }
    const nativeMatches = origMatchesGet ? origMatchesGet.call(mql) : mql.matches;
    if (nativeMatches !== overridden) {
      if (patchedProto) {
        overrides.set(mql, overridden);
      } else {
        try {
          Object.defineProperty(mql, 'matches', {
            get: sb.native(function matches() { return overridden; }, 'get matches'),
            configurable: true,
            enumerable: true
          });
        } catch (e) {}
      }
    }
    return mql;
  }, 'matchMedia', origMatchMedia);
})();",
            &[
                ("EXPECTED_POINTER", &quoted(pointer.media_value())),
                ("EXPECTED_HOVER", &quoted(hover.media_value())),
            ],
        ))
    }
}

/// Synchronizes stealth navigator and browser-global overrides into dynamically
/// created same-origin `about:blank` and `srcdoc` iframes on `contentWindow` and
/// `contentDocument` access.
///
/// Patches `HTMLIFrameElement.prototype.contentWindow` and `contentDocument`
/// accessors via `sb.native` (leaving `document.createElement` untouched) and
/// tracks patched iframe realms in a `WeakSet` so each child realm is aligned
/// once without throwing on cross-origin frames.
#[derive(Clone, Copy, Debug, Default)]
pub struct IframeProvider;

impl EvasionProvider for IframeProvider {
    fn name(&self) -> &str {
        "iframe"
    }
    fn priority(&self) -> i32 {
        PRIORITY_IFRAME
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Navigator) || fp.is_masked(Dimension::Headless)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let is_chromium = fp.browser_type().is_chromium() && fp.os_type() != OsType::Ios;
        let is_webkit = fp.browser_type().is_webkit();
        let copy_props = if is_chromium {
            "'userAgent', 'platform', 'appVersion', 'vendor', 'productSub', 'hardwareConcurrency', 'language', 'languages', 'maxTouchPoints', 'doNotTrack', 'globalPrivacyControl', 'oscpu', 'buildID', 'brave', 'standalone', 'deviceMemory', 'userAgentData'"
        } else {
            "'userAgent', 'platform', 'appVersion', 'vendor', 'productSub', 'hardwareConcurrency', 'language', 'languages', 'maxTouchPoints', 'doNotTrack', 'globalPrivacyControl', 'oscpu', 'buildID', 'brave', 'standalone'"
        };
        let non_chromium_cleanup = if is_chromium {
            ""
        } else {
            r##"      try { delete win.chrome; } catch (e) {}
      ['deviceMemory', 'userAgentData', 'usb', 'hid', 'serial', 'bluetooth', 'getBattery', 'keyboard', 'xr', 'devicePosture'].forEach(function (api) {
        try { delete winProto[api]; } catch (e) {}
      });
"##
        };
        Some(render(
            r##"(function () {
  @SB@
  if (typeof HTMLIFrameElement === 'undefined') { return; }
  const synced = new WeakSet();
  const parentProto = Object.getPrototypeOf(navigator);
  const copyKeys = [@COPY_PROPS@];
  function syncFrameWindow(win) {
    if (!win || win === window) { return; }
    try {
      if (synced.has(win)) { return; }
      synced.add(win);
      const winNav = win.navigator;
      if (!winNav) { return; }
      try { delete winNav.webdriver; } catch (e) {}
      const winProto = win.Navigator ? win.Navigator.prototype : Object.getPrototypeOf(winNav);
      if (winProto) {
        if (winNav.webdriver !== false) {
          try { sb.getter(winProto, 'webdriver', function () { return false; }); } catch (e) {}
        }
        copyKeys.forEach(function (key) {
          try {
            const desc = Object.getOwnPropertyDescriptor(parentProto, key);
            if (desc && typeof desc.get === 'function') {
              const parentGet = desc.get;
              sb.getter(winProto, key, function () { return parentGet.call(navigator); });
            }
          } catch (e) {}
        });
@NON_CHROMIUM_CLEANUP@      }
      if (@IS_CHROMIUM@) {
        if (!win.chrome && window.chrome) { win.chrome = window.chrome; }
        try { delete win.safari; } catch (e) {}
      }
      if (@IS_WEBKIT@ && !win.safari && window.safari) {
        try {
          Object.defineProperty(win, 'safari', {
            value: window.safari, configurable: true, enumerable: true, writable: false
          });
        } catch (e) {}
      }
    } catch (e) {}
  }
  const cwDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
  if (cwDesc && typeof cwDesc.get === 'function') {
    const origCw = cwDesc.get;
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
      get: sb.native(function contentWindow() {
        const win = origCw.call(this);
        syncFrameWindow(win);
        return win;
      }, 'get contentWindow', origCw),
      configurable: true,
      enumerable: cwDesc.enumerable
    });
  }
  const cdDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentDocument');
  if (cdDesc && typeof cdDesc.get === 'function') {
    const origCd = cdDesc.get;
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentDocument', {
      get: sb.native(function contentDocument() {
        const doc = origCd.call(this);
        if (doc && doc.defaultView) { syncFrameWindow(doc.defaultView); }
        return doc;
      }, 'get contentDocument', origCd),
      configurable: true,
      enumerable: cdDesc.enumerable
    });
  }
})();"##,
            &[
                ("COPY_PROPS", copy_props),
                ("NON_CHROMIUM_CLEANUP", non_chromium_cleanup),
                ("IS_CHROMIUM", if is_chromium { "true" } else { "false" }),
                ("IS_WEBKIT", if is_webkit { "true" } else { "false" }),
            ],
        ))
    }
}

/// Forces all `Element.attachShadow` calls to use `mode: 'open'`.
///
/// Closed shadow roots make automation difficult and can be a signal that the
/// page is running in a controllable environment. This provider does not
/// change the return value's API surface; it only ensures the shadow root is
/// reachable via `element.shadowRoot`. It runs unless
/// [`StealthPolicy::open_shadow_roots`](crate::identity::fingerprint::StealthPolicy::open_shadow_roots)
/// is turned off.
#[derive(Clone, Copy, Debug, Default)]
pub struct AttachShadowProvider;

impl EvasionProvider for AttachShadowProvider {
    fn name(&self) -> &str {
        "attach_shadow"
    }
    fn priority(&self) -> i32 {
        PRIORITY_ATTACH_SHADOW
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.policy().open_shadow_roots
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        Some(render(
            r##"(function () {
  @SB@
  if (!Element.prototype.attachShadow) { return; }
  const original = Element.prototype.attachShadow;
  Element.prototype.attachShadow = sb.native(function attachShadow(options) {
    const opts = (options && typeof options === 'object') ? options : {};
    return original.call(this, { ...opts, mode: 'open' });
  }, 'attachShadow', original);
})();"##,
            &[],
        ))
    }
}

/// Blocks requests to tracker and fingerprint-script hosts from page script.
///
/// The guard is page-side and covers `fetch` (a string, a `URL` or a
/// `Request`), `XMLHttpRequest` and `navigator.sendBeacon`; a blocked request
/// fails the way an unreachable host does (`TypeError: Failed to fetch`, an
/// `error` event on the request, `false` from `sendBeacon`). A host matches
/// when it is a listed host or a subdomain of one, never because the name
/// appears somewhere in the URL. Scripts, images and frames loaded by markup are
/// not covered; block those with a network interceptor. The list lives in the
/// snippet's own scope, not on `window`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TrackerBlockProvider;

impl EvasionProvider for TrackerBlockProvider {
    fn name(&self) -> &str {
        "tracker_block"
    }
    fn priority(&self) -> i32 {
        PRIORITY_TRACKER_BLOCK
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Trackers)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let hosts = ctx.fingerprint.tracker_hosts();
        let array = hosts
            .iter()
            .map(|h| quoted(&h.to_ascii_lowercase()))
            .collect::<Vec<_>>()
            .join(", ");
        Some(render(
            r##"(function () {
  @SB@
  const blocked = [@HOSTS@];
  function isBlocked(target) {
    let host;
    try { host = new URL(String(target), location.href).hostname.toLowerCase(); } catch (e) { return false; }
    return blocked.some(function (h) { return host === h || host.endsWith('.' + h); });
  }
  if (window.fetch) {
    const originalFetch = window.fetch;
    window.fetch = sb.native(function fetch(input, init) {
      const target = (typeof Request !== 'undefined' && input instanceof Request) ? input.url : input;
      if (isBlocked(target)) { return Promise.reject(new TypeError('Failed to fetch')); }
      return originalFetch.apply(this, arguments);
    }, 'fetch', originalFetch);
  }
  if (window.XMLHttpRequest) {
    const originalOpen = XMLHttpRequest.prototype.open;
    // A blocked request is opened on a URL no request can succeed on, so it
    // fails with the browser's own error events and status 0.
    XMLHttpRequest.prototype.open = sb.native(function open(method, url) {
      if (isBlocked(url)) {
        const rest = Array.prototype.slice.call(arguments, 2);
        return originalOpen.apply(this, [method, 'about:blank'].concat(rest));
      }
      return originalOpen.apply(this, arguments);
    }, 'open', originalOpen);
  }
  if (navigator.sendBeacon) {
    const originalBeacon = navigator.sendBeacon;
    Navigator.prototype.sendBeacon = sb.native(function sendBeacon(url) {
      if (isBlocked(url)) { return false; }
      return originalBeacon.apply(this, arguments);
    }, 'sendBeacon', originalBeacon);
  }
})();"##,
            &[("HOSTS", &array)],
        ))
    }
}
