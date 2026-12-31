use super::super::{EvasionContext, EvasionProvider};
use super::shared::{quoted, render};
use crate::identity::fingerprint::randomize::{gecko_build_id, gecko_oscpu};
use crate::identity::fingerprint::{
    BrowserBrand, BrowserType, Dimension, Fingerprint, OsType, api_expected, languages_for_locale,
};

const PRIORITY_NAVIGATOR_PROPS: i32 = 30;
const PRIORITY_PERMISSIONS: i32 = 35;
const PRIORITY_PLUGINS: i32 = 40;
const PRIORITY_API_PRESENCE: i32 = 42;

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
        let mut body = build_core_navigator_body(fp, native, /* include_window_ops = */ true);
        if fp.browser_type().is_webkit() {
            body.push_str(
                "  if (typeof window.safari === 'undefined') {\n    try {\n      Object.defineProperty(window, 'safari', {\n        value: {\n          pushNotification: {\n            permission: sb.native(function permission() { return { permission: 'default' }; }, 'permission'),\n            requestPermission: sb.native(function requestPermission() {}, 'requestPermission')\n          }\n        },\n        configurable: true, enumerable: true, writable: false\n      });\n    } catch (e) {}\n  }\n",
            );
        } else {
            body.push_str("  try { delete window.safari; } catch (e) {}\n");
        }
        if fp.browser_brand() == BrowserBrand::Brave {
            body.push_str(
                "  try {\n    const braveObj = { isBrave: sb.native(function isBrave() { return Promise.resolve(true); }, 'isBrave') };\n    sb.getter(proto, 'brave', function () { return braveObj; });\n  } catch (e) {}\n",
            );
        }
        super::surfaces::append_navigator_surfaces(fp, native, &mut body);
        Some(render(
            "(function () {\n  @SB@\n  const proto = Object.getPrototypeOf(navigator);\n@BODY@})();",
            &[("BODY", &body)],
        ))
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        let fp = ctx.fingerprint;
        let mut body = build_core_navigator_body(
            fp, /* native = */ false, /* include_window_ops = */ false,
        );
        if let Some(langs_raw) = fp
            .languages()
            .as_str()
            .or_else(|| fp.accept_languages().as_str())
            .map(str::to_owned)
            .or_else(|| fp.locale().as_str().map(languages_for_locale))
        {
            let langs: Vec<String> = langs_raw
                .split(',')
                .filter_map(|tag| tag.split(';').next())
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map(quoted)
                .collect();
            if let Some(primary) = langs.first() {
                body.push_str(&format!(
                    "  const frozenLangs = Object.freeze([{}]);\n  try {{ sb.getter(proto, 'language', function () {{ return {primary}; }}); }} catch (e) {{}}\n  try {{ sb.getter(proto, 'languages', function () {{ return frozenLangs; }}); }} catch (e) {{}}\n",
                    langs.join(", ")
                ));
            }
        }
        super::surfaces::append_worker_navigator_surfaces(fp, &mut body);
        Some(render(
            "(function () {\n  @SB@\n  const proto = typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator);\n  if (!proto) { return; }\n@BODY@})();",
            &[("BODY", &body)],
        ))
    }
}

fn build_core_navigator_body(fp: &Fingerprint, native: bool, include_window_ops: bool) -> String {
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
    if include_window_ops && let Some(touch) = fp.max_touch_points().value() {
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
    if !fp.browser_type().is_chromium() || fp.os_type() == OsType::Ios {
        body.push_str("  try { delete proto.deviceMemory; } catch (e) {}\n");
        body.push_str("  try { delete proto.userAgentData; } catch (e) {}\n");
        if include_window_ops {
            body.push_str("  try { delete window.chrome; } catch (e) {}\n");
        }
    }
    body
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
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.script(ctx)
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
  const emptyPlugins = typeof PluginArray !== 'undefined' ? Object.create(PluginArray.prototype) : {};
  Object.defineProperties(emptyPlugins, {
    length: { value: 0 },
    item: { value: sb.native(function item() { return null; }, 'item') },
    namedItem: { value: sb.native(function namedItem() { return null; }, 'namedItem') },
    refresh: { value: sb.native(function refresh() {}, 'refresh') },
    [Symbol.iterator]: { value: sb.native(function values() { return [][Symbol.iterator](); }, 'values') },
  });
  const emptyMimes = typeof MimeTypeArray !== 'undefined' ? Object.create(MimeTypeArray.prototype) : {};
  Object.defineProperties(emptyMimes, {
    length: { value: 0 },
    item: { value: sb.native(function item() { return null; }, 'item') },
    namedItem: { value: sb.native(function namedItem() { return null; }, 'namedItem') },
    [Symbol.iterator]: { value: sb.native(function values() { return [][Symbol.iterator](); }, 'values') },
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
      [Symbol.iterator]: { value: sb.native(function values() { return list[Symbol.iterator](); }, 'values') },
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
      [Symbol.iterator]: { value: sb.native(function values() { return list[Symbol.iterator](); }, 'values') },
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
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        let fp = ctx.fingerprint;
        let gone: Vec<String> = REMOVABLE
            .iter()
            .filter_map(|(key, name)| {
                let prop = name.strip_prefix("navigator.")?;
                (api_expected(fp.browser_type(), fp.os_type(), fp.core_version(), key)
                    == Some(false))
                .then(|| quoted(prop))
            })
            .collect();
        if gone.is_empty() {
            return None;
        }
        Some(render(
            r##"(function () {
  const keys = [@KEYS@];
  const proto = typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator);
  if (!proto) { return; }
  keys.forEach(function (key) {
    try { delete proto[key]; } catch (e) {}
  });
})();"##,
            &[("KEYS", &gone.join(", "))],
        ))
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
