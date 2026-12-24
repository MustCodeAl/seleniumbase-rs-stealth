use std::fmt::Write as _;

use super::resolve::ScriptParams;
use crate::client::script::guards::{js_json, js_num, js_str};
use crate::identity::fingerprint::randomize::{gecko_build_id, gecko_oscpu};
use crate::identity::fingerprint::{BrowserBrand, BrowserType, OsType};

pub(super) fn push_navigator(params: &ScriptParams<'_>, out: &mut String) {
    let primary_lang = js_str(params.primary_lang);
    let platform = js_str(params.platform);
    let _ = writeln!(
        out,
        "  // 2. Navigator properties & Languages (prototype-level)
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    const languages = Object.freeze({languages});
    defineGetter(navProto, 'languages', () => languages);
    defineGetter(navProto, 'language', () => {primary_lang});
    defineGetter(navProto, 'platform', () => {platform});
    defineGetter(navProto, 'hardwareConcurrency', () => {hw});
    defineGetter(navProto, 'maxTouchPoints', () => {touch});",
        languages = params.languages_json,
        hw = params.hw_concurrency,
        touch = params.max_touch_points,
    );
    if let Some(mem) = params.device_memory {
        let mem_js = js_num(mem);
        let _ = writeln!(
            out,
            "    defineGetter(navProto, 'deviceMemory', () => {mem_js});"
        );
    } else if !params.browser.is_chromium() {
        out.push_str("    delete navProto.deviceMemory;\n");
    }
    let vendor = params.vendor.or(if params.browser.is_gecko() {
        Some("")
    } else if params.browser.is_webkit() {
        Some("Apple Computer, Inc.")
    } else {
        None
    });
    if let Some(vendor) = vendor {
        let vendor_js = js_str(vendor);
        let _ = writeln!(
            out,
            "    defineGetter(navProto, 'vendor', () => {vendor_js});"
        );
    }
    let product_sub = params.product_sub.or(if params.browser.is_gecko() {
        Some("20100101")
    } else if params.browser.is_webkit() {
        Some("20030107")
    } else {
        None
    });
    if let Some(product_sub) = product_sub {
        let sub_js = js_str(product_sub);
        let _ = writeln!(
            out,
            "    defineGetter(navProto, 'productSub', () => {sub_js});"
        );
    }
    let oscpu = params.oscpu.or_else(|| {
        params
            .browser
            .is_gecko()
            .then(|| gecko_oscpu(params.os))
            .flatten()
    });
    if let Some(oscpu) = oscpu {
        let oscpu_js = js_str(oscpu);
        let _ = writeln!(
            out,
            "    defineGetter(navProto, 'oscpu', () => {oscpu_js});"
        );
    }
    let build_id = params
        .build_id
        .or_else(|| (params.browser.is_gecko() && params.os != OsType::Ios).then(gecko_build_id));
    if let Some(build_id) = build_id {
        let build_js = js_str(build_id);
        let _ = writeln!(
            out,
            "    defineGetter(navProto, 'buildID', () => {build_js});"
        );
    }
    if params.brand == BrowserBrand::Brave {
        out.push_str(
            "    const braveApi = { isBrave: makeNative(() => Promise.resolve(true), 'isBrave') };\n    defineGetter(navProto, 'brave', () => braveApi);\n",
        );
    }
    if let Some(ua) = &params.user_agent {
        let ua_js = js_str(ua);
        let app_ver = js_str(&ua.replacen("Mozilla/", "", 1));
        let _ = writeln!(
            out,
            "    defineGetter(navProto, 'userAgent', () => {ua_js});\n    defineGetter(navProto, 'appVersion', () => {app_ver});"
        );
    }
    out.push_str("  } catch (_) {}\n\n");
}

pub(super) fn push_client_hints(params: &ScriptParams<'_>, out: &mut String) {
    let Some(ch) = params.client_hints.as_deref() else {
        out.push_str(
            "  // 3. Client Hints absent for non-Chromium persona\n  try {\n    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);\n    delete navProto.userAgentData;\n  } catch (_) {}\n\n",
        );
        return;
    };

    let brands_json = js_json(&ch.brands, "[]");
    let full_list_json = js_json(&ch.full_version_list, "[]");
    let form_factors_json = js_json(&ch.form_factors, "[\"Desktop\"]");
    let arch = js_str(&ch.architecture);
    let bitness = js_str(&ch.bitness);
    let model = js_str(&ch.model);
    let platform = js_str(&ch.platform);
    let platform_v = js_str(&ch.platform_version);
    let ua_full = js_str(&ch.ua_full_version);
    let mobile = ch.mobile;
    let wow64 = ch.wow64;

    let _ = writeln!(
        out,
        r"  // 3. Client Hints (navigator.userAgentData)
  try {{
    const brands = Object.freeze({brands_json}.map((b) => Object.freeze({{ brand: b.brand, version: b.version }})));
    const fullVersionList = Object.freeze({full_list_json}.map((b) => Object.freeze({{ brand: b.brand, version: b.version }})));
    const formFactors = Object.freeze({form_factors_json});
    const highEntropy = {{
      architecture: {arch},
      bitness: {bitness},
      model: {model},
      platform: {platform},
      platformVersion: {platform_v},
      uaFullVersion: {ua_full},
      fullVersionList: fullVersionList,
      brands: brands,
      mobile: {mobile},
      wow64: {wow64},
      formFactors: formFactors
    }};
    const uaProto = typeof NavigatorUAData !== 'undefined'
      ? NavigatorUAData.prototype
      : (navigator.userAgentData ? Object.getPrototypeOf(navigator.userAgentData) : null);
    const getHighEntropyImpl = function getHighEntropyValues(hints) {{
      const res = {{ brands: brands, mobile: {mobile}, platform: {platform} }};
      if (Array.isArray(hints)) {{
        for (const key of hints) {{
          if (Object.prototype.hasOwnProperty.call(highEntropy, key)) {{
            res[key] = highEntropy[key];
          }}
        }}
      }}
      return Promise.resolve(res);
    }};
    const toJsonImpl = function toJSON() {{
      return {{ brands: brands, mobile: {mobile}, platform: {platform} }};
    }};
    if (uaProto) {{
      defineGetter(uaProto, 'brands', () => brands);
      defineGetter(uaProto, 'mobile', () => {mobile});
      defineGetter(uaProto, 'platform', () => {platform});
      uaProto.getHighEntropyValues = makeNative(getHighEntropyImpl, 'getHighEntropyValues', uaProto.getHighEntropyValues);
      uaProto.toJSON = makeNative(toJsonImpl, 'toJSON', uaProto.toJSON);
    }}
    if (!navigator.userAgentData && globalThis.isSecureContext) {{
      const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
      const uaData = {{
        brands: brands,
        mobile: {mobile},
        platform: {platform},
        getHighEntropyValues: makeNative(getHighEntropyImpl, 'getHighEntropyValues'),
        toJSON: makeNative(toJsonImpl, 'toJSON')
      }};
      defineGetter(navProto, 'userAgentData', () => uaData);
    }}
  }} catch (_) {{}}
"
    );
}

pub(super) fn push_screen(params: &ScriptParams<'_>, out: &mut String) {
    let display = &params.display;
    let orientation_type = js_str(display.orientation_type);
    let _ = writeln!(
        out,
        r"  // 4. Screen geometry (Screen.prototype & ScreenOrientation)
  try {{
    if (typeof Screen !== 'undefined') {{
      defineGetter(Screen.prototype, 'width', () => {w});
      defineGetter(Screen.prototype, 'height', () => {h});
      defineGetter(Screen.prototype, 'availWidth', () => {aw});
      defineGetter(Screen.prototype, 'availHeight', () => {ah});
      defineGetter(Screen.prototype, 'availTop', () => 0);
      defineGetter(Screen.prototype, 'availLeft', () => 0);
      defineGetter(Screen.prototype, 'isExtended', () => false);
      defineGetter(Screen.prototype, 'colorDepth', () => {cd});
      defineGetter(Screen.prototype, 'pixelDepth', () => {cd});
    }}
    const dprDesc = Object.getOwnPropertyDescriptor(window, 'devicePixelRatio');
    Object.defineProperty(window, 'devicePixelRatio', {{
      get: makeNative(() => {dpr}, 'get devicePixelRatio'),
      set: dprDesc ? dprDesc.set : undefined,
      enumerable: dprDesc ? dprDesc.enumerable : true,
      configurable: true
    }});
    if (typeof ScreenOrientation !== 'undefined') {{
      defineGetter(ScreenOrientation.prototype, 'type', () => {orientation_type});
      defineGetter(ScreenOrientation.prototype, 'angle', () => {angle});
    }}
  }} catch (_) {{}}
",
        w = display.screen_w,
        h = display.screen_h,
        aw = display.avail_w,
        ah = display.avail_h,
        cd = display.color_depth,
        dpr = js_num(display.pixel_ratio),
        angle = display.orientation_angle,
    );
}

pub(super) fn push_devices_battery_network(params: &ScriptParams<'_>, out: &mut String) {
    let _ = writeln!(
        out,
        r"  // 9. Media Devices (prototype-level)
  try {{
    if (typeof MediaDevices !== 'undefined' && MediaDevices.prototype.enumerateDevices) {{
      const syntheticDevices = {media_devices};
      const origEnum = MediaDevices.prototype.enumerateDevices;
      MediaDevices.prototype.enumerateDevices = makeNative(function enumerateDevices() {{
        return Promise.resolve(syntheticDevices.map((d) => ({{
          deviceId: d.device_id,
          kind: d.kind,
          label: d.label,
          groupId: d.group_id,
          toJSON: function() {{
            return {{
              deviceId: this.deviceId,
              kind: this.kind,
              label: this.label,
              groupId: this.groupId
            }};
          }}
        }})));
      }}, 'enumerateDevices', origEnum);
    }}
  }} catch (_) {{}}
",
        media_devices = params.media_devices_json,
    );

    if let Some(bat) = params.battery {
        let ch_time = js_num(bat.charging_time);
        let dis_time = js_num(bat.discharging_time);
        let level = js_num(bat.level);
        let _ = writeln!(
            out,
            r"  // 10. Battery Status
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    const origBattery = navProto && navProto.getBattery;
    if (origBattery) {{
      const batteryInfo = {{
        charging: {charging},
        chargingTime: {ch_time},
        dischargingTime: {dis_time},
        level: {level},
        addEventListener: () => {{}},
        removeEventListener: () => {{}},
        dispatchEvent: () => false,
        onchargingchange: null,
        onchargingtimechange: null,
        ondischargingtimechange: null,
        onlevelchange: null
      }};
      navProto.getBattery = makeNative(function getBattery() {{
        return Promise.resolve(batteryInfo);
      }}, 'getBattery', origBattery);
    }}
  }} catch (_) {{}}
",
            charging = bat.charging,
        );
    } else {
        out.push_str(
            "  // 10. Battery API removed for persona\n  try { delete Object.getPrototypeOf(navigator).getBattery; } catch (_) {}\n\n",
        );
    }

    if let Some(net) = params.network {
        let net_type = js_str(&net.effective_type);
        let downlink = js_num(net.downlink);
        let _ = writeln!(
            out,
            r"  // 11. Network Information (NetworkInformation.prototype)
  try {{
    if (typeof NetworkInformation !== 'undefined') {{
      const netProto = NetworkInformation.prototype;
      if ('downlink' in netProto) defineGetter(netProto, 'downlink', () => {downlink});
      if ('effectiveType' in netProto) defineGetter(netProto, 'effectiveType', () => {net_type});
      if ('rtt' in netProto) defineGetter(netProto, 'rtt', () => {rtt});
      if ('saveData' in netProto) defineGetter(netProto, 'saveData', () => {save_data});
    }}
  }} catch (_) {{}}
",
            rtt = net.rtt,
            save_data = net.save_data,
        );
    } else {
        out.push_str(
            "  // 11. Network Information removed for persona\n  try { delete Object.getPrototypeOf(navigator).connection; } catch (_) {}\n\n",
        );
    }
}

pub(super) fn push_chrome_and_permissions(params: &ScriptParams<'_>, out: &mut String) {
    if params.browser == BrowserType::Chromium {
        out.push_str(
            r"  // 12. Window Chrome & Notification/Permissions alignment
  try {
    if (!window.chrome) {
      const startLoad = Date.now() / 1000;
      window.chrome = {
        app: {
          isInstalled: false,
          InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
          RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
          getDetails: makeNative(() => null, 'getDetails'),
          getIsInstalled: makeNative(() => false, 'getIsInstalled'),
          installState: makeNative(() => Promise.resolve('not_installed'), 'installState'),
          runningState: makeNative(() => 'cannot_run', 'runningState')
        },
        csi: makeNative(() => ({
          startE: Date.now(),
          onloadT: Date.now(),
          pageT: 1000,
          tran: 15
        }), 'csi'),
        loadTimes: makeNative(() => ({
          requestTime: startLoad - 0.5,
          startLoadTime: startLoad - 0.45,
          commitLoadTime: startLoad - 0.4,
          finishDocumentLoadTime: startLoad - 0.2,
          firstPaintTime: startLoad - 0.35,
          finishLoadTime: startLoad - 0.1,
          wasFetchedViaSpdy: true,
          wasNpnNegotiated: true,
          npnNegotiatedProtocol: 'h2',
          wasAlternateProtocolAvailable: false,
          connectionInfo: 'h2'
        }), 'loadTimes'),
        runtime: {
          id: undefined,
          lastError: undefined,
          OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
          OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
          PlatformArch: { ARM: 'arm', ARM64: 'arm64', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
          PlatformNaclArch: { ARM: 'arm', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
          PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
          RequestUpdateCheckStatus: { NO_UPDATE: 'no_update', THROTTLED: 'throttled', UPDATE_AVAILABLE: 'update_available' },
          connect: makeNative(() => ({
            postMessage: () => {},
            disconnect: () => {},
            onDisconnect: { addListener: () => {} },
            onMessage: { addListener: () => {} }
          }), 'connect'),
          sendMessage: makeNative(() => Promise.resolve({}), 'sendMessage'),
          getURL: makeNative((p) => 'chrome-extension://' + (p || ''), 'getURL'),
          getManifest: makeNative(() => ({}), 'getManifest')
        }
      };
    }
  } catch (_) {}
",
        );
    } else {
        out.push_str(
            "  // 12. Non-Chromium window cleanup & Safari object\n  try { delete window.chrome; } catch (_) {}\n",
        );
        if params.browser.is_webkit() {
            out.push_str(
                "  try {\n    if (typeof window.safari === 'undefined') {\n      Object.defineProperty(window, 'safari', {\n        value: {\n          pushNotification: {\n            permission: makeNative(() => ({ permission: 'default' }), 'permission'),\n            requestPermission: makeNative(() => {}, 'requestPermission')\n          }\n        },\n        configurable: true,\n        enumerable: true,\n        writable: false\n      });\n    }\n  } catch (_) {}\n",
            );
        }
    }

    out.push_str(
        r"
  try {
    const states = { granted: 'granted', denied: 'denied', 'default': 'prompt' };
    if (typeof Notification !== 'undefined' && Notification.permission === 'denied') {
      defineGetter(Notification, 'permission', () => 'default');
    }
    if (typeof Permissions !== 'undefined' && Permissions.prototype.query) {
      const origQuery = Permissions.prototype.query;
      Permissions.prototype.query = makeNative(function query(descriptor) {
        const result = origQuery.apply(this, arguments);
        if (!(descriptor && descriptor.name === 'notifications' && typeof Notification !== 'undefined')) {
          return result;
        }
        return result.then((status) => {
          try {
            Object.defineProperty(status, 'state', {
              value: states[Notification.permission] || status.state,
              enumerable: true,
              configurable: true
            });
          } catch (_) {}
          return status;
        });
      }, 'query', origQuery);
    }
  } catch (_) {}
",
    );
}

pub(super) fn push_navigator_extras(params: &ScriptParams<'_>, out: &mut String) {
    let dnt = params
        .do_not_track
        .map_or_else(|| "null".to_owned(), js_str);
    let pdf = params.pdf_viewer_enabled.unwrap_or(true);
    let _ = writeln!(
        out,
        r"  // 13. Navigator Extras (doNotTrack, pdfViewerEnabled)
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    if ({has_dnt}) defineGetter(navProto, 'doNotTrack', () => {dnt});
    defineGetter(navProto, 'pdfViewerEnabled', () => {pdf});
  }} catch (_) {{}}
",
        has_dnt = params.do_not_track.is_some(),
    );
}

pub(super) fn push_plugins_mime(params: &ScriptParams<'_>, out: &mut String) {
    if params.os.is_mobile() {
        return;
    }
    let plugins_list = if params.browser == BrowserType::Safari {
        r"[
      { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    ]"
    } else {
        r"[
      { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Microsoft Edge PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    ]"
    };
    let _ = writeln!(
        out,
        r"  // 13b. Navigator Plugins & MimeTypes (desktop PDF viewer entries)
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    const pluginDefs = {plugins_list};
    const mimeDefs = [
      {{ type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format' }},
      {{ type: 'text/pdf', suffixes: 'pdf', description: 'Portable Document Format' }},
    ];
    let cachedPlugins = null;
    let cachedMimes = null;
    const buildPlugins = () => {{
      const list = pluginDefs.map((d) => {{
        const p = Object.create(Plugin.prototype);
        Object.defineProperties(p, {{
          name: {{ value: d.name }},
          filename: {{ value: d.filename }},
          description: {{ value: d.description }},
          length: {{ value: mimeDefs.length }},
        }});
        return p;
      }});
      const arr = Object.create(PluginArray.prototype);
      list.forEach((p, i) => {{ arr[i] = p; arr[p.name] = p; }});
      Object.defineProperties(arr, {{
        length: {{ value: list.length }},
        item: {{ value: makeNative(function item(i) {{ return list[i] || null; }}, 'item') }},
        namedItem: {{ value: makeNative(function namedItem(n) {{ return list.find((p) => p.name === n) || null; }}, 'namedItem') }},
        refresh: {{ value: makeNative(function refresh() {{}}, 'refresh') }},
      }});
      return arr;
    }};
    const buildMimes = () => {{
      const first = navigator.plugins[0];
      const list = mimeDefs.map((m) => {{
        const mm = Object.create(MimeType.prototype);
        Object.defineProperties(mm, {{
          type: {{ value: m.type }},
          suffixes: {{ value: m.suffixes }},
          description: {{ value: m.description }},
          enabledPlugin: {{ value: first }},
        }});
        return mm;
      }});
      const arr = Object.create(MimeTypeArray.prototype);
      list.forEach((m, i) => {{ arr[i] = m; arr[m.type] = m; }});
      Object.defineProperties(arr, {{
        length: {{ value: list.length }},
        item: {{ value: makeNative(function item(i) {{ return list[i] || null; }}, 'item') }},
        namedItem: {{ value: makeNative(function namedItem(n) {{ return list.find((m) => m.type === n) || null; }}, 'namedItem') }},
      }});
      return arr;
    }};
    defineGetter(navProto, 'plugins', () => cachedPlugins || (cachedPlugins = buildPlugins()));
    defineGetter(navProto, 'mimeTypes', () => cachedMimes || (cachedMimes = buildMimes()));
  }} catch (_) {{}}
"
    );
}

pub(super) fn push_speech_voices(params: &ScriptParams<'_>, out: &mut String) {
    let _ = writeln!(
        out,
        r"  // 14. SpeechSynthesis Voices
  try {{
    const syntheticVoices = {voices};
    if (syntheticVoices.length && typeof window.speechSynthesis !== 'undefined') {{
      const synthProto = Object.getPrototypeOf(window.speechSynthesis);
      const origGetVoices = synthProto && synthProto.getVoices;
      if (origGetVoices) {{
        const voiceObjects = syntheticVoices.map((v) => Object.freeze({{
          name: v.name,
          lang: v.lang,
          voiceURI: v.voice_uri,
          localService: !!v.local_service,
          default: !!v.default
        }}));
        synthProto.getVoices = makeNative(function getVoices() {{
          return voiceObjects.slice();
        }}, 'getVoices', origGetVoices);
      }}
    }}
  }} catch (_) {{}}
",
        voices = params.speech_voices_json,
    );
}

pub(super) fn push_css_media_queries(params: &ScriptParams<'_>, out: &mut String) {
    let scheme = params
        .color_scheme
        .map_or_else(|| "null".to_owned(), |s| js_str(s.as_str()));
    let motion = params
        .reduced_motion
        .map_or_else(|| "null".to_owned(), |m| js_str(m.as_str()));
    let gamut = params
        .color_gamut
        .as_deref()
        .map_or_else(|| "null".to_owned(), js_str);
    let hdr = params.hdr;
    let _ = writeln!(
        out,
        r"  // 15. CSS Media Queries (matchMedia overrides)
  try {{
    const targetScheme = {scheme};
    const targetMotion = {motion};
    const targetGamut = {gamut};
    const targetHdr = {hdr};
    if (typeof window.matchMedia === 'function') {{
      const origMatchMedia = window.matchMedia;
      window.matchMedia = makeNative(function matchMedia(query) {{
        const mql = origMatchMedia.apply(this, arguments);
        const q = String(query || '').toLowerCase();
        let override = null;
        if (targetScheme && q.includes('prefers-color-scheme')) {{
          override = q.includes(targetScheme);
        }} else if (targetMotion && q.includes('prefers-reduced-motion')) {{
          override = q.includes(targetMotion);
        }} else if (targetGamut && q.includes('color-gamut')) {{
          override = q.includes(targetGamut) || (targetGamut === 'rec2020' && (q.includes('p3') || q.includes('srgb'))) || (targetGamut === 'p3' && q.includes('srgb'));
        }} else if (q.includes('dynamic-range')) {{
          override = q.includes('high') ? targetHdr : true;
        }}
        if (override !== null) {{
          try {{
            Object.defineProperty(mql, 'matches', {{ get: () => override, configurable: true }});
          }} catch (_) {{}}
        }}
        return mql;
      }}, 'matchMedia', origMatchMedia);
    }}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_worker_spoofing(params: &ScriptParams<'_>, out: &mut String) {
    let ua = params.user_agent.map_or_else(|| "null".to_owned(), js_str);
    let platform = js_str(params.platform);
    let hints_json = params
        .client_hints
        .as_deref()
        .map_or_else(|| "null".to_owned(), |h| js_json(h, "null"));
    let _ = writeln!(
        out,
        r#"  // 17. Worker & SharedWorker Navigator Consistency
  try {{
    const wCfg = {{
      ua: {ua},
      platform: {platform},
      languages: {langs},
      hw: {hw},
      mem: {mem},
      hints: {hints_json}
    }};
    const prelude = '(function(c){{try{{const np=Object.getPrototypeOf(self.navigator);const dg=(k,v)=>Object.defineProperty(np,k,{{get:()=>v,configurable:true}});if(c.ua)dg("userAgent",c.ua);dg("platform",c.platform);dg("languages",Object.freeze(c.languages));dg("language",c.languages[0]||"en-US");dg("hardwareConcurrency",c.hw);if(c.mem!==null)dg("deviceMemory",c.mem);dg("webdriver",false);if(c.hints&&self.navigator.userAgentData){{const uad=self.navigator.userAgentData;const orig=uad.getHighEntropyValues;if(orig)uad.getHighEntropyValues=function(h){{return orig.call(this,h).then((r)=>Object.assign({{}},r,{{architecture:c.hints.architecture,bitness:c.hints.bitness,model:c.hints.model,platform:c.hints.platform,platformVersion:c.hints.platform_version,uaFullVersion:c.hints.ua_full_version,fullVersionList:c.hints.full_version_list}}));}};}}}}catch(_){{}}}})(' + JSON.stringify(wCfg) + ');\n';
    const wrapWorkerCtor = (Ctor, name) => {{
      if (typeof Ctor !== 'function') return Ctor;
      return new Proxy(Ctor, {{
        construct(target, args, newTarget) {{
          try {{
            const urlArg = args[0];
            const opts = args[1];
            const isModule = opts && opts.type === 'module';
            if (!isModule && typeof urlArg === 'string' && !urlArg.startsWith('data:')) {{
              const abs = new URL(urlArg, location.href).href;
              const code = prelude + 'importScripts(' + JSON.stringify(abs) + ');';
              const blobUrl = URL.createObjectURL(new Blob([code], {{ type: 'application/javascript' }}));
              const patchedArgs = [blobUrl].concat(args.slice(1));
              return Reflect.construct(target, patchedArgs, newTarget);
            }}
          }} catch (_) {{}}
          return Reflect.construct(target, args, newTarget);
        }}
      }});
    }};
    if (typeof window.Worker === 'function') window.Worker = wrapWorkerCtor(window.Worker, 'Worker');
    if (typeof window.SharedWorker === 'function') window.SharedWorker = wrapWorkerCtor(window.SharedWorker, 'SharedWorker');
  }} catch (_) {{}}
"#,
        langs = params.languages_json,
        hw = params.hw_concurrency,
        mem = params
            .device_memory
            .map_or_else(|| "null".to_owned(), js_num),
    );
}

pub(super) fn push_window_geometry(params: &ScriptParams<'_>, out: &mut String) {
    let chrome_h = params.outer_chrome_height;
    let _ = writeln!(
        out,
        r"  // 21. Window Outer/Inner Geometry Coherence
  try {{
    const chromeHeight = {chrome_h};
    if (window.outerWidth === 0 || window.outerWidth < window.innerWidth) {{
      defineGetter(window, 'outerWidth', () => Math.max(window.innerWidth, {sw}));
    }}
    if (window.outerHeight === 0 || window.outerHeight <= window.innerHeight) {{
      defineGetter(window, 'outerHeight', () => Math.min({sh}, window.innerHeight + chromeHeight));
    }}
  }} catch (_) {{}}
",
        sw = params.display.screen_w,
        sh = params.display.screen_h,
    );
}

pub(super) fn push_mouse_coord_guard(params: &ScriptParams<'_>, out: &mut String) {
    let chrome_h = params.outer_chrome_height;
    let _ = writeln!(
        out,
        r"  // 26. MouseEvent screenX/screenY Coordinate Alignment
  try {{
    if (typeof MouseEvent !== 'undefined') {{
      const sxDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'screenX');
      const syDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'screenY');
      const cxDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'clientX');
      const cyDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'clientY');
      if (sxDesc && sxDesc.get && syDesc && syDesc.get && cxDesc && cxDesc.get && cyDesc && cyDesc.get) {{
        Object.defineProperty(MouseEvent.prototype, 'screenX', {{
          get: makeNative(function screenX() {{
            const sx = sxDesc.get.call(this);
            const cx = cxDesc.get.call(this);
            const sy = syDesc.get.call(this);
            const cy = cyDesc.get.call(this);
            if (sx === cx && sy === cy) return cx + (window.screenX || 0);
            return sx;
          }}, 'get screenX', sxDesc.get),
          configurable: true
        }});
        Object.defineProperty(MouseEvent.prototype, 'screenY', {{
          get: makeNative(function screenY() {{
            const sx = sxDesc.get.call(this);
            const cx = cxDesc.get.call(this);
            const sy = syDesc.get.call(this);
            const cy = cyDesc.get.call(this);
            if (sx === cx && sy === cy) return cy + (window.screenY || 0) + {chrome_h};
            return sy;
          }}, 'get screenY', syDesc.get),
          configurable: true
        }});
      }}
    }}
  }} catch (_) {{}}
",
    );
}
