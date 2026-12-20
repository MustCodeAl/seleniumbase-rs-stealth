use super::super::{EvasionContext, EvasionProvider};
use super::shared::{quoted, render};
use crate::identity::fingerprint::{
    BrowserType, Dimension, Fingerprint, Geolocation, languages_for_locale,
};

const PRIORITY_WEBRTC: i32 = 65;
const PRIORITY_BATTERY: i32 = 70;
const PRIORITY_CONNECTION: i32 = 72;
const PRIORITY_MEDIA_DEVICES: i32 = 75;
const PRIORITY_FONTS: i32 = 76;
const PRIORITY_SPEECH: i32 = 78;
const PRIORITY_BLUETOOTH: i32 = 80;
const PRIORITY_HEADLESS: i32 = 85;
const PRIORITY_PREPARE_STACK_TRACE: i32 = 87;
const PRIORITY_CLIENT_HINTS: i32 = 88;
const PRIORITY_MEDIA_CODECS: i32 = 89;
const PRIORITY_TIMEZONE: i32 = 90;
const PRIORITY_LOCALIZATION: i32 = 92;
const PRIORITY_GEOLOCATION: i32 = 95;
const PRIORITY_KEYBOARD_LAYOUT: i32 = 100;
const PRIORITY_STORAGE_QUOTA: i32 = 105;
const PRIORITY_HAIRLINE: i32 = 110;
const PRIORITY_IFRAME: i32 = 120;
const PRIORITY_ATTACH_SHADOW: i32 = 125;
const PRIORITY_TRACKER_BLOCK: i32 = 130;

const DEFAULT_GEOLOCATION_ACCURACY_METERS: f64 = 100.0;

/// Filters WebRTC STUN/TURN servers to prevent local-IP leaks.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebRtcProvider;

impl EvasionProvider for WebRtcProvider {
    fn name(&self) -> &str {
        "webrtc"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WEBRTC
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::WebRtc)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        if ctx.fingerprint.webrtc().is_off() {
            // WebRTC unavailable: a browser with it disabled has none of the
            // constructors, so a page finds nothing to leak through.
            return Some(
                r##"(function () {
  ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCSessionDescription', 'RTCIceCandidate',
   'RTCDataChannel', 'RTCRtpSender', 'RTCRtpReceiver', 'RTCRtpTransceiver'].forEach(function (name) {
    try { delete window[name]; } catch (e) {}
  });
})();"##
                    .to_owned(),
            );
        }
        let addresses = ctx.fingerprint.webrtc().value();
        let public_ip = addresses
            .and_then(|a| a.public_ip.clone())
            .unwrap_or_default();
        let local_ip = addresses
            .and_then(|a| a.local_ip.clone())
            .unwrap_or_default();
        Some(render(
            r##"(function () {
  @SB@
  const RTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
  if (!RTC) { return; }
  const publicIp = @PUBLIC_IP@;
  const localIp = @LOCAL_IP@;
  const customIps = !!(publicIp || localIp);
  function filterConfig(config) {
    if (config && Array.isArray(config.iceServers)) {
      return Object.assign({}, config, {
        iceServers: config.iceServers.filter(function (s) {
          const urls = [].concat(s.urls || s.url || []);
          return urls.every(function (u) { return typeof u === 'string' && !/^(stuns?|turns?):/i.test(u); });
        })
      });
    }
    return config;
  }
  function replaceIps(sdp) {
    if (typeof sdp !== 'string') { return sdp; }
    return sdp.split(/\r?\n/).map(function (line) {
      if (publicIp && line.indexOf('a=candidate:') === 0) {
        const parts = line.split(' ');
        if (parts.length >= 5) { parts[4] = publicIp; }
        return parts.join(' ');
      }
      if (localIp && line.indexOf('c=IN IP') === 0) {
        const parts = line.split(' ');
        if (parts.length >= 3) { parts[2] = localIp; }
        return parts.join(' ');
      }
      return line;
    }).join('\r\n');
  }
  function decorate(pc) {
    const createOffer = pc.createOffer.bind(pc);
    pc.createOffer = function (opts) {
      return createOffer(opts).then(function (o) { if (o && o.sdp) { o.sdp = replaceIps(o.sdp); } return o; });
    };
    const setLocal = pc.setLocalDescription.bind(pc);
    pc.setLocalDescription = function (desc) {
      if (desc && desc.sdp) { desc.sdp = replaceIps(desc.sdp); }
      return setLocal(desc);
    };
  }
  const Patched = new Proxy(RTC, {
    construct: function (target, args, newTarget) {
      const pc = Reflect.construct(target, [filterConfig(args[0])].concat(args.slice(1)), newTarget);
      if (customIps) { decorate(pc); }
      return pc;
    }
  });
  sb.ctor(Patched, 'RTCPeerConnection');
  Object.defineProperty(RTC.prototype, 'constructor', { value: Patched, writable: true, configurable: true });
  window.RTCPeerConnection = Patched;
  if ('webkitRTCPeerConnection' in window) { window.webkitRTCPeerConnection = Patched; }
  if (customIps && window.RTCIceCandidate) {
    const Original = window.RTCIceCandidate;
    const PatchedCandidate = new Proxy(Original, {
      construct: function (target, args, newTarget) {
        let init = args[0];
        if (typeof init === 'string') { init = { candidate: init, sdpMid: '', sdpMLineIndex: 0 }; }
        if (publicIp && init && typeof init.candidate === 'string') {
          const parts = init.candidate.split(' ');
          if (parts.length >= 5) { parts[4] = publicIp; }
          init = Object.assign({}, init, { candidate: parts.join(' ') });
        }
        return Reflect.construct(target, [init].concat(args.slice(1)), newTarget);
      }
    });
    sb.ctor(PatchedCandidate, 'RTCIceCandidate');
    Object.defineProperty(Original.prototype, 'constructor', { value: PatchedCandidate, writable: true, configurable: true });
    window.RTCIceCandidate = PatchedCandidate;
  }
})();"##,
            &[
                ("PUBLIC_IP", &quoted(&public_ip)),
                ("LOCAL_IP", &quoted(&local_ip)),
            ],
        ))
    }
}

/// Spoofs the Battery Status API.
#[derive(Clone, Copy, Debug, Default)]
pub struct BatteryProvider;

impl EvasionProvider for BatteryProvider {
    fn name(&self) -> &str {
        "battery"
    }
    fn priority(&self) -> i32 {
        PRIORITY_BATTERY
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.browser_type() == BrowserType::Chromium && fp.is_masked(Dimension::Battery)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let Some(battery) = ctx.fingerprint.battery().value() else {
            return Some(
                "(function () {\n  try { delete Object.getPrototypeOf(navigator).getBattery; } catch (e) {}\n})();"
                    .to_owned(),
            );
        };
        Some(render(
            r##"(function () {
  @SB@
  const info = { charging: @CHARGING@, chargingTime: @CHARGING_TIME@, dischargingTime: @DISCHARGING_TIME@, level: @LEVEL@,
    addEventListener: function () {}, removeEventListener: function () {}, dispatchEvent: function () { return true; },
    onchargingchange: null, onchargingtimechange: null, ondischargingtimechange: null, onlevelchange: null };
  const getBattery = sb.native(function getBattery() { return Promise.resolve(info); }, 'getBattery');
  try { Object.defineProperty(Object.getPrototypeOf(navigator), 'getBattery', { value: getBattery, configurable: true }); } catch (e) {}
})();"##,
            &[
                ("CHARGING", if battery.charging { "true" } else { "false" }),
                (
                    "CHARGING_TIME",
                    &EvasionContext::number(battery.charging_time),
                ),
                (
                    "DISCHARGING_TIME",
                    &EvasionContext::number(battery.discharging_time),
                ),
                ("LEVEL", &EvasionContext::number(battery.level)),
            ],
        ))
    }
}

/// Spoofs the Network Information API (`navigator.connection`).
///
/// `navigator.connection` stays the browser's own `NetworkInformation`; only
/// the four values Chrome reports (`effectiveType`, `rtt`, `downlink` and
/// `saveData`) are replaced, on the prototype that owns them. Chrome has no
/// `mozConnection` or `webkitConnection`, so none is added.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectionProvider;

impl EvasionProvider for ConnectionProvider {
    fn name(&self) -> &str {
        "connection"
    }
    fn priority(&self) -> i32 {
        PRIORITY_CONNECTION
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Connection)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let Some(conn) = ctx.fingerprint.connection().value() else {
            return Some(
                "(function () {\n  try { delete Object.getPrototypeOf(navigator).connection; } catch (e) {}\n})();"
                    .to_owned(),
            );
        };
        Some(render(
            r##"(function () {
  @SB@
  if (typeof NetworkInformation === 'undefined') { return; }
  const proto = NetworkInformation.prototype;
  const values = { effectiveType: @EFFECTIVE_TYPE@, rtt: @RTT@, downlink: @DOWNLINK@, saveData: @SAVE_DATA@ };
  Object.keys(values).forEach(function (prop) {
    if (prop in proto) {
      try { sb.getter(proto, prop, function () { return values[prop]; }); } catch (e) {}
    }
  });
})();"##,
            &[
                ("EFFECTIVE_TYPE", &quoted(&conn.effective_type)),
                ("RTT", &conn.rtt.to_string()),
                ("DOWNLINK", &EvasionContext::number(conn.downlink)),
                ("SAVE_DATA", if conn.save_data { "true" } else { "false" }),
            ],
        ))
    }
}

/// Spoofs `navigator.mediaDevices.enumerateDevices`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MediaDevicesProvider;

impl EvasionProvider for MediaDevicesProvider {
    fn name(&self) -> &str {
        "media_devices"
    }
    fn priority(&self) -> i32 {
        PRIORITY_MEDIA_DEVICES
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::MediaDevices)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let given = ctx.fingerprint.media_devices().value();
        let devices = if given.is_none() {
            "[]".to_owned()
        } else if given.is_some_and(|d| d.labelled.is_empty()) {
            let counts = given.cloned().unwrap_or_default();
            let (audio_in, audio_out, video_in) = (
                counts.audio_inputs,
                counts.audio_outputs,
                counts.video_inputs,
            );
            render(
                r##"(function () {
    const labels = ['Default', 'Communications', 'Microphone', 'Camera', 'Speaker'];
    const out = [];
    for (let i = 0; i < @AUDIO_IN@; i++) out.push({ deviceId: 'audioinput-' + i, groupId: 'grp-' + i, kind: 'audioinput', label: labels[i % labels.length] });
    for (let i = 0; i < @AUDIO_OUT@; i++) out.push({ deviceId: 'audiooutput-' + i, groupId: 'grp-' + i, kind: 'audiooutput', label: labels[i % labels.length] });
    for (let i = 0; i < @VIDEO_IN@; i++) out.push({ deviceId: 'videoinput-' + i, groupId: 'grp-' + i, kind: 'videoinput', label: 'Camera ' + i });
    return out;
  })()"##,
                &[
                    ("AUDIO_IN", &audio_in.to_string()),
                    ("AUDIO_OUT", &audio_out.to_string()),
                    ("VIDEO_IN", &video_in.to_string()),
                ],
            )
        } else {
            let entries = given
                .map(|d| d.labelled.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|d| {
                    format!(
                        "{{ deviceId: {}, groupId: {}, kind: {}, label: {} }}",
                        quoted(&d.device_id),
                        quoted(&d.group_id),
                        quoted(&d.kind),
                        quoted(&d.label),
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{entries}]")
        };
        Some(render(
            r##"(function () {
  @SB@
  if (typeof MediaDevices === 'undefined' || !MediaDevices.prototype.enumerateDevices) { return; }
  const original = MediaDevices.prototype.enumerateDevices;
  const devices = @DEVICES@;
  MediaDevices.prototype.enumerateDevices = sb.native(function enumerateDevices() {
    return Promise.resolve(devices.map(function (d) {
      return Object.assign({}, d, { toJSON: function () { return this; } });
    }));
  }, 'enumerateDevices', original);
})();"##,
            &[("DEVICES", &devices)],
        ))
    }
}

/// Restricts font enumeration and loading to the configured font list.
///
/// `document.fonts.check` and `load` are replaced on `FontFaceSet.prototype`.
/// A font spec is read the way CSS reads the `font` shorthand: the family is
/// what follows the size (`bold 14px "Segoe UI", sans-serif` names
/// `Segoe UI`), and a bare family name is taken as it is. A spec that names an
/// allowed font, or only a generic family such as `sans-serif`, is available;
/// any other family is not.
#[derive(Clone, Copy, Debug, Default)]
pub struct FontsProvider;

impl EvasionProvider for FontsProvider {
    fn name(&self) -> &str {
        "fonts"
    }
    fn priority(&self) -> i32 {
        PRIORITY_FONTS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.fonts().value().is_some_and(|fonts| !fonts.is_empty())
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let set = ctx
            .fingerprint
            .fonts()
            .value()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|f| quoted(f))
            .collect::<Vec<_>>()
            .join(", ");
        Some(render(
            r##"(function () {
  @SB@
  const allowed = new Set([@FONTS@]);
  const generic = new Set(['serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui',
    'ui-serif', 'ui-sans-serif', 'ui-monospace', 'ui-rounded', 'math', 'emoji', 'fangsong']);
  const size = /^(?:(?:\d+(?:\.\d+)?|\.\d+)(?:px|pt|pc|em|ex|ch|rem|vw|vh|vmin|vmax|cm|mm|in|q|%)|(?:xx-small|x-small|small|medium|large|x-large|xx-large|xxx-large|smaller|larger))(?:\/\S*)?$/i;
  // The first family of a font spec: after the size in a shorthand, else the whole text.
  function parseFamily(spec) {
    if (typeof spec !== 'string') { return ''; }
    const first = spec.split(',')[0].replace(/['"]/g, '').trim();
    const tokens = first.split(/\s+/);
    for (let i = 0; i < tokens.length - 1; i++) {
      if (size.test(tokens[i])) { return tokens.slice(i + 1).join(' '); }
    }
    return first;
  }
  function available(family) { return allowed.has(family) || generic.has(family.toLowerCase()); }
  function makeFace(family) {
    return { family: family, status: 'loaded', load: function () { return Promise.resolve(this); } };
  }
  if (window.FontFaceSet) {
    const originalLoad = FontFaceSet.prototype.load;
    const originalCheck = FontFaceSet.prototype.check;
    FontFaceSet.prototype.load = sb.native(function load(spec, text) {
      const family = parseFamily(spec);
      if (allowed.has(family)) { return Promise.resolve([makeFace(family)]); }
      return originalLoad.apply(this, arguments);
    }, 'load', originalLoad);
    FontFaceSet.prototype.check = sb.native(function check(spec, text) {
      return available(parseFamily(spec));
    }, 'check', originalCheck);
  }
  if (window.FontFace) {
    const Original = window.FontFace;
    const Patched = new Proxy(Original, {
      construct: function (target, args, newTarget) {
        if (!allowed.has(parseFamily(args[0]))) {
          args = ['sans-serif', 'url(data:application/font-woff2;base64,)', args[2]];
        }
        return Reflect.construct(target, args, newTarget);
      }
    });
    sb.ctor(Patched, 'FontFace');
    Object.defineProperty(Original.prototype, 'constructor', { value: Patched, writable: true, configurable: true });
    window.FontFace = Patched;
  }
  if (window.CanvasRenderingContext2D) {
    const originalMeasure = CanvasRenderingContext2D.prototype.measureText;
    CanvasRenderingContext2D.prototype.measureText = sb.native(function measureText(text) {
      const family = parseFamily(this.font);
      if (family && !available(family)) {
        const saved = this.font;
        try {
          this.font = this.font.replace(new RegExp(family, 'g'), 'sans-serif');
          return originalMeasure.apply(this, arguments);
        } finally {
          this.font = saved;
        }
      }
      return originalMeasure.apply(this, arguments);
    }, 'measureText', originalMeasure);
  }
})();"##,
            &[("FONTS", &set)],
        ))
    }
}

/// Spoofs `speechSynthesis.getVoices()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SpeechProvider;

impl EvasionProvider for SpeechProvider {
    fn name(&self) -> &str {
        "speech"
    }
    fn priority(&self) -> i32 {
        PRIORITY_SPEECH
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Speech)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let voices = ctx
            .fingerprint
            .speech_voices()
            .value()
            .cloned()
            .unwrap_or_default();
        let entries = voices
            .iter()
            .map(|v| {
                format!(
                    "{{ name: {}, lang: {}, default: {}, localService: {}, voiceURI: {} }}",
                    quoted(&v.name),
                    quoted(&v.lang),
                    v.default,
                    v.local_service,
                    quoted(&v.voice_uri),
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        Some(render(
            r##"(function () {
  @SB@
  if (typeof SpeechSynthesis === 'undefined' || !SpeechSynthesis.prototype.getVoices) { return; }
  const original = SpeechSynthesis.prototype.getVoices;
  const voices = [@VOICES@];
  SpeechSynthesis.prototype.getVoices = sb.native(function getVoices() { return voices.slice(); }, 'getVoices', original);
})();"##,
            &[("VOICES", &entries)],
        ))
    }
}

/// Sets whether Web Bluetooth has an adapter.
///
/// A browser that has `navigator.bluetooth` (desktop Chrome) keeps its own
/// object, and only `getAvailability()` is replaced, so `Value(false)` and
/// `Value(true)` change what a page reads. A browser without it gets a minimal
/// stub. `Off` removes the API.
#[derive(Clone, Copy, Debug, Default)]
pub struct BluetoothProvider;

impl EvasionProvider for BluetoothProvider {
    fn name(&self) -> &str {
        "bluetooth"
    }
    fn priority(&self) -> i32 {
        PRIORITY_BLUETOOTH
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.browser_type() == BrowserType::Chromium && fp.is_masked(Dimension::Bluetooth)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let Some(available) = ctx.fingerprint.bluetooth().value() else {
            return Some(
                "(function () {\n  try { delete Object.getPrototypeOf(navigator).bluetooth; } catch (e) {}\n})();"
                    .to_owned(),
            );
        };
        Some(render(
            r##"(function () {
  @SB@
  if (navigator.bluetooth) {
    const proto = Object.getPrototypeOf(navigator.bluetooth);
    const original = proto && proto.getAvailability;
    if (typeof original === 'function') {
      try { proto.getAvailability = sb.native(function getAvailability() { return Promise.resolve(@AVAILABLE@); }, 'getAvailability', original); } catch (e) {}
    }
    return;
  }
  const bt = {
    getAvailability: function () { return Promise.resolve(@AVAILABLE@); },
    requestDevice: function () { return Promise.reject(new DOMException('User cancelled', 'NotFoundError')); },
    addEventListener: function () {}, removeEventListener: function () {},
  };
  try { sb.getter(Object.getPrototypeOf(navigator), 'bluetooth', function () { return bt; }); } catch (e) {}
})();"##,
            &[("AVAILABLE", if *available { "true" } else { "false" })],
        ))
    }
}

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

/// Makes `HTMLMediaElement.canPlayType` answer for the codecs Chrome plays.
///
/// A Chromium build without proprietary codecs says nothing can play H.264 or
/// AAC, which Turnstile/DataDome-style scripts treat as a tell. When the
/// browser itself says it cannot play an MP4/AAC/MP3 type, this answers the way
/// Chrome with those codecs does: `maybe` for a bare container, `probably` when
/// every listed codec is a known one, and an empty string otherwise. When the
/// browser already says it can, its answer stands, and WebM and everything else
/// are always the browser's own.
#[derive(Clone, Copy, Debug, Default)]
pub struct MediaCodecsProvider;

impl EvasionProvider for MediaCodecsProvider {
    fn name(&self) -> &str {
        "media_codecs"
    }
    fn priority(&self) -> i32 {
        PRIORITY_MEDIA_CODECS
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let is_webkit = ctx.fingerprint.browser_type().is_webkit();
        let known = if is_webkit {
            r"/^(?:avc[13](?:\.[0-9a-f]+)*|hvc1(?:\.[0-9a-z]+)*|hev1(?:\.[0-9a-z]+)*|mp4a\.40\.(?:2|5|29)|mp4a\.6b|mp3|flac|opus|av01(?:\.[0-9a-z]+)*)$/i"
        } else {
            r"/^(?:avc[13](?:\.[0-9a-f]+)*|mp4a\.40\.(?:2|5|29)|mp4a\.6b|mp3|flac|opus|vp9|vp09(?:\.\d+)*|av01(?:\.[0-9a-z]+)*)$/i"
        };
        let blocked = if is_webkit {
            r#"/^\s*(?:video|audio|application)\/ogg\b|(?:^|[;\s,"'=])(?:vorbis|theora)(?:$|[;\s,"'])/i"#
        } else {
            "null"
        };
        Some(render(
            r##"(function () {
  @SB@
  if (typeof HTMLMediaElement === 'undefined' || !HTMLMediaElement.prototype.canPlayType) { return; }
  const original = HTMLMediaElement.prototype.canPlayType;
  const known = @KNOWN@;
  const blocked = @BLOCKED@;
  const isBlocked = function (type) { return blocked !== null && blocked.test(String(type)); };
  const container = /^\s*(video\/mp4|audio\/mp4|audio\/x-m4a|audio\/aac|audio\/mpeg|audio\/mp3)\s*(?:;\s*codecs\s*=\s*"?([^"]*)"?\s*)?$/i;
  HTMLMediaElement.prototype.canPlayType = sb.native(function canPlayType(type) {
    if (isBlocked(type)) { return ''; }
    const answer = original.apply(this, arguments);
    if (answer !== '') { return answer; }
    const match = container.exec(String(type));
    if (!match) { return answer; }
    if (match[2] === undefined) { return /^audio\/(aac|mpeg|mp3)$/i.test(match[1]) ? 'probably' : 'maybe'; }
    const codecs = match[2].split(',').map(function (c) { return c.trim(); }).filter(Boolean);
    return codecs.length > 0 && codecs.every(function (c) { return known.test(c); }) ? 'probably' : '';
  }, 'canPlayType', original);
  // The same rule answers the other two questions a page asks of the codecs, so
  // the three answers agree: only a "no" for a type the rule accepts becomes a "yes".
  const accepts = function (type) {
    if (isBlocked(type)) { return false; }
    const match = container.exec(String(type));
    if (!match) { return false; }
    if (match[2] === undefined) { return true; }
    const codecs = match[2].split(',').map(function (c) { return c.trim(); }).filter(Boolean);
    return codecs.length > 0 && codecs.every(function (c) { return known.test(c); });
  };
  ['MediaSource', 'ManagedMediaSource'].forEach(function (name) {
    const owner = window[name];
    if (typeof owner !== 'function' || typeof owner.isTypeSupported !== 'function') { return; }
    const originalSupported = owner.isTypeSupported;
    owner.isTypeSupported = sb.native(function isTypeSupported(type) {
      if (isBlocked(type)) { return false; }
      return originalSupported.apply(this, arguments) || accepts(type);
    }, 'isTypeSupported', originalSupported);
  });
  if (typeof MediaCapabilities !== 'undefined' && typeof MediaCapabilities.prototype.decodingInfo === 'function') {
    const originalDecoding = MediaCapabilities.prototype.decodingInfo;
    MediaCapabilities.prototype.decodingInfo = sb.native(function decodingInfo(configuration) {
      return originalDecoding.apply(this, arguments).then(function (info) {
        if (!info || !configuration) { return info; }
        const types = [];
        if (configuration.video && configuration.video.contentType) { types.push(configuration.video.contentType); }
        if (configuration.audio && configuration.audio.contentType) { types.push(configuration.audio.contentType); }
        if (types.some(isBlocked)) {
          return Object.assign({}, info, { supported: false, smooth: false, powerEfficient: false });
        }
        if (info.supported !== false) { return info; }
        if (types.length === 0 || !types.every(accepts)) { return info; }
        return Object.assign({}, info, { supported: true, smooth: true, powerEfficient: true });
      });
    }, 'decodingInfo', originalDecoding);
  }

})();"##,
            &[("KNOWN", known), ("BLOCKED", blocked)],
        ))
    }
}

/// Overrides `navigator.userAgentData` (Client Hints).
///
/// Only in a secure context, which is the only place Chrome has the property:
/// on a plain `http:` page there is no `userAgentData` to read, so none is
/// added. `localhost` and `127.0.0.1` are secure contexts.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientHintsProvider;

impl EvasionProvider for ClientHintsProvider {
    fn name(&self) -> &str {
        "client_hints"
    }
    fn priority(&self) -> i32 {
        PRIORITY_CLIENT_HINTS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.client_hints().is_off()
            || (fp.is_masked(Dimension::ClientHints) && !fp.policy().native_spoofing)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let Some(ch) = ctx.fingerprint.client_hints().value() else {
            return Some(
                "(function () {\n  try { delete Object.getPrototypeOf(navigator).userAgentData; } catch (e) {}\n})();"
                    .to_owned(),
            );
        };
        let brand_json = |list: &[crate::identity::fingerprint::BrandVersion]| {
            list.iter()
                .map(|b| {
                    format!(
                        "{{ brand: {}, version: {} }}",
                        quoted(&b.brand),
                        quoted(&b.version)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let form_factors = if ch.form_factors.is_empty() {
            if ch.mobile {
                quoted("Mobile")
            } else {
                quoted("Desktop")
            }
        } else {
            ch.form_factors
                .iter()
                .map(|f| quoted(f))
                .collect::<Vec<_>>()
                .join(", ")
        };
        Some(render(
            r##"(function () {
  @SB@
  if (!window.isSecureContext) { return; }
  const brands = [@BRANDS@];
  const fullList = [@FULL@];
  const highEntropy = {
    architecture: @ARCH@, bitness: @BITNESS@, model: @MODEL@,
    platform: @PLATFORM@, platformVersion: @PLATFORM_VERSION@,
    uaFullVersion: @UA_FULL@, fullVersionList: fullList, brands: brands, mobile: @MOBILE@,
    wow64: @WOW64@, formFactors: [@FORM_FACTORS@],
  };
  const uaData = {
    brands: brands, mobile: @MOBILE@, platform: @PLATFORM@,
    getHighEntropyValues: function (hints) {
      const res = { brands: brands, mobile: @MOBILE@, platform: @PLATFORM@ };
      (hints || []).forEach(function (h) { if (h in highEntropy) res[h] = highEntropy[h]; });
      return Promise.resolve(res);
    },
    toJSON: function () { return { brands: brands, mobile: @MOBILE@, platform: @PLATFORM@ }; },
  };
  try { sb.getter(Object.getPrototypeOf(navigator), 'userAgentData', function () { return uaData; }); } catch (e) {}
})();"##,
            &[
                ("BRANDS", &brand_json(&ch.brands)),
                ("FULL", &brand_json(&ch.full_version_list)),
                ("ARCH", &quoted(&ch.architecture)),
                ("BITNESS", &quoted(&ch.bitness)),
                ("MODEL", &quoted(&ch.model)),
                ("PLATFORM", &quoted(&ch.platform)),
                ("PLATFORM_VERSION", &quoted(&ch.platform_version)),
                ("UA_FULL", &quoted(&ch.ua_full_version)),
                ("MOBILE", if ch.mobile { "true" } else { "false" }),
                ("WOW64", if ch.wow64 { "true" } else { "false" }),
                ("FORM_FACTORS", &form_factors),
            ],
        ))
    }
}

/// Spoofs the time zone seen by `Intl.DateTimeFormat` and by `Date`.
///
/// The two are made to agree. `Intl.DateTimeFormat` gets the zone as its
/// default, unless a caller names another one, and `new Date(...)`'s local-time
/// methods report that zone: `getTimezoneOffset`, `getHours` and the other
/// local getters, `toString`, `toDateString`, `toTimeString` and the
/// `toLocale*String` family, daylight saving time included.
///
/// Not covered: the `Date` setters and constructor forms that take local
/// components (`new Date(2024, 0, 15)`), `Date.parse` of a string without an
/// offset, and a bare `Date()` call, which still use the machine's zone. When
/// the fingerprint is applied over the DevTools protocol,
/// `Emulation.setTimezoneOverride` already changes all of them in the browser
/// itself and this provider is not needed (see
/// [`StealthPolicy::native_spoofing`](crate::identity::fingerprint::StealthPolicy::native_spoofing)).
#[derive(Clone, Copy, Debug, Default)]
pub struct TimezoneProvider;

impl EvasionProvider for TimezoneProvider {
    fn name(&self) -> &str {
        "timezone"
    }
    fn priority(&self) -> i32 {
        PRIORITY_TIMEZONE
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Timezone) && !fp.policy().native_spoofing
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let zone = ctx.fingerprint.timezone().as_str()?;
        Some(render(
            r##"(function () {
  @SB@
  const zone = @ZONE@;
  const Original = Intl.DateTimeFormat;
  // An unknown zone name cannot be honoured; leave the browser's own.
  try { new Original('en-US', { timeZone: zone }); } catch (e) { return; }

  function withZone(args) {
    const options = args[1];
    if (options === undefined) {
      args[1] = { timeZone: zone };
    } else if (options !== null && typeof options === 'object' && options.timeZone === undefined) {
      args[1] = Object.assign({}, options, { timeZone: zone });
    }
    return args;
  }
  const Patched = new Proxy(Original, {
    apply: function (target, thisArg, args) { return Reflect.apply(target, thisArg, withZone(Array.from(args))); },
    construct: function (target, args, newTarget) { return Reflect.construct(target, withZone(Array.from(args)), newTarget); }
  });
  sb.ctor(Patched, 'DateTimeFormat');
  Object.defineProperty(Original.prototype, 'constructor', { value: Patched, writable: true, configurable: true });
  Intl.DateTimeFormat = Patched;

  // Date, in the same zone.
  const parts = new Original('en-US', { timeZone: zone, hourCycle: 'h23', year: 'numeric', month: 'numeric',
    day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' });
  const zoneNames = new Original('en-US', { timeZone: zone, timeZoneName: 'long' });
  const proto = Date.prototype;
  const time = proto.getTime;
  const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  // The local fields of a time, in the zone, and the zone's offset from UTC in minutes.
  function local(ms) {
    const p = {};
    parts.formatToParts(ms).forEach(function (x) { p[x.type] = x.value; });
    const f = { year: +p.year, month: +p.month - 1, day: +p.day, hour: +p.hour % 24, minute: +p.minute, second: +p.second };
    f.weekday = new Date(Date.UTC(f.year, f.month, f.day)).getUTCDay();
    f.offset = (Date.UTC(f.year, f.month, f.day, f.hour, f.minute, f.second) - Math.floor(ms / 1000) * 1000) / 60000;
    return f;
  }
  function pad(n, width) {
    let s = String(Math.abs(n));
    while (s.length < width) { s = '0' + s; }
    return s;
  }
  function gmt(offset) {
    const a = Math.abs(offset);
    return 'GMT' + (offset < 0 ? '-' : '+') + pad(Math.floor(a / 60), 2) + pad(a % 60, 2);
  }
  function zoneName(ms) {
    const part = zoneNames.formatToParts(ms).find(function (x) { return x.type === 'timeZoneName'; });
    return part ? part.value : zone;
  }
  function datePart(f) { return DAYS[f.weekday] + ' ' + MONTHS[f.month] + ' ' + pad(f.day, 2) + ' ' + pad(f.year, 4); }
  function timePart(f, ms) {
    return pad(f.hour, 2) + ':' + pad(f.minute, 2) + ':' + pad(f.second, 2) + ' ' + gmt(f.offset) + ' (' + zoneName(ms) + ')';
  }

  function replace(name, build) {
    const original = proto[name];
    proto[name] = sb.native(function () {
      const ms = time.call(this);
      if (ms !== ms) { return original.apply(this, arguments); }
      return build(local(ms), ms, arguments);
    }, name, original);
  }
  replace('getTimezoneOffset', function (f) { return 0 - f.offset; });
  replace('getFullYear', function (f) { return f.year; });
  replace('getMonth', function (f) { return f.month; });
  replace('getDate', function (f) { return f.day; });
  replace('getDay', function (f) { return f.weekday; });
  replace('getHours', function (f) { return f.hour; });
  replace('getMinutes', function (f) { return f.minute; });
  replace('getSeconds', function (f) { return f.second; });
  replace('toString', function (f, ms) { return datePart(f) + ' ' + timePart(f, ms); });
  replace('toDateString', function (f) { return datePart(f); });
  replace('toTimeString', function (f, ms) { return timePart(f, ms); });

  ['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString'].forEach(function (name) {
    const original = proto[name];
    proto[name] = sb.native(function (locales, options) {
      return original.call(this, locales, withZone([locales, options])[1]);
    }, name, original);
  });
})();"##,
            &[("ZONE", &quoted(zone))],
        ))
    }
}

/// Spoofs localization-related values.
///
/// `navigator.languages` is one frozen array, returned on every read, as in
/// Chrome. Quality values in the fingerprint's list (`en;q=0.9`) are dropped.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalizationProvider;

impl EvasionProvider for LocalizationProvider {
    fn name(&self) -> &str {
        "localization"
    }
    fn priority(&self) -> i32 {
        PRIORITY_LOCALIZATION
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Localization) && !fp.policy().native_spoofing
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let langs = fp
            .languages()
            .value()
            .or_else(|| fp.accept_languages().value())
            .cloned()
            .or_else(|| fp.locale().as_str().map(languages_for_locale))?;
        let mut list: Vec<&str> = langs
            .split(',')
            .map(|s| s.split(';').next().unwrap_or(s).trim())
            .filter(|s| !s.is_empty())
            .collect();
        if list.is_empty() {
            list.push("en-US");
        }
        let primary = list[0];
        let array = list
            .iter()
            .map(|s| quoted(s))
            .collect::<Vec<_>>()
            .join(", ");
        Some(render(
            r##"(function () {
  @SB@
  const languages = Object.freeze([@LANGUAGES@]);
  const proto = Object.getPrototypeOf(navigator);
  try { sb.getter(proto, 'language', function () { return @PRIMARY@; }); } catch (e) {}
  try { sb.getter(proto, 'languages', function () { return languages; }); } catch (e) {}
  // Intl follows `navigator.language`, as `Emulation.setLocaleOverride` makes it
  // natively: a caller that names no locale gets the first language.
  const first = @PRIMARY@;
  function withLocale(args, at) {
    if (args[at] === undefined) { args[at] = first; }
    return args;
  }
  ['Collator', 'NumberFormat', 'PluralRules', 'RelativeTimeFormat', 'ListFormat', 'DateTimeFormat',
   'DisplayNames', 'Segmenter'].forEach(function (name) {
    try {
      const Original = Intl[name];
      if (typeof Original !== 'function') { return; }
      const Patched = new Proxy(Original, {
        apply: function (target, thisArg, args) { return Reflect.apply(target, thisArg, withLocale(Array.from(args), 0)); },
        construct: function (target, args, newTarget) { return Reflect.construct(target, withLocale(Array.from(args), 0), newTarget); }
      });
      sb.ctor(Patched, name);
      Object.defineProperty(Original.prototype, 'constructor', { value: Patched, writable: true, configurable: true });
      Intl[name] = Patched;
    } catch (e) {}
  });
  [[Date.prototype, 'toLocaleString', 0], [Date.prototype, 'toLocaleDateString', 0],
   [Date.prototype, 'toLocaleTimeString', 0], [Number.prototype, 'toLocaleString', 0],
   [Array.prototype, 'toLocaleString', 0], [String.prototype, 'localeCompare', 1],
   [typeof BigInt === 'function' ? BigInt.prototype : null, 'toLocaleString', 0]].forEach(function (entry) {
    try {
      const owner = entry[0], name = entry[1], at = entry[2];
      if (!owner) { return; }
      const original = owner[name];
      owner[name] = sb.native(function () {
        return original.apply(this, withLocale(Array.from(arguments), at));
      }, name, original);
    } catch (e) {}
  });

})();"##,
            &[("LANGUAGES", &array), ("PRIMARY", &quoted(primary))],
        ))
    }
}

/// Spoofs `navigator.geolocation.getCurrentPosition` / `watchPosition` (CDP
/// fallback).
///
/// The methods are replaced on `Geolocation.prototype`. When the fingerprint's
/// geolocation is a position they answer with it without asking; when it is
/// `Off` they answer as a user who denied the request (`PERMISSION_DENIED`).
/// When it is `Natural` they are the browser's own, and the provider does not
/// run.
#[derive(Clone, Copy, Debug, Default)]
pub struct GeolocationProvider;

impl EvasionProvider for GeolocationProvider {
    fn name(&self) -> &str {
        "geolocation"
    }
    fn priority(&self) -> i32 {
        PRIORITY_GEOLOCATION
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        // A position is delivered by the protocol under native spoofing. A
        // denial has no protocol command for one tab, so it is always scripted.
        let answers = fp.geolocation().is_value() && !fp.policy().native_spoofing;
        let denies = fp.geolocation().is_off();
        answers || denies
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let geolocation = ctx.fingerprint.geolocation();
        let place = geolocation
            .value()
            .copied()
            .unwrap_or(Geolocation::new(0.0, 0.0));
        let acc = EvasionContext::number(
            place
                .accuracy
                .unwrap_or(DEFAULT_GEOLOCATION_ACCURACY_METERS),
        );
        let allow = geolocation.is_value();
        let block = geolocation.is_off();
        Some(render(
            r##"(function () {
  @SB@
  if (typeof Geolocation === 'undefined') { return; }
  const coords = { latitude: @LAT@, longitude: @LON@, altitude: @ALT@, accuracy: @ACC@, altitudeAccuracy: @ACC@, heading: null, speed: null };
  const allow = @ALLOW@;
  const block = @BLOCK@;
  const originalGet = Geolocation.prototype.getCurrentPosition;
  const originalWatch = Geolocation.prototype.watchPosition;
  let nextWatch = 1;
  function answer(success) {
    setTimeout(function () { if (typeof success === 'function') { success({ coords: coords, timestamp: Date.now() }); } }, 0);
  }
  // The answer to a user who pressed "Block": PERMISSION_DENIED (code 1).
  function deny(error) {
    setTimeout(function () {
      if (typeof error === 'function') {
        error({ code: 1, message: 'User denied Geolocation', PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3 });
      }
    }, 0);
  }
  Geolocation.prototype.getCurrentPosition = sb.native(function getCurrentPosition(success, error, options) {
    if (block) { deny(error); return; }
    if (!allow) { return originalGet.apply(this, arguments); }
    answer(success);
  }, 'getCurrentPosition', originalGet);
  Geolocation.prototype.watchPosition = sb.native(function watchPosition(success, error, options) {
    if (block) { deny(error); return nextWatch++; }
    if (!allow) { return originalWatch.apply(this, arguments); }
    answer(success);
    return nextWatch++;
  }, 'watchPosition', originalWatch);
})();"##,
            &[
                ("LAT", &EvasionContext::number(place.latitude)),
                ("LON", &EvasionContext::number(place.longitude)),
                (
                    "ALT",
                    &EvasionContext::number(place.altitude.unwrap_or(0.0)),
                ),
                ("ACC", &acc),
                ("ALLOW", if allow { "true" } else { "false" }),
                ("BLOCK", if block { "true" } else { "false" }),
            ],
        ))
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
        fp.keyboard_layout().is_value() && fp.browser_type() == BrowserType::Chromium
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

/// Reserved for keeping iframe `contentWindow` references consistent;
/// contributes nothing.
///
/// This provider used to wrap `document.createElement` and, for an `iframe`,
/// patch `contentWindow.self` and `window`. A new iframe has no
/// `contentWindow` until it is inserted, so the patch never did anything,
/// and the wrapper made `createElement` an own property of `document`, which
/// Chrome's is not. Scripts that run before any page script, as the bootstrap
/// does, already run in every frame, srcdoc frames included. The provider
/// stays registered so the name is stable, but it never applies and emits no
/// script.
#[derive(Clone, Copy, Debug, Default)]
pub struct IframeProvider;

impl EvasionProvider for IframeProvider {
    fn name(&self) -> &str {
        "iframe"
    }
    fn priority(&self) -> i32 {
        PRIORITY_IFRAME
    }
    fn applies(&self, _fp: &Fingerprint) -> bool {
        false
    }
    fn script(&self, _ctx: &EvasionContext) -> Option<String> {
        None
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
