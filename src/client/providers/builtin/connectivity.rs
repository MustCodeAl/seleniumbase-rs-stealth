use super::super::{EvasionContext, EvasionProvider};
use super::shared::{quoted, render};
use crate::identity::fingerprint::{BrowserType, Dimension, Fingerprint, OsType, WebRtcPolicy};

const PRIORITY_WEBRTC: i32 = 65;
const PRIORITY_BATTERY: i32 = 70;
const PRIORITY_CONNECTION: i32 = 72;
const PRIORITY_MEDIA_DEVICES: i32 = 75;
const PRIORITY_BLUETOOTH: i32 = 82;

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
        if fp.webrtc().is_natural()
            && fp.policy().webrtc_policy == Some(WebRtcPolicy::PublicAndPrivateInterfaces)
        {
            return false;
        }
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
            .and_then(|a| a.public_ip.as_deref())
            .unwrap_or_default();
        let local_ip = addresses
            .and_then(|a| a.local_ip.as_deref())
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
                ("PUBLIC_IP", &quoted(public_ip)),
                ("LOCAL_IP", &quoted(local_ip)),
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
        fp.browser_type() == BrowserType::Chromium
            && fp.os_type() != OsType::Ios
            && fp.is_masked(Dimension::Battery)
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
            || !fp.browser_type().is_chromium()
            || fp.os_type() == OsType::Ios
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        render_connection(
            ctx,
            "typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator)",
        )
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        render_connection(ctx, "Object.getPrototypeOf(navigator)")
    }
}

fn render_connection(ctx: &EvasionContext<'_>, proto_expr: &str) -> Option<String> {
    let fp = ctx.fingerprint;
    let disabled =
        !fp.browser_type().is_chromium() || fp.os_type() == OsType::Ios || fp.connection().is_off();
    let Some(conn) = (!disabled).then(|| fp.connection().value()).flatten() else {
        return Some(format!(
            "(function () {{\n  const proto = {proto_expr};\n  if (proto) {{ try {{ delete proto.connection; }} catch (e) {{}} }}\n}})();"
        ));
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
        fp.browser_type() == BrowserType::Chromium
            && fp.os_type() != OsType::Ios
            && fp.is_masked(Dimension::Bluetooth)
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
