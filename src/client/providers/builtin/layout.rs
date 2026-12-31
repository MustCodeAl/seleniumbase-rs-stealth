use super::super::{EvasionContext, EvasionProvider};
use super::shared::{NOISE_HASH, render};
use crate::client::shared::fresh_entropy;
use crate::identity::fingerprint::{CanvasNoise, Dimension, Fingerprint, TASKBAR_HEIGHT};

const PRIORITY_WINDOW_GEOMETRY: i32 = 45;
const PRIORITY_DOM_RECT: i32 = 58;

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
        const w = (typeof screen !== 'undefined' && screen.width) ? screen.width : window.innerWidth;
        const h = (typeof screen !== 'undefined' && screen.height) ? screen.height : window.innerHeight;
        return w >= h ? 'landscape-primary' : 'portrait-primary';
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
        const w = (typeof screen !== 'undefined' && screen.width) ? screen.width : window.innerWidth;
        const h = (typeof screen !== 'undefined' && screen.height) ? screen.height : window.innerHeight;
        return w >= h ? 'landscape-primary' : 'portrait-primary';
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
