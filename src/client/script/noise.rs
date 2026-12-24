use std::fmt::Write as _;

use super::guards::{js_num, js_str};
use crate::identity::fingerprint::{OsType, WebRtcPolicy};

const JS_SEED_MASK: u64 = 0xffff_ffff;
const STORAGE_QUOTA_UNIT_BYTES: u64 = 1_073_741_824;
const MOBILE_STORAGE_QUOTA_BYTES: u64 = 64_424_509_440;
const DESKTOP_STORAGE_QUOTA_BYTES: u64 = 274_877_906_944;

pub(super) fn push_dom_rects(out: &mut String, dom_seed: u64) {
    let _ = writeln!(
        out,
        r"  // 4b. DOMRect sub-pixel jitter (Element & Range getBoundingClientRect / getClientRects)
  try {{
const domSeed = ({dom_seed} >>> 0);
const jitterRect = (rect) => {{
  if (!rect || (rect.width === 0 && rect.height === 0)) return rect;
  const key = (Math.round(rect.x * 100) ^ Math.imul(Math.round(rect.y * 100), 31) ^
    Math.imul(Math.round(rect.width * 100), 131) ^ Math.imul(Math.round(rect.height * 100), 8191)) >>> 0;
  const dx = ((hashWithSeed(domSeed, key) / 4294967296) - 0.5) * 2e-4;
  const dy = ((hashWithSeed(domSeed, key + 1) / 4294967296) - 0.5) * 2e-4;
  const dw = ((hashWithSeed(domSeed, key + 2) / 4294967296) - 0.5) * 2e-4;
  const dh = ((hashWithSeed(domSeed, key + 3) / 4294967296) - 0.5) * 2e-4;
  const nx = rect.x + dx;
  const ny = rect.y + dy;
  const nw = Math.max(0, rect.width + dw);
  const nh = Math.max(0, rect.height + dh);
  if (typeof DOMRect === 'function') {{
    return new DOMRect(nx, ny, nw, nh);
  }}
  return {{
    x: nx,
    y: ny,
    width: nw,
    height: nh,
    top: ny,
    left: nx,
    right: nx + nw,
    bottom: ny + nh,
    toJSON: function() {{ return this; }}
  }};
}};
const jitterRectList = (list) => {{
  const rects = Array.from(list, jitterRect);
  const outList = typeof DOMRectList !== 'undefined' ? Object.create(DOMRectList.prototype) : {{}};
  rects.forEach((r, idx) => {{
    Object.defineProperty(outList, idx, {{ value: r, enumerable: true, configurable: true }});
  }});
  Object.defineProperty(outList, 'length', {{ value: rects.length, configurable: true }});
  Object.defineProperty(outList, 'item', {{
    value: makeNative(function item(index) {{ return rects[index] || null; }}, 'item'),
    configurable: true
  }});
  Object.defineProperty(outList, Symbol.iterator, {{
    value: makeNative(function() {{ return rects.values(); }}, 'values'),
    configurable: true
  }});
  return outList;
}};
if (typeof Element !== 'undefined') {{
  const origElemRect = Element.prototype.getBoundingClientRect;
  Element.prototype.getBoundingClientRect = makeNative(function getBoundingClientRect() {{
    return jitterRect(origElemRect.apply(this, arguments));
  }}, 'getBoundingClientRect', origElemRect);
  const origElemRects = Element.prototype.getClientRects;
  Element.prototype.getClientRects = makeNative(function getClientRects() {{
    return jitterRectList(origElemRects.apply(this, arguments));
  }}, 'getClientRects', origElemRects);
}}
if (typeof Range !== 'undefined') {{
  const origRangeRect = Range.prototype.getBoundingClientRect;
  Range.prototype.getBoundingClientRect = makeNative(function getBoundingClientRect() {{
    return jitterRect(origRangeRect.apply(this, arguments));
  }}, 'getBoundingClientRect', origRangeRect);
  const origRangeRects = Range.prototype.getClientRects;
  Range.prototype.getClientRects = makeNative(function getClientRects() {{
    return jitterRectList(origRangeRects.apply(this, arguments));
  }}, 'getClientRects', origRangeRects);
}}
  }} catch (_) {{}}
",
        dom_seed = dom_seed & JS_SEED_MASK,
    );
}

fn push_canvas_perturb_preamble(
    out: &mut String,
    canvas_seed: u64,
    canvas_density: u32,
    comment: &str,
) {
    let _ = writeln!(
        out,
        r"  // {comment}
  try {{
const canvasSeed = ({canvas_seed} >>> 0);
const canvasDensity = {canvas_density};
const perturbPixels = (data, width, x0, y0) => {{
  if (canvasDensity <= 0 || !width) return;
  for (let i = 0; i < data.length; i += 4) {{
    const pixel = i / 4;
    const col = pixel % width;
    const row = (pixel - col) / width;
    const key = (y0 + row) * 65536 + x0 + col;
    if (canvasDensity > 1 && hashWithSeed(canvasSeed, key + 7919) % canvasDensity !== 0) continue;
    const nudge = (hashWithSeed(canvasSeed, key) % 3) - 1;
    if (nudge !== 0) data[i] = Math.max(0, Math.min(255, data[i] + nudge));
  }}
}};",
        canvas_seed = canvas_seed & JS_SEED_MASK,
        canvas_density = canvas_density,
    );
}

pub(super) fn push_canvas_noise(out: &mut String, canvas_seed: u64, canvas_density: u32) {
    push_canvas_perturb_preamble(
        out,
        canvas_seed,
        canvas_density,
        "5. Canvas pixel noise (toDataURL, toBlob, getImageData)",
    );
    out.push_str(
        r"    if (canvasDensity > 0 && typeof HTMLCanvasElement !== 'undefined' && typeof CanvasRenderingContext2D !== 'undefined') {
  const createElement = Document.prototype.createElement;
  const getContext = HTMLCanvasElement.prototype.getContext;
  const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
  const putImageData = CanvasRenderingContext2D.prototype.putImageData;
  const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  const origToBlob = HTMLCanvasElement.prototype.toBlob;

  const noisyCopy = (canvas) => {
    try {
      if (!canvas.width || !canvas.height) return null;
      const copy = createElement.call(document, 'canvas');
      copy.width = canvas.width;
      copy.height = canvas.height;
      const ctx = getContext.call(copy, '2d');
      ctx.drawImage(canvas, 0, 0);
      const image = origGetImageData.call(ctx, 0, 0, copy.width, copy.height);
      perturbPixels(image.data, image.width, 0, 0);
      putImageData.call(ctx, image, 0, 0);
      return copy;
    } catch (_) {
      return null;
    }
  };

  HTMLCanvasElement.prototype.toDataURL = makeNative(function toDataURL() {
    return origToDataURL.apply(noisyCopy(this) || this, arguments);
  }, 'toDataURL', origToDataURL);

  if (origToBlob) {
    HTMLCanvasElement.prototype.toBlob = makeNative(function toBlob() {
      return origToBlob.apply(noisyCopy(this) || this, arguments);
    }, 'toBlob', origToBlob);
  }

  CanvasRenderingContext2D.prototype.getImageData = makeNative(function getImageData(sx, sy) {
    const image = origGetImageData.apply(this, arguments);
    perturbPixels(image.data, image.width, Math.floor(Number(sx)) || 0, Math.floor(Number(sy)) || 0);
    return image;
  }, 'getImageData', origGetImageData);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_offscreen_canvas_noise(out: &mut String, canvas_seed: u64, canvas_density: u32) {
    push_canvas_perturb_preamble(
        out,
        canvas_seed,
        canvas_density,
        "5b. OffscreenCanvas consistency (getImageData, convertToBlob)",
    );
    out.push_str(
        r"    const origOffscreenGet = (typeof OffscreenCanvasRenderingContext2D !== 'undefined')
      ? OffscreenCanvasRenderingContext2D.prototype.getImageData
      : null;
    if (canvasDensity > 0 && origOffscreenGet) {
  OffscreenCanvasRenderingContext2D.prototype.getImageData = makeNative(function getImageData(sx, sy) {
    const image = origOffscreenGet.apply(this, arguments);
    perturbPixels(image.data, image.width, Math.floor(Number(sx)) || 0, Math.floor(Number(sy)) || 0);
    return image;
  }, 'getImageData', origOffscreenGet);
}

if (canvasDensity > 0 && typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype.convertToBlob) {
  const origConvertToBlob = OffscreenCanvas.prototype.convertToBlob;
  OffscreenCanvas.prototype.convertToBlob = makeNative(function convertToBlob() {
    try {
      if (this.width && this.height) {
        const copy = new OffscreenCanvas(this.width, this.height);
        const ctx = copy.getContext('2d');
        if (ctx) {
          ctx.drawImage(this, 0, 0);
          const img = origOffscreenGet
            ? origOffscreenGet.call(ctx, 0, 0, this.width, this.height)
            : ctx.getImageData(0, 0, this.width, this.height);
          perturbPixels(img.data, img.width, 0, 0);
          ctx.putImageData(img, 0, 0);
          return origConvertToBlob.apply(copy, arguments);
        }
      }
    } catch (_) {}
    return origConvertToBlob.apply(this, arguments);
  }, 'convertToBlob', origConvertToBlob);
}
  } catch (_) {}
",
    );
}

pub(super) fn push_performance_jitter(out: &mut String, performance_jitter_ms: f64, dom_seed: u64) {
    if performance_jitter_ms <= 0.0 {
        return;
    }
    let jitter = js_num(performance_jitter_ms);
    let seed = dom_seed & JS_SEED_MASK;
    let _ = writeln!(
        out,
        r"  // 16. Performance.now() deterministic sub-millisecond timing jitter
  try {{
if (typeof Performance !== 'undefined' && Performance.prototype.now) {{
  const origNow = Performance.prototype.now;
  let perfStep = 0;
  let lastReturned = 0;
  Performance.prototype.now = makeNative(function now() {{
    const raw = origNow.apply(this, arguments);
    const h = hashWithSeed({seed}, ++perfStep) / 4294967295;
    const val = Math.max(lastReturned, raw + h * {jitter});
    lastReturned = val;
    return val;
  }}, 'now', origNow);
}}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_intl_timezone(out: &mut String, timezone: Option<&str>, primary_lang: &str) {
    let tz = timezone.map_or_else(|| "null".to_owned(), js_str);
    let locale = js_str(primary_lang);
    let _ = writeln!(
        out,
        r"  // 18. Intl Timezone & Locale Consistency
  try {{
const targetTz = {tz};
const targetLocale = {locale};
if (typeof Intl !== 'undefined' && Intl.DateTimeFormat && Intl.DateTimeFormat.prototype.resolvedOptions) {{
  const origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
  Intl.DateTimeFormat.prototype.resolvedOptions = makeNative(function resolvedOptions() {{
    const res = origResolved.apply(this, arguments);
    if (targetTz && res && typeof res === 'object') res.timeZone = targetTz;
    if (targetLocale && res && !res.locale) res.locale = targetLocale;
    return res;
  }}, 'resolvedOptions', origResolved);
}}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_webrtc_guard(out: &mut String, webrtc_policy: Option<WebRtcPolicy>) {
    let Some(policy) = webrtc_policy else {
        return;
    };
    let block_all = match policy {
        WebRtcPolicy::DisableNonProxiedUdp => true,
        WebRtcPolicy::PublicInterfaceOnly => false,
        WebRtcPolicy::PublicAndPrivateInterfaces => return,
    };
    let _ = writeln!(
        out,
        r"  // 19. WebRTC Local ICE Candidate Guard
  try {{
const blockAllRtc = {block_all};
const OrigRtc = window.RTCPeerConnection || window.webkitRTCPeerConnection;
if (typeof OrigRtc === 'function') {{
  const stripHostLines = (sdp) => typeof sdp === 'string' ? sdp.split('\r\n').filter((l) => !(l.startsWith('a=candidate:') && l.includes(' typ host'))).join('\r\n') : sdp;
  const WrappedRtc = new Proxy(OrigRtc, {{
    construct(target, args, newTarget) {{
      if (blockAllRtc) {{
        throw new DOMException('RTCPeerConnection is disabled by policy', 'NotAllowedError');
      }}
      const pc = Reflect.construct(target, args, newTarget);
      const origAdd = pc.addEventListener.bind(pc);
      pc.addEventListener = makeNative(function addEventListener(type, listener, opts) {{
        if (type === 'icecandidate' && typeof listener === 'function') {{
          const filtered = function(ev) {{
            if (ev && ev.candidate && typeof ev.candidate.candidate === 'string' && ev.candidate.candidate.includes(' typ host')) return;
            return listener.call(this, ev);
          }};
          return origAdd(type, filtered, opts);
        }}
        return origAdd(type, listener, opts);
      }}, 'addEventListener', pc.addEventListener);
      const desc = Object.getOwnPropertyDescriptor(OrigRtc.prototype, 'localDescription');
      if (desc && desc.get) {{
        Object.defineProperty(pc, 'localDescription', {{
          get() {{
            const ld = desc.get.call(this);
            if (!ld || !ld.sdp) return ld;
            return {{ type: ld.type, sdp: stripHostLines(ld.sdp) }};
          }},
          configurable: true
        }});
      }}
      return pc;
    }}
  }});
  window.RTCPeerConnection = WrappedRtc;
  if ('webkitRTCPeerConnection' in window) window.webkitRTCPeerConnection = WrappedRtc;
}}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_svg_noise(out: &mut String, dom_seed: u64) {
    let seed = dom_seed & JS_SEED_MASK;
    let _ = writeln!(
        out,
        r"  // 20. SVG Text & BBox Sub-pixel Noise
  try {{
if (typeof SVGTextContentElement !== 'undefined' && SVGTextContentElement.prototype.getComputedTextLength) {{
  const origLen = SVGTextContentElement.prototype.getComputedTextLength;
  SVGTextContentElement.prototype.getComputedTextLength = makeNative(function getComputedTextLength() {{
    const raw = origLen.apply(this, arguments);
    const delta = ((hashWithSeed({seed}, Math.round(raw * 100) + 17) / 4294967295) - 0.5) * 0.002;
    return raw + delta;
  }}, 'getComputedTextLength', origLen);
}}
if (typeof SVGGraphicsElement !== 'undefined' && SVGGraphicsElement.prototype.getBBox) {{
  const origBBox = SVGGraphicsElement.prototype.getBBox;
  SVGGraphicsElement.prototype.getBBox = makeNative(function getBBox() {{
    const box = origBBox.apply(this, arguments);
    if (box && typeof box.width === 'number') {{
      const delta = ((hashWithSeed({seed}, Math.round(box.width * 100) + 31) / 4294967295) - 0.5) * 0.002;
      try {{
        Object.defineProperty(box, 'width', {{ value: box.width + delta, configurable: true }});
      }} catch (_) {{}}
    }}
    return box;
  }}, 'getBBox', origBBox);
}}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_storage_quota(out: &mut String, os: OsType, storage_quota_gb: Option<u64>) {
    let quota_bytes: u64 = storage_quota_gb.map_or_else(
        || {
            if os.is_mobile() {
                MOBILE_STORAGE_QUOTA_BYTES
            } else {
                DESKTOP_STORAGE_QUOTA_BYTES
            }
        },
        |gb| gb.saturating_mul(STORAGE_QUOTA_UNIT_BYTES),
    );
    let _ = writeln!(
        out,
        r"  // 22. StorageManager Quota (non-incognito realistic capacity)
  try {{
if (typeof StorageManager !== 'undefined' && StorageManager.prototype.estimate) {{
  const origEstimate = StorageManager.prototype.estimate;
  StorageManager.prototype.estimate = makeNative(function estimate() {{
    return origEstimate.apply(this, arguments).then((res) => {{
      if (!res || typeof res.quota !== 'number' || res.quota < 2147483648) {{
        return Object.assign({{}}, res || {{}}, {{ quota: {quota_bytes} }});
      }}
      return res;
    }});
  }}, 'estimate', origEstimate);
}}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_timezone_offset(out: &mut String, timezone: Option<&str>) {
    let Some(tz) = timezone else {
        return;
    };
    let tz_js = js_str(tz);
    let _ = writeln!(
        out,
        r"  // 28. DST-aware Date.prototype.getTimezoneOffset() alignment
  try {{
const targetTz = {tz_js};
const origGetOffset = Date.prototype.getTimezoneOffset;
const fmt = new Intl.DateTimeFormat('en-US', {{
  timeZone: targetTz,
  year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', second: '2-digit',
  hour12: false
}});
Date.prototype.getTimezoneOffset = makeNative(function getTimezoneOffset() {{
  try {{
    const ms = this.getTime();
    if (!Number.isFinite(ms)) return origGetOffset.call(this);
    const parts = {{}};
    for (const p of fmt.formatToParts(this)) parts[p.type] = p.value;
    const asUtc = Date.UTC(
      Number(parts.year), Number(parts.month) - 1, Number(parts.day),
      Number(parts.hour) % 24, Number(parts.minute), Number(parts.second)
    );
    return Math.round((ms - asUtc) / 60000);
  }} catch (_) {{
    return origGetOffset.call(this);
  }}
}}, 'getTimezoneOffset', origGetOffset);
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_history_length_guard(out: &mut String, history_min_length: u32) {
    let min_len = history_min_length.max(1);
    let _ = writeln!(
        out,
        r"  // 30. History.length Fresh-Tab Masking
  try {{
if (typeof History !== 'undefined') {{
  const lenDesc = Object.getOwnPropertyDescriptor(History.prototype, 'length');
  if (lenDesc && lenDesc.get) {{
    Object.defineProperty(History.prototype, 'length', {{
      get: makeNative(function length() {{
        const raw = lenDesc.get.call(this);
        return raw < {min_len} ? {min_len} : raw;
      }}, 'get length', lenDesc.get),
      configurable: true
    }});
  }}
}}
  }} catch (_) {{}}
",
    );
}

pub(super) fn push_pointer_capabilities(out: &mut String, os: OsType) {
    let is_mobile = os.is_mobile();
    let _ = writeln!(
        out,
        r"  // 37. Pointer & Hover Media Query Capabilities
  try {{
const isMobile = {is_mobile};
if (typeof window.matchMedia === 'function') {{
  const origMm = window.matchMedia;
  window.matchMedia = makeNative(function matchMedia(query) {{
    const mql = origMm.apply(this, arguments);
    const q = String(query || '').toLowerCase();
    let ov = null;
    if (q.includes('pointer: fine') || q.includes('any-pointer: fine')) ov = !isMobile;
    else if (q.includes('pointer: coarse') || q.includes('any-pointer: coarse')) ov = isMobile;
    else if (q.includes('hover: hover') || q.includes('any-hover: hover')) ov = !isMobile;
    else if (q.includes('hover: none') || q.includes('any-hover: none')) ov = isMobile;
    if (ov !== null) {{
      try {{ Object.defineProperty(mql, 'matches', {{ get: () => ov, configurable: true }}); }} catch (_) {{}}
    }}
    return mql;
  }}, 'matchMedia', origMm);
}}
  }} catch (_) {{}}
",
    );
}
