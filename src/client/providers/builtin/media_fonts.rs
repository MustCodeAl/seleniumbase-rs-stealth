use super::super::{EvasionContext, EvasionProvider};
use super::shared::{quoted, render};
use crate::identity::fingerprint::{Dimension, Fingerprint};

const PRIORITY_FONTS: i32 = 78;
const PRIORITY_SPEECH: i32 = 80;
const PRIORITY_MEDIA_CODECS: i32 = 90;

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
@LOCAL_FONTS@
})();"##,
            &[
                ("FONTS", &set),
                (
                    "LOCAL_FONTS",
                    super::surfaces::query_local_fonts_snippet(
                        ctx.fingerprint.browser_type(),
                        ctx.fingerprint.os_type(),
                    ),
                ),
            ],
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
