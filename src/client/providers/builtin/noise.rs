use super::super::{EvasionContext, EvasionProvider};
use super::shared::{NOISE_HASH, render};
use crate::client::shared::fresh_entropy;
use crate::identity::fingerprint::{
    AUDIO_SEED_MASK, AudioNoise, CanvasNoise, Dimension, Fingerprint,
};

const PRIORITY_CANVAS_NOISE: i32 = 55;
const PRIORITY_AUDIO_NOISE: i32 = 60;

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
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        Some(render_canvas_noise(ctx, CanvasScope::OffscreenOnly))
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        Some(render_canvas_noise(ctx, CanvasScope::WindowAndOffscreen))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CanvasScope {
    WindowAndOffscreen,
    OffscreenOnly,
}

const DOM_CANVAS_PATCH_JS: &str = r##"  if (typeof HTMLCanvasElement !== 'undefined' && typeof CanvasRenderingContext2D !== 'undefined' && typeof Document !== 'undefined') {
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
"##;

fn render_canvas_noise(ctx: &EvasionContext<'_>, scope: CanvasScope) -> String {
    let mode = ctx.fingerprint.policy().canvas_noise;
    let seed = if mode == CanvasNoise::Random {
        ctx.seed ^ fresh_entropy()
    } else {
        ctx.seed
    };
    render(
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
@DOM_PATCH@  const origOffscreenGetImageData = typeof OffscreenCanvasRenderingContext2D !== 'undefined'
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
            (
                "DOM_PATCH",
                match scope {
                    CanvasScope::WindowAndOffscreen => DOM_CANVAS_PATCH_JS,
                    CanvasScope::OffscreenOnly => "",
                },
            ),
        ],
    )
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
        if !ctx.fingerprint.is_masked(Dimension::Audio) {
            let sr = ctx.fingerprint.audio_sample_rate()?;
            return Some(render(
                r##"(function () {
  @SB@
  if (window.AudioContext) {
    try { sb.getter(AudioContext.prototype, 'sampleRate', function () { return @SAMPLE_RATE@; }); } catch (e) {}
  }
})();"##,
                &[("SAMPLE_RATE", &sr.to_string())],
            ));
        }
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
