use std::fmt::Write as _;

use super::resolve::ScriptParams;
use crate::client::script::guards::{js_json, js_num, js_str};
use crate::identity::fingerprint::{BrowserType, OsType};

const JS_SEED_U32_MASK: u64 = 0xffff_ffff;

pub(super) fn push_fonts_and_measure_text(params: &ScriptParams<'_>, out: &mut String) {
    let _ = writeln!(
        out,
        r"  // 5c. FontFaceSet shield and CanvasRenderingContext2D.measureText jitter
  try {{
    const canvasSeed = ({canvas_seed} >>> 0);
    const canvasDensity = {canvas_density};
    const allowedFonts = new Set({fonts_json});
    const genericFonts = new Set(['serif', 'sans-serif', 'monospace', 'cursive', 'fantasy',
      'system-ui', 'ui-serif', 'ui-sans-serif', 'ui-monospace', 'ui-rounded', 'math', 'emoji', 'fangsong']);
    const fontSizeToken = /^(?:(?:\d+(?:\.\d+)?|\.\d+)(?:px|pt|pc|em|ex|ch|rem|vw|vh|vmin|vmax|cm|mm|in|q|%)|(?:xx-small|x-small|small|medium|large|x-large|xx-large|xxx-large|smaller|larger))(?:\/\S*)?$/i;
    const parseFontFamily = (spec) => {{
      if (typeof spec !== 'string') return '';
      const first = spec.split(',')[0].replace(/['\x22]/g, '').trim();
      const tokens = first.split(/\s+/);
      for (let i = 0; i < tokens.length - 1; i++) {{
        if (fontSizeToken.test(tokens[i])) return tokens.slice(i + 1).join(' ');
      }}
      return first;
    }};
    const fontAllowed = (family) => allowedFonts.size === 0 || allowedFonts.has(family) || genericFonts.has(family.toLowerCase());

    if (allowedFonts.size > 0 && typeof FontFaceSet !== 'undefined') {{
      const origCheck = FontFaceSet.prototype.check;
      FontFaceSet.prototype.check = makeNative(function check(spec) {{
        return fontAllowed(parseFontFamily(spec));
      }}, 'check', origCheck);
    }}

    if (typeof CanvasRenderingContext2D !== 'undefined') {{
      const origMeasureText = CanvasRenderingContext2D.prototype.measureText;
      CanvasRenderingContext2D.prototype.measureText = makeNative(function measureText(text) {{
        const family = parseFontFamily(this.font);
        let metrics;
        if (family && !fontAllowed(family)) {{
          const saved = this.font;
          try {{
            this.font = this.font.replace(family, 'sans-serif');
            metrics = origMeasureText.apply(this, arguments);
          }} finally {{
            this.font = saved;
          }}
        }} else {{
          metrics = origMeasureText.apply(this, arguments);
        }}
        if (canvasDensity <= 0 || !metrics) return metrics;
        const h = hashString(canvasSeed, String(text) + '|' + String(this.font));
        const delta = ((h / 4294967296) - 0.5) * 2e-4;
        const wrapped = typeof TextMetrics !== 'undefined' ? Object.create(TextMetrics.prototype) : {{}};
        const props = ['width', 'actualBoundingBoxLeft', 'actualBoundingBoxRight',
          'actualBoundingBoxAscent', 'actualBoundingBoxDescent',
          'fontBoundingBoxAscent', 'fontBoundingBoxDescent',
          'alphabeticBaseline', 'emHeightAscent', 'emHeightDescent',
          'hangingBaseline', 'ideographicBaseline'];
        for (const prop of props) {{
          if (prop in metrics) {{
            const val = metrics[prop];
            const adjusted = (prop === 'width' || prop === 'actualBoundingBoxLeft' || prop === 'actualBoundingBoxRight')
              ? val + delta
              : val;
            Object.defineProperty(wrapped, prop, {{ value: adjusted, enumerable: true, configurable: true }});
          }}
        }}
        return wrapped;
      }}, 'measureText', origMeasureText);
    }}
  }} catch (_) {{}}
",
        canvas_seed = params.canvas_seed & JS_SEED_U32_MASK,
        canvas_density = params.canvas_density,
        fonts_json = params.fonts_json,
    );
}

pub(super) fn push_webgl_parameters(params: &ScriptParams<'_>, out: &mut String) {
    let graphics = &params.graphics;
    let webgl = &graphics.webgl_params;
    let unmasked_vendor = js_str(graphics.unmasked_vendor);
    let unmasked_renderer = js_str(graphics.unmasked_renderer);
    let (vendor_str, renderer_str, glsl1_str, glsl2_str) = match params.browser {
        BrowserType::Firefox => (
            js_str("Mozilla"),
            js_str("Mozilla"),
            js_str("WebGL GLSL ES 1.0"),
            js_str("WebGL GLSL ES 3.00"),
        ),
        BrowserType::Safari | BrowserType::MobileSafari => (
            js_str(&webgl.vendor),
            js_str(&webgl.renderer),
            js_str("WebGL GLSL ES 1.0"),
            js_str("WebGL GLSL ES 3.00"),
        ),
        BrowserType::Chromium => (
            js_str(&webgl.vendor),
            js_str(&webgl.renderer),
            js_str("WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)"),
            js_str("WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)"),
        ),
    };
    let max_viewport_dims_json = js_json(&webgl.max_viewport_dims, "[16384,16384]");
    let line_width_json = js_json(&webgl.aliased_line_width_range, "[1.0,1.0]");
    let point_size_json = js_json(&webgl.aliased_point_size_range, "[1.0,1024.0]");

    let _ = writeln!(
        out,
        r"  // 6. WebGL 1 & 2 parameter tables
  try {{
    const unmaskedVendor = {unmasked_vendor};
    const unmaskedRenderer = {unmasked_renderer};
    const maxViewportDims = new Int32Array({max_viewport_dims_json});
    const lineWidthRange = new Float32Array({line_width_json});
    const pointSizeRange = new Float32Array({point_size_json});

    const patchWebGLParams = (proto, isWebGL2) => {{
      if (!proto) return;
      const origGetParameter = proto.getParameter;
      proto.getParameter = makeNative(function getParameter(param) {{
        switch (param) {{
          case 37445: return unmaskedVendor;
          case 37446: return unmaskedRenderer;
          case 7936: return {vendor_str};
          case 7937: return {renderer_str};
          case 35724: return isWebGL2 ? {glsl2_str} : {glsl1_str};
          case 3379: return {max_tex};
          case 34076: return {max_cube};
          case 34024: return {max_rb};
          case 3386: return maxViewportDims;
          case 33902: return lineWidthRange;
          case 33901: return pointSizeRange;
          case 34921: return {max_attribs};
          case 36347: return {max_v_uniform};
          case 36348: return {max_varying};
          case 36349: return {max_f_uniform};
          case 35661: return {max_combined_tex};
          case 35660: return {max_v_tex};
          case 34930: return {max_tex_units};
          case 3414: return 24;
          case 3415: return 8;
          case 32883: return {max_3d};
          case 35071: return {max_array_layers};
          case 36063: return {max_color_att};
          case 34852: return {max_draw_buf};
          case 35375: return {max_ubo_bindings};
          case 35376: return {max_ubo_size};
          case 35380: return {ubo_align};
          case 37154: return {max_v_out};
          case 37157: return {max_f_in};
          case 35076: return {min_texel};
          case 35077: return {max_texel};
          case 37155: return {max_tf};
          default: return origGetParameter.apply(this, arguments);
        }}
      }}, 'getParameter', origGetParameter);
    }};

    if (globalThis.WebGLRenderingContext) patchWebGLParams(WebGLRenderingContext.prototype, false);
    if (globalThis.WebGL2RenderingContext) patchWebGLParams(WebGL2RenderingContext.prototype, true);
  }} catch (_) {{}}
",
        max_tex = webgl.max_texture_size,
        max_cube = webgl.max_cube_map_texture_size,
        max_rb = webgl.max_renderbuffer_size,
        max_attribs = webgl.max_vertex_attribs,
        max_v_uniform = webgl.max_vertex_uniform_vectors,
        max_varying = webgl.max_varying_vectors,
        max_f_uniform = webgl.max_fragment_uniform_vectors,
        max_combined_tex = webgl.max_combined_texture_image_units,
        max_v_tex = webgl.max_vertex_texture_image_units,
        max_tex_units = webgl.max_texture_image_units,
        max_3d = webgl.max_3d_texture_size,
        max_array_layers = webgl.max_array_texture_layers,
        max_color_att = webgl.max_color_attachments,
        max_draw_buf = webgl.max_draw_buffers,
        max_ubo_bindings = webgl.max_uniform_buffer_bindings,
        max_ubo_size = webgl.max_uniform_block_size,
        ubo_align = webgl.uniform_buffer_offset_alignment,
        max_v_out = webgl.max_vertex_output_components,
        max_f_in = webgl.max_fragment_input_components,
        min_texel = webgl.min_program_texel_offset,
        max_texel = webgl.max_program_texel_offset,
        max_tf = webgl.max_transform_feedback_separate_components,
    );
}

pub(super) fn push_webgl_extras(params: &ScriptParams<'_>, out: &mut String) {
    let _ = writeln!(
        out,
        r"  // 6b. WebGL extensions, shader precision, and readPixels LSB jitter
  try {{
    const extensions = {extensions_json};
    const allowedLower = extensions.map((e) => e.toLowerCase());
    const glSeed = ({canvas_seed} >>> 0);
    const glJitterEnabled = {gl_jitter};

    const patchWebGLExtras = (proto) => {{
      if (!proto) return;
      if (extensions.length > 0) {{
        const origSupported = proto.getSupportedExtensions;
        proto.getSupportedExtensions = makeNative(function getSupportedExtensions() {{
          return extensions.slice();
        }}, 'getSupportedExtensions', origSupported);
        const origGetExtension = proto.getExtension;
        proto.getExtension = makeNative(function getExtension(name) {{
          if (allowedLower.indexOf(String(name).toLowerCase()) === -1) return null;
          return origGetExtension.apply(this, arguments);
        }}, 'getExtension', origGetExtension);
      }}

      const origPrecision = proto.getShaderPrecisionFormat;
      if (origPrecision) {{
        proto.getShaderPrecisionFormat = makeNative(function getShaderPrecisionFormat(shaderType, precisionType) {{
          const res = origPrecision.apply(this, arguments);
          if (res && res.precision !== undefined) {{
            return {{ rangeMin: res.rangeMin, rangeMax: res.rangeMax, precision: res.precision }};
          }}
          return {{ rangeMin: 127, rangeMax: 127, precision: 23 }};
        }}, 'getShaderPrecisionFormat', origPrecision);
      }}

      const origReadPixels = proto.readPixels;
      if (glJitterEnabled && origReadPixels) {{
        proto.readPixels = makeNative(function readPixels(x, y, w, h, format, type, pixels) {{
          origReadPixels.apply(this, arguments);
          if (pixels && (pixels instanceof Uint8Array || pixels instanceof Uint8ClampedArray)) {{
            const base = (Math.floor(Number(y)) || 0) * 65536 + (Math.floor(Number(x)) || 0);
            for (let i = 0; i < pixels.length; i += 4) {{
              if (hashWithSeed(glSeed, base + i) % 8 === 0) {{
                pixels[i] ^= 1;
              }}
            }}
          }}
        }}, 'readPixels', origReadPixels);
      }}
    }};

    if (window.WebGLRenderingContext) patchWebGLExtras(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) patchWebGLExtras(WebGL2RenderingContext.prototype);
  }} catch (_) {{}}
",
        extensions_json = params.graphics.extensions_json,
        canvas_seed = params.canvas_seed & JS_SEED_U32_MASK,
        gl_jitter = params.canvas_density > 0,
    );
}

pub(super) fn push_webgpu(params: &ScriptParams<'_>, out: &mut String) {
    let graphics = &params.graphics;
    let vendor = js_str(&graphics.webgpu.vendor);
    let arch = js_str(&graphics.webgpu.architecture);
    let desc = js_str(&graphics.webgpu.description);
    let features_json = js_json(&graphics.webgpu.features, "[]");
    let limits_json = js_json(&graphics.webgpu.limits, "{}");
    let adapterless = params.os == OsType::Linux && graphics.webgpu.vendor != "intel";

    let _ = writeln!(
        out,
        r"  // 7. WebGPU GPUAdapter.prototype.info, GPUAdapterInfo, and limits
  try {{
    const webgpuLimits = {limits_json};
    const webgpuFeatures = new Set({features_json});
    const adapterless = {adapterless};
    const adapterInfo = {{
      vendor: {vendor},
      architecture: {arch},
      device: '',
      description: {desc}
    }};

    if (typeof GPUAdapterInfo !== 'undefined') {{
      defineGetter(GPUAdapterInfo.prototype, 'vendor', () => adapterInfo.vendor);
      defineGetter(GPUAdapterInfo.prototype, 'architecture', () => adapterInfo.architecture);
      defineGetter(GPUAdapterInfo.prototype, 'device', () => adapterInfo.device);
      defineGetter(GPUAdapterInfo.prototype, 'description', () => adapterInfo.description);
    }}

    if (typeof GPUAdapter !== 'undefined') {{
      defineGetter(GPUAdapter.prototype, 'info', () => adapterInfo);
      if (GPUAdapter.prototype.requestAdapterInfo) {{
        const origReqInfo = GPUAdapter.prototype.requestAdapterInfo;
        GPUAdapter.prototype.requestAdapterInfo = makeNative(function requestAdapterInfo() {{
          return Promise.resolve(adapterInfo);
        }}, 'requestAdapterInfo', origReqInfo);
      }}
    }}

    const gpuProto = typeof GPU !== 'undefined'
      ? GPU.prototype
      : (navigator.gpu ? Object.getPrototypeOf(navigator.gpu) : null);
    if (gpuProto && gpuProto.requestAdapter) {{
      const origRequestAdapter = gpuProto.requestAdapter;
      gpuProto.requestAdapter = makeNative(function requestAdapter() {{
        if (adapterless) return Promise.resolve(null);
        return origRequestAdapter.apply(this, arguments).then((realAdapter) => {{
          if (realAdapter) return realAdapter;
          const mockAdapter = typeof GPUAdapter !== 'undefined' ? Object.create(GPUAdapter.prototype) : {{}};
          Object.defineProperties(mockAdapter, {{
            features: {{ value: webgpuFeatures, enumerable: true, configurable: true }},
            limits: {{ value: webgpuLimits, enumerable: true, configurable: true }},
            isFallbackAdapter: {{ value: false, enumerable: true, configurable: true }},
            info: {{ value: adapterInfo, enumerable: true, configurable: true }},
            requestAdapterInfo: {{
              value: makeNative(() => Promise.resolve(adapterInfo), 'requestAdapterInfo'),
              configurable: true
            }}
          }});
          return mockAdapter;
        }});
      }}, 'requestAdapter', origRequestAdapter);
    }}
  }} catch (_) {{}}
"
    );
}

pub(super) fn push_audio_context(params: &ScriptParams<'_>, out: &mut String) {
    let audio = &params.audio;
    let _ = writeln!(
        out,
        r"  // 8. Web Audio API context metadata (sampleRate, latency, compressor, maxChannelCount)
  try {{
    const patchAudioContext = (AudioCtx, patchSampleRate) => {{
      if (!AudioCtx || !AudioCtx.prototype) return;
      if (patchSampleRate) {{
        defineGetter(AudioCtx.prototype, 'sampleRate', () => {sample_rate});
      }}
      defineGetter(AudioCtx.prototype, 'baseLatency', () => {base_latency});
      defineGetter(AudioCtx.prototype, 'outputLatency', () => {output_latency});
      const origCreateCompressor = AudioCtx.prototype.createDynamicsCompressor;
      if (origCreateCompressor) {{
        AudioCtx.prototype.createDynamicsCompressor = makeNative(function createDynamicsCompressor() {{
          const node = origCreateCompressor.apply(this, arguments);
          try {{
            node.threshold.value = {comp_thresh};
            node.knee.value = {comp_knee};
            node.ratio.value = {comp_ratio};
            node.attack.value = {comp_attack};
            node.release.value = {comp_release};
          }} catch (_) {{}}
          return node;
        }}, 'createDynamicsCompressor', origCreateCompressor);
      }}
    }};

    if (window.AudioContext) patchAudioContext(AudioContext, true);
    if (window.webkitAudioContext) patchAudioContext(webkitAudioContext, true);
    if (window.OfflineAudioContext) patchAudioContext(OfflineAudioContext, false);
    if (typeof AudioDestinationNode !== 'undefined') {{
      defineGetter(AudioDestinationNode.prototype, 'maxChannelCount', () => {channels});
    }}
  }} catch (_) {{}}
",
        sample_rate = audio.sample_rate,
        base_latency = js_num(audio.base_latency),
        output_latency = js_num(audio.output_latency),
        channels = audio.max_channel_count,
        comp_thresh = js_num(f64::from(audio.compressor.threshold)),
        comp_knee = js_num(f64::from(audio.compressor.knee)),
        comp_ratio = js_num(f64::from(audio.compressor.ratio)),
        comp_attack = js_num(f64::from(audio.compressor.attack)),
        comp_release = js_num(f64::from(audio.compressor.release)),
    );
}

pub(super) fn push_audio_signal_noise(params: &ScriptParams<'_>, out: &mut String) {
    if !params.audio_noise_enabled {
        return;
    }
    let _ = writeln!(
        out,
        r"  // 8b. Web Audio signal noise (AudioBuffer.getChannelData / copyFromChannel & AnalyserNode)
  try {{
    const audioSeed = ({audio_seed} >>> 0);
    const audioNoise = (index) => hashWithSeed(audioSeed, index) / 4294967296 - 0.5;

    if (window.OfflineAudioContext && OfflineAudioContext.prototype.startRendering) {{
      const origStartRendering = OfflineAudioContext.prototype.startRendering;
      OfflineAudioContext.prototype.startRendering = makeNative(function startRendering() {{
        return origStartRendering.apply(this, arguments).then((buffer) => {{
          if (buffer && buffer.getChannelData) buffer.getChannelData(0);
          return buffer;
        }});
      }}, 'startRendering', origStartRendering);
    }}

    if (window.AudioBuffer) {{
      const perturbedBuffers = new WeakSet();
      const origGetChannelData = AudioBuffer.prototype.getChannelData;
      const origCopyFromChannel = AudioBuffer.prototype.copyFromChannel;
      AudioBuffer.prototype.getChannelData = makeNative(function getChannelData(channel) {{
        const data = origGetChannelData.apply(this, arguments);
        if (!perturbedBuffers.has(data.buffer)) {{
          perturbedBuffers.add(data.buffer);
          const offset = (Number(channel) || 0) * 100003;
          for (let i = 0; i < data.length; i += 100) {{
            data[i] += audioNoise(i + offset) * 1e-7;
          }}
        }}
        return data;
      }}, 'getChannelData', origGetChannelData);

      if (origCopyFromChannel) {{
        AudioBuffer.prototype.copyFromChannel = makeNative(function copyFromChannel(destination, channel) {{
          this.getChannelData(channel);
          return origCopyFromChannel.apply(this, arguments);
        }}, 'copyFromChannel', origCopyFromChannel);
      }}
    }}

    if (window.AnalyserNode) {{
      const origFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
      if (origFloatFreq) {{
        AnalyserNode.prototype.getFloatFrequencyData = makeNative(function getFloatFrequencyData(array) {{
          origFloatFreq.apply(this, arguments);
          for (let i = 0; i < array.length; i++) array[i] += audioNoise(i) * 0.0002;
        }}, 'getFloatFrequencyData', origFloatFreq);
      }}
      const origByteFreq = AnalyserNode.prototype.getByteFrequencyData;
      if (origByteFreq) {{
        AnalyserNode.prototype.getByteFrequencyData = makeNative(function getByteFrequencyData(array) {{
          origByteFreq.apply(this, arguments);
          for (let i = 0; i < array.length; i += 4) {{
            if (array[i] > 0) {{
              const delta = (hashWithSeed(audioSeed, i + 1009) % 3) - 1;
              array[i] = Math.max(0, Math.min(255, array[i] + delta));
            }}
          }}
        }}, 'getByteFrequencyData', origByteFreq);
      }}
      const origFloatTime = AnalyserNode.prototype.getFloatTimeDomainData;
      if (origFloatTime) {{
        AnalyserNode.prototype.getFloatTimeDomainData = makeNative(function getFloatTimeDomainData(array) {{
          origFloatTime.apply(this, arguments);
          for (let i = 0; i < array.length; i += 4) array[i] += audioNoise(i + 3001) * 1e-6;
        }}, 'getFloatTimeDomainData', origFloatTime);
      }}
      const origByteTime = AnalyserNode.prototype.getByteTimeDomainData;
      if (origByteTime) {{
        AnalyserNode.prototype.getByteTimeDomainData = makeNative(function getByteTimeDomainData(array) {{
          origByteTime.apply(this, arguments);
          for (let i = 0; i < array.length; i += 4) {{
            const delta = (hashWithSeed(audioSeed, i + 5003) % 3) - 1;
            array[i] = Math.max(0, Math.min(255, array[i] + delta));
          }}
        }}, 'getByteTimeDomainData', origByteTime);
      }}
    }}
  }} catch (_) {{}}
",
        audio_seed = params.audio_seed & JS_SEED_U32_MASK,
    );
}
