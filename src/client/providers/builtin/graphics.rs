use super::super::{EvasionContext, EvasionProvider};
use super::shared::{NOISE_HASH, quoted, render};
use crate::client::shared::fresh_entropy;
use crate::identity::fingerprint::{
    BrowserType, CanvasNoise, Dimension, Fingerprint, OsType, gpu_architecture, gpu_maker,
    is_mobile_gpu,
};

const PRIORITY_WEBGL: i32 = 50;
const PRIORITY_WEBGPU: i32 = 51;
const COMPACT_MAX_VERTEX_UNIFORM_VECTORS: u32 = 1024;
const DESKTOP_MAX_VERTEX_UNIFORM_VECTORS: u32 = 4096;
const COMPACT_MAX_COMBINED_TEX_UNITS: u32 = 32;
const DESKTOP_MAX_COMBINED_TEX_UNITS: u32 = 80;
const MOBILE_MAX_TEXTURE_SIZE: u32 = 8192;
const DESKTOP_MAX_TEXTURE_SIZE: u32 = 16384;

/// The WebGL extensions of the desktop texture-compression formats. A phone GPU
/// compresses textures with ETC and ASTC, so a persona that names one lists none
/// of these (Chrome also lists the S3TC one under its `WEBKIT_` alias).
const DESKTOP_COMPRESSION_EXTENSIONS: [&str; 5] = [
    "WEBGL_compressed_texture_s3tc",
    "WEBKIT_WEBGL_compressed_texture_s3tc",
    "WEBGL_compressed_texture_s3tc_srgb",
    "EXT_texture_compression_bptc",
    "EXT_texture_compression_rgtc",
];

/// What `WebglProvider` adds to its `patch` function for a phone GPU: the
/// extension list without the names in `@HIDDEN@`, and `null` from
/// `getExtension` for them (the name match is case-insensitive, as the
/// browser's).
const HIDE_EXTENSIONS_JS: &str = r##"
    const hidden = @HIDDEN@;
    const hiddenLower = hidden.map(function (name) { return name.toLowerCase(); });
    const listed = context.prototype.getSupportedExtensions;
    context.prototype.getSupportedExtensions = sb.native(function getSupportedExtensions() {
      const list = listed.apply(this, arguments);
      return Array.isArray(list) ? list.filter(function (name) { return hidden.indexOf(name) === -1; }) : list;
    }, 'getSupportedExtensions', listed);
    const asked = context.prototype.getExtension;
    context.prototype.getExtension = sb.native(function getExtension(name) {
      if (hiddenLower.indexOf(String(name).toLowerCase()) !== -1) { return null; }
      return asked.apply(this, arguments);
    }, 'getExtension', asked);"##;

/// Overrides WebGL `UNMASKED_VENDOR_WEBGL` / `UNMASKED_RENDERER_WEBGL`.
///
/// The fingerprint's optional GPU vendor and renderer ids are not emitted: no
/// browser API shows them to a page, and a property to carry them would only
/// be one more thing to find.
///
/// When the renderer names a phone GPU (`Adreno`, `Mali`, `PowerVR`), the
/// provider also drops the desktop texture-compression extensions (S3TC, BPTC,
/// RGTC) from `getSupportedExtensions()` and makes `getExtension` answer `null`
/// for them, so the extension list agrees with the renderer.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebglProvider;

impl EvasionProvider for WebglProvider {
    fn name(&self) -> &str {
        "webgl"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WEBGL
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.script(ctx)
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Graphics)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let webgl = ctx.fingerprint.webgl().value();
        let literal = |given: Option<&str>| given.map_or_else(|| "null".to_owned(), quoted);
        let vendor = literal(webgl.and_then(|gl| gl.vendor.as_deref()));
        let renderer = literal(webgl.and_then(|gl| gl.renderer.as_deref()));
        let phone = webgl
            .and_then(|gl| gl.renderer.as_deref())
            .is_some_and(is_mobile_gpu);
        let is_apple_gpu = webgl.is_some_and(|gl| {
            gl.renderer
                .as_deref()
                .is_some_and(|r| gpu_maker(r) == Some("apple"))
                || gl
                    .vendor
                    .as_deref()
                    .is_some_and(|v| gpu_maker(v) == Some("apple"))
        });
        let compact_caps = phone || is_apple_gpu || ctx.fingerprint.os_type().is_mobile();
        let max_vertex_uniform_vectors: u32 = if compact_caps {
            COMPACT_MAX_VERTEX_UNIFORM_VECTORS
        } else {
            DESKTOP_MAX_VERTEX_UNIFORM_VECTORS
        };
        let max_combined_tex_units: u32 = if compact_caps {
            COMPACT_MAX_COMBINED_TEX_UNITS
        } else {
            DESKTOP_MAX_COMBINED_TEX_UNITS
        };
        let default_max_tex = if phone {
            MOBILE_MAX_TEXTURE_SIZE
        } else {
            DESKTOP_MAX_TEXTURE_SIZE
        };
        let max_tex = webgl
            .and_then(|gl| gl.max_texture_size)
            .unwrap_or(default_max_tex);
        let custom_extensions = webgl.map(|gl| gl.extensions.as_slice()).unwrap_or_default();
        let device_class = if phone {
            WebglDeviceClass::Mobile
        } else {
            WebglDeviceClass::Desktop
        };
        let extensions = webgl_extensions_js(custom_extensions, device_class);
        let (gl_vendor, gl_renderer, glsl1, glsl2) = match ctx.fingerprint.browser_type() {
            BrowserType::Firefox => (
                quoted("Mozilla"),
                quoted("Mozilla"),
                quoted("WebGL GLSL ES 1.0"),
                quoted("WebGL GLSL ES 3.00"),
            ),
            BrowserType::Safari | BrowserType::MobileSafari => (
                quoted("WebKit"),
                quoted("WebKit WebGL"),
                quoted("WebGL GLSL ES 1.0"),
                quoted("WebGL GLSL ES 3.00"),
            ),
            BrowserType::Chromium => (
                quoted("WebKit"),
                quoted("WebKit WebGL"),
                quoted("WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)"),
                quoted("WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.00 Chromium)"),
            ),
        };
        let (noise_setup, read_pixels_patch) = webgl_read_pixels_js(ctx);

        Some(render(
            r##"(function () {
  @SB@
  const vendor = @VENDOR@;
  const renderer = @RENDERER@;
  const maxTex = @MAX_TEX@;
  const maxVertexUniformVectors = @MAX_VERTEX_UNIFORM_VECTORS@;
  const maxCombinedTexUnits = @MAX_COMBINED_TEX_UNITS@;
@NOISE_SETUP@
  function patch(context, isWebGL2) {
    if (!context || !context.prototype) { return; }
    const original = context.prototype.getParameter;
    context.prototype.getParameter = sb.native(function getParameter(parameter) {
      if (parameter === 37445 && vendor !== null) { return vendor; }
      if (parameter === 37446 && renderer !== null) { return renderer; }
      if (parameter === 7936) { return @GL_VENDOR@; }
      if (parameter === 7937) { return @GL_RENDERER@; }
      if (parameter === 35724) {
        return isWebGL2 ? @GLSL2@ : @GLSL1@;
      }
      if (parameter === 3379 || parameter === 34024 || parameter === 34076) { return maxTex; }
      if (parameter === 3386) { return new Int32Array([maxTex, maxTex]); }
      if (parameter === 34921) { return 16; }
      if (parameter === 34930) { return 32; }
      if (parameter === 34929 || parameter === 34931) { return 16; }
      if (parameter === 35661) { return maxCombinedTexUnits; }
      if (parameter === 36347) { return maxVertexUniformVectors; }
      if (parameter === 36348) { return 30; }
      if (parameter === 36349) { return 1024; }
      if (parameter === 33902) { return new Float32Array([1, 1]); }
      if (parameter === 33901) { return new Float32Array([1, 1024]); }
      if (parameter === 3414) { return 24; }
      if (parameter === 3415) { return 8; }
      if (parameter === 34047) { return 4294967295; }
      if (isWebGL2) {
        if (parameter === 32883 || parameter === 35071) { return 2048; }
        if (parameter === 36063 || parameter === 34852) { return 8; }
        if (parameter === 35380) { return 256; }
        if (parameter === 35376 || parameter === 35377) { return 65536; }
        if (parameter === 35375) { return 84; }
        if (parameter === 37154 || parameter === 37157) { return 64; }
        if (parameter === 35076) { return -8; }
        if (parameter === 35077) { return 7; }
      }
      return original.apply(this, arguments);
    }, 'getParameter', original);
    const origPrecision = context.prototype.getShaderPrecisionFormat;
    context.prototype.getShaderPrecisionFormat = sb.native(function getShaderPrecisionFormat(shaderType, precisionType) {
      const res = origPrecision.apply(this, arguments);
      if (res && res.precision !== undefined) {
        return { rangeMin: res.rangeMin, rangeMax: res.rangeMax, precision: res.precision };
      }
      return { rangeMin: 127, rangeMax: 127, precision: 23 };
    }, 'getShaderPrecisionFormat', origPrecision);@READ_PIXELS@@EXTENSIONS@
  }
  patch(globalThis.WebGLRenderingContext, false);
  patch(globalThis.WebGL2RenderingContext, true);
})();"##,
            &[
                ("VENDOR", &vendor),
                ("RENDERER", &renderer),
                ("GL_VENDOR", &gl_vendor),
                ("GL_RENDERER", &gl_renderer),
                ("GLSL1", &glsl1),
                ("GLSL2", &glsl2),
                ("MAX_TEX", &max_tex.to_string()),
                (
                    "MAX_VERTEX_UNIFORM_VECTORS",
                    &max_vertex_uniform_vectors.to_string(),
                ),
                (
                    "MAX_COMBINED_TEX_UNITS",
                    &max_combined_tex_units.to_string(),
                ),
                ("NOISE_SETUP", &noise_setup),
                ("READ_PIXELS", read_pixels_patch),
                ("EXTENSIONS", &extensions),
            ],
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WebglDeviceClass {
    Desktop,
    Mobile,
}

fn webgl_extensions_js(custom_extensions: &[String], device: WebglDeviceClass) -> String {
    if !custom_extensions.is_empty() {
        let list = custom_extensions
            .iter()
            .map(|n| quoted(n))
            .collect::<Vec<_>>()
            .join(", ");
        return format!(
            r#"
    const allowedExts = [{list}];
    const allowedLower = allowedExts.map(function (n) {{ return n.toLowerCase(); }});
    context.prototype.getSupportedExtensions = sb.native(function getSupportedExtensions() {{
      return allowedExts.slice();
    }}, 'getSupportedExtensions');
    const askedExt = context.prototype.getExtension;
    context.prototype.getExtension = sb.native(function getExtension(name) {{
      if (allowedLower.indexOf(String(name).toLowerCase()) === -1) {{ return null; }}
      return askedExt.apply(this, arguments);
    }}, 'getExtension', askedExt);"#
        );
    }
    if device == WebglDeviceClass::Mobile {
        let hidden = DESKTOP_COMPRESSION_EXTENSIONS
            .iter()
            .map(|name| quoted(name))
            .collect::<Vec<_>>()
            .join(", ");
        return render(HIDE_EXTENSIONS_JS, &[("HIDDEN", &format!("[{hidden}]"))]);
    }
    String::new()
}

fn webgl_read_pixels_js(ctx: &EvasionContext) -> (String, &'static str) {
    let canvas_mode = ctx.fingerprint.policy().canvas_noise;
    if !ctx.fingerprint.is_masked(Dimension::Canvas) || !canvas_mode.adds_noise() {
        return (String::new(), "");
    }
    let seed = if canvas_mode == CanvasNoise::Random {
        ctx.seed ^ fresh_entropy()
    } else {
        ctx.seed
    };
    let setup = render(
        "  const seed = @SEED@ >>> 0;\n  const density = @DENSITY@;\n  @HASH@",
        &[
            ("SEED", &seed.to_string()),
            ("DENSITY", &canvas_mode.density().to_string()),
            ("HASH", NOISE_HASH),
        ],
    );
    let patch = r#"
    const origReadPixels = context.prototype.readPixels;
    if (origReadPixels) {
      context.prototype.readPixels = sb.native(function readPixels(x, y, w, h, format, type, pixels, dstOffset) {
        origReadPixels.apply(this, arguments);
        if (!pixels || !ArrayBuffer.isView(pixels)) { return; }
        if (!(pixels instanceof Uint8Array || pixels instanceof Uint8ClampedArray)) { return; }
        const width = Math.max(0, Math.floor(Number(w)) || 0);
        const height = Math.max(0, Math.floor(Number(h)) || 0);
        if (!width || !height) { return; }
        const x0 = Math.floor(Number(x)) || 0;
        const y0 = Math.floor(Number(y)) || 0;
        const stride = format === 6407 ? 3 : (format === 6406 || format === 6409) ? 1 : format === 6410 ? 2 : 4;
        const channels = stride === 4 ? 3 : stride;
        const start = Math.max(0, Math.floor(Number(dstOffset)) || 0);
        const total = width * height;
        for (let p = 0; p < total; p++) {
          const base = start + p * stride;
          if (base + stride > pixels.length) { break; }
          const col = p % width;
          const row = (p - col) / width;
          const key = (y0 + row) * 65536 + x0 + col;
          if (density > 1 && hash(key + 7919) % density !== 0) { continue; }
          const bits = hash(key);
          for (let c = 0; c < channels; c++) {
            if ((bits >>> c) & 1) { pixels[base + c] ^= 1; }
          }
        }
      }, 'readPixels', origReadPixels);
    }"#;
    (setup, patch)
}

/// Makes the WebGPU adapter name the GPU the WebGL renderer names.
///
/// `GPUAdapterInfo.vendor` and `architecture` are what a page reads from
/// `navigator.gpu.requestAdapter()`; browser consistency detectors hold
/// them against the WebGL renderer, and one machine has one GPU. The vendor is
/// the maker the `WebGl` value names (`nvidia`, `apple`, `qualcomm`), the
/// architecture the family Dawn reports for it (`lovelace`, `metal-3`,
/// `adreno-7xx`; empty when the family is not known, as Chrome reports it for
/// a GPU it cannot place). A Linux persona whose GPU is not Intel's gets no
/// adapter at all: Chrome on Linux has WebGPU for Intel Gen 12 and later only.
/// A renderer that names no maker leaves the browser's adapter alone.
///
/// Mirrors the same adapter info and adapterless policy into `WorkerGlobalScope`
/// via [`worker_script`](EvasionProvider::worker_script) so dedicated and shared
/// workers agree with `Window.navigator.gpu`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebGpuProvider;

impl EvasionProvider for WebGpuProvider {
    fn name(&self) -> &str {
        "webgpu"
    }
    fn priority(&self) -> i32 {
        PRIORITY_WEBGPU
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Graphics)
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.script(ctx)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let fp = ctx.fingerprint;
        let gl = fp.webgl().value()?;
        let renderer = gl.renderer.as_deref().unwrap_or("");
        let vendor = gl.vendor.as_deref().unwrap_or("");
        let maker = gpu_maker(renderer).or_else(|| gpu_maker(vendor))?;
        let adapterless = fp.os_type() == OsType::Linux && maker != "intel";
        let request_adapter_info_js = if fp.browser_type().is_chromium() {
            r##"    if (GPUAdapter.prototype.requestAdapterInfo) {
      const origReq = GPUAdapter.prototype.requestAdapterInfo;
      GPUAdapter.prototype.requestAdapterInfo = sb.native(function requestAdapterInfo() {
        return Promise.resolve(this.info || { vendor: vendor, architecture: architecture, device: '', description: '' });
      }, 'requestAdapterInfo', origReq);
    }"##
        } else {
            "    try { delete GPUAdapter.prototype.requestAdapterInfo; } catch (e) {}"
        };
        Some(render(
            r##"(function () {
  @SB@
  const vendor = @VENDOR@;
  const architecture = @ARCHITECTURE@;
  const adapterless = @ADAPTERLESS@;
  if (!navigator.gpu) { return; }
  if (adapterless) {
    const gpu = Object.getPrototypeOf(navigator.gpu);
    const original = gpu.requestAdapter;
    gpu.requestAdapter = sb.native(function requestAdapter() { return Promise.resolve(null); }, 'requestAdapter', original);
    return;
  }
  if (typeof GPUAdapterInfo !== 'undefined') {
    try { sb.getter(GPUAdapterInfo.prototype, 'vendor', function () { return vendor; }); } catch (e) {}
    try { sb.getter(GPUAdapterInfo.prototype, 'architecture', function () { return architecture; }); } catch (e) {}
  }
  if (typeof GPUAdapter !== 'undefined') {
    try {
      sb.getter(GPUAdapter.prototype, 'info', function () {
        return { vendor: vendor, architecture: architecture, device: '', description: '' };
      });
    } catch (e) {}
@REQUEST_ADAPTER_INFO@
  }
})();"##,
            &[
                ("VENDOR", &quoted(maker)),
                ("ARCHITECTURE", &quoted(gpu_architecture(renderer))),
                ("ADAPTERLESS", if adapterless { "true" } else { "false" }),
                ("REQUEST_ADAPTER_INFO", request_adapter_info_js),
            ],
        ))
    }
}
