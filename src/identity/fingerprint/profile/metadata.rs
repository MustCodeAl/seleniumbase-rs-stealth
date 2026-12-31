use std::fmt;

use serde::{Deserialize, Serialize};

use super::super::OsType;
use super::super::settings::DynamicRange;

pub(super) const DEFAULT_SCREEN_WIDTH: u32 = 1920;
pub(super) const DEFAULT_SCREEN_HEIGHT: u32 = 1080;
pub(super) const DEFAULT_AVAIL_SCREEN_HEIGHT: u32 = 1040;
pub(super) const DEFAULT_COLOR_DEPTH_BITS: u32 = 24;
pub(super) const DEFAULT_HARDWARE_CONCURRENCY: u32 = 8;
pub(crate) const DEFAULT_DEVICE_MEMORY_GB: f64 = 8.0;
pub(super) const DESKTOP_AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;
pub(super) const LINUX_ANDROID_AUDIO_SAMPLE_RATE_HZ: u32 = 44_100;
pub(crate) const DEFAULT_MOBILE_TOUCH_POINTS: u32 = 5;

/// High Dynamic Range (HDR) screen capability mode (alias of [`DynamicRange`]).
pub type HdrMode = DynamicRange;

/// CSS `prefers-reduced-motion` media feature value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReducedMotion {
    /// Standard animations (`(prefers-reduced-motion: no-preference)`).
    NoPreference,
    /// Reduced motion (`(prefers-reduced-motion: reduce)`).
    Reduce,
}

impl ReducedMotion {
    /// Returns the CSS media query token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoPreference => "no-preference",
            Self::Reduce => "reduce",
        }
    }
}

/// Screen orientation type according to the W3C Screen Orientation API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScreenOrientationType {
    /// Landscape primary (standard desktop).
    #[default]
    LandscapePrimary,
    /// Portrait primary (standard mobile/tablet).
    PortraitPrimary,
    /// Landscape secondary (180 degree rotation).
    LandscapeSecondary,
    /// Portrait secondary (180 degree rotation).
    PortraitSecondary,
}

impl ScreenOrientationType {
    /// Returns the standard string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LandscapePrimary => "landscape-primary",
            Self::PortraitPrimary => "portrait-primary",
            Self::LandscapeSecondary => "landscape-secondary",
            Self::PortraitSecondary => "portrait-secondary",
        }
    }
}

impl fmt::Display for ScreenOrientationType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Screen orientation metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScreenOrientation {
    /// Orientation type string (`landscape-primary`, `portrait-primary`, etc.).
    #[serde(rename = "type")]
    pub orientation_type: ScreenOrientationType,
    /// Clockwise orientation angle in degrees (0, 90, 180, 270).
    pub angle: u32,
}

impl Default for ScreenOrientation {
    fn default() -> Self {
        Self {
            orientation_type: ScreenOrientationType::LandscapePrimary,
            angle: 0,
        }
    }
}

/// Audio dynamics compressor parameters.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct AudioDynamicsCompressor {
    /// Decibel value above which compression begins.
    pub threshold: f32,
    /// Decibel range over which the compression transition occurs.
    pub knee: f32,
    /// Input/output change ratio.
    pub ratio: f32,
    /// Time in seconds to reduce gain by 10dB.
    pub attack: f32,
    /// Time in seconds to increase gain by 10dB.
    pub release: f32,
}

const DEFAULT_AUDIO_COMPRESSOR: AudioDynamicsCompressor = AudioDynamicsCompressor {
    threshold: -24.0,
    knee: 30.0,
    ratio: 12.0,
    attack: 0.003,
    release: 0.25,
};

impl Default for AudioDynamicsCompressor {
    fn default() -> Self {
        DEFAULT_AUDIO_COMPRESSOR
    }
}

/// Web Audio API characteristics.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AudioMetadata {
    /// Audio sample rate in Hz (e.g. 44100 or 48000).
    pub sample_rate: u32,
    /// Maximum channel count (typically 2 for stereo).
    pub max_channel_count: u32,
    /// Estimated output latency in seconds.
    pub output_latency: f64,
    /// Base latency in seconds.
    pub base_latency: f64,
    /// Dynamics compressor settings.
    pub compressor: AudioDynamicsCompressor,
}

const DEFAULT_AUDIO_SAMPLE_RATE_HZ: u32 = 44_100;
const DEFAULT_AUDIO_OUTPUT_LATENCY_SECS: f64 = 0.015;
const DEFAULT_AUDIO_BASE_LATENCY_SECS: f64 = 0.005;

impl Default for AudioMetadata {
    fn default() -> Self {
        Self {
            sample_rate: DEFAULT_AUDIO_SAMPLE_RATE_HZ,
            max_channel_count: 2,
            output_latency: DEFAULT_AUDIO_OUTPUT_LATENCY_SECS,
            base_latency: DEFAULT_AUDIO_BASE_LATENCY_SECS,
            compressor: AudioDynamicsCompressor::default(),
        }
    }
}

/// Complete WebGL 1 & 2 parameter tables matching empirical GPU configurations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WebGlParameters {
    pub max_texture_size: u32,
    pub max_cube_map_texture_size: u32,
    pub max_renderbuffer_size: u32,
    pub max_vertex_attribs: u32,
    pub max_vertex_uniform_vectors: u32,
    pub max_varying_vectors: u32,
    pub max_fragment_uniform_vectors: u32,
    pub max_viewport_dims: [u32; 2],
    pub aliased_line_width_range: [f32; 2],
    pub aliased_point_size_range: [f32; 2],
    pub max_combined_texture_image_units: u32,
    pub max_vertex_texture_image_units: u32,
    pub max_texture_image_units: u32,
    /// WebGL 2 `MAX_3D_TEXTURE_SIZE`
    pub max_3d_texture_size: u32,
    /// WebGL 2 `MAX_ARRAY_TEXTURE_LAYERS`
    pub max_array_texture_layers: u32,
    /// WebGL 2 `MAX_COLOR_ATTACHMENTS`
    pub max_color_attachments: u32,
    /// WebGL 2 `MAX_DRAW_BUFFERS`
    pub max_draw_buffers: u32,
    /// WebGL 2 `MAX_UNIFORM_BUFFER_BINDINGS`
    pub max_uniform_buffer_bindings: u32,
    /// WebGL 2 `MAX_UNIFORM_BLOCK_SIZE`
    pub max_uniform_block_size: u64,
    /// WebGL 2 `UNIFORM_BUFFER_OFFSET_ALIGNMENT`
    pub uniform_buffer_offset_alignment: u32,
    /// WebGL 2 `MAX_VERTEX_OUTPUT_COMPONENTS`
    pub max_vertex_output_components: u32,
    /// WebGL 2 `MAX_FRAGMENT_INPUT_COMPONENTS`
    pub max_fragment_input_components: u32,
    /// WebGL 2 `MIN_PROGRAM_TEXEL_OFFSET`
    pub min_program_texel_offset: i32,
    /// WebGL 2 `MAX_PROGRAM_TEXEL_OFFSET`
    pub max_program_texel_offset: i32,
    /// WebGL 2 `MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS`
    pub max_transform_feedback_separate_components: u32,
    pub shading_language_version: String,
    /// WebGL vendor.
    pub vendor: String,
    /// WebGL renderer.
    pub renderer: String,
    /// Unmasked WebGL vendor.
    pub unmasked_vendor: String,
    /// Unmasked WebGL renderer.
    pub unmasked_renderer: String,
}

struct WebGlStaticLimits {
    android_max_texture_size: u32,
    desktop_max_texture_size: u32,
    max_vertex_attribs: u32,
    mobile_vertex_uniform_vectors: u32,
    desktop_vertex_uniform_vectors: u32,
    max_varying_vectors: u32,
    max_fragment_uniform_vectors: u32,
    aliased_line_width_range: [f32; 2],
    aliased_point_size_range: [f32; 2],
    mobile_combined_texture_units: u32,
    desktop_combined_texture_units: u32,
    max_vertex_texture_image_units: u32,
    max_texture_image_units: u32,
    max_3d_texture_size: u32,
    max_array_texture_layers: u32,
    max_color_attachments: u32,
    max_draw_buffers: u32,
    max_uniform_buffer_bindings: u32,
    max_uniform_block_size: u64,
    uniform_buffer_offset_alignment: u32,
    max_vertex_output_components: u32,
    max_fragment_input_components: u32,
    min_program_texel_offset: i32,
    max_program_texel_offset: i32,
    max_transform_feedback_separate_components: u32,
}

const WEBGL_LIMITS: WebGlStaticLimits = WebGlStaticLimits {
    android_max_texture_size: 8192,
    desktop_max_texture_size: 16_384,
    max_vertex_attribs: 16,
    mobile_vertex_uniform_vectors: 1024,
    desktop_vertex_uniform_vectors: 4096,
    max_varying_vectors: 30,
    max_fragment_uniform_vectors: 1024,
    aliased_line_width_range: [1.0, 1.0],
    aliased_point_size_range: [1.0, 1024.0],
    mobile_combined_texture_units: 32,
    desktop_combined_texture_units: 80,
    max_vertex_texture_image_units: 16,
    max_texture_image_units: 16,
    max_3d_texture_size: 2048,
    max_array_texture_layers: 2048,
    max_color_attachments: 8,
    max_draw_buffers: 8,
    max_uniform_buffer_bindings: 84,
    max_uniform_block_size: 65_536,
    uniform_buffer_offset_alignment: 256,
    max_vertex_output_components: 64,
    max_fragment_input_components: 64,
    min_program_texel_offset: -8,
    max_program_texel_offset: 7,
    max_transform_feedback_separate_components: 4,
};

impl WebGlParameters {
    /// Generates WebGL parameters matching an OS and unmasked GPU pair.
    #[must_use]
    pub fn for_gpu(os: OsType, unmasked_vendor: &str, unmasked_renderer: &str) -> Self {
        Self::for_gpu_with_max_texture(os, unmasked_vendor, unmasked_renderer, None)
    }

    /// Generates WebGL parameters with an optional explicit `MAX_TEXTURE_SIZE` cap.
    #[must_use]
    pub fn for_gpu_with_max_texture(
        os: OsType,
        unmasked_vendor: &str,
        unmasked_renderer: &str,
        max_texture_size: Option<u32>,
    ) -> Self {
        let is_apple = matches!(os, OsType::Macos | OsType::Ios)
            || unmasked_vendor.contains("Apple")
            || unmasked_renderer.contains("Apple");
        let is_mobile = os.is_mobile()
            || unmasked_renderer.contains("Adreno")
            || unmasked_renderer.contains("Mali")
            || unmasked_renderer.contains("PowerVR");
        let max_tex = max_texture_size.unwrap_or(if os == OsType::Android {
            WEBGL_LIMITS.android_max_texture_size
        } else {
            WEBGL_LIMITS.desktop_max_texture_size
        });
        Self {
            max_texture_size: max_tex,
            max_cube_map_texture_size: max_tex,
            max_renderbuffer_size: max_tex,
            max_vertex_attribs: WEBGL_LIMITS.max_vertex_attribs,
            max_vertex_uniform_vectors: if is_apple || is_mobile {
                WEBGL_LIMITS.mobile_vertex_uniform_vectors
            } else {
                WEBGL_LIMITS.desktop_vertex_uniform_vectors
            },
            max_varying_vectors: WEBGL_LIMITS.max_varying_vectors,
            max_fragment_uniform_vectors: WEBGL_LIMITS.max_fragment_uniform_vectors,
            max_viewport_dims: [max_tex, max_tex],
            aliased_line_width_range: WEBGL_LIMITS.aliased_line_width_range,
            aliased_point_size_range: WEBGL_LIMITS.aliased_point_size_range,
            max_combined_texture_image_units: if is_apple || is_mobile {
                WEBGL_LIMITS.mobile_combined_texture_units
            } else {
                WEBGL_LIMITS.desktop_combined_texture_units
            },
            max_vertex_texture_image_units: WEBGL_LIMITS.max_vertex_texture_image_units,
            max_texture_image_units: WEBGL_LIMITS.max_texture_image_units,
            max_3d_texture_size: WEBGL_LIMITS.max_3d_texture_size,
            max_array_texture_layers: WEBGL_LIMITS.max_array_texture_layers,
            max_color_attachments: WEBGL_LIMITS.max_color_attachments,
            max_draw_buffers: WEBGL_LIMITS.max_draw_buffers,
            max_uniform_buffer_bindings: WEBGL_LIMITS.max_uniform_buffer_bindings,
            max_uniform_block_size: WEBGL_LIMITS.max_uniform_block_size,
            uniform_buffer_offset_alignment: WEBGL_LIMITS.uniform_buffer_offset_alignment,
            max_vertex_output_components: WEBGL_LIMITS.max_vertex_output_components,
            max_fragment_input_components: WEBGL_LIMITS.max_fragment_input_components,
            min_program_texel_offset: WEBGL_LIMITS.min_program_texel_offset,
            max_program_texel_offset: WEBGL_LIMITS.max_program_texel_offset,
            max_transform_feedback_separate_components: WEBGL_LIMITS
                .max_transform_feedback_separate_components,
            shading_language_version: "WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)"
                .to_string(),
            vendor: "WebKit".to_string(),
            renderer: "WebKit WebGL".to_string(),
            unmasked_vendor: unmasked_vendor.to_string(),
            unmasked_renderer: unmasked_renderer.to_string(),
        }
    }
}

/// WebGL GPU metadata including extensions and parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GpuMetadata {
    /// Unmasked WebGL vendor string (e.g. `Google Inc. (NVIDIA)` or `Apple`).
    pub vendor: String,
    /// Unmasked WebGL renderer string (e.g. `ANGLE (NVIDIA, ...) Direct3D11` or `Apple M2`).
    pub renderer: String,
    /// Supported WebGL extensions.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Full WebGL 1 & 2 parameter tables.
    pub parameters: WebGlParameters,
}

/// Standard 28+ adapter limits for WebGPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebGpuLimits {
    /// `maxTextureDimension1D`
    pub max_texture_dimension_1d: u32,
    /// `maxTextureDimension2D`
    pub max_texture_dimension_2d: u32,
    /// `maxTextureDimension3D`
    pub max_texture_dimension_3d: u32,
    pub max_texture_array_layers: u32,
    pub max_bind_groups: u32,
    pub max_bind_groups_plus_vertex_buffers: u32,
    pub max_bindings_per_bind_group: u32,
    pub max_dynamic_uniform_buffers_per_pipeline_layout: u32,
    pub max_dynamic_storage_buffers_per_pipeline_layout: u32,
    pub max_sampled_textures_per_shader_stage: u32,
    pub max_samplers_per_shader_stage: u32,
    pub max_storage_buffers_per_shader_stage: u32,
    pub max_storage_textures_per_shader_stage: u32,
    pub max_uniform_buffers_per_shader_stage: u32,
    pub max_uniform_buffer_binding_size: u64,
    pub max_storage_buffer_binding_size: u64,
    pub min_uniform_buffer_offset_alignment: u32,
    pub min_storage_buffer_offset_alignment: u32,
    pub max_vertex_buffers: u32,
    pub max_buffer_size: u64,
    pub max_vertex_attributes: u32,
    pub max_vertex_buffer_array_stride: u32,
    pub max_inter_stage_shader_components: u32,
    pub max_inter_stage_shader_variables: u32,
    pub max_color_attachments: u32,
    pub max_color_attachment_bytes_per_sample: u32,
    pub max_compute_workgroup_storage_size: u32,
    pub max_compute_invocations_per_workgroup: u32,
    pub max_compute_workgroup_size_x: u32,
    pub max_compute_workgroup_size_y: u32,
    pub max_compute_workgroup_size_z: u32,
    pub max_compute_workgroups_per_dimension: u32,
}

const DEFAULT_WEBGPU_LIMITS: WebGpuLimits = WebGpuLimits {
    max_texture_dimension_1d: 16_384,
    max_texture_dimension_2d: 16_384,
    max_texture_dimension_3d: 2048,
    max_texture_array_layers: 2048,
    max_bind_groups: 4,
    max_bind_groups_plus_vertex_buffers: 24,
    max_bindings_per_bind_group: 1000,
    max_dynamic_uniform_buffers_per_pipeline_layout: 8,
    max_dynamic_storage_buffers_per_pipeline_layout: 4,
    max_sampled_textures_per_shader_stage: 16,
    max_samplers_per_shader_stage: 16,
    max_storage_buffers_per_shader_stage: 8,
    max_storage_textures_per_shader_stage: 4,
    max_uniform_buffers_per_shader_stage: 12,
    max_uniform_buffer_binding_size: 65_536,
    max_storage_buffer_binding_size: 134_217_728,
    min_uniform_buffer_offset_alignment: 256,
    min_storage_buffer_offset_alignment: 256,
    max_vertex_buffers: 8,
    max_buffer_size: 268_435_456,
    max_vertex_attributes: 16,
    max_vertex_buffer_array_stride: 2048,
    max_inter_stage_shader_components: 60,
    max_inter_stage_shader_variables: 16,
    max_color_attachments: 8,
    max_color_attachment_bytes_per_sample: 32,
    max_compute_workgroup_storage_size: 32_768,
    max_compute_invocations_per_workgroup: 256,
    max_compute_workgroup_size_x: 256,
    max_compute_workgroup_size_y: 256,
    max_compute_workgroup_size_z: 64,
    max_compute_workgroups_per_dimension: 65_535,
};

impl Default for WebGpuLimits {
    fn default() -> Self {
        DEFAULT_WEBGPU_LIMITS
    }
}

/// WebGPU metadata including `GPUAdapter` details and full limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebGpuMetadata {
    /// Adapter vendor (e.g. `nvidia`, `apple`, `intel`).
    pub vendor: String,
    /// Adapter architecture (e.g. `ampere`, `common-3`, `gen-9`).
    pub architecture: String,
    /// Device identifier string.
    pub device: String,
    /// Adapter description.
    pub description: String,
    /// Enabled WebGPU features.
    pub features: Vec<String>,
    /// WebGPU adapter limits.
    pub limits: WebGpuLimits,
}

fn detect_gpu_maker(os: OsType, vendor: &str, renderer: &str) -> &'static str {
    let lower_r = renderer.to_ascii_lowercase();
    let lower_v = vendor.to_ascii_lowercase();
    for hay in [&lower_r, &lower_v] {
        if hay.contains("apple") {
            return "apple";
        }
        if hay.contains("nvidia") || hay.contains("geforce") {
            return "nvidia";
        }
        if hay.contains("radeon") || hay.contains("amd") || hay.contains("ati ") {
            return "amd";
        }
        if hay.contains("intel") || hay.contains("iris") || hay.contains("uhd graphics") {
            return "intel";
        }
        if hay.contains("adreno") || hay.contains("qualcomm") {
            return "qualcomm";
        }
        if hay.contains("mali") || hay.contains("arm") {
            return "arm";
        }
        if hay.contains("powervr") {
            return "imgtec";
        }
    }
    match os {
        OsType::Macos | OsType::Ios => "apple",
        OsType::Android => "qualcomm",
        OsType::Linux => "intel",
        _ => "nvidia",
    }
}

fn detect_gpu_architecture(maker: &str, renderer: &str) -> &'static str {
    let lower = renderer
        .to_ascii_lowercase()
        .replace("(r)", "")
        .replace("(tm)", "");
    let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n));
    match maker {
        "apple" => "metal-3",
        "nvidia" => {
            if has(&["rtx 40"]) {
                "lovelace"
            } else if has(&["rtx 30"]) {
                "ampere"
            } else if has(&["rtx 20", "gtx 16"]) {
                "turing"
            } else if has(&["gtx 10"]) {
                "pascal"
            } else {
                ""
            }
        }
        "amd" => {
            if has(&["rx 7"]) {
                "rdna-3"
            } else if has(&["rx 6"]) {
                "rdna-2"
            } else if has(&["rx 5"]) {
                "rdna-1"
            } else if has(&["vega"]) {
                "gcn-5"
            } else {
                ""
            }
        }
        "intel" => {
            if has(&["arc"]) {
                "gen-12-hp"
            } else if has(&["iris xe", "uhd graphics 7"]) {
                "gen-12-lp"
            } else if has(&["uhd graphics 6", "hd graphics 6", "iris plus"]) {
                "gen-9"
            } else {
                ""
            }
        }
        "qualcomm" => {
            if has(&["adreno 7", "adreno (tm) 7"]) {
                "adreno-7xx"
            } else if has(&["adreno 6", "adreno (tm) 6"]) {
                "adreno-6xx"
            } else {
                ""
            }
        }
        "arm" => {
            if has(&["mali-g7", "immortalis"]) {
                "valhall"
            } else if has(&["mali-g5", "mali-g3"]) {
                "bifrost"
            } else {
                ""
            }
        }
        _ => "",
    }
}

impl WebGpuMetadata {
    /// Generates WebGPU metadata for an OS and GPU pairing.
    #[must_use]
    pub fn for_gpu(os: OsType, vendor: &str, renderer: &str) -> Self {
        let maker = detect_gpu_maker(os, vendor, renderer);
        let arch = detect_gpu_architecture(maker, renderer);
        let mut features = vec![
            "depth-clip-control".to_string(),
            "depth32float-stencil8".to_string(),
            "timestamp-query".to_string(),
            "indirect-first-instance".to_string(),
            "rg11b10ufloat-renderable".to_string(),
            "float32-filterable".to_string(),
        ];
        if !matches!(os, OsType::Android) {
            features.push("texture-compression-bc".to_string());
            features.push("bgra8unorm-storage".to_string());
        }
        if matches!(maker, "apple" | "qualcomm" | "arm") || os.is_mobile() {
            features.push("texture-compression-etc2".to_string());
            features.push("texture-compression-astc".to_string());
        }
        if matches!(maker, "apple" | "nvidia" | "amd") {
            features.push("shader-f16".to_string());
        }

        Self {
            vendor: maker.to_string(),
            architecture: arch.to_string(),
            device: String::new(),
            description: renderer.to_string(),
            features,
            limits: WebGpuLimits::default(),
        }
    }
}

/// Synthetic media device information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDeviceInfo {
    /// Deterministic device UUID.
    pub device_id: String,
    /// Device kind (`audioinput`, `audiooutput`, `videoinput`).
    pub kind: String,
    /// Descriptive human-readable label.
    pub label: String,
    /// Deterministic group UUID.
    pub group_id: String,
}

/// Media device enumeration metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDeviceMetadata {
    /// Enumerated audio and video devices.
    pub devices: Vec<MediaDeviceInfo>,
}

const UUID_FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const UUID_FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;
const UUID_MIX_ROTATE: u32 = 31;
const UUID_MIX_MUL_A: u64 = 0x517c_c1b7_2722_0a95;
const UUID_MIX_MUL_B: u64 = 0x9e37_79b9_7f4a_7c15;
const UUID_MIX_MUL_C: u64 = 0x85eb_ca6b_cce6_543f;
const UUID_HI_SHIFT: u32 = 32;
const UUID_V4_VERSION_MASK: u16 = 0x0fff;
const UUID_V4_VERSION_BITS: u16 = 0x4000;
const UUID_RFC4122_VARIANT_MASK: u16 = 0x3fff;
const UUID_RFC4122_VARIANT_BITS: u16 = 0x8000;
const UUID_NODE_MASK: u64 = 0x0000_ffff_ffff_ffff;

fn deterministic_uuid(seed: u64, domain: &str, index: u32) -> String {
    let mut h1 = UUID_FNV1A_OFFSET ^ seed;
    for &byte in domain.as_bytes() {
        h1 = (h1 ^ u64::from(byte)).wrapping_mul(UUID_FNV1A_PRIME);
    }
    h1 = (h1 ^ u64::from(index)).wrapping_mul(UUID_FNV1A_PRIME);

    let mut h2 = h1.rotate_left(UUID_MIX_ROTATE).wrapping_mul(UUID_MIX_MUL_A);
    h1 = (h1 ^ (h2 >> UUID_HI_SHIFT)).wrapping_mul(UUID_MIX_MUL_B);
    h2 = (h2 ^ (h1 >> UUID_HI_SHIFT)).wrapping_mul(UUID_MIX_MUL_C);

    let [a0, a1, a2, a3, a4, a5, a6, a7] = h1.to_be_bytes();
    let [b0, b1, ..] = h2.to_be_bytes();
    let p1 = u32::from_be_bytes([a0, a1, a2, a3]);
    let p2 = u16::from_be_bytes([a4, a5]);
    let p3 = (u16::from_be_bytes([a6, a7]) & UUID_V4_VERSION_MASK) | UUID_V4_VERSION_BITS;
    let p4 = (u16::from_be_bytes([b0, b1]) & UUID_RFC4122_VARIANT_MASK) | UUID_RFC4122_VARIANT_BITS;
    let p5 = h2 & UUID_NODE_MASK;

    format!("{p1:08x}-{p2:04x}-{p3:04x}-{p4:04x}-{p5:012x}")
}

impl MediaDeviceMetadata {
    /// Generates synthetic devices with deterministic UUIDs.
    #[must_use]
    pub fn synthetic(seed: u64, os: OsType) -> Self {
        let (audio_in_lbl, audio_out_lbl, video_in_lbl) = match os {
            OsType::Macos => (
                "Built-in Microphone",
                "Built-in Output",
                "FaceTime HD Camera",
            ),
            OsType::Linux => (
                "PulseAudio Default Audio Capture",
                "PulseAudio Default Audio Playback",
                "USB Video Device",
            ),
            OsType::Android | OsType::Ios => ("Built-in Microphone", "Built-in Speaker", "Camera"),
            _ => (
                "Default - Microphone (Realtek(R) Audio)",
                "Default - Speakers (Realtek(R) Audio)",
                "Integrated Camera (04f2:b6d9)",
            ),
        };

        let group_audio = deterministic_uuid(seed, "audio_group", 0);
        let group_video = deterministic_uuid(seed, "video_group", 1);

        let devices = vec![
            MediaDeviceInfo {
                device_id: deterministic_uuid(seed, "audioinput", 0),
                kind: "audioinput".to_string(),
                label: audio_in_lbl.to_string(),
                group_id: group_audio.clone(),
            },
            MediaDeviceInfo {
                device_id: deterministic_uuid(seed, "audiooutput", 1),
                kind: "audiooutput".to_string(),
                label: audio_out_lbl.to_string(),
                group_id: group_audio,
            },
            MediaDeviceInfo {
                device_id: deterministic_uuid(seed, "videoinput", 2),
                kind: "videoinput".to_string(),
                label: video_in_lbl.to_string(),
                group_id: group_video,
            },
        ];

        Self { devices }
    }
}

/// Battery status metadata (`navigator.getBattery`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatteryMetadata {
    /// Whether battery is currently charging.
    pub charging: bool,
    /// Seconds until full charge (`f64::INFINITY` when unknown; `null` in JSON).
    #[serde(
        with = "super::super::infinite_as_null",
        default = "super::super::infinite_as_null::infinity"
    )]
    pub charging_time: f64,
    /// Seconds until full discharge (`f64::INFINITY` when charging; `null` in JSON).
    #[serde(
        with = "super::super::infinite_as_null",
        default = "super::super::infinite_as_null::infinity"
    )]
    pub discharging_time: f64,
    /// Battery level between 0.0 and 1.0.
    pub level: f64,
}

impl Default for BatteryMetadata {
    fn default() -> Self {
        Self {
            charging: true,
            charging_time: 0.0,
            discharging_time: f64::INFINITY,
            level: 1.0,
        }
    }
}

/// Network connection metadata (`navigator.connection`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkMetadata {
    /// Effective bandwidth estimate in megabits per second.
    pub downlink: f64,
    /// Effective connection type (`4g`, `3g`, etc.).
    pub effective_type: String,
    /// Estimated round-trip time in milliseconds.
    pub rtt: u32,
    /// Reduced data usage preference.
    pub save_data: bool,
}

const DEFAULT_NETWORK_DOWNLINK_MBPS: f64 = 10.0;
const DEFAULT_NETWORK_RTT_MS: u32 = 50;

impl Default for NetworkMetadata {
    fn default() -> Self {
        Self {
            downlink: DEFAULT_NETWORK_DOWNLINK_MBPS,
            effective_type: "4g".to_string(),
            rtt: DEFAULT_NETWORK_RTT_MS,
            save_data: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BatteryMetadata;

    #[test]
    fn battery_metadata_roundtrips_infinite_discharging_time_through_json() {
        let original = BatteryMetadata::default();
        let json = serde_json::to_string(&original).expect("serialize BatteryMetadata");
        assert!(
            json.contains("\"discharging_time\":null"),
            "expected infinite discharging_time to serialize as null: {json}"
        );
        let decoded: BatteryMetadata =
            serde_json::from_str(&json).expect("deserialize BatteryMetadata with null infinity");
        assert_eq!(
            decoded, original,
            "BatteryMetadata JSON round-trip must preserve infinite discharging_time"
        );
    }
}
