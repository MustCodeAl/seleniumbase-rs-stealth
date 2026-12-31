use std::collections::BTreeMap;

use super::super::profile::{
    AudioDynamicsCompressor, AudioMetadata, BatteryMetadata, ClientHintsHighEntropy,
    DisplayMetadata, HdrMode, NetworkMetadata, ScreenOrientation, ScreenOrientationType,
    WebGlParameters,
};
use super::super::randomize::Locale;
use super::super::settings::DynamicRange;
use super::super::{BrandVersion, BrowserBrand, ColorGamut, Fingerprint, OsType};

pub(crate) const DESKTOP_TASKBAR_HEIGHT: u32 = 40;
const MOBILE_DEFAULT_PIXEL_RATIO: f64 = 3.0;
pub(crate) const DEFAULT_COLOR_DEPTH: u32 = 24;
pub(crate) const AUDIO_RATE_LINUX_ANDROID_HZ: u32 = 44_100;
pub(crate) const AUDIO_RATE_DEFAULT_HZ: u32 = 48_000;
const AUDIO_DEFAULT_OUTPUT_LATENCY_SECS: f64 = 0.012;
const AUDIO_DEFAULT_BASE_LATENCY_SECS: f64 = 0.005;

static COMMON_WEBGL_EXTENSIONS: [&str; 24] = [
    "ANGLE_instanced_arrays",
    "EXT_blend_minmax",
    "EXT_color_buffer_half_float",
    "EXT_float_blend",
    "EXT_frag_depth",
    "EXT_shader_texture_lod",
    "EXT_sRGB",
    "KHR_parallel_shader_compile",
    "OES_element_index_uint",
    "OES_fbo_render_mipmap",
    "OES_standard_derivatives",
    "OES_texture_float",
    "OES_texture_float_linear",
    "OES_texture_half_float",
    "OES_texture_half_float_linear",
    "OES_vertex_array_object",
    "WEBGL_color_buffer_float",
    "WEBGL_compressed_texture_s3tc",
    "WEBGL_compressed_texture_s3tc_srgb",
    "WEBGL_debug_renderer_info",
    "WEBGL_debug_shaders",
    "WEBGL_depth_texture",
    "WEBGL_draw_buffers",
    "WEBGL_lose_context",
];

static APPLE_WEBGL_EXTENSIONS: [&str; 23] = [
    "ANGLE_instanced_arrays",
    "EXT_blend_minmax",
    "EXT_color_buffer_half_float",
    "EXT_clip_control",
    "EXT_depth_clamp",
    "EXT_float_blend",
    "EXT_frag_depth",
    "EXT_polygon_offset_clamp",
    "EXT_shader_texture_lod",
    "EXT_texture_compression_bptc",
    "EXT_texture_compression_rgtc",
    "EXT_texture_filter_anisotropic",
    "KHR_parallel_shader_compile",
    "OES_element_index_uint",
    "OES_fbo_render_mipmap",
    "OES_standard_derivatives",
    "OES_texture_float",
    "OES_texture_float_linear",
    "OES_texture_half_float",
    "OES_vertex_array_object",
    "WEBGL_color_buffer_float",
    "WEBGL_debug_renderer_info",
    "WEBGL_lose_context",
];

static MOBILE_WEBGL_EXTENSIONS: [&str; 19] = [
    "ANGLE_instanced_arrays",
    "EXT_blend_minmax",
    "EXT_color_buffer_half_float",
    "EXT_float_blend",
    "EXT_frag_depth",
    "EXT_shader_texture_lod",
    "EXT_sRGB",
    "EXT_texture_filter_anisotropic",
    "OES_element_index_uint",
    "OES_fbo_render_mipmap",
    "OES_standard_derivatives",
    "OES_texture_float",
    "OES_texture_float_linear",
    "OES_texture_half_float",
    "OES_texture_half_float_linear",
    "OES_vertex_array_object",
    "WEBGL_compressed_texture_etc",
    "WEBGL_debug_renderer_info",
    "WEBGL_lose_context",
];

static ANDROID_FONTS: [&str; 8] = [
    "Roboto",
    "Noto Sans",
    "Noto Serif",
    "Droid Sans Mono",
    "Noto Color Emoji",
    "Cutive Mono",
    "Dancing Script",
    "Coming Soon",
];

static WINDOWS_FONTS: [&str; 52] = [
    "Arial",
    "Arial Black",
    "Bahnschrift",
    "Calibri",
    "Cambria",
    "Cambria Math",
    "Candara",
    "Comic Sans MS",
    "Consolas",
    "Constantia",
    "Corbel",
    "Courier New",
    "Ebrima",
    "Franklin Gothic Medium",
    "Gabriola",
    "Gadugi",
    "Georgia",
    "Impact",
    "Ink Free",
    "Javanese Text",
    "Leelawadee UI",
    "Lucida Console",
    "Lucida Sans Unicode",
    "Malgun Gothic",
    "Marlett",
    "Microsoft Himalaya",
    "Microsoft JhengHei",
    "Microsoft New Tai Lue",
    "Microsoft PhagsPa",
    "Microsoft Sans Serif",
    "Microsoft Tai Le",
    "Microsoft YaHei",
    "Microsoft Yi Baiti",
    "Mongolian Baiti",
    "MS Gothic",
    "MS PGothic",
    "MV Boli",
    "Myanmar Text",
    "Nirmala UI",
    "Palatino Linotype",
    "Segoe Print",
    "Segoe Script",
    "Segoe UI",
    "Segoe UI Emoji",
    "Segoe UI Historic",
    "Segoe UI Symbol",
    "SimSun",
    "Sitka Small",
    "Sylfaen",
    "Symbol",
    "Tahoma",
    "Times New Roman",
];

static MACOS_FONTS: [&str; 48] = [
    "American Typewriter",
    "Andale Mono",
    "Apple Braille",
    "Apple Chancery",
    "Apple Color Emoji",
    "Apple SD Gothic Neo",
    "Arial",
    "Arial Black",
    "Arial Hebrew",
    "Arial Narrow",
    "Arial Rounded MT Bold",
    "Avenir",
    "Avenir Next",
    "Avenir Next Condensed",
    "Baskerville",
    "Big Caslon",
    "Bodoni 72",
    "Bradley Hand",
    "Brush Script MT",
    "Chalkboard",
    "Chalkboard SE",
    "Chalkduster",
    "Charter",
    "Cochin",
    "Comic Sans MS",
    "Copperplate",
    "Courier",
    "Courier New",
    "Didot",
    "DIN Alternate",
    "DIN Condensed",
    "Futura",
    "Geneva",
    "Georgia",
    "Gill Sans",
    "Helvetica",
    "Helvetica Neue",
    "Herculanum",
    "Hoefler Text",
    "Impact",
    "Lucida Grande",
    "Marker Felt",
    "Menlo",
    "Monaco",
    "Noteworthy",
    "Optima",
    "Palatino",
    "Papyrus",
];

static LINUX_FONTS: [&str; 24] = [
    "Cantarell",
    "DejaVu Sans",
    "DejaVu Sans Mono",
    "DejaVu Serif",
    "Droid Sans",
    "FreeMono",
    "FreeSans",
    "FreeSerif",
    "Liberation Mono",
    "Liberation Sans",
    "Liberation Serif",
    "Noto Color Emoji",
    "Noto Mono",
    "Noto Sans",
    "Noto Sans CJK SC",
    "Noto Serif",
    "Open Sans",
    "Roboto",
    "Ubuntu",
    "Ubuntu Condensed",
    "Ubuntu Mono",
    "URW Bookman",
    "URW Gothic",
    "Nimbus Roman",
];

pub(super) fn build_gpu(fp: &Fingerprint) -> (String, String, Vec<String>, WebGlParameters) {
    let os = fp.os_type();
    let webgl = fp.webgl().value();
    let (fallback_vendor, fallback_renderer) = match os {
        OsType::Macos => (
            "Google Inc. (Apple)",
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
        ),
        OsType::Linux => (
            "Google Inc. (Intel)",
            "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)",
        ),
        OsType::Android => ("Qualcomm", "Adreno (TM) 740"),
        OsType::Ios => ("Apple Inc.", "Apple GPU"),
        _ => (
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ),
    };

    let vendor = webgl
        .and_then(|gl| gl.vendor.clone())
        .unwrap_or_else(|| fallback_vendor.to_owned());
    let renderer = webgl
        .and_then(|gl| gl.renderer.clone())
        .unwrap_or_else(|| fallback_renderer.to_owned());

    let is_mobile = os.is_mobile()
        || renderer.contains("Adreno")
        || renderer.contains("Mali")
        || renderer.contains("PowerVR");
    let extensions = if let Some(exts) = webgl.map(|gl| &gl.extensions).filter(|e| !e.is_empty()) {
        exts.clone()
    } else if is_mobile {
        MOBILE_WEBGL_EXTENSIONS
            .iter()
            .map(|&s| s.to_owned())
            .collect()
    } else if os == OsType::Macos {
        APPLE_WEBGL_EXTENSIONS
            .iter()
            .map(|&s| s.to_owned())
            .collect()
    } else {
        COMMON_WEBGL_EXTENSIONS
            .iter()
            .map(|&s| s.to_owned())
            .collect()
    };

    let max_tex = webgl.and_then(|gl| gl.max_texture_size);
    let params = WebGlParameters::for_gpu_with_max_texture(os, &vendor, &renderer, max_tex);
    (vendor, renderer, extensions, params)
}

pub(super) fn build_display(fp: &Fingerprint) -> DisplayMetadata {
    let os = fp.os_type();
    let (width, height) = fp
        .screen()
        .value()
        .map_or_else(|| os.default_screen(), |s| (s.width, s.height));
    let (avail_width, avail_height) = fp.avail_screen().value().map_or_else(
        || {
            let lost = if os.is_mobile() {
                0
            } else {
                DESKTOP_TASKBAR_HEIGHT
            };
            (width, height.saturating_sub(lost))
        },
        |a| (a.width, a.height),
    );
    let pixel_ratio = fp
        .pixel_ratio()
        .value()
        .copied()
        .unwrap_or(if os.is_mobile() {
            MOBILE_DEFAULT_PIXEL_RATIO
        } else {
            1.0
        });
    let color_depth = fp
        .color_depth()
        .value()
        .copied()
        .unwrap_or(DEFAULT_COLOR_DEPTH);
    let mf = fp.media_features().value();
    let color_gamut = mf.map_or(
        if matches!(os, OsType::Macos | OsType::Ios) {
            ColorGamut::P3
        } else {
            ColorGamut::Srgb
        },
        |m| m.color_gamut,
    );
    let hdr = if mf.is_some_and(|m| matches!(m.dynamic_range, DynamicRange::High)) {
        HdrMode::High
    } else {
        HdrMode::Standard
    };
    let orientation_type = if height > width || os.is_mobile() {
        ScreenOrientationType::PortraitPrimary
    } else {
        ScreenOrientationType::LandscapePrimary
    };

    DisplayMetadata {
        width,
        height,
        avail_width,
        avail_height,
        pixel_ratio,
        color_depth,
        color_gamut,
        hdr,
        orientation: ScreenOrientation {
            orientation_type,
            angle: 0,
        },
    }
}

pub(super) fn build_audio(audio_sample_rate: Option<u32>, fp: &Fingerprint) -> AudioMetadata {
    let rate = audio_sample_rate
        .or_else(|| fp.audio_sample_rate())
        .unwrap_or(if matches!(fp.os_type(), OsType::Linux | OsType::Android) {
            AUDIO_RATE_LINUX_ANDROID_HZ
        } else {
            AUDIO_RATE_DEFAULT_HZ
        });

    AudioMetadata {
        sample_rate: rate,
        max_channel_count: 2,
        output_latency: AUDIO_DEFAULT_OUTPUT_LATENCY_SECS,
        base_latency: AUDIO_DEFAULT_BASE_LATENCY_SECS,
        compressor: AudioDynamicsCompressor::default(),
    }
}

pub(super) fn build_battery(fp: &Fingerprint) -> BatteryMetadata {
    if let Some(battery) = fp.battery().value() {
        BatteryMetadata {
            charging: battery.charging,
            charging_time: battery.charging_time,
            discharging_time: battery.discharging_time,
            level: battery.level,
        }
    } else {
        BatteryMetadata::default()
    }
}

pub(super) fn build_network(fp: &Fingerprint) -> NetworkMetadata {
    if let Some(conn) = fp.connection().value() {
        NetworkMetadata {
            downlink: conn.downlink,
            effective_type: conn.effective_type.clone(),
            rtt: conn.rtt,
            save_data: conn.save_data,
        }
    } else {
        NetworkMetadata::default()
    }
}

pub(crate) fn default_fonts_for_os(os: OsType) -> Vec<String> {
    match os {
        OsType::Windows => WINDOWS_FONTS.iter().map(|&f| f.to_owned()).collect(),
        OsType::Macos | OsType::Ios => MACOS_FONTS.iter().map(|&f| f.to_owned()).collect(),
        OsType::Android => ANDROID_FONTS.iter().map(|&f| f.to_owned()).collect(),
        _ => LINUX_FONTS.iter().map(|&f| f.to_owned()).collect(),
    }
}

pub(super) fn build_fonts(custom_fonts: Option<&[String]>, fp: &Fingerprint) -> Vec<String> {
    if let Some(custom) = custom_fonts {
        return custom.to_vec();
    }
    if let Some(fp_fonts) = fp.fonts().value().filter(|f| !f.is_empty()) {
        return fp_fonts.clone();
    }
    default_fonts_for_os(fp.os_type())
}

fn format_brand_list_header(brands: &[BrandVersion]) -> String {
    brands
        .iter()
        .map(|entry| {
            let escaped = entry.brand.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\";v=\"{}\"", entry.version)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn generate_headers(
    fp: &Fingerprint,
    user_agent: &str,
    client_hints: Option<&ClientHintsHighEntropy>,
    languages: &[String],
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert("User-Agent".to_owned(), user_agent.to_owned());

    let accept_lang = fp
        .accept_languages()
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| Locale::accept_language_list(languages))
        .unwrap_or_else(|| "en-US,en;q=0.9".to_owned());
    headers.insert("Accept-Language".to_owned(), accept_lang);

    if fp.do_not_track().as_str() == Some("1") {
        headers.insert("DNT".to_owned(), "1".to_owned());
    }
    let gpc_enabled = fp.global_privacy_control().value() == Some(&true)
        || (fp.browser_brand() == BrowserBrand::Brave
            && fp.global_privacy_control().value() != Some(&false));
    if gpc_enabled {
        headers.insert("Sec-GPC".to_owned(), "1".to_owned());
    }

    if fp.browser_type().is_chromium()
        && fp.os_type() != OsType::Ios
        && let Some(ch) = client_hints
    {
        if !ch.brands.is_empty() {
            headers.insert("Sec-CH-UA".to_owned(), format_brand_list_header(&ch.brands));
        }
        headers.insert(
            "Sec-CH-UA-Mobile".to_owned(),
            if ch.mobile {
                "?1".to_owned()
            } else {
                "?0".to_owned()
            },
        );
        headers.insert(
            "Sec-CH-UA-Platform".to_owned(),
            format!("\"{}\"", ch.platform),
        );
        headers.insert(
            "Sec-CH-UA-Platform-Version".to_owned(),
            format!("\"{}\"", ch.platform_version),
        );
        headers.insert(
            "Sec-CH-UA-Arch".to_owned(),
            format!("\"{}\"", ch.architecture),
        );
        headers.insert(
            "Sec-CH-UA-Bitness".to_owned(),
            format!("\"{}\"", ch.bitness),
        );
        headers.insert("Sec-CH-UA-Model".to_owned(), format!("\"{}\"", ch.model));
        if !ch.full_version_list.is_empty() {
            headers.insert(
                "Sec-CH-UA-Full-Version-List".to_owned(),
                format_brand_list_header(&ch.full_version_list),
            );
        }
    }
    headers
}
