use super::super::OsType;
use super::super::settings::WebGl;

/// A screen as the page sees it: size in CSS pixels and the device pixel ratio.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::identity::fingerprint) struct Screen {
    pub(in crate::identity::fingerprint) width: u32,
    pub(in crate::identity::fingerprint) height: u32,
    pub(in crate::identity::fingerprint) pixel_ratio: f64,
}

impl Screen {
    const fn new(width: u32, height: u32, pixel_ratio: f64) -> Self {
        Self {
            width,
            height,
            pixel_ratio,
        }
    }
}

/// How capable a PC is, which decides the cores, memory and screens it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::identity::fingerprint) enum Tier {
    /// Laptops and office desktops with integrated or entry graphics.
    Entry,
    /// Mainstream gaming and workstation desktops.
    Mid,
    /// Enthusiast desktops.
    High,
}

/// What a [`Tier`] of PC reports. Repeating a value weights it.
#[derive(Debug)]
pub(in crate::identity::fingerprint) struct TierSpec {
    /// `navigator.hardwareConcurrency`.
    pub(in crate::identity::fingerprint) cores: [u32; 6],
    /// `navigator.deviceMemory` (Chromium caps it at 8).
    pub(in crate::identity::fingerprint) memory_gb: [f64; 4],
    /// Screens on Windows, where fractional display scaling is common.
    pub(in crate::identity::fingerprint) windows_screens: [Screen; 8],
    pub(in crate::identity::fingerprint) linux_screens: [Screen; 8],
}

pub(in crate::identity::fingerprint) static ENTRY: TierSpec = TierSpec {
    cores: [4, 4, 4, 6, 8, 8],
    memory_gb: [4.0, 4.0, 8.0, 8.0],
    windows_screens: [
        Screen::new(1366, 768, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1536, 864, 1.25),
        Screen::new(1536, 864, 1.25),
        Screen::new(1920, 1080, 1.25),
        Screen::new(1280, 720, 1.5),
        Screen::new(1600, 900, 1.0),
    ],
    linux_screens: [
        Screen::new(1366, 768, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1600, 900, 1.0),
        Screen::new(1920, 1200, 1.0),
        Screen::new(1280, 800, 1.0),
        Screen::new(1920, 1080, 1.25),
    ],
};

pub(in crate::identity::fingerprint) static MID: TierSpec = TierSpec {
    cores: [6, 8, 8, 8, 12, 12],
    memory_gb: [8.0, 8.0, 8.0, 8.0],
    windows_screens: [
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1536, 864, 1.25),
        Screen::new(1536, 864, 1.25),
        Screen::new(2560, 1440, 1.0),
        Screen::new(1600, 900, 1.0),
        Screen::new(2048, 1152, 1.25),
    ],
    linux_screens: [
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1200, 1.0),
        Screen::new(2560, 1440, 1.0),
        Screen::new(2560, 1440, 1.0),
        Screen::new(1920, 1080, 1.25),
        Screen::new(1680, 1050, 1.0),
    ],
};

pub(in crate::identity::fingerprint) static HIGH: TierSpec = TierSpec {
    cores: [12, 12, 16, 16, 16, 20],
    memory_gb: [8.0, 8.0, 8.0, 8.0],
    windows_screens: [
        Screen::new(2560, 1440, 1.0),
        Screen::new(2560, 1440, 1.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(1920, 1080, 2.0),
        Screen::new(3840, 2160, 1.0),
        Screen::new(3840, 2160, 1.5),
        Screen::new(2560, 1440, 1.25),
        Screen::new(3440, 1440, 1.0),
    ],
    linux_screens: [
        Screen::new(2560, 1440, 1.0),
        Screen::new(2560, 1440, 1.0),
        Screen::new(3840, 2160, 1.0),
        Screen::new(3840, 2160, 2.0),
        Screen::new(1920, 1080, 2.0),
        Screen::new(1920, 1080, 1.0),
        Screen::new(2560, 1600, 1.0),
        Screen::new(3440, 1440, 1.0),
    ],
};

impl Tier {
    pub(in crate::identity::fingerprint) fn spec(self) -> &'static TierSpec {
        match self {
            Self::Entry => &ENTRY,
            Self::Mid => &MID,
            Self::High => &HIGH,
        }
    }
}

/// The makers of discrete and integrated PC graphics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::identity::fingerprint) enum GpuVendor {
    Nvidia,
    Intel,
    Amd,
}

impl GpuVendor {
    /// The PCI vendor id.
    pub(in crate::identity::fingerprint) const fn pci_id(self) -> u16 {
        match self {
            Self::Nvidia => 0x10de,
            Self::Intel => 0x8086,
            Self::Amd => 0x1002,
        }
    }

    /// How ANGLE names the maker when it runs over Direct3D 11.
    pub(in crate::identity::fingerprint) const fn direct3d_name(self) -> &'static str {
        match self {
            Self::Nvidia => "NVIDIA",
            Self::Intel => "Intel",
            Self::Amd => "AMD",
        }
    }

    /// How ANGLE names the maker when it runs over desktop OpenGL.
    const fn opengl_name(self) -> &'static str {
        match self {
            Self::Nvidia => "NVIDIA Corporation",
            Self::Intel => "Intel",
            Self::Amd => "AMD",
        }
    }
}

/// A PC graphics adapter and the class of machine it sits in.
#[derive(Clone, Copy, Debug)]
pub(in crate::identity::fingerprint) struct Adapter {
    pub(in crate::identity::fingerprint) vendor: GpuVendor,
    /// On Windows the adapter name Direct3D reports; on Linux the part of the
    /// renderer string after the maker, as Mesa or the NVIDIA driver words it.
    pub(in crate::identity::fingerprint) name: &'static str,
    /// The PCI device id.
    pub(in crate::identity::fingerprint) device_id: u16,
    pub(in crate::identity::fingerprint) tier: Tier,
    pub(in crate::identity::fingerprint) slug: &'static str,
    pub(in crate::identity::fingerprint) weight: u32,
}

impl Adapter {
    const fn new(
        vendor: GpuVendor,
        name: &'static str,
        device_id: u16,
        tier: Tier,
        slug: &'static str,
        weight: u32,
    ) -> Self {
        Self {
            vendor,
            name,
            device_id,
            tier,
            slug,
            weight,
        }
    }
}

/// Windows adapters, named the way Chrome's ANGLE layer reports them.
#[rustfmt::skip]
pub(in crate::identity::fingerprint) static WINDOWS_ADAPTERS: [Adapter; 16] = [
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce GTX 1650", 0x1f82, Tier::Entry, "gtx-1650", 3),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce GTX 1660 SUPER", 0x21c4, Tier::Mid, "gtx-1660-super", 2),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce RTX 2060", 0x1f08, Tier::Mid, "rtx-2060", 2),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce RTX 3050", 0x2507, Tier::Mid, "rtx-3050", 3),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce RTX 3060", 0x2503, Tier::Mid, "rtx-3060", 5),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce RTX 3070", 0x2484, Tier::High, "rtx-3070", 2),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce RTX 4060", 0x28a0, Tier::Mid, "rtx-4060", 5),
    Adapter::new(GpuVendor::Nvidia, "NVIDIA GeForce RTX 4070", 0x2786, Tier::High, "rtx-4070", 2),
    Adapter::new(GpuVendor::Intel, "Intel(R) UHD Graphics 620", 0x5917, Tier::Entry, "uhd-620", 4),
    Adapter::new(GpuVendor::Intel, "Intel(R) UHD Graphics 630", 0x3e9b, Tier::Entry, "uhd-630", 4),
    Adapter::new(GpuVendor::Intel, "Intel(R) Iris(R) Xe Graphics", 0x46a6, Tier::Entry, "iris-xe", 6),
    Adapter::new(GpuVendor::Intel, "Intel(R) UHD Graphics 770", 0x4680, Tier::Mid, "uhd-770", 3),
    Adapter::new(GpuVendor::Amd, "AMD Radeon(TM) Graphics", 0x1638, Tier::Entry, "radeon-graphics", 4),
    Adapter::new(GpuVendor::Amd, "AMD Radeon RX 580 Series", 0x67df, Tier::Mid, "rx-580", 2),
    Adapter::new(GpuVendor::Amd, "AMD Radeon RX 6600", 0x73ff, Tier::Mid, "rx-6600", 3),
    Adapter::new(GpuVendor::Amd, "AMD Radeon RX 6700 XT", 0x73df, Tier::High, "rx-6700-xt", 2),
];

/// Linux adapters, worded the way Mesa and the NVIDIA driver word them.
pub(in crate::identity::fingerprint) static LINUX_ADAPTERS: [Adapter; 10] = [
    Adapter::new(
        GpuVendor::Intel,
        "Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6",
        0x3e9b,
        Tier::Entry,
        "uhd-630",
        4,
    ),
    Adapter::new(
        GpuVendor::Intel,
        "Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6",
        0x5917,
        Tier::Entry,
        "uhd-620",
        3,
    ),
    Adapter::new(
        GpuVendor::Intel,
        "Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2), OpenGL 4.6",
        0x9a49,
        Tier::Entry,
        "iris-xe",
        6,
    ),
    Adapter::new(
        GpuVendor::Intel,
        "Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6",
        0x4680,
        Tier::Mid,
        "uhd-770",
        3,
    ),
    Adapter::new(
        GpuVendor::Amd,
        "AMD Radeon RX 6600 (radeonsi, navi23, LLVM 17.0.6, DRM 3.57, 6.8.0-45-generic), OpenGL 4.6",
        0x73ff,
        Tier::Mid,
        "rx-6600",
        3,
    ),
    Adapter::new(
        GpuVendor::Amd,
        "AMD Radeon RX 580 Series (radeonsi, polaris10, LLVM 15.0.7, DRM 3.49, 6.1.0-18-amd64), OpenGL 4.6",
        0x67df,
        Tier::Mid,
        "rx-580",
        2,
    ),
    Adapter::new(
        GpuVendor::Amd,
        "AMD Radeon RX 7800 XT (radeonsi, navi32, LLVM 17.0.6, DRM 3.57, 6.8.0-45-generic), OpenGL 4.6",
        0x747e,
        Tier::High,
        "rx-7800-xt",
        2,
    ),
    Adapter::new(
        GpuVendor::Nvidia,
        "NVIDIA GeForce GTX 1660 SUPER/PCIe/SSE2, OpenGL 4.5.0 NVIDIA 535.183.01",
        0x21c4,
        Tier::Mid,
        "gtx-1660-super",
        2,
    ),
    Adapter::new(
        GpuVendor::Nvidia,
        "NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0 NVIDIA 550.107.02",
        0x2503,
        Tier::Mid,
        "rtx-3060",
        4,
    ),
    Adapter::new(
        GpuVendor::Nvidia,
        "NVIDIA GeForce RTX 4070/PCIe/SSE2, OpenGL 4.5.0 NVIDIA 550.107.02",
        0x2786,
        Tier::High,
        "rtx-4070",
        2,
    ),
];

/// An Apple Silicon Mac: the chip, its logical core count, and the screen that
/// ships with the model that carries it.
#[derive(Clone, Copy, Debug)]
pub(in crate::identity::fingerprint) struct MacModel {
    pub(in crate::identity::fingerprint) name: &'static str,
    pub(in crate::identity::fingerprint) chip: &'static str,
    pub(in crate::identity::fingerprint) cores: u32,
    pub(in crate::identity::fingerprint) screen: Screen,
    pub(in crate::identity::fingerprint) weight: u32,
}

impl MacModel {
    const fn new(
        name: &'static str,
        chip: &'static str,
        cores: u32,
        screen: Screen,
        weight: u32,
    ) -> Self {
        Self {
            name,
            chip,
            cores,
            screen,
            weight,
        }
    }
}

pub(in crate::identity::fingerprint) const MACBOOK_13_M1: MacModel = MacModel::new(
    "macbook-13-m1",
    "Apple M1",
    8,
    Screen::new(1440, 900, 2.0),
    4,
);

pub(in crate::identity::fingerprint) static MAC_MODELS: [MacModel; 17] = [
    MACBOOK_13_M1,
    MacModel::new(
        "macbook-pro-14-m1-pro",
        "Apple M1 Pro",
        10,
        Screen::new(1512, 982, 2.0),
        2,
    ),
    MacModel::new(
        "macbook-pro-16-m1-max",
        "Apple M1 Max",
        10,
        Screen::new(1728, 1117, 2.0),
        1,
    ),
    MacModel::new(
        "macbook-air-13-m2",
        "Apple M2",
        8,
        Screen::new(1470, 956, 2.0),
        5,
    ),
    MacModel::new(
        "mac-mini-m2-1080p",
        "Apple M2",
        8,
        Screen::new(1920, 1080, 1.0),
        2,
    ),
    MacModel::new(
        "macbook-pro-14-m2-pro",
        "Apple M2 Pro",
        12,
        Screen::new(1512, 982, 2.0),
        3,
    ),
    MacModel::new(
        "macbook-pro-16-m2-max",
        "Apple M2 Max",
        12,
        Screen::new(1728, 1117, 2.0),
        1,
    ),
    MacModel::new(
        "macbook-air-13-m3",
        "Apple M3",
        8,
        Screen::new(1470, 956, 2.0),
        5,
    ),
    MacModel::new(
        "macbook-air-15-m3",
        "Apple M3",
        8,
        Screen::new(1710, 1107, 2.0),
        3,
    ),
    MacModel::new("imac-24-m3", "Apple M3", 8, Screen::new(2240, 1260, 2.0), 2),
    MacModel::new(
        "macbook-pro-14-m3-pro",
        "Apple M3 Pro",
        12,
        Screen::new(1512, 982, 2.0),
        3,
    ),
    MacModel::new(
        "macbook-pro-16-m3-max",
        "Apple M3 Max",
        16,
        Screen::new(1728, 1117, 2.0),
        1,
    ),
    MacModel::new(
        "macbook-air-13-m4",
        "Apple M4",
        10,
        Screen::new(1470, 956, 2.0),
        5,
    ),
    MacModel::new(
        "mac-mini-m4",
        "Apple M4",
        10,
        Screen::new(2560, 1440, 1.0),
        2,
    ),
    MacModel::new(
        "macbook-pro-14-m4",
        "Apple M4",
        10,
        Screen::new(1512, 982, 2.0),
        4,
    ),
    MacModel::new(
        "macbook-pro-16-m4-pro",
        "Apple M4 Pro",
        14,
        Screen::new(1728, 1117, 2.0),
        3,
    ),
    MacModel::new(
        "macbook-pro-16-m4-max",
        "Apple M4 Max",
        16,
        Screen::new(1728, 1117, 2.0),
        1,
    ),
];

/// A phone GPU as WebGL reports it: `UNMASKED_VENDOR_WEBGL` and
/// `UNMASKED_RENDERER_WEBGL`.
type PhoneGpu = (&'static str, &'static str);

const ADRENO_750: PhoneGpu = ("Qualcomm", "Adreno (TM) 750");

const ADRENO_740: PhoneGpu = ("Qualcomm", "Adreno (TM) 740");

const MALI_G715: PhoneGpu = ("ARM", "Mali-G715");

const MALI_G710: PhoneGpu = ("ARM", "Mali-G710");

const MALI_G78: PhoneGpu = ("ARM", "Mali-G78");

/// An Android phone, with the graphics chip it is built around.
#[derive(Clone, Copy, Debug)]
pub(in crate::identity::fingerprint) struct AndroidDevice {
    pub(in crate::identity::fingerprint) name: &'static str,
    /// The model name that Client Hints report.
    pub(in crate::identity::fingerprint) model: &'static str,
    /// The Android release that Client Hints report as the platform version.
    pub(in crate::identity::fingerprint) android: &'static str,
    pub(in crate::identity::fingerprint) screen: Screen,
    pub(in crate::identity::fingerprint) gpu: PhoneGpu,
    pub(in crate::identity::fingerprint) weight: u32,
}

impl AndroidDevice {
    const fn new(
        name: &'static str,
        model: &'static str,
        android: &'static str,
        screen: Screen,
        gpu: PhoneGpu,
        weight: u32,
    ) -> Self {
        Self {
            name,
            model,
            android,
            screen,
            gpu,
            weight,
        }
    }
}

#[rustfmt::skip]
pub(in crate::identity::fingerprint) static ANDROID_DEVICES: [AndroidDevice; 10] = [
    AndroidDevice::new("pixel-9", "Pixel 9", "15.0.0", Screen::new(412, 923, 2.625), MALI_G715, 4),
    AndroidDevice::new("pixel-8", "Pixel 8", "14.0.0", Screen::new(412, 915, 2.625), MALI_G715, 4),
    AndroidDevice::new("pixel-7", "Pixel 7", "14.0.0", Screen::new(412, 915, 2.625), MALI_G710, 2),
    AndroidDevice::new("pixel-7-pro", "Pixel 7 Pro", "14.0.0", Screen::new(412, 892, 3.5), MALI_G710, 2),
    AndroidDevice::new("galaxy-s24", "SM-S921B", "15.0.0", Screen::new(360, 780, 3.0), ADRENO_750, 4),
    AndroidDevice::new("galaxy-s24-ultra", "SM-S928B", "15.0.0", Screen::new(412, 892, 3.5), ADRENO_750, 3),
    AndroidDevice::new("galaxy-s23", "SM-S911B", "14.0.0", Screen::new(360, 780, 3.0), ADRENO_740, 3),
    AndroidDevice::new("galaxy-s23-ultra", "SM-S918B", "14.0.0", Screen::new(412, 883, 3.5), ADRENO_740, 2),
    AndroidDevice::new("oneplus-11", "CPH2449", "13.0.0", Screen::new(412, 919, 3.5), ADRENO_740, 2),
    AndroidDevice::new("galaxy-s21", "SM-G991B", "13.0.0", Screen::new(360, 800, 3.0), MALI_G78, 1),
];

/// An iPhone model with its screen.
#[derive(Clone, Copy, Debug)]
pub(in crate::identity::fingerprint) struct IphoneModel {
    pub(in crate::identity::fingerprint) name: &'static str,
    pub(in crate::identity::fingerprint) screen: Screen,
    pub(in crate::identity::fingerprint) weight: u32,
}

impl IphoneModel {
    const fn new(name: &'static str, screen: Screen, weight: u32) -> Self {
        Self {
            name,
            screen,
            weight,
        }
    }
}

/// iPhone models with their screen in CSS pixels.
pub(in crate::identity::fingerprint) static IPHONE_SCREENS: [IphoneModel; 7] = [
    IphoneModel::new("iphone-se-3", Screen::new(375, 667, 2.0), 1),
    IphoneModel::new("iphone-13-mini", Screen::new(375, 812, 3.0), 1),
    IphoneModel::new("iphone-14", Screen::new(390, 844, 3.0), 3),
    IphoneModel::new("iphone-15", Screen::new(393, 852, 3.0), 4),
    IphoneModel::new("iphone-16-pro", Screen::new(402, 874, 3.0), 4),
    IphoneModel::new("iphone-15-pro-max", Screen::new(430, 932, 3.0), 3),
    IphoneModel::new("iphone-16-pro-max", Screen::new(440, 956, 3.0), 3),
];

/// The WebGL extensions of a Windows D3D11 Chrome instance.
fn windows_d3d11_extensions() -> Vec<String> {
    vec![
        "ANGLE_instanced_arrays".to_owned(),
        "EXT_blend_minmax".to_owned(),
        "EXT_clip_control".to_owned(),
        "EXT_color_buffer_half_float".to_owned(),
        "EXT_depth_clamp".to_owned(),
        "EXT_disjoint_timer_query".to_owned(),
        "EXT_float_blend".to_owned(),
        "EXT_frag_depth".to_owned(),
        "EXT_polygon_offset_clamp".to_owned(),
        "EXT_shader_texture_lod".to_owned(),
        "EXT_texture_compression_bptc".to_owned(),
        "EXT_texture_compression_rgtc".to_owned(),
        "EXT_texture_filter_anisotropic".to_owned(),
        "EXT_texture_mirror_clamp_to_edge".to_owned(),
        "EXT_sRGB".to_owned(),
        "KHR_parallel_shader_compile".to_owned(),
        "OES_draw_buffers_indexed".to_owned(),
        "OES_element_index_uint".to_owned(),
        "OES_fbo_render_mipmap".to_owned(),
        "OES_standard_derivatives".to_owned(),
        "OES_texture_float".to_owned(),
        "OES_texture_float_linear".to_owned(),
        "OES_texture_half_float".to_owned(),
        "OES_texture_half_float_linear".to_owned(),
        "OES_vertex_array_object".to_owned(),
        "WEBGL_color_buffer_float".to_owned(),
        "WEBGL_compressed_texture_s3tc".to_owned(),
        "WEBGL_compressed_texture_s3tc_srgb".to_owned(),
        "WEBGL_debug_renderer_info".to_owned(),
        "WEBGL_debug_shaders".to_owned(),
        "WEBGL_depth_texture".to_owned(),
        "WEBGL_draw_buffers".to_owned(),
        "WEBGL_lose_context".to_owned(),
        "WEBGL_multi_draw".to_owned(),
        "WEBKIT_WEBGL_compressed_texture_s3tc".to_owned(),
    ]
}

/// The WebGL extensions of a macOS Metal Chrome instance.
fn macos_metal_extensions() -> Vec<String> {
    vec![
        "ANGLE_instanced_arrays".to_owned(),
        "EXT_blend_minmax".to_owned(),
        "EXT_clip_control".to_owned(),
        "EXT_color_buffer_half_float".to_owned(),
        "EXT_depth_clamp".to_owned(),
        "EXT_float_blend".to_owned(),
        "EXT_frag_depth".to_owned(),
        "EXT_polygon_offset_clamp".to_owned(),
        "EXT_shader_texture_lod".to_owned(),
        "EXT_texture_compression_bptc".to_owned(),
        "EXT_texture_compression_rgtc".to_owned(),
        "EXT_texture_filter_anisotropic".to_owned(),
        "EXT_texture_mirror_clamp_to_edge".to_owned(),
        "EXT_sRGB".to_owned(),
        "KHR_parallel_shader_compile".to_owned(),
        "OES_element_index_uint".to_owned(),
        "OES_fbo_render_mipmap".to_owned(),
        "OES_standard_derivatives".to_owned(),
        "OES_texture_float".to_owned(),
        "OES_texture_float_linear".to_owned(),
        "OES_texture_half_float".to_owned(),
        "OES_texture_half_float_linear".to_owned(),
        "OES_vertex_array_object".to_owned(),
        "WEBGL_color_buffer_float".to_owned(),
        "WEBGL_debug_renderer_info".to_owned(),
        "WEBGL_debug_shaders".to_owned(),
        "WEBGL_depth_texture".to_owned(),
        "WEBGL_draw_buffers".to_owned(),
        "WEBGL_lose_context".to_owned(),
        "WEBGL_multi_draw".to_owned(),
    ]
}

const DEFAULT_WEBGL_MAX_TEXTURE_SIZE: u32 = 16_384;

/// The WebGL strings of a PC adapter behind ANGLE: `maker` is how ANGLE names the maker.
pub(in crate::identity::fingerprint) fn pc_graphics(
    adapter: &Adapter,
    maker: &str,
    renderer: String,
) -> WebGl {
    WebGl::new(format!("Google Inc. ({maker})"), renderer)
        .ids(
            format!("0x{:04x}", adapter.vendor.pci_id()),
            format!("0x{:04x}", adapter.device_id),
        )
        .extensions(windows_d3d11_extensions())
        .max_texture_size(DEFAULT_WEBGL_MAX_TEXTURE_SIZE)
}

/// The WebGL strings of a phone or tablet, which reports its chip directly.
pub(in crate::identity::fingerprint) fn direct_graphics((vendor, renderer): PhoneGpu) -> WebGl {
    WebGl::new(vendor, renderer)
}

/// The WebGL strings of an Apple Silicon Mac: ANGLE over Metal.
pub(in crate::identity::fingerprint) fn apple_graphics(chip: &str) -> WebGl {
    WebGl::new(
        "Google Inc. (Apple)",
        format!("ANGLE (Apple, ANGLE Metal Renderer: {chip}, Unspecified Version)"),
    )
    .extensions(macos_metal_extensions())
    .max_texture_size(DEFAULT_WEBGL_MAX_TEXTURE_SIZE)
}

/// The WebGL strings of a Linux machine: ANGLE over desktop OpenGL.
pub(in crate::identity::fingerprint) fn linux_graphics(adapter: &Adapter) -> WebGl {
    let maker = adapter.vendor.opengl_name();
    let renderer = format!("ANGLE ({maker}, {})", adapter.name);
    pc_graphics(adapter, maker, renderer)
}

/// The WebGL vendor and renderer of the Apple Silicon `chip`, as Chrome on a Mac
/// reports them. The macOS preset uses it, so it matches what a generated Mac says.
#[must_use]
pub(crate) fn macos_webgl(chip: &str) -> (String, String) {
    let graphics = apple_graphics(chip);
    (
        graphics.vendor.unwrap_or_default(),
        graphics.renderer.unwrap_or_default(),
    )
}

/// The WebGL vendor and renderer of the Linux preset's machine (a desktop with
/// an NVIDIA card), worded as a generated Linux identity words it.
#[must_use]
pub(crate) fn linux_preset_webgl() -> (String, String) {
    let adapter = LINUX_ADAPTERS
        .iter()
        .find(|a| a.name.starts_with("NVIDIA GeForce RTX 4070"))
        .unwrap_or(&LINUX_ADAPTERS[0]);
    let graphics = linux_graphics(adapter);
    (
        graphics.vendor.unwrap_or_default(),
        graphics.renderer.unwrap_or_default(),
    )
}

/// A row of one of the machine tables.
#[derive(Clone, Copy, Debug)]
pub(in crate::identity::fingerprint) enum MachineRow {
    Pc(OsType, &'static Adapter),
    Mac(&'static MacModel),
    Android(&'static AndroidDevice),
    Iphone(&'static IphoneModel),
}

impl MachineRow {
    pub(in crate::identity::fingerprint) fn webgl(&self) -> WebGl {
        match *self {
            Self::Pc(OsType::Windows, adapter) => {
                let maker = adapter.vendor.direct3d_name();
                let renderer = format!(
                    "ANGLE ({maker}, {} (0x{:08X}) Direct3D11 vs_5_0 ps_5_0, D3D11)",
                    adapter.name, adapter.device_id
                );
                pc_graphics(adapter, maker, renderer)
            }
            Self::Pc(OsType::Linux, adapter) => linux_graphics(adapter),
            Self::Pc(_, adapter) => {
                let maker = adapter.vendor.opengl_name();
                let renderer = format!("ANGLE ({maker}, {})", adapter.name);
                pc_graphics(adapter, maker, renderer)
            }
            Self::Mac(model) => apple_graphics(model.chip),
            Self::Android(device) => direct_graphics(device.gpu),
            Self::Iphone(_) => direct_graphics(("Apple Inc.", "Apple GPU")),
        }
    }
}

#[derive(Debug)]
pub(in crate::identity::fingerprint) struct NamedMachine {
    pub(in crate::identity::fingerprint) name: String,
    pub(in crate::identity::fingerprint) row: MachineRow,
}

pub(in crate::identity::fingerprint) static MACHINES: std::sync::LazyLock<Vec<NamedMachine>> =
    std::sync::LazyLock::new(|| {
        let mut machines = Vec::with_capacity(52);
        for adapter in &WINDOWS_ADAPTERS {
            machines.push(NamedMachine {
                name: format!("windows-{}", adapter.slug),
                row: MachineRow::Pc(OsType::Windows, adapter),
            });
        }
        for adapter in &LINUX_ADAPTERS {
            machines.push(NamedMachine {
                name: format!("linux-{}", adapter.slug),
                row: MachineRow::Pc(OsType::Linux, adapter),
            });
        }
        for model in &MAC_MODELS {
            machines.push(NamedMachine {
                name: model.name.to_owned(),
                row: MachineRow::Mac(model),
            });
        }
        for device in &ANDROID_DEVICES {
            machines.push(NamedMachine {
                name: device.name.to_owned(),
                row: MachineRow::Android(device),
            });
        }
        for iphone in &IPHONE_SCREENS {
            machines.push(NamedMachine {
                name: iphone.name.to_owned(),
                row: MachineRow::Iphone(iphone),
            });
        }
        machines
    });
