//! Static hardware, OS, GPU, and locale lookup tables for deterministic
//! offline fingerprint synthesis and measured wire specs.
//!
//! Live browser sessions should not stay pinned to these offline snapshot
//! majors: use [`super::Fingerprint::align_to_browser_version`] (or
//! [`super::Fingerprint::align_to_major`]) and the automatic live-version sync
//! in `StealthLaunchHook` / `CdpSession` so live sessions adapt to the running
//! browser binary's actual version (including future Chrome, Edge, and Firefox
//! majors).

use super::OsType;
use super::settings::WebGl;
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

/// The Chromium major versions a generated identity may claim: the recent
/// stable releases. Refresh with each Chromium release, together with
/// [`KNOWN_FULL_VERSIONS`], which must hold a row for every major listed here.
///
/// A repeated major weights the draw: on 2026-12-11 Chrome for Testing's Stable was
/// 159.0.8154.59 (verified via `versionhistory.googleapis.com` and `last-known-good-versions.json`),
/// so 159 gets six draws in twelve, 158 three, 157 two, and 156 one, as real visitors spread over
/// recent releases.
/// Earlier (2026-10-15) Google's Chrome version history
/// (`versionhistory.googleapis.com`, stable channel, `mac` and `win64`) served
/// 155 to everyone and 156.0.8078.35 to an early 0.5 %; 154 is the release
/// before them.
pub(super) const CHROMIUM_MAJORS: [u32; 12] =
    [156, 157, 157, 158, 158, 158, 159, 159, 159, 159, 159, 159];

/// The current stable Chromium major in the offline synthesis tables (Chrome
/// for Testing last-known-good, 2026-12-11). Live browser sessions adapt to
/// the running binary via `Browser.getVersion` and
/// [`super::Fingerprint::align_to_browser_version`] instead of pinning to this
/// constant. The next offline table bump updates this constant, the private
/// `CHROMIUM_MAJORS` table and a new row in [`KNOWN_FULL_VERSIONS`]; a test
/// fails while the table is older.
pub const CURRENT_STABLE_MAJOR: u32 = 159;

/// The Chromium major the fixed presets ([`Fingerprint::windows_desktop`](crate::identity::Fingerprint::windows_desktop) and
/// the others) claim: the newest of the majors a generated identity may claim.
pub const PRESET_CHROMIUM_MAJOR: u32 = CHROMIUM_MAJORS[CHROMIUM_MAJORS.len() - 1];

/// Where a row of [`KNOWN_FULL_VERSIONS`] comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FullVersionSource {
    /// Read from `navigator.userAgentData.getHighEntropyValues` of the branded
    /// Google Chrome installed on the Mac the table was written on, by the
    /// ignored test `tests/client_hints_chrome.rs`.
    MeasuredOnMac,
    /// A build Google's Chrome version history lists on the stable channel for
    /// `mac` and `win64` (`versionhistory.googleapis.com`); not run here.
    GooglePublished,
}

/// A Chromium release whose full version is known, so the high-entropy Client
/// Hints (`uaFullVersion`, `fullVersionList`) can name a real build instead of
/// the `{major}.0.0.0` of the frozen user agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownFullVersion {
    /// The major version, such as `155`.
    pub major: u32,
    /// The full version Chrome reports, such as `155.0.8059.40`.
    pub full_version: &'static str,
    /// Whether the version was measured here or taken from Google's releases.
    pub source: FullVersionSource,
}

/// One known full version per Chromium major, newest last. Chrome builds
/// differ a little between platforms and over a release's life (Google served
/// 155.0.8059.85 from 2026-10-15); one real build per major is far closer to
/// what a real browser reports than `{major}.0.0.0`.
///
/// Provenance by major version:
/// - `154`: Google version history, stable channel, read 2026-10-15.
/// - `155`: Chrome 155.0.8059.40 on macOS 27.0.1 (build 26A434), measured 2026-10-15 with `client_hints_chrome`.
/// - `156`: Google version history, stable channel, read 2026-10-15 (initial 0.5% rollout on `mac` and `win64`).
/// - `157`: Chrome 157.0.8103.39 on macOS, measured 2026-11-07.
/// - `158` and `159`: Chrome for Testing / versionhistory.googleapis.com stable channel, read 2026-12-11.
pub const KNOWN_FULL_VERSIONS: [KnownFullVersion; 6] = [
    KnownFullVersion {
        major: 154,
        full_version: "154.0.8037.100",
        source: FullVersionSource::GooglePublished,
    },
    KnownFullVersion {
        major: 155,
        full_version: "155.0.8059.40",
        source: FullVersionSource::MeasuredOnMac,
    },
    KnownFullVersion {
        major: 156,
        full_version: "156.0.8078.35",
        source: FullVersionSource::GooglePublished,
    },
    KnownFullVersion {
        major: 157,
        full_version: "157.0.8103.39",
        source: FullVersionSource::MeasuredOnMac,
    },
    KnownFullVersion {
        major: 158,
        full_version: "158.0.8127.110",
        source: FullVersionSource::GooglePublished,
    },
    KnownFullVersion {
        major: 159,
        full_version: "159.0.8154.59",
        source: FullVersionSource::GooglePublished,
    },
];

/// The known full version of Chromium `major`, if [`KNOWN_FULL_VERSIONS`] has one.
#[must_use]
pub fn known_full_version(major: u32) -> Option<&'static KnownFullVersion> {
    KNOWN_FULL_VERSIONS.iter().find(|row| row.major == major)
}

/// Mobile Safari releases a generated iPhone identity may claim, each with the
/// iOS version its user agent names (`CPU iPhone OS 18_5`).
///
/// Up to Safari 18 the two agree. Safari 26 freezes the OS token: WebKit bug
/// 298717 (<https://bugs.webkit.org/show_bug.cgi?id=298717>, 2025-09-11) shows
/// Safari on iOS 26.0 sending `CPU iPhone OS 18_6 like Mac OS X` with
/// `Version/26.0`, and a WebKit engineer answers that the value is
/// "intentionally not 26" and stays frozen. The same reply says it was unclear
/// whether the frozen value is 18.6, 18.6.2 or 18.7, and nothing here could
/// read a later Safari on an iPhone (no Xcode simulator on this Mac), so Safari
/// 26.1 and later, and Safari 27, are not listed.
pub(super) const MOBILE_SAFARI_VERSIONS: [(&str, &str); 4] = [
    ("18.1", "18_1"),
    ("18.3.1", "18_3_1"),
    ("18.5", "18_5"),
    ("26.0", "18_6"),
];

/// `navigator.vendor` of every Chromium browser.
pub(super) const CHROMIUM_VENDOR: &str = "Google Inc.";

/// `navigator.vendor` of Safari.
pub(super) const SAFARI_VENDOR: &str = "Apple Computer, Inc.";

/// A screen as the page sees it: size in CSS pixels and the device pixel ratio.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Screen {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) pixel_ratio: f64,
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
pub(super) enum Tier {
    /// Laptops and office desktops with integrated or entry graphics.
    Entry,
    /// Mainstream gaming and workstation desktops.
    Mid,
    /// Enthusiast desktops.
    High,
}

/// What a [`Tier`] of PC reports. Repeating a value weights it.
#[derive(Debug)]
pub(super) struct TierSpec {
    /// `navigator.hardwareConcurrency`.
    pub(super) cores: [u32; 6],
    /// `navigator.deviceMemory` (Chromium caps it at 8).
    pub(super) memory_gb: [f64; 4],
    /// Screens on Windows, where fractional display scaling is common.
    pub(super) windows_screens: [Screen; 8],
    pub(super) linux_screens: [Screen; 8],
}

pub(super) static ENTRY: TierSpec = TierSpec {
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

pub(super) static MID: TierSpec = TierSpec {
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

pub(super) static HIGH: TierSpec = TierSpec {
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
    pub(super) fn spec(self) -> &'static TierSpec {
        match self {
            Self::Entry => &ENTRY,
            Self::Mid => &MID,
            Self::High => &HIGH,
        }
    }
}

/// The makers of discrete and integrated PC graphics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GpuVendor {
    Nvidia,
    Intel,
    Amd,
}

impl GpuVendor {
    /// The PCI vendor id.
    pub(super) const fn pci_id(self) -> u16 {
        match self {
            Self::Nvidia => 0x10de,
            Self::Intel => 0x8086,
            Self::Amd => 0x1002,
        }
    }

    /// How ANGLE names the maker when it runs over Direct3D 11.
    pub(super) const fn direct3d_name(self) -> &'static str {
        match self {
            Self::Nvidia => "NVIDIA",
            Self::Intel => "Intel",
            Self::Amd => "AMD",
        }
    }

    /// How ANGLE names the maker when it runs over desktop OpenGL.
    pub(super) const fn opengl_name(self) -> &'static str {
        match self {
            Self::Nvidia => "NVIDIA Corporation",
            Self::Intel => "Intel",
            Self::Amd => "AMD",
        }
    }
}

/// A PC graphics adapter and the class of machine it sits in.
#[derive(Clone, Copy, Debug)]
pub(super) struct Adapter {
    pub(super) vendor: GpuVendor,
    /// On Windows the adapter name Direct3D reports; on Linux the part of the
    /// renderer string after the maker, as Mesa or the NVIDIA driver words it.
    pub(super) name: &'static str,
    /// The PCI device id.
    pub(super) device_id: u16,
    pub(super) tier: Tier,
    pub(super) slug: &'static str,
    pub(super) weight: u32,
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
pub(super) static WINDOWS_ADAPTERS: [Adapter; 16] = [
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
pub(super) static LINUX_ADAPTERS: [Adapter; 10] = [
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
pub(super) struct MacModel {
    pub(super) name: &'static str,
    pub(super) chip: &'static str,
    pub(super) cores: u32,
    pub(super) screen: Screen,
    pub(super) weight: u32,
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

pub(super) static MAC_MODELS: [MacModel; 17] = [
    MacModel::new(
        "macbook-13-m1",
        "Apple M1",
        8,
        Screen::new(1440, 900, 2.0),
        4,
    ),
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
pub(super) struct AndroidDevice {
    pub(super) name: &'static str,
    /// The model name that Client Hints report.
    pub(super) model: &'static str,
    /// The Android release that Client Hints report as the platform version.
    pub(super) android: &'static str,
    pub(super) screen: Screen,
    pub(super) gpu: PhoneGpu,
    pub(super) weight: u32,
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
pub(super) static ANDROID_DEVICES: [AndroidDevice; 10] = [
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
pub(super) struct IphoneModel {
    pub(super) name: &'static str,
    pub(super) screen: Screen,
    pub(super) weight: u32,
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
pub(super) static IPHONE_SCREENS: [IphoneModel; 7] = [
    IphoneModel::new("iphone-se-3", Screen::new(375, 667, 2.0), 1),
    IphoneModel::new("iphone-13-mini", Screen::new(375, 812, 3.0), 1),
    IphoneModel::new("iphone-14", Screen::new(390, 844, 3.0), 3),
    IphoneModel::new("iphone-15", Screen::new(393, 852, 3.0), 4),
    IphoneModel::new("iphone-16-pro", Screen::new(402, 874, 3.0), 4),
    IphoneModel::new("iphone-15-pro-max", Screen::new(430, 932, 3.0), 3),
    IphoneModel::new("iphone-16-pro-max", Screen::new(440, 956, 3.0), 3),
];

/// How far a reported position may sit from the city centre, in degrees
/// (about four kilometres).
pub(super) const POSITION_JITTER_DEGREES: f64 = 0.04;

/// The least a reported position may claim to be off by, in metres.
pub(super) const MIN_ACCURACY_METRES: f64 = 20.0;

/// The most a reported position may claim to be off by, in metres.
pub(super) const MAX_ACCURACY_METRES: f64 = 150.0;

/// The `q` value, in tenths, of the second language in an `Accept-Language` header. Each later
/// language drops by one tenth, down to a floor of one.
const SECOND_LANGUAGE_Q_TENTHS: usize = 9;

/// How many languages of a raw list [`Locale::accept_language_list`] keeps. The tenth carries
/// the lowest `q` Chrome writes, one tenth.
const MAX_ACCEPT_LANGUAGES: usize = 10;

/// The `q` of the language at `index` (counting from zero) of an `Accept-Language` list, in
/// tenths: [`SECOND_LANGUAGE_Q_TENTHS`] for the second, one less for each later one, never
/// below one.
fn quality_tenths(index: usize) -> usize {
    (SECOND_LANGUAGE_Q_TENTHS + 1).saturating_sub(index).max(1)
}

/// A spot near a city, as a browser would report it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Position {
    pub(crate) latitude: f64,
    pub(crate) longitude: f64,
    pub(crate) accuracy: f64,
}

/// Internal region row backing [`Draw`](super::randomize::Draw), [`Pins`](super::randomize::Pins),
/// [`LOCALES`], and [`PLACES`] without linking the fingerprint builder back to `LocaleExt`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct RegionRow {
    pub(crate) tag: &'static str,
    pub(crate) country: &'static str,
    pub(crate) languages: &'static [&'static str],
    pub(crate) timezone: &'static str,
    pub(crate) latitude: f64,
    pub(crate) longitude: f64,
}

impl RegionRow {
    pub(super) const fn new(
        tag: &'static str,
        country: &'static str,
        languages: &'static [&'static str],
        timezone: &'static str,
        latitude: f64,
        longitude: f64,
    ) -> Self {
        Self {
            tag,
            country,
            languages,
            timezone,
            latitude,
            longitude,
        }
    }

    pub(crate) fn accept_language(&self) -> String {
        accept_language_of(self.languages, self.tag)
    }

    pub(crate) fn position(&self, rng: &mut Rng) -> Position {
        position_near(self.latitude, self.longitude, rng)
    }
}

/// Formats a locale's `Accept-Language` string cleanly (`de-DE,de;q=0.9,en-US;q=0.8`).
pub(crate) fn accept_language_of(languages: &[&str], fallback_tag: &str) -> String {
    if languages.is_empty() {
        return fallback_tag.to_owned();
    }
    let mut header = String::new();
    for (index, language) in languages.iter().enumerate() {
        if index > 0 {
            let tenths = quality_tenths(index);
            header.push_str(&format!(",{language};q=0.{tenths}"));
        } else {
            header.push_str(language);
        }
    }
    header
}

/// Formats raw language tags (trimmed, deduplicated, capped) with quality factors.
pub(crate) fn accept_language_list_of<S: AsRef<str>>(languages: &[S]) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    for language in languages {
        let language = language.as_ref().trim();
        if !language.is_empty() && !kept.contains(&language) {
            kept.push(language);
        }
    }
    let header = kept
        .iter()
        .take(MAX_ACCEPT_LANGUAGES)
        .enumerate()
        .map(|(index, language)| {
            if index == 0 {
                (*language).to_owned()
            } else {
                format!("{language};q=0.{}", quality_tenths(index))
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    (!header.is_empty()).then_some(header)
}

/// Picks a jittered `(latitude, longitude, accuracy)` spot near `(latitude, longitude)`.
#[cfg(feature = "network-spec")]
pub(crate) fn jittered_coordinates(
    latitude: f64,
    longitude: f64,
    rng: &mut Rng,
) -> (f64, f64, f64) {
    let pos = position_near(latitude, longitude, rng);
    (pos.latitude, pos.longitude, pos.accuracy)
}

/// Picks a jittered position near `(latitude, longitude)`.
pub(crate) fn position_near(latitude: f64, longitude: f64, rng: &mut Rng) -> Position {
    let latitude =
        round_degrees(latitude + rng.range(-POSITION_JITTER_DEGREES, POSITION_JITTER_DEGREES));
    let longitude =
        round_degrees(longitude + rng.range(-POSITION_JITTER_DEGREES, POSITION_JITTER_DEGREES));
    let accuracy = rng.range(MIN_ACCURACY_METRES, MAX_ACCURACY_METRES).round();
    Position {
        latitude,
        longitude,
        accuracy,
    }
}

/// How many leading entries of [`LOCALES`] a generated identity may be placed in. Changing it
/// changes every seeded identity, so it only grows by editing the table on purpose.
pub(super) const RANDOM_REGION_COUNT: usize = 17;

/// The places an identity may be in, and the countries a proxy may exit from. The first
/// [`RANDOM_REGION_COUNT`] entries are the places [`generate`] draws from; the US appears once
/// per time zone there, so that it is the most common, as it is on the web. The entries after
/// them only serve a lookup by country or tag. A country with several entries (the US) is
/// found at its first.
pub(super) const REGION_TABLE: &[RegionRow] = &[
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/New_York",
        40.7128,
        -74.0060,
    ),
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/Chicago",
        41.8781,
        -87.6298,
    ),
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/Denver",
        39.7392,
        -104.9903,
    ),
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/Los_Angeles",
        34.0522,
        -118.2437,
    ),
    RegionRow::new(
        "en-GB",
        "GB",
        &["en-GB", "en"],
        "Europe/London",
        51.5074,
        -0.1278,
    ),
    RegionRow::new(
        "en-CA",
        "CA",
        &["en-CA", "en"],
        "America/Toronto",
        43.6532,
        -79.3832,
    ),
    RegionRow::new(
        "en-AU",
        "AU",
        &["en-AU", "en"],
        "Australia/Sydney",
        -33.8688,
        151.2093,
    ),
    RegionRow::new(
        "en-IN",
        "IN",
        &["en-IN", "en"],
        "Asia/Kolkata",
        19.0760,
        72.8777,
    ),
    RegionRow::new(
        "de-DE",
        "DE",
        &["de-DE", "de", "en-US", "en"],
        "Europe/Berlin",
        52.5200,
        13.4050,
    ),
    RegionRow::new(
        "fr-FR",
        "FR",
        &["fr-FR", "fr", "en-US", "en"],
        "Europe/Paris",
        48.8566,
        2.3522,
    ),
    RegionRow::new(
        "es-ES",
        "ES",
        &["es-ES", "es", "en-US", "en"],
        "Europe/Madrid",
        40.4168,
        -3.7038,
    ),
    RegionRow::new(
        "it-IT",
        "IT",
        &["it-IT", "it", "en-US", "en"],
        "Europe/Rome",
        41.9028,
        12.4964,
    ),
    RegionRow::new(
        "nl-NL",
        "NL",
        &["nl-NL", "nl", "en-US", "en"],
        "Europe/Amsterdam",
        52.3676,
        4.9041,
    ),
    RegionRow::new(
        "pt-BR",
        "BR",
        &["pt-BR", "pt", "en-US", "en"],
        "America/Sao_Paulo",
        -23.5505,
        -46.6333,
    ),
    RegionRow::new(
        "ja-JP",
        "JP",
        &["ja-JP", "ja", "en-US", "en"],
        "Asia/Tokyo",
        35.6762,
        139.6503,
    ),
    RegionRow::new(
        "pl-PL",
        "PL",
        &["pl-PL", "pl", "en-US", "en"],
        "Europe/Warsaw",
        52.2297,
        21.0122,
    ),
    RegionRow::new(
        "sv-SE",
        "SE",
        &["sv-SE", "sv", "en-US", "en"],
        "Europe/Stockholm",
        59.3293,
        18.0686,
    ),
    // Placed past RANDOM_REGION_COUNT because locale lookups need these entries while random draws exclude them.
    RegionRow::new(
        "es-MX",
        "MX",
        &["es-MX", "es", "en-US", "en"],
        "America/Mexico_City",
        19.4326,
        -99.1332,
    ),
    RegionRow::new(
        "es-AR",
        "AR",
        &["es-AR", "es", "en-US", "en"],
        "America/Argentina/Buenos_Aires",
        -34.6037,
        -58.3816,
    ),
    RegionRow::new(
        "es-CO",
        "CO",
        &["es-CO", "es", "en-US", "en"],
        "America/Bogota",
        4.7110,
        -74.0721,
    ),
    RegionRow::new(
        "es-CL",
        "CL",
        &["es-CL", "es", "en-US", "en"],
        "America/Santiago",
        -33.4489,
        -70.6693,
    ),
    RegionRow::new(
        "pt-PT",
        "PT",
        &["pt-PT", "pt", "en-US", "en"],
        "Europe/Lisbon",
        38.7223,
        -9.1393,
    ),
    RegionRow::new(
        "ko-KR",
        "KR",
        &["ko-KR", "ko", "en-US", "en"],
        "Asia/Seoul",
        37.5665,
        126.9780,
    ),
    RegionRow::new(
        "zh-TW",
        "TW",
        &["zh-TW", "zh", "en-US", "en"],
        "Asia/Taipei",
        25.0330,
        121.5654,
    ),
    RegionRow::new(
        "tr-TR",
        "TR",
        &["tr-TR", "tr", "en-US", "en"],
        "Europe/Istanbul",
        41.0082,
        28.9784,
    ),
    RegionRow::new(
        "ru-RU",
        "RU",
        &["ru-RU", "ru", "en-US", "en"],
        "Europe/Moscow",
        55.7558,
        37.6173,
    ),
    RegionRow::new(
        "uk-UA",
        "UA",
        &["uk-UA", "uk", "en-US", "en"],
        "Europe/Kyiv",
        50.4501,
        30.5234,
    ),
    RegionRow::new(
        "cs-CZ",
        "CZ",
        &["cs-CZ", "cs", "en-US", "en"],
        "Europe/Prague",
        50.0755,
        14.4378,
    ),
    RegionRow::new(
        "da-DK",
        "DK",
        &["da-DK", "da", "en-US", "en"],
        "Europe/Copenhagen",
        55.6761,
        12.5683,
    ),
    RegionRow::new(
        "fi-FI",
        "FI",
        &["fi-FI", "fi", "en-US", "en"],
        "Europe/Helsinki",
        60.1699,
        24.9384,
    ),
    RegionRow::new(
        "nb-NO",
        "NO",
        &["nb-NO", "nb", "en-US", "en"],
        "Europe/Oslo",
        59.9139,
        10.7522,
    ),
    RegionRow::new(
        "de-AT",
        "AT",
        &["de-AT", "de", "en-US", "en"],
        "Europe/Vienna",
        48.2082,
        16.3738,
    ),
    RegionRow::new(
        "de-CH",
        "CH",
        &["de-CH", "de", "en-US", "en"],
        "Europe/Zurich",
        47.3769,
        8.5417,
    ),
    RegionRow::new(
        "nl-BE",
        "BE",
        &["nl-BE", "nl", "en-US", "en"],
        "Europe/Brussels",
        50.8503,
        4.3517,
    ),
    RegionRow::new(
        "en-IE",
        "IE",
        &["en-IE", "en"],
        "Europe/Dublin",
        53.3498,
        -6.2603,
    ),
    RegionRow::new(
        "en-NZ",
        "NZ",
        &["en-NZ", "en"],
        "Pacific/Auckland",
        -36.8485,
        174.7633,
    ),
    RegionRow::new(
        "en-SG",
        "SG",
        &["en-SG", "en"],
        "Asia/Singapore",
        1.3521,
        103.8198,
    ),
    RegionRow::new(
        "en-ZA",
        "ZA",
        &["en-ZA", "en"],
        "Africa/Johannesburg",
        -26.2041,
        28.0473,
    ),
    RegionRow::new(
        "en-PH",
        "PH",
        &["en-PH", "en"],
        "Asia/Manila",
        14.5995,
        120.9842,
    ),
    RegionRow::new(
        "id-ID",
        "ID",
        &["id-ID", "id", "en-US", "en"],
        "Asia/Jakarta",
        -6.2088,
        106.8456,
    ),
    RegionRow::new(
        "th-TH",
        "TH",
        &["th-TH", "th", "en-US", "en"],
        "Asia/Bangkok",
        13.7563,
        100.5018,
    ),
    RegionRow::new(
        "vi-VN",
        "VN",
        &["vi-VN", "vi", "en-US", "en"],
        "Asia/Ho_Chi_Minh",
        10.8231,
        106.6297,
    ),
    RegionRow::new(
        "ar-AE",
        "AE",
        &["ar-AE", "ar", "en-US", "en"],
        "Asia/Dubai",
        25.2048,
        55.2708,
    ),
    RegionRow::new(
        "he-IL",
        "IL",
        &["he-IL", "he", "en-US", "en"],
        "Asia/Jerusalem",
        31.7683,
        35.2137,
    ),
    RegionRow::new(
        "el-GR",
        "GR",
        &["el-GR", "el", "en-US", "en"],
        "Europe/Athens",
        37.9838,
        23.7275,
    ),
    RegionRow::new(
        "hu-HU",
        "HU",
        &["hu-HU", "hu", "en-US", "en"],
        "Europe/Budapest",
        47.4979,
        19.0402,
    ),
    RegionRow::new(
        "ro-RO",
        "RO",
        &["ro-RO", "ro", "en-US", "en"],
        "Europe/Bucharest",
        44.4268,
        26.1025,
    ),
];

/// A place a generated identity may be in: a locale, its country, the time zone it is spoken
/// in, and a city in that zone. The table is [`LOCALES`]; the geo code of `seleniumbase-rs-scrape`
/// reads it too.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Locale {
    /// The BCP 47 tag that `navigator.language` reports, such as `de-DE`.
    pub tag: &'static str,
    /// The ISO 3166-1 alpha-2 country code, upper case.
    pub country: &'static str,
    /// `navigator.languages`, most preferred first. The first entry is the tag.
    pub languages: &'static [&'static str],
    /// The IANA time zone.
    pub timezone: &'static str,
    /// Latitude of the city centre, in degrees.
    pub latitude: f64,
    /// Longitude of the city centre, in degrees.
    pub longitude: f64,
}

impl Locale {
    const fn from_region(row: &RegionRow) -> Self {
        Self::new(
            row.tag,
            row.country,
            row.languages,
            row.timezone,
            row.latitude,
            row.longitude,
        )
    }

    const fn new(
        tag: &'static str,
        country: &'static str,
        languages: &'static [&'static str],
        timezone: &'static str,
        latitude: f64,
        longitude: f64,
    ) -> Self {
        Self {
            tag,
            country,
            languages,
            timezone,
            latitude,
            longitude,
        }
    }

    /// `Accept-Language`, most preferred first, in the shape Chrome sends it: the first language
    /// bare, then each later one with a `q` that falls by a tenth from `0.9`.
    #[must_use]
    pub fn accept_language(&self) -> String {
        accept_language_of(self.languages, self.tag)
    }

    /// `Accept-Language` for a raw list of languages, such as the list a page reports in
    /// `navigator.languages`, in the shape Chrome sends it: the first language bare, then each
    /// later one with a `q` that falls by a tenth from `0.9` down to `0.1`.
    ///
    /// This is the list form of [`accept_language`](Self::accept_language), which writes the
    /// curated list of a locale. A raw list is cleaned first: each entry is trimmed, an empty
    /// entry and a repeat are dropped, and only the first ten are kept (the tenth carries
    /// `q=0.1`, the lowest value Chrome writes). Returns `None` when no language is left.
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_stealth::identity::fingerprint::randomize::Locale;
    ///
    /// assert_eq!(
    ///     Locale::accept_language_list(&["de-DE", " de ", "de", "en-US"]).as_deref(),
    ///     Some("de-DE,de;q=0.9,en-US;q=0.8")
    /// );
    /// assert_eq!(Locale::accept_language_list(&[" ", ""]), None);
    /// ```
    #[must_use]
    pub fn accept_language_list<S: AsRef<str>>(languages: &[S]) -> Option<String> {
        accept_language_list_of(languages)
    }

    #[cfg(feature = "network-spec")]
    pub(crate) fn for_country_code(code: &str) -> Option<&'static Self> {
        LOCALES.iter().find(|locale| locale.country == code)
    }

    #[cfg(feature = "network-spec")]
    pub(crate) fn find_by_tag(tag: &str) -> Option<&'static Self> {
        LOCALES
            .iter()
            .find(|locale| locale.tag.eq_ignore_ascii_case(tag))
    }
}

const REGION_TABLE_LEN: usize = REGION_TABLE.len();

const fn make_locale_table() -> [Locale; REGION_TABLE_LEN] {
    let mut table = [Locale::from_region(&REGION_TABLE[0]); REGION_TABLE_LEN];
    let mut index = 0;
    while index < REGION_TABLE_LEN {
        table[index] = Locale::from_region(&REGION_TABLE[index]);
        index += 1;
    }
    table
}

const LOCALE_TABLE: [Locale; REGION_TABLE_LEN] = make_locale_table();

/// The table, for lookups by country and tag and for the geo resolver.
pub static LOCALES: &[Locale] = &LOCALE_TABLE;

/// The places [`draw`](super::randomize::draw) draws from: the first [`RANDOM_REGION_COUNT`] entries of `REGION_TABLE`.
pub(super) static REGIONS: [RegionRow; RANDOM_REGION_COUNT] = first_regions();

/// Copies the leading entries of the table, so that the drawn places and the table cannot drift.
const fn first_regions() -> [RegionRow; RANDOM_REGION_COUNT] {
    let mut regions = [REGION_TABLE[0]; RANDOM_REGION_COUNT];
    let mut index = 0;
    while index < RANDOM_REGION_COUNT {
        regions[index] = REGION_TABLE[index];
        index += 1;
    }
    regions
}

/// Rounds a coordinate to four decimal places (about eleven metres).
fn round_degrees(degrees: f64) -> f64 {
    const COORDINATE_PRECISION_SCALE: f64 = 10_000.0;
    (degrees * COORDINATE_PRECISION_SCALE).round() / COORDINATE_PRECISION_SCALE
}

/// The internal region whose tag is `tag`, ignoring case.
#[must_use]
pub(super) fn region_by_tag(tag: &str) -> Option<&'static RegionRow> {
    REGION_TABLE
        .iter()
        .find(|r| r.tag.eq_ignore_ascii_case(tag))
}

/// The first internal region whose time zone is `timezone`.
#[must_use]
pub(super) fn region_of_timezone(timezone: &str) -> Option<&'static RegionRow> {
    REGION_TABLE.iter().find(|r| r.timezone == timezone)
}

/// The first place in [`LOCALES`] whose time zone is `timezone`: its locale,
/// country and the coordinates of its city, so a fixed identity can be given a
/// position that agrees with its time zone.
#[must_use]
pub fn locale_of_timezone(timezone: &str) -> Option<&'static Locale> {
    LOCALES.iter().find(|l| l.timezone == timezone)
}

/// The WebGL extensions of a Windows D3D11 Chrome instance.
pub(crate) fn windows_d3d11_extensions() -> Vec<String> {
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
pub(crate) fn macos_metal_extensions() -> Vec<String> {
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

/// The default audio sample rate in Hz for the operating system persona.
#[must_use]
pub(crate) const fn audio_sample_rate_for(os: OsType) -> u32 {
    match os {
        OsType::Macos | OsType::Ios => 48000,
        OsType::Windows => 48000,
        OsType::Linux | OsType::Android => 44100,
    }
}

const DEFAULT_WEBGL_MAX_TEXTURE_SIZE: u32 = 16_384;

/// The WebGL strings of a PC adapter behind ANGLE: `maker` is how ANGLE names the maker.
pub(super) fn pc_graphics(adapter: &Adapter, maker: &str, renderer: String) -> WebGl {
    WebGl::new(format!("Google Inc. ({maker})"), renderer)
        .ids(
            format!("0x{:04x}", adapter.vendor.pci_id()),
            format!("0x{:04x}", adapter.device_id),
        )
        .extensions(windows_d3d11_extensions())
        .max_texture_size(DEFAULT_WEBGL_MAX_TEXTURE_SIZE)
}

/// The WebGL strings of a phone or tablet, which reports its chip directly.
pub(super) fn direct_graphics((vendor, renderer): PhoneGpu) -> WebGl {
    WebGl::new(vendor, renderer)
}

/// The WebGL strings of an Apple Silicon Mac: ANGLE over Metal.
pub(super) fn apple_graphics(chip: &str) -> WebGl {
    WebGl::new(
        "Google Inc. (Apple)",
        format!("ANGLE (Apple, ANGLE Metal Renderer: {chip}, Unspecified Version)"),
    )
    .extensions(macos_metal_extensions())
    .max_texture_size(DEFAULT_WEBGL_MAX_TEXTURE_SIZE)
}

/// The WebGL strings of a Linux machine: ANGLE over desktop OpenGL.
pub(super) fn linux_graphics(adapter: &Adapter) -> WebGl {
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

/// The brand of a named build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Brand {
    Chrome,
    Edge,
    Safari,
}

/// A named browser build.
#[derive(Debug)]
pub(super) struct NamedBuild {
    pub(super) name: String,
    pub(super) brand: Brand,
    pub(super) major: u32,
    pub(super) os: OsType,
    /// Safari only: (version, the iOS token of its user agent), a row of MOBILE_SAFARI_VERSIONS.
    pub(super) safari: Option<(&'static str, &'static str)>,
}

/// A row of one of the machine tables.
#[derive(Clone, Copy, Debug)]
pub(super) enum MachineRow {
    Pc(OsType, &'static Adapter),
    Mac(&'static MacModel),
    Android(&'static AndroidDevice),
    Iphone(&'static IphoneModel),
}

impl MachineRow {
    pub(super) fn webgl(&self) -> WebGl {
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
pub(super) struct NamedMachine {
    pub(super) name: String,
    pub(super) row: MachineRow,
}

pub(super) static BUILDS: std::sync::LazyLock<Vec<NamedBuild>> = std::sync::LazyLock::new(|| {
    let mut builds = Vec::with_capacity(24);
    let majors: Vec<u32> = KNOWN_FULL_VERSIONS.iter().map(|row| row.major).collect();
    for &major in &majors {
        for &os in &[
            OsType::Windows,
            OsType::Macos,
            OsType::Linux,
            OsType::Android,
        ] {
            let os_str = match os {
                OsType::Windows => "windows",
                OsType::Macos => "macos",
                OsType::Linux => "linux",
                OsType::Android => "android",
                OsType::Ios => "ios",
            };
            builds.push(NamedBuild {
                name: format!("chrome-{major}-{os_str}"),
                brand: Brand::Chrome,
                major,
                os,
                safari: None,
            });
        }
    }
    for &major in &majors {
        builds.push(NamedBuild {
            name: format!("edge-{major}-windows"),
            brand: Brand::Edge,
            major,
            os: OsType::Windows,
            safari: None,
        });
    }
    for &(ver, token) in &MOBILE_SAFARI_VERSIONS {
        let slug = ver.replace('.', "-");
        let major: u32 = ver
            .split('.')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(18);
        builds.push(NamedBuild {
            name: format!("safari-{slug}-ios"),
            brand: Brand::Safari,
            major,
            os: OsType::Ios,
            safari: Some((ver, token)),
        });
    }
    builds
});

pub(super) static MACHINES: std::sync::LazyLock<Vec<NamedMachine>> =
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

pub(super) static PLACES: std::sync::LazyLock<Vec<(String, &'static RegionRow)>> =
    std::sync::LazyLock::new(|| {
        REGION_TABLE
            .iter()
            .map(|loc| {
                let tag = loc.tag.to_ascii_lowercase();
                let city = loc
                    .timezone
                    .rsplit('/')
                    .next()
                    .unwrap_or(loc.timezone)
                    .to_ascii_lowercase()
                    .replace('_', "-");
                (format!("{tag}-{city}"), loc)
            })
            .collect()
    });
