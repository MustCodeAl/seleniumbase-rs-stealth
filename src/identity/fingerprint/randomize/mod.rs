//! Generates a random but coherent browser identity from a seed.
//!
//! A detector does not only look at each signal; it checks that the signals
//! agree with each other. A macOS user agent over a Direct3D renderer, a Tokyo
//! time zone under an `en-US` locale, or a phone-sized screen on a machine with
//! sixteen cores each give a fake identity away. Randomising one field at a time
//! produces exactly those mismatches, so `generate` does not. It draws a whole
//! machine (a graphics adapter or device model from a table of real ones, with
//! the core count, memory and screens such a machine ships with) and a whole
//! place (a locale, its time zone and a spot in that time zone), then derives
//! every field of the [`Fingerprint`](crate::identity::Fingerprint) from them.
//!
//! The public entry point is [`Fingerprint::randomized`](crate::identity::Fingerprint::randomized); this module holds the
//! tables and the assembly. Everything here is pure and uses the crate's
//! seedable [`Rng`], so a seed always gives the same identity.

use super::catalog::{
    ANDROID_DEVICES, Brand, CHROMIUM_MAJORS, CHROMIUM_VENDOR, IPHONE_SCREENS, LINUX_ADAPTERS,
    MAC_MODELS, MOBILE_SAFARI_VERSIONS, MachineRow, NamedBuild, Position, REGIONS, RegionRow,
    SAFARI_VENDOR, Screen, WINDOWS_ADAPTERS, apple_graphics, direct_graphics, linux_graphics,
    pc_graphics,
};
pub use super::catalog::{
    CURRENT_STABLE_MAJOR, FullVersionSource, KNOWN_FULL_VERSIONS, KnownFullVersion, LOCALES,
    Locale, PRESET_CHROMIUM_MAJOR, known_full_version, locale_of_timezone,
};
use super::settings::{
    ColorGamut, ColorScheme, MediaDevices, MediaFeatures, WebGl, WebRtcAddresses,
};
use super::{
    BatteryProfile, BrandVersion, BrowserType, ClientHints, ConnectionProfile, OsType, SpeechVoice,
};
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

/// Picks an item using its positive weight in one RNG draw (`next_u64`).
fn pick_weighted<'a, T>(rng: &mut Rng, items: &'a [T], weight: impl Fn(&T) -> u32) -> &'a T {
    let total: u64 = items
        .iter()
        .map(|item| u64::from(weight(item).max(1)))
        .sum();
    let target = rng.next_u64() % total;
    let mut acc = 0_u64;
    for item in items {
        acc += u64::from(weight(item).max(1));
        if target < acc {
            return item;
        }
    }
    &items[items.len() - 1]
}

/// macOS releases a generated Mac may run, as Chrome's `platformVersion` names
/// them: major, minor and patch, so macOS 27.0 is `27.0.0`. All are recent
/// enough for every chip in [`MAC_MODELS`].
///
/// The releases are the current ones of each line on Apple's security releases
/// page (<https://support.apple.com/en-us/100100>, read 2026-10-15): macOS
/// Golden Gate 27 and 27.0.1, Tahoe 26.7.1 and Sequoia 15.8.1. The format is the
/// one Chrome 155 reported on this Mac under macOS 27.0.1: `27.0.1`
/// (`tests/client_hints_chrome.rs`).
const MACOS_VERSIONS: [&str; 6] = ["15.8.1", "26.7.1", "26.7.1", "27.0.0", "27.0.1", "27.0.1"];

/// Windows platform versions as Client Hints report them (Windows 10, then
/// successive Windows 11 releases).
///
/// Microsoft documents the value as the major version of
/// `Windows.Foundation.UniversalApiContract` followed by `.0.0`, with `1.0.0`
/// to `10.0.0` for Windows 10 and `13.0.0` and above for Windows 11
/// (<https://learn.microsoft.com/microsoft-edge/web-platform/how-to-detect-win11>).
/// Repeating recent Windows 11 entries weights draws toward current hosts.
const WINDOWS_VERSIONS: [&str; 9] = [
    "10.0.0", "10.0.0", "13.0.0", "14.0.0", "15.0.0", "15.0.0", "19.0.0", "19.0.0", "19.0.0",
];

/// Linux kernel versions as Client Hints report them.
const LINUX_VERSIONS: [&str; 8] = [
    "5.15.0", "6.1.0", "6.5.0", "6.6.0", "6.8.0", "6.8.0", "6.11.0", "6.12.0",
];

/// Everything that is decided by the operating system and the machine.
#[derive(Debug)]
pub(super) struct Profile {
    pub(super) browser_type: BrowserType,
    /// The Chromium major the user agent claims, when it is Chromium.
    pub(super) core_version: Option<u32>,
    pub(super) user_agent: String,
    pub(super) vendor: &'static str,
    pub(super) client_hints: Option<ClientHints>,
    pub(super) cores: u32,
    pub(super) memory_gb: Option<f64>,
    pub(super) touch_points: u32,
    pub(super) screen: Screen,
    pub(super) color_depth: u32,
    pub(super) graphics: WebGl,
}

/// What a draw must take as given instead of picking it. `Default` pins nothing.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Pins<'a> {
    pub(super) major: Option<u32>,
    pub(super) place: Option<&'a RegionRow>,
    pub(super) build: Option<&'a NamedBuild>,
    pub(super) machine: Option<MachineRow>,
}

/// What one seeded draw decides: the machine, the place and a spot in it.
///
/// A fingerprint builder takes every setting that was asked for at random from
/// one `Draw`, so the settings agree with each other. The extras (fonts, media
/// devices, ...) each have a stream of their own, so asking for one of them
/// never changes another.
#[derive(Debug)]
pub(super) struct Draw {
    pub(super) os: OsType,
    pub(super) profile: Profile,
    pub(super) region: RegionRow,
    pub(super) position: Position,
    seed: u64,
}

/// Draws a machine for `os` and a place, fully determined by `seed`.
///
/// With `forced_major` the Chromium major is that value instead of a draw; the
/// draw still happens, so the rest of the identity is the same as for the
/// unforced seed. With `place` the region is that locale instead of a draw, in
/// the same way: the draw still happens.
pub(super) fn draw(os: OsType, seed: u64, pins: &Pins<'_>) -> Draw {
    let mut rng = Rng::new(seed);
    let drawn = *rng.pick(&REGIONS);
    let region = pins.place.copied().unwrap_or(drawn);
    let profile = match os {
        OsType::Windows => windows(&mut rng, pins),
        OsType::Macos => macos(&mut rng, pins),
        OsType::Linux => linux(&mut rng, pins),
        OsType::Android => android(&mut rng, pins),
        OsType::Ios => ios(&mut rng, pins),
    };
    let position = region.position(&mut rng);
    Draw {
        os,
        profile,
        region,
        position,
        seed,
    }
}

/// The fonts a system ships with. The first eight are on every machine of the
/// system; a draw drops some of the rest.
fn system_fonts(os: OsType) -> &'static [&'static str] {
    match os {
        OsType::Windows => &[
            "Arial",
            "Calibri",
            "Consolas",
            "Courier New",
            "Segoe UI",
            "Tahoma",
            "Times New Roman",
            "Verdana",
            "Arial Black",
            "Cambria",
            "Comic Sans MS",
            "Georgia",
            "Impact",
            "Lucida Console",
            "Microsoft Sans Serif",
            "Palatino Linotype",
            "Trebuchet MS",
            "Webdings",
            "Wingdings",
        ],
        OsType::Macos => &[
            "Arial",
            "Courier New",
            "Georgia",
            "Helvetica",
            "Helvetica Neue",
            "Menlo",
            "Times New Roman",
            "Verdana",
            "Avenir",
            "Avenir Next",
            "Gill Sans",
            "Impact",
            "Lucida Grande",
            "Monaco",
            "Optima",
            "Palatino",
            "Trebuchet MS",
            "Zapfino",
        ],
        OsType::Linux => &[
            "DejaVu Sans",
            "DejaVu Sans Mono",
            "DejaVu Serif",
            "Liberation Mono",
            "Liberation Sans",
            "Liberation Serif",
            "Noto Sans",
            "Noto Serif",
            "Cantarell",
            "Noto Color Emoji",
            "Ubuntu",
            "Ubuntu Mono",
        ],
        OsType::Android => &[
            "Roboto",
            "Noto Sans",
            "Noto Serif",
            "Droid Sans Mono",
            "Noto Color Emoji",
            "Cutive Mono",
            "Dancing Script",
            "Coming Soon",
        ],
        OsType::Ios => &[
            "Arial",
            "Courier New",
            "Georgia",
            "Helvetica",
            "Helvetica Neue",
            "Menlo",
            "Times New Roman",
            "Verdana",
            "Avenir",
            "Gill Sans",
            "Optima",
            "Palatino",
            "American Typewriter",
            "Marker Felt",
        ],
    }
}

/// The display and preferences a preset of `os` claims: a P3 display on a
/// Mac and an iPhone, sRGB elsewhere, and the light scheme.
#[must_use]
pub(super) const fn media_features_for(os: OsType) -> MediaFeatures {
    MediaFeatures::new(match os {
        OsType::Macos | OsType::Ios => ColorGamut::P3,
        OsType::Windows | OsType::Linux | OsType::Android => ColorGamut::Srgb,
    })
}

/// The quota Chrome gives one origin on a volume of `gigabytes` (decimal) less
/// the `reserved` bytes the system keeps: 60 % of it.
#[must_use]
pub(super) const fn quota_for_disk(gigabytes: u64, reserved: u64) -> u64 {
    (gigabytes * 1_000_000_000 - reserved) / 5 * 3
}

/// The disks of a desktop, in decimal gigabytes.
const DESKTOP_DISKS: [u64; 4] = [256, 512, 1000, 2000];

/// The disks of a phone, in decimal gigabytes.
const PHONE_DISKS: [u64; 3] = [128, 256, 512];

/// What the system keeps of a disk before the browser's share: 20 GiB in a
/// preset, between 8 and 40 GiB in a draw.
const GIBIBYTE: u64 = 1024 * 1024 * 1024;

/// The quota a preset of `os` claims: a 512 GB desktop disk or a 128 GB phone,
/// each less the 20 GiB the system keeps.
#[must_use]
pub(super) const fn storage_quota_for(os: OsType) -> u64 {
    match os {
        OsType::Android | OsType::Ios => quota_for_disk(128, 20 * GIBIBYTE),
        OsType::Windows | OsType::Macos | OsType::Linux => quota_for_disk(512, 20 * GIBIBYTE),
    }
}

/// The voices `speechSynthesis.getVoices()` lists on `os`.
#[must_use]
pub(super) fn speech_voices_for(os: OsType) -> Vec<SpeechVoice> {
    let voice = |name: &str, lang: &str, default: bool, local: bool| SpeechVoice {
        name: name.to_owned(),
        lang: lang.to_owned(),
        default,
        local_service: local,
        voice_uri: name.to_owned(),
    };
    match os {
        OsType::Windows => SpeechVoice::default_set(),
        OsType::Macos => vec![
            voice("Alex", "en-US", true, true),
            voice("Samantha", "en-US", false, true),
            voice("Victoria", "en-US", false, true),
            voice("Google US English", "en-US", false, false),
        ],
        OsType::Linux => vec![
            voice("Google US English", "en-US", true, false),
            voice("Google UK English Female", "en-GB", false, false),
            voice("Google UK English Male", "en-GB", false, false),
        ],
        OsType::Android => vec![
            voice("Google US English", "en-US", true, true),
            voice("Google UK English Female", "en-GB", false, true),
        ],
        OsType::Ios => vec![
            voice("Samantha", "en-US", true, true),
            voice("Daniel", "en-GB", false, true),
            voice("Karen", "en-AU", false, true),
        ],
    }
}

impl Draw {
    /// A stream of random numbers that belongs to one extra setting.
    fn stream(&self, salt: u64) -> Rng {
        Rng::new(self.seed ^ salt.wrapping_mul(0xD6E8_FEB8_6659_FD93))
    }

    /// The fonts of the system, with some of the less common ones left out.
    pub(super) fn fonts(&self) -> Vec<String> {
        let mut rng = self.stream(1);
        system_fonts(self.os)
            .iter()
            .enumerate()
            .filter(|(index, _)| *index < 8 || rng.chance(0.85))
            .map(|(_, font)| (*font).to_owned())
            .collect()
    }

    /// The microphones, speakers and cameras of a device of this kind.
    pub(super) fn media_devices(&self) -> MediaDevices {
        let mut rng = self.stream(2);
        if self.os.is_mobile() {
            return MediaDevices::counts(1, 1, 2);
        }
        let more = |rng: &mut Rng, odds: f64| u32::from(rng.chance(odds));
        MediaDevices::counts(
            1 + more(&mut rng, 0.3),
            1 + more(&mut rng, 0.4),
            more(&mut rng, 0.7),
        )
    }

    /// A public address of a consumer network and a private local one.
    pub(super) fn webrtc(&self) -> WebRtcAddresses {
        let mut rng = self.stream(3);
        let first = *rng.pick(&[24_u32, 67, 71, 73, 76, 98, 108, 174]);
        // `range` is half-open, and an octet below 256 is a whole number.
        let mut octet = |low: f64, high: f64| rng.range(low, high).floor() as u32;
        let public = format!(
            "{first}.{}.{}.{}",
            octet(1.0, 255.0),
            octet(1.0, 255.0),
            octet(1.0, 254.0)
        );
        let local = format!("192.168.{}.{}", octet(0.0, 2.0), octet(2.0, 250.0));
        WebRtcAddresses::new(public, local)
    }

    /// A battery that is mostly charged, or `None` where the browser has no
    /// Battery Status API.
    pub(super) fn battery(&self) -> Option<BatteryProfile> {
        if !self.profile.browser_type.is_chromium() {
            return None;
        }
        let mut rng = self.stream(4);
        let charging = rng.chance(0.6);
        let level = if charging && rng.chance(0.4) {
            1.0
        } else {
            (rng.range(0.25, 1.0) * 100.0).round() / 100.0
        };
        let (charging_time, discharging_time) = if charging {
            (((1.0 - level) * 7200.0).round(), f64::INFINITY)
        } else {
            (f64::INFINITY, (level * 28_800.0).round())
        };
        Some(BatteryProfile {
            charging,
            level,
            charging_time,
            discharging_time,
        })
    }

    /// A 4G connection, or `None` where the browser has no Network Information
    /// API.
    pub(super) fn connection(&self) -> Option<ConnectionProfile> {
        if !self.profile.browser_type.is_chromium() {
            return None;
        }
        let mut rng = self.stream(5);
        Some(ConnectionProfile {
            effective_type: "4g".to_owned(),
            rtt: *rng.pick(&[50, 100, 150]),
            downlink: *rng.pick(&[1.5, 5.0, 10.0]),
            save_data: false,
        })
    }

    /// The voices of the system.
    pub(super) fn speech_voices(&self) -> Vec<SpeechVoice> {
        speech_voices_for(self.os)
    }

    /// Whether Web Bluetooth finds an adapter, or `None` where the browser has
    /// no Web Bluetooth.
    pub(super) fn bluetooth(&self) -> Option<bool> {
        if !self.profile.browser_type.is_chromium() {
            return None;
        }
        let mut rng = self.stream(6);
        Some(match self.os {
            OsType::Android | OsType::Macos => true,
            OsType::Windows => rng.chance(0.5),
            OsType::Linux => rng.chance(0.3),
            OsType::Ios => false,
        })
    }

    /// A disk of the machine's kind, less between 8 and 40 GiB the system keeps
    /// (in whole MiB), as the quota of one origin. Stream 8.
    pub(super) fn storage_quota(&self) -> u64 {
        let mut rng = self.stream(8);
        let gigabytes = if self.os.is_mobile() {
            *rng.pick(&PHONE_DISKS)
        } else {
            *rng.pick(&DESKTOP_DISKS)
        };

        // `range` is half-open, so this is 8 GiB up to but not including 40 GiB.
        let reserved_mebibytes = rng.range(8.0 * 1024.0, 40.0 * 1024.0).floor() as u64;
        quota_for_disk(gigabytes, reserved_mebibytes * 1024 * 1024)
    }

    /// The display of the machine and its user's preferences: the gamut of
    /// [`media_features_for`], the dark scheme three times in ten, reduced
    /// motion two times in a hundred, nothing else. Stream 7.
    pub(super) fn media_features(&self) -> MediaFeatures {
        let mut rng = self.stream(7);
        MediaFeatures {
            color_scheme: if rng.chance(0.3) {
                ColorScheme::Dark
            } else {
                ColorScheme::Light
            },
            reduced_motion: rng.chance(0.02),
            ..media_features_for(self.os)
        }
    }
}

/// The Chromium major for a profile: the forced one when given, else a draw. The draw always
/// happens, so that a forced identity keeps every other field of its seed.
fn chromium_major(rng: &mut Rng, forced: Option<u32>) -> u32 {
    let drawn = *rng.pick(&CHROMIUM_MAJORS);
    forced.unwrap_or(drawn)
}

fn windows(rng: &mut Rng, pins: &Pins<'_>) -> Profile {
    let major = chromium_major(rng, pins.major.or_else(|| pins.build.map(|b| b.major)));
    let drawn_adapter = pick_weighted(rng, &WINDOWS_ADAPTERS, |a| a.weight);
    let adapter = match pins.machine {
        Some(MachineRow::Pc(OsType::Windows, pinned)) => pinned,
        _ => drawn_adapter,
    };
    let spec = adapter.tier.spec();
    let maker = adapter.vendor.direct3d_name();
    let renderer = format!(
        "ANGLE ({maker}, {} (0x{:08X}) Direct3D11 vs_5_0 ps_5_0, D3D11)",
        adapter.name, adapter.device_id
    );
    let client_hints = ClientHints {
        platform: "Windows".to_owned(),
        platform_version: (*rng.pick(&WINDOWS_VERSIONS)).to_owned(),
        architecture: "x86".to_owned(),
        bitness: "64".to_owned(),
        ..chromium_hints(major)
    };
    let drawn_cores = *rng.pick(&spec.cores);
    let drawn_memory = *rng.pick(&spec.memory_gb);
    let drawn_screen = *rng.pick(&spec.windows_screens);
    let is_pc_pinned = matches!(pins.machine, Some(MachineRow::Pc(OsType::Windows, _)));
    let cores = if is_pc_pinned {
        spec.cores[0]
    } else {
        drawn_cores
    };
    let memory_gb = if is_pc_pinned {
        spec.memory_gb[0]
    } else {
        drawn_memory
    };
    let screen = if is_pc_pinned {
        spec.windows_screens[0]
    } else {
        drawn_screen
    };
    let user_agent = if matches!(pins.build.map(|b| b.brand), Some(Brand::Edge)) {
        edge_user_agent_for_os(OsType::Windows, major)
    } else {
        chromium_user_agent_for_os(OsType::Windows, major)
    };
    Profile {
        browser_type: BrowserType::Chromium,
        core_version: Some(major),
        user_agent,
        vendor: CHROMIUM_VENDOR,
        client_hints: Some(client_hints),
        cores,
        memory_gb: Some(memory_gb),
        touch_points: 0,
        screen,
        color_depth: 24,
        graphics: pc_graphics(adapter, maker, renderer),
    }
}

fn macos(rng: &mut Rng, pins: &Pins<'_>) -> Profile {
    let major = chromium_major(rng, pins.major.or_else(|| pins.build.map(|b| b.major)));
    let drawn_model = pick_weighted(rng, &MAC_MODELS, |m| m.weight);
    let model = match pins.machine {
        Some(MachineRow::Mac(pinned)) => pinned,
        _ => drawn_model,
    };
    let client_hints = ClientHints {
        platform: "macOS".to_owned(),
        platform_version: (*rng.pick(&MACOS_VERSIONS)).to_owned(),
        architecture: "arm".to_owned(),
        bitness: "64".to_owned(),
        ..chromium_hints(major)
    };
    Profile {
        browser_type: BrowserType::Chromium,
        core_version: Some(major),
        // Chromium freezes the macOS token at 10_15_7, even on Apple Silicon.
        user_agent: chromium_user_agent_for_os(OsType::Macos, major),
        vendor: CHROMIUM_VENDOR,
        client_hints: Some(client_hints),
        cores: model.cores,
        // Chromium reports at most 8 GB, and every Apple Silicon Mac has that.
        memory_gb: Some(8.0),
        touch_points: 0,
        screen: model.screen,
        // Chromium reports a 30-bit depth on the wide-gamut Retina displays.
        color_depth: if model.screen.pixel_ratio >= 2.0 {
            30
        } else {
            24
        },
        graphics: apple_graphics(model.chip),
    }
}

fn linux(rng: &mut Rng, pins: &Pins<'_>) -> Profile {
    let major = chromium_major(rng, pins.major.or_else(|| pins.build.map(|b| b.major)));
    let drawn_adapter = pick_weighted(rng, &LINUX_ADAPTERS, |a| a.weight);
    let adapter = match pins.machine {
        Some(MachineRow::Pc(OsType::Linux, pinned)) => pinned,
        _ => drawn_adapter,
    };
    let spec = adapter.tier.spec();
    let client_hints = ClientHints {
        platform: "Linux".to_owned(),
        platform_version: (*rng.pick(&LINUX_VERSIONS)).to_owned(),
        architecture: "x86".to_owned(),
        bitness: "64".to_owned(),
        ..chromium_hints(major)
    };
    let drawn_cores = *rng.pick(&spec.cores);
    let drawn_memory = *rng.pick(&spec.memory_gb);
    let drawn_screen = *rng.pick(&spec.linux_screens);
    let is_pc_pinned = matches!(pins.machine, Some(MachineRow::Pc(OsType::Linux, _)));
    let cores = if is_pc_pinned {
        spec.cores[0]
    } else {
        drawn_cores
    };
    let memory_gb = if is_pc_pinned {
        spec.memory_gb[0]
    } else {
        drawn_memory
    };
    let screen = if is_pc_pinned {
        spec.linux_screens[0]
    } else {
        drawn_screen
    };
    Profile {
        browser_type: BrowserType::Chromium,
        core_version: Some(major),
        user_agent: chromium_user_agent_for_os(OsType::Linux, major),
        vendor: CHROMIUM_VENDOR,
        client_hints: Some(client_hints),
        cores,
        memory_gb: Some(memory_gb),
        touch_points: 0,
        screen,
        color_depth: 24,
        graphics: linux_graphics(adapter),
    }
}

fn android(rng: &mut Rng, pins: &Pins<'_>) -> Profile {
    let major = chromium_major(rng, pins.major.or_else(|| pins.build.map(|b| b.major)));
    let drawn_device = pick_weighted(rng, &ANDROID_DEVICES, |d| d.weight);
    let device = match pins.machine {
        Some(MachineRow::Android(pinned)) => pinned,
        _ => drawn_device,
    };
    let client_hints = ClientHints {
        platform: "Android".to_owned(),
        platform_version: device.android.to_owned(),
        // Chrome on Android reports no architecture or bitness.
        architecture: String::new(),
        bitness: String::new(),
        model: device.model.to_owned(),
        mobile: true,
        form_factors: vec!["Mobile".to_owned()],
        ..chromium_hints(major)
    };
    Profile {
        browser_type: BrowserType::Chromium,
        core_version: Some(major),
        // Chromium freezes the Android version and hides the model in the
        // user agent; both are only in the Client Hints.
        user_agent: chromium_user_agent_for_os(OsType::Android, major),
        vendor: CHROMIUM_VENDOR,
        client_hints: Some(client_hints),
        cores: 8,
        memory_gb: Some(8.0),
        touch_points: 5,
        screen: device.screen,
        color_depth: 24,
        graphics: direct_graphics(device.gpu),
    }
}

fn ios(rng: &mut Rng, pins: &Pins<'_>) -> Profile {
    let drawn_version = *rng.pick(&MOBILE_SAFARI_VERSIONS);
    let (version, os_version) = match pins.build.and_then(|b| b.safari) {
        Some(pair) => pair,
        None => drawn_version,
    };
    let drawn_cores = *rng.pick(&[4, 6, 6]);
    let cores = if pins.machine.is_some() {
        6
    } else {
        drawn_cores
    };
    let drawn_screen = pick_weighted(rng, &IPHONE_SCREENS, |m| m.weight).screen;
    let screen = match pins.machine {
        Some(MachineRow::Iphone(pinned)) => pinned.screen,
        _ => drawn_screen,
    };
    Profile {
        browser_type: BrowserType::MobileSafari,
        core_version: None,
        user_agent: format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS {os_version} like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} \
             Mobile/15E148 Safari/604.1"
        ),
        vendor: SAFARI_VENDOR,
        // Safari has no `navigator.userAgentData`.
        client_hints: None,
        cores,
        // Safari has no `navigator.deviceMemory` either.
        memory_gb: None,
        touch_points: 5,
        screen,
        color_depth: 24,
        graphics: direct_graphics(("Apple Inc.", "Apple GPU")),
    }
}

/// Form factor token included in Chromium User-Agent strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserAgentForm {
    Desktop,
    Mobile,
}

/// A Chromium user agent. Chromium freezes everything after the major version.
pub(super) fn chromium_user_agent(platform: &str, major: u32, form: UserAgentForm) -> String {
    let mobile = match form {
        UserAgentForm::Desktop => "",
        UserAgentForm::Mobile => " Mobile",
    };
    format!(
        "Mozilla/5.0 ({platform}) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/{major}.0.0.0{mobile} Safari/537.36"
    )
}

/// A realistic Chromium / Google Chrome user agent string for `os` and `major`.
///
/// Desktop targets and Android use Chrome's frozen UA reduction tokens (`10_15_7`
/// on macOS, `Android 10; K` on Android). iOS uses WebKit's `CriOS/` token.
#[must_use]
pub fn chromium_user_agent_for_os(os: OsType, major: u32) -> String {
    match os {
        OsType::Windows => {
            chromium_user_agent("Windows NT 10.0; Win64; x64", major, UserAgentForm::Desktop)
        }
        OsType::Macos => chromium_user_agent(
            "Macintosh; Intel Mac OS X 10_15_7",
            major,
            UserAgentForm::Desktop,
        ),
        OsType::Linux => chromium_user_agent("X11; Linux x86_64", major, UserAgentForm::Desktop),
        OsType::Android => {
            chromium_user_agent("Linux; Android 10; K", major, UserAgentForm::Mobile)
        }
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/{major}.0.0.0 \
             Mobile/15E148 Safari/604.1"
        ),
    }
}

/// A Microsoft Edge user agent: the Chromium one with Edge's own `Edg/` token
/// after Safari's, as Edge sends it.
#[must_use]
pub fn edge_user_agent(platform: &str, major: u32) -> String {
    format!(
        "{} Edg/{major}.0.0.0",
        chromium_user_agent(platform, major, UserAgentForm::Desktop)
    )
}

/// A realistic Microsoft Edge user agent string for `os` and `major`.
///
/// Uses `Edg/` on desktop platforms, `EdgA/` on Android, and `EdgiOS/` on iOS.
#[must_use]
pub fn edge_user_agent_for_os(os: OsType, major: u32) -> String {
    match os {
        OsType::Windows => edge_user_agent("Windows NT 10.0; Win64; x64", major),
        OsType::Macos => edge_user_agent("Macintosh; Intel Mac OS X 10_15_7", major),
        OsType::Linux => edge_user_agent("X11; Linux x86_64", major),
        OsType::Android => format!(
            "{} EdgA/{major}.0.0.0",
            chromium_user_agent("Linux; Android 10; K", major, UserAgentForm::Mobile)
        ),
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) EdgiOS/{major}.0.0.0 \
             Mobile/15E148 Safari/605.1.15"
        ),
    }
}

/// A realistic Mozilla Firefox user agent string for `os` and `major`.
///
/// Desktop Firefox uses Gecko's frozen `Gecko/20100101` build token; Android
/// Firefox mirrors `{major}.0` in the Gecko token; iOS Firefox renders under
/// WebKit with `FxiOS/{major}.0`.
#[must_use]
pub fn firefox_user_agent(os: OsType, major: u32) -> String {
    match os {
        OsType::Windows => format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        ),
        OsType::Macos => format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        ),
        OsType::Linux => format!(
            "Mozilla/5.0 (X11; Linux x86_64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        ),
        OsType::Android => format!(
            "Mozilla/5.0 (Android 14; Mobile; rv:{major}.0) Gecko/{major}.0 Firefox/{major}.0"
        ),
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/{major}.0 \
             Mobile/15E148 Safari/605.1.15"
        ),
    }
}

/// The `navigator.oscpu` string Firefox reports on `os`, or `None` on iOS
/// (where Firefox uses WebKit and `navigator.oscpu` is `undefined`).
#[must_use]
pub const fn gecko_oscpu(os: OsType) -> Option<&'static str> {
    match os {
        OsType::Windows => Some("Windows NT 10.0; Win64; x64"),
        OsType::Macos => Some("Intel Mac OS X 10.15"),
        OsType::Linux => Some("Linux x86_64"),
        OsType::Android => Some("Linux aarch64"),
        OsType::Ios => None,
    }
}

/// The frozen `navigator.buildID` reported by desktop and Android Firefox.
///
/// Firefox froze `navigator.buildID` to `"20181001000000"` in Firefox 64 to
/// prevent fingerprinting of exact build timestamps.
#[must_use]
pub const fn gecko_build_id() -> &'static str {
    "20181001000000"
}

/// Default Firefox major version claimed by Firefox presets.
pub const PRESET_FIREFOX_MAJOR: u32 = 157;

/// Default Opera major version claimed by [`Fingerprint::opera_desktop`](super::Fingerprint::opera_desktop).
pub const PRESET_OPERA_MAJOR: u32 = 136;

/// Chromium engine major paired with [`PRESET_OPERA_MAJOR`].
pub const PRESET_OPERA_CHROMIUM_MAJOR: u32 = 152;

/// Default Safari version claimed by Safari presets.
pub const PRESET_SAFARI_VERSION: &str = "26.0";

/// Realistic macOS desktop Safari user agent string.
#[must_use]
pub fn safari_macos_user_agent() -> String {
    format!(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Version/{PRESET_SAFARI_VERSION} Safari/605.1.15"
    )
}

/// Realistic iOS Mobile Safari user agent string.
#[must_use]
pub fn safari_ios_user_agent() -> String {
    format!(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Version/{PRESET_SAFARI_VERSION} Mobile/15E148 Safari/604.1"
    )
}

/// A Brave user agent: Brave mirrors Chrome's frozen user-agent string to avoid
/// extra entropy in HTTP requests.
#[must_use]
pub fn brave_user_agent(platform: &str, major: u32) -> String {
    chromium_user_agent(platform, major, UserAgentForm::Desktop)
}

/// A realistic Brave user agent string for `os` and `major`.
#[must_use]
pub fn brave_user_agent_for_os(os: OsType, major: u32) -> String {
    chromium_user_agent_for_os(os, major)
}

/// An Opera user agent: Chromium's frozen user agent with Opera's `OPR/` token.
#[must_use]
pub fn opera_user_agent(platform: &str, chrome_major: u32, opera_major: u32) -> String {
    format!(
        "{} OPR/{opera_major}.0.0.0",
        chromium_user_agent(platform, chrome_major, UserAgentForm::Desktop)
    )
}

/// A realistic Opera user agent string for `os`, `chrome_major`, and `opera_major`.
#[must_use]
pub fn opera_user_agent_for_os(os: OsType, chrome_major: u32, opera_major: u32) -> String {
    match os {
        OsType::Windows => {
            opera_user_agent("Windows NT 10.0; Win64; x64", chrome_major, opera_major)
        }
        OsType::Macos => opera_user_agent(
            "Macintosh; Intel Mac OS X 10_15_7",
            chrome_major,
            opera_major,
        ),
        OsType::Linux => opera_user_agent("X11; Linux x86_64", chrome_major, opera_major),
        OsType::Android => format!(
            "{} OPR/{opera_major}.0.0.0",
            chromium_user_agent("Linux; Android 10; K", chrome_major, UserAgentForm::Mobile)
        ),
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) OPT/{opera_major}.0.0.0 \
             Mobile/15E148 Safari/605.1.15"
        ),
    }
}

/// A Vivaldi user agent (frozen Chromium format matching modern Vivaldi defaults).
#[must_use]
pub fn vivaldi_user_agent(platform: &str, major: u32) -> String {
    chromium_user_agent(platform, major, UserAgentForm::Desktop)
}

/// A realistic Vivaldi user agent string for `os` and `major`.
#[must_use]
pub fn vivaldi_user_agent_for_os(os: OsType, major: u32) -> String {
    chromium_user_agent_for_os(os, major)
}

/// The Client Hints of a Microsoft Edge release.
///
/// Edge builds its brand list the way Chromium does, and names itself
/// `Microsoft Edge` where Chrome names itself `Google Chrome`, so this is
/// [`chromium_hints`] with that one brand renamed and in the same position. The
/// full versions are `{major}.0.0.0`: [`KNOWN_FULL_VERSIONS`] holds Chrome
/// builds, and Edge's own build numbers differ from them. The caller fills in
/// the platform fields.
#[must_use]
pub fn edge_hints(major: u32) -> ClientHints {
    let full_version = format!("{major}.0.0.0");
    chromium_brand_hints(
        major,
        "Microsoft Edge",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

/// The Client Hints of a Brave release.
///
/// Brave keeps Chrome's Chromium version and GREASE order while replacing
/// `Google Chrome` with `Brave`. The caller fills in the platform fields.
#[must_use]
pub fn brave_hints(major: u32) -> ClientHints {
    let full_version = full_version_of(major);
    chromium_brand_hints(
        major,
        "Brave",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

/// The Client Hints of an Opera release.
///
/// Opera exposes `Opera` at `opera_major` alongside `Chromium` at
/// `chrome_major` in the GREASE slot layout. The caller fills in the platform
/// fields.
#[must_use]
pub fn opera_hints(chrome_major: u32, opera_major: u32) -> ClientHints {
    let chrome_full = full_version_of(chrome_major);
    let opera_full = format!("{opera_major}.0.0.0");
    chromium_brand_hints(
        chrome_major,
        "Opera",
        opera_major,
        chrome_major,
        &opera_full,
        &chrome_full,
        &chrome_full,
    )
}

/// The characters Chromium picks from to word its decoy ("GREASE") brand.
const GREASE_CHARS: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];

/// The versions Chromium gives its decoy brand.
const GREASE_VERSIONS: [&str; 3] = ["8", "99", "24"];

/// The orders Chromium lists its three brands in, as the position of the decoy,
/// `Chromium` and `Google Chrome` in turn.
const BRAND_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// The full version Chrome `major` reports in its high-entropy hints: the row
/// of [`KNOWN_FULL_VERSIONS`], else `{major}.0.0.0` for a major the table does
/// not know.
fn full_version_of(major: u32) -> String {
    known_full_version(major).map_or_else(
        || format!("{major}.0.0.0"),
        |row| row.full_version.to_owned(),
    )
}

/// The brand lists and full version of a Chromium release, built the way
/// Chromium builds them: a decoy brand whose wording, version and position are
/// all derived from the major version. The caller fills in the platform fields.
///
/// The full versions (`uaFullVersion` and the `fullVersionList` entries of
/// Chromium and Google Chrome) are the real build in [`KNOWN_FULL_VERSIONS`]
/// when the table has the major, and `{major}.0.0.0` otherwise; the decoy's
/// full version is always `{version}.0.0.0`, as Chrome sends it.
pub(super) fn chromium_brand_hints(
    seed_major: u32,
    brand_name: &str,
    brand_major: u32,
    chromium_major: u32,
    brand_full_version: &str,
    chromium_full_version: &str,
    ua_full_version: &str,
) -> ClientHints {
    let seed = usize::try_from(seed_major).unwrap_or_default();
    let decoy = format!(
        "Not{}A{}Brand",
        GREASE_CHARS[seed % GREASE_CHARS.len()],
        GREASE_CHARS[(seed + 1) % GREASE_CHARS.len()]
    );
    let decoy_version = GREASE_VERSIONS[seed % GREASE_VERSIONS.len()];
    let order = BRAND_ORDERS[seed % BRAND_ORDERS.len()];

    let list = |decoy_ver: &str, chromium_ver: &str, brand_ver: &str| {
        let mut slots: [Option<BrandVersion>; 3] = [None, None, None];
        for (brand, slot) in [
            BrandVersion::new(decoy.as_str(), decoy_ver),
            BrandVersion::new("Chromium", chromium_ver),
            BrandVersion::new(brand_name, brand_ver),
        ]
        .into_iter()
        .zip(order)
        {
            slots[slot] = Some(brand);
        }
        slots.into_iter().flatten().collect::<Vec<_>>()
    };

    let decoy_full = format!("{decoy_version}.0.0.0");
    ClientHints {
        brands: list(
            decoy_version,
            &chromium_major.to_string(),
            &brand_major.to_string(),
        ),
        full_version_list: list(&decoy_full, chromium_full_version, brand_full_version),
        ua_full_version: ua_full_version.to_owned(),
        form_factors: vec!["Desktop".to_owned()],
        ..ClientHints::default()
    }
}

/// The brand lists and full version of a Chromium release, built the way
/// Chromium builds them: a decoy brand whose wording, version and position are
/// all derived from the major version. The caller fills in the platform fields.
///
/// The full versions (`uaFullVersion` and the `fullVersionList` entries of
/// Chromium and Google Chrome) are the real build in [`KNOWN_FULL_VERSIONS`]
/// when the table has the major, and `{major}.0.0.0` otherwise; the decoy's
/// full version is always `{version}.0.0.0`, as Chrome sends it.
#[must_use]
pub fn chromium_hints(major: u32) -> ClientHints {
    let full_version = full_version_of(major);
    chromium_brand_hints(
        major,
        "Google Chrome",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

#[cfg(test)]
mod tests;
