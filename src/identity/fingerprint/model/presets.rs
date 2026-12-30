use super::super::catalog::PRESET_CHROMIUM_MAJOR;
use super::super::user_agents::{
    PRESET_FIREFOX_MAJOR, PRESET_OPERA_CHROMIUM_MAJOR, PRESET_OPERA_MAJOR, UserAgentForm,
    brave_hints, brave_user_agent, chromium_user_agent, edge_hints, edge_user_agent,
    firefox_user_agent, gecko_build_id, gecko_oscpu, opera_hints, opera_user_agent,
    safari_ios_user_agent, safari_macos_user_agent, vivaldi_hints, vivaldi_user_agent,
};
use super::super::{
    BatteryProfile, BrowserBrand, BrowserType, ClientHints, ConnectionProfile, OsType, ScreenSize,
    Spoof, WebGl, catalog, randomize,
};
use super::fields::Fields;

const PRESET_DESKTOP_SCREEN_WIDTH: u32 = 1920;
const PRESET_DESKTOP_SCREEN_HEIGHT: u32 = 1080;
const PRESET_ANDROID_SCREEN_WIDTH: u32 = 412;
const PRESET_ANDROID_SCREEN_HEIGHT: u32 = 915;
const PRESET_IOS_SCREEN_WIDTH: u32 = 390;
const PRESET_IOS_SCREEN_HEIGHT: u32 = 844;
const PRESET_DESKTOP_CORES: u32 = 8;
const PRESET_IOS_CORES: u32 = 4;
const PRESET_DESKTOP_MEMORY_GB: f64 = 8.0;
const PRESET_MOBILE_PIXEL_RATIO: f64 = 3.0;
const PRESET_MOBILE_TOUCH_POINTS: u32 = 5;

struct PresetFields(Fields);

impl PresetFields {
    fn new() -> Self {
        Self(Fields::default())
    }

    fn browser_type(mut self, browser_type: BrowserType) -> Self {
        self.0.browser_type = browser_type;
        self
    }

    fn browser_brand(mut self, browser_brand: BrowserBrand) -> Self {
        self.0.browser_brand = Some(browser_brand);
        self
    }

    fn os_type(mut self, os_type: OsType) -> Self {
        self.0.os_type = Some(os_type);
        self
    }

    fn core_version(mut self, version: u32) -> Self {
        self.0.core_version = Some(version);
        self
    }

    fn user_agent(mut self, ua: impl Into<Spoof<String>>) -> Self {
        self.0.user_agent = ua.into();
        self
    }

    fn platform(mut self, platform: impl Into<Spoof<String>>) -> Self {
        self.0.platform = platform.into();
        self
    }

    fn oscpu(mut self, oscpu: impl Into<Spoof<String>>) -> Self {
        self.0.oscpu = oscpu.into();
        self
    }

    fn build_id(mut self, build_id: impl Into<Spoof<String>>) -> Self {
        self.0.build_id = build_id.into();
        self
    }

    fn vendor(mut self, vendor: impl Into<Spoof<String>>) -> Self {
        self.0.vendor = vendor.into();
        self
    }

    fn product_sub(mut self, product_sub: impl Into<Spoof<String>>) -> Self {
        self.0.product_sub = product_sub.into();
        self
    }

    fn screen(mut self, width: u32, height: u32) -> Self {
        self.0.screen = Spoof::Value(ScreenSize::new(width, height));
        self
    }

    fn pixel_ratio(mut self, ratio: f64) -> Self {
        self.0.pixel_ratio = Spoof::Value(ratio);
        self
    }

    fn hardware_concurrency(mut self, cores: u32) -> Self {
        self.0.hardware_concurrency = Spoof::Value(cores);
        self
    }

    fn device_memory(mut self, gb: f64) -> Self {
        self.0.device_memory = Spoof::Value(gb);
        self
    }

    fn max_touch_points(mut self, points: u32) -> Self {
        self.0.max_touch_points = Spoof::Value(points);
        self
    }

    fn locale(mut self, locale: impl Into<Spoof<String>>) -> Self {
        self.0.locale = locale.into();
        self
    }

    fn languages(mut self, languages: impl Into<Spoof<String>>) -> Self {
        self.0.languages = languages.into();
        self
    }

    fn timezone(mut self, timezone: impl Into<Spoof<String>>) -> Self {
        self.0.timezone = timezone.into();
        self
    }

    fn webgl(mut self, webgl: impl Into<Spoof<WebGl>>) -> Self {
        self.0.webgl = webgl.into();
        self
    }

    fn client_hints(mut self, hints: impl Into<Spoof<ClientHints>>) -> Self {
        self.0.client_hints = hints.into();
        self
    }

    fn with_machine_extras(mut self, os: OsType) -> Fields {
        self.0.storage_quota = Spoof::Value(randomize::storage_quota_for(os));
        self.0.media_features = Spoof::Value(randomize::media_features_for(os));
        self.0.speech_voices = Spoof::Value(randomize::speech_voices_for(os));
        if !self.0.browser_type.is_chromium() || os == OsType::Ios {
            self.0.battery = Spoof::Off;
            self.0.connection = Spoof::Off;
            self.0.bluetooth = Spoof::Off;
            self.0.client_hints = Spoof::Off;
        } else {
            self.0.battery = Spoof::Value(BatteryProfile::default());
            self.0.connection = Spoof::Value(ConnectionProfile::default());
            self.0.bluetooth = Spoof::Value(matches!(os, OsType::Android | OsType::Macos));
        }
        self.0
    }
}

fn preset_user_agent(platform: &str, form: UserAgentForm) -> String {
    chromium_user_agent(platform, PRESET_CHROMIUM_MAJOR, form)
}

pub(super) fn windows_desktop() -> Fields {
    PresetFields::new()
        .os_type(OsType::Windows)
        .user_agent(preset_user_agent(
            "Windows NT 10.0; Win64; x64",
            UserAgentForm::Desktop,
        ))
        .platform("Win32")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl((
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ))
        .with_machine_extras(OsType::Windows)
}

pub(super) fn edge_desktop() -> Fields {
    PresetFields::new()
        .os_type(OsType::Windows)
        .user_agent(edge_user_agent(
            "Windows NT 10.0; Win64; x64",
            PRESET_CHROMIUM_MAJOR,
        ))
        .platform("Win32")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl((
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ))
        .with_machine_extras(OsType::Windows)
}

pub(super) fn macos_desktop() -> Fields {
    let webgl = catalog::macos_webgl("Apple M3");
    PresetFields::new()
        .os_type(OsType::Macos)
        .user_agent(preset_user_agent(
            "Macintosh; Intel Mac OS X 10_15_7",
            UserAgentForm::Desktop,
        ))
        .platform("MacIntel")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/Los_Angeles")
        .webgl(webgl)
        .with_machine_extras(OsType::Macos)
}

pub(super) fn linux_desktop() -> Fields {
    let webgl = catalog::linux_preset_webgl();
    PresetFields::new()
        .os_type(OsType::Linux)
        .user_agent(preset_user_agent(
            "X11; Linux x86_64",
            UserAgentForm::Desktop,
        ))
        .platform("Linux x86_64")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/Chicago")
        .webgl(webgl)
        .with_machine_extras(OsType::Linux)
}

pub(super) fn android_mobile() -> Fields {
    PresetFields::new()
        .os_type(OsType::Android)
        .user_agent(preset_user_agent(
            "Linux; Android 10; K",
            UserAgentForm::Mobile,
        ))
        .platform("Linux armv8l")
        .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
        .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl(("Qualcomm", "Adreno (TM) 740"))
        .with_machine_extras(OsType::Android)
}

pub(super) fn ios_mobile_safari() -> Fields {
    PresetFields::new()
        .browser_type(BrowserType::MobileSafari)
        .os_type(OsType::Ios)
        .user_agent(safari_ios_user_agent())
        .platform("iPhone")
        .screen(PRESET_IOS_SCREEN_WIDTH, PRESET_IOS_SCREEN_HEIGHT)
        .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
        .hardware_concurrency(PRESET_IOS_CORES)
        .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl(("Apple Inc.", "Apple GPU"))
        .vendor("Apple Computer, Inc.")
        .client_hints(Spoof::Off)
        .with_machine_extras(OsType::Ios)
}

pub(super) fn firefox_desktop() -> Fields {
    let oscpu = gecko_oscpu(OsType::Windows).unwrap_or("Windows NT 10.0; Win64; x64");
    PresetFields::new()
        .browser_type(BrowserType::Firefox)
        .browser_brand(BrowserBrand::Firefox)
        .os_type(OsType::Windows)
        .core_version(PRESET_FIREFOX_MAJOR)
        .user_agent(firefox_user_agent(OsType::Windows, PRESET_FIREFOX_MAJOR))
        .platform("Win32")
        .oscpu(oscpu)
        .build_id(gecko_build_id())
        .vendor("")
        .product_sub("20100101")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl((
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ))
        .with_machine_extras(OsType::Windows)
}

pub(super) fn firefox_android() -> Fields {
    let oscpu = gecko_oscpu(OsType::Android).unwrap_or("Linux aarch64");
    PresetFields::new()
        .browser_type(BrowserType::Firefox)
        .browser_brand(BrowserBrand::Firefox)
        .os_type(OsType::Android)
        .core_version(PRESET_FIREFOX_MAJOR)
        .user_agent(firefox_user_agent(OsType::Android, PRESET_FIREFOX_MAJOR))
        .platform(oscpu)
        .oscpu(oscpu)
        .build_id(gecko_build_id())
        .vendor("")
        .product_sub("20100101")
        .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
        .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl(("Qualcomm", "Adreno (TM) 740"))
        .with_machine_extras(OsType::Android)
}

pub(super) fn safari_macos() -> Fields {
    PresetFields::new()
        .browser_type(BrowserType::Safari)
        .browser_brand(BrowserBrand::Safari)
        .os_type(OsType::Macos)
        .user_agent(safari_macos_user_agent())
        .platform("MacIntel")
        .vendor("Apple Computer, Inc.")
        .product_sub("20030107")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/Los_Angeles")
        .webgl(("Apple Inc.", "Apple GPU"))
        .client_hints(Spoof::Off)
        .with_machine_extras(OsType::Macos)
}

pub(super) fn brave_desktop() -> Fields {
    let mut hints = brave_hints(PRESET_CHROMIUM_MAJOR);
    hints.platform = "Windows".to_owned();
    hints.platform_version = "15.0.0".to_owned();
    hints.architecture = "x86".to_owned();
    hints.bitness = "64".to_owned();
    PresetFields::new()
        .browser_brand(BrowserBrand::Brave)
        .os_type(OsType::Windows)
        .core_version(PRESET_CHROMIUM_MAJOR)
        .user_agent(brave_user_agent(
            "Windows NT 10.0; Win64; x64",
            PRESET_CHROMIUM_MAJOR,
        ))
        .platform("Win32")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl((
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ))
        .client_hints(hints)
        .with_machine_extras(OsType::Windows)
}

pub(super) fn opera_desktop() -> Fields {
    let mut hints = opera_hints(PRESET_OPERA_CHROMIUM_MAJOR, PRESET_OPERA_MAJOR);
    hints.platform = "Windows".to_owned();
    hints.platform_version = "15.0.0".to_owned();
    hints.architecture = "x86".to_owned();
    hints.bitness = "64".to_owned();
    PresetFields::new()
        .browser_brand(BrowserBrand::Opera)
        .os_type(OsType::Windows)
        .core_version(PRESET_OPERA_CHROMIUM_MAJOR)
        .user_agent(opera_user_agent(
            "Windows NT 10.0; Win64; x64",
            PRESET_OPERA_CHROMIUM_MAJOR,
            PRESET_OPERA_MAJOR,
        ))
        .platform("Win32")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl((
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ))
        .client_hints(hints)
        .with_machine_extras(OsType::Windows)
}

pub(super) fn vivaldi_desktop() -> Fields {
    let mut hints = vivaldi_hints(PRESET_CHROMIUM_MAJOR);
    hints.platform = "Windows".to_owned();
    hints.platform_version = "15.0.0".to_owned();
    hints.architecture = "x86".to_owned();
    hints.bitness = "64".to_owned();
    PresetFields::new()
        .browser_brand(BrowserBrand::Vivaldi)
        .os_type(OsType::Windows)
        .core_version(PRESET_CHROMIUM_MAJOR)
        .user_agent(vivaldi_user_agent(
            "Windows NT 10.0; Win64; x64",
            PRESET_CHROMIUM_MAJOR,
        ))
        .platform("Win32")
        .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .device_memory(PRESET_DESKTOP_MEMORY_GB)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl((
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
        ))
        .client_hints(hints)
        .with_machine_extras(OsType::Windows)
}

pub(super) fn edge_android() -> Fields {
    let mut hints = edge_hints(PRESET_CHROMIUM_MAJOR);
    hints.platform = "Android".to_owned();
    hints.platform_version = "14.0.0".to_owned();
    hints.architecture = String::new();
    hints.bitness = String::new();
    hints.mobile = true;
    hints.form_factors = vec!["Mobile".to_owned()];
    PresetFields::new()
        .browser_brand(BrowserBrand::Edge)
        .os_type(OsType::Android)
        .core_version(PRESET_CHROMIUM_MAJOR)
        .user_agent(format!(
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{PRESET_CHROMIUM_MAJOR}.0.0.0 Mobile Safari/537.36 EdgA/{PRESET_CHROMIUM_MAJOR}.0.0.0",
        ))
        .platform("Linux armv8l")
        .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
        .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl(("Qualcomm", "Adreno (TM) 740"))
        .client_hints(hints)
        .with_machine_extras(OsType::Android)
}

pub(super) fn brave_android() -> Fields {
    let mut hints = brave_hints(PRESET_CHROMIUM_MAJOR);
    hints.platform = "Android".to_owned();
    hints.platform_version = "14.0.0".to_owned();
    hints.architecture = String::new();
    hints.bitness = String::new();
    hints.mobile = true;
    hints.form_factors = vec!["Mobile".to_owned()];
    PresetFields::new()
        .browser_brand(BrowserBrand::Brave)
        .os_type(OsType::Android)
        .core_version(PRESET_CHROMIUM_MAJOR)
        .user_agent(preset_user_agent(
            "Linux; Android 10; K",
            UserAgentForm::Mobile,
        ))
        .platform("Linux armv8l")
        .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
        .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl(("Qualcomm", "Adreno (TM) 740"))
        .client_hints(hints)
        .with_machine_extras(OsType::Android)
}

pub(super) fn opera_android() -> Fields {
    let mut hints = opera_hints(PRESET_OPERA_CHROMIUM_MAJOR, PRESET_OPERA_MAJOR);
    hints.platform = "Android".to_owned();
    hints.platform_version = "14.0.0".to_owned();
    hints.architecture = String::new();
    hints.bitness = String::new();
    hints.mobile = true;
    hints.form_factors = vec!["Mobile".to_owned()];
    PresetFields::new()
        .browser_brand(BrowserBrand::Opera)
        .os_type(OsType::Android)
        .core_version(PRESET_OPERA_CHROMIUM_MAJOR)
        .user_agent(format!(
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{PRESET_OPERA_CHROMIUM_MAJOR}.0.0.0 Mobile Safari/537.36 OPR/{PRESET_OPERA_MAJOR}.0.0.0",
        ))
        .platform("Linux armv8l")
        .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
        .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
        .hardware_concurrency(PRESET_DESKTOP_CORES)
        .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .webgl(("Qualcomm", "Adreno (TM) 740"))
        .client_hints(hints)
        .with_machine_extras(OsType::Android)
}
