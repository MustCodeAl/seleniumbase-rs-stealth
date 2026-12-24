use serde::{Deserialize, Serialize};

use super::super::model::user_agents::client_hints_for_brand;
use super::super::{
    BrandVersion, BrowserBrand, ClientHints as CoreClientHints, ColorGamut, OsType,
};
use super::metadata::{
    DEFAULT_AVAIL_SCREEN_HEIGHT, DEFAULT_COLOR_DEPTH_BITS, DEFAULT_SCREEN_HEIGHT,
    DEFAULT_SCREEN_WIDTH, HdrMode, ScreenOrientation,
};

/// High-entropy Client Hints metadata (`navigator.userAgentData.getHighEntropyValues`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHintsHighEntropy {
    /// Low-entropy brand list (`navigator.userAgentData.brands` / `Sec-CH-UA`).
    #[serde(default)]
    pub brands: Vec<BrandVersion>,
    /// CPU architecture (`x86`, `arm`).
    pub architecture: String,
    /// Platform bitness (`64`, `32`).
    pub bitness: String,
    /// Device model string.
    pub model: String,
    /// Platform name (`Windows`, `macOS`, `Linux`, `Android`).
    pub platform: String,
    /// Platform version (e.g. `15.0.0` for Windows 11).
    pub platform_version: String,
    /// Full browser version string (`uaFullVersion`).
    #[serde(default)]
    pub ua_full_version: String,
    pub full_version_list: Vec<BrandVersion>,
    /// Whether running on mobile device.
    pub mobile: bool,
    /// Whether running under WOW64 emulation.
    pub wow64: bool,
    /// Form factors (`Desktop`, `Mobile`).
    #[serde(default)]
    pub form_factors: Vec<String>,
}

impl ClientHintsHighEntropy {
    fn from_owned_core(ch: CoreClientHints) -> Self {
        let form_factors = if ch.form_factors.is_empty() {
            vec![if ch.mobile { "Mobile" } else { "Desktop" }.to_owned()]
        } else {
            ch.form_factors
        };
        Self {
            brands: ch.brands,
            architecture: ch.architecture,
            bitness: ch.bitness,
            model: ch.model,
            platform: ch.platform,
            platform_version: ch.platform_version,
            ua_full_version: ch.ua_full_version,
            full_version_list: ch.full_version_list,
            mobile: ch.mobile,
            wow64: ch.wow64,
            form_factors,
        }
    }

    /// Converts a core [`CoreClientHints`] structure into [`ClientHintsHighEntropy`].
    #[must_use]
    pub fn from_core(ch: &CoreClientHints) -> Self {
        Self::from_owned_core(ch.clone())
    }

    /// Consumes this structure and converts it into a core [`CoreClientHints`] value.
    #[must_use]
    pub fn into_core(self) -> CoreClientHints {
        let brands = if self.brands.is_empty() {
            self.full_version_list
                .iter()
                .map(|entry| {
                    let major = entry.version.split('.').next().unwrap_or(&entry.version);
                    BrandVersion::new(entry.brand.as_str(), major)
                })
                .collect()
        } else {
            self.brands
        };
        let ua_full_version = if self.ua_full_version.is_empty() {
            self.full_version_list
                .iter()
                .find(|b| b.brand == "Google Chrome" || b.brand == "Microsoft Edge")
                .or_else(|| {
                    self.full_version_list
                        .iter()
                        .find(|b| b.brand == "Chromium")
                })
                .map_or_else(String::new, |b| b.version.clone())
        } else {
            self.ua_full_version
        };
        CoreClientHints {
            brands,
            full_version_list: self.full_version_list,
            platform: self.platform,
            platform_version: self.platform_version,
            architecture: self.architecture,
            bitness: self.bitness,
            model: self.model,
            ua_full_version,
            mobile: self.mobile,
            wow64: self.wow64,
            form_factors: self.form_factors,
        }
    }

    /// Converts this structure into a core [`CoreClientHints`] value.
    #[must_use]
    pub fn to_core(&self) -> CoreClientHints {
        self.clone().into_core()
    }

    /// Generates high-entropy Client Hints matching an OS and Chromium major version.
    #[must_use]
    pub fn for_os(os: OsType, major: u32) -> Self {
        Self::for_browser(os, /* is_edge = */ false, major)
    }

    /// Generates high-entropy Client Hints for Chromium or Microsoft Edge.
    #[must_use]
    pub fn for_browser(os: OsType, is_edge: bool, major: u32) -> Self {
        let brand = if is_edge {
            BrowserBrand::Edge
        } else {
            BrowserBrand::Chrome
        };
        Self::for_brand(os, brand, major)
    }

    /// Generates high-entropy Client Hints for a specific [`BrowserBrand`].
    #[must_use]
    pub fn for_brand(os: OsType, brand: BrowserBrand, major: u32) -> Self {
        Self::from_owned_core(client_hints_for_brand(os, brand, major))
    }

    /// Placeholder metadata for iOS/Safari personas (which do not expose `navigator.userAgentData`).
    #[must_use]
    pub fn for_safari(os: OsType) -> Self {
        Self {
            brands: Vec::new(),
            architecture: "arm".to_owned(),
            bitness: "64".to_owned(),
            model: if os == OsType::Ios {
                "iPhone".to_owned()
            } else {
                String::new()
            },
            platform: if os == OsType::Ios {
                "iOS".to_owned()
            } else {
                "macOS".to_owned()
            },
            platform_version: if os == OsType::Ios {
                "26.0".to_owned()
            } else {
                "27.0.1".to_owned()
            },
            ua_full_version: String::new(),
            full_version_list: Vec::new(),
            mobile: os.is_mobile(),
            wow64: false,
            form_factors: vec![if os.is_mobile() { "Mobile" } else { "Desktop" }.to_owned()],
        }
    }
}

/// Display and screen characteristics with taskbar offsets and DPR.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DisplayMetadata {
    /// Screen width in CSS pixels.
    pub width: u32,
    /// Screen height in CSS pixels.
    pub height: u32,
    /// Available screen width (excluding taskbar/dock).
    pub avail_width: u32,
    /// Available screen height (excluding taskbar/dock).
    pub avail_height: u32,
    /// Device pixel ratio (e.g. 1.0, 1.25, 2.0).
    pub pixel_ratio: f64,
    /// Color depth (e.g. 24 or 30 bits).
    pub color_depth: u32,
    /// Display color gamut (sRGB, P3, Rec2020).
    pub color_gamut: ColorGamut,
    /// High dynamic range mode.
    pub hdr: HdrMode,
    pub orientation: ScreenOrientation,
}

impl Default for DisplayMetadata {
    fn default() -> Self {
        Self {
            width: DEFAULT_SCREEN_WIDTH,
            height: DEFAULT_SCREEN_HEIGHT,
            avail_width: DEFAULT_SCREEN_WIDTH,
            avail_height: DEFAULT_AVAIL_SCREEN_HEIGHT,
            pixel_ratio: 1.0,
            color_depth: DEFAULT_COLOR_DEPTH_BITS,
            color_gamut: ColorGamut::Srgb,
            hdr: HdrMode::Standard,
            orientation: ScreenOrientation::default(),
        }
    }
}
