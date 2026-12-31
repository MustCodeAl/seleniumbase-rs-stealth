//! Conditional statistical fingerprint generation, browser-accurate HTTP header ordering,
//! cross-engine conversions (CDP overrides, Chromium launch flags), and coherence auditing.
//!
//! Models realistic joint distributions across operating system, browser family, viewport
//! geometry, GPU vendor/renderer, hardware concurrency, device memory, and locale so generated
//! personas match real-world browser telemetry rather than independent uniform random picks.

use super::randomize::PRESET_CHROMIUM_MAJOR;
use super::{BrowserBrand, BrowserType, ColorScheme, FingerprintError, OsType};
use serde::{Deserialize, Serialize};

use super::generator::{
    FingerprintGenerator, FingerprintOptions, GeneratedFingerprint, ScreenConstraints,
};
use super::profile::HdrMode;

/// Device form-factor filter for statistical sampling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceCategory {
    /// Desktop / laptop workstations.
    Desktop,
    /// Smartphones.
    Mobile,
}

/// Request context used by [`HeaderGenerator`] to pick browser-accurate `Accept` and `Sec-Fetch-*` headers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestContext {
    /// Top-level document navigation (`Sec-Fetch-Mode: navigate`).
    #[default]
    Navigation,
    /// Same-origin `fetch()` / XHR (`Sec-Fetch-Mode: cors`).
    Fetch,
    /// Subresource load such as script/stylesheet/image (`Sec-Fetch-Mode: no-cors`).
    Subresource,
    /// Cross-origin API request (`Sec-Fetch-Site: cross-site`).
    CrossOriginApi,
}

/// Constraints for [`BayesianSampler::sample`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SampleConstraints {
    /// Allowed operating systems (empty = all weighted by market share).
    pub os: Vec<OsType>,
    /// Allowed browser families (empty = all compatible with chosen OS).
    pub browsers: Vec<BrowserType>,
    /// Allowed browser brands (empty = weighted by OS-compatible market share).
    pub brands: Vec<BrowserBrand>,
    /// Optional device form-factor filter.
    pub device: Option<DeviceCategory>,
    /// Minimum Chromium major version.
    pub min_version: Option<u32>,
    /// Maximum Chromium major version.
    pub max_version: Option<u32>,
    /// Preferred `navigator.languages` list.
    pub locales: Option<Vec<String>>,
    /// Screen geometry constraints.
    pub screen: Option<ScreenConstraints>,
    /// Optional explicit timezone.
    pub timezone: Option<String>,
    /// Optional explicit color scheme.
    pub color_scheme: Option<ColorScheme>,
    /// When `true`, returns an error if no real-world joint configuration satisfies all filters.
    pub strict: bool,
    /// Deterministic PRNG seed.
    pub seed: Option<u64>,
}

impl SampleConstraints {
    /// Starts an empty constraint set (unconstrained realistic sampling).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts sampling to the given operating systems.
    #[must_use]
    pub fn os(mut self, os: impl IntoIterator<Item = OsType>) -> Self {
        self.os = os.into_iter().collect();
        self
    }

    /// Restricts sampling to the given browser families.
    #[must_use]
    pub fn browsers(mut self, browsers: impl IntoIterator<Item = BrowserType>) -> Self {
        self.browsers = browsers.into_iter().collect();
        self
    }

    /// Restricts sampling to the given browser brands.
    #[must_use]
    pub fn brands(mut self, brands: impl IntoIterator<Item = BrowserBrand>) -> Self {
        self.brands = brands.into_iter().collect();
        self
    }

    /// Restricts sampling to desktop or mobile form factors.
    #[must_use]
    pub const fn device(mut self, device: DeviceCategory) -> Self {
        self.device = Some(device);
        self
    }

    /// Restricts the major browser version range.
    #[must_use]
    pub const fn version_range(mut self, min: u32, max: u32) -> Self {
        self.min_version = Some(min);
        self.max_version = Some(max);
        self
    }

    /// Sets preferred locales.
    #[must_use]
    pub fn locales(mut self, locales: Vec<String>) -> Self {
        self.locales = Some(locales);
        self
    }

    /// Constrains sampled screen dimensions and device pixel ratio to the given bounds.
    #[must_use]
    pub const fn screen(mut self, screen: ScreenConstraints) -> Self {
        self.screen = Some(screen);
        self
    }

    /// Sets the deterministic seed.
    #[must_use]
    pub const fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Enables or disables strict constraint validation.
    #[must_use]
    pub const fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }
}

/// Deterministic splitmix64 PRNG for repeatable weighted sampling.
const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX_MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX_MUL_2: u64 = 0x94D0_49BB_1331_11EB;
const SPLITMIX_SHIFT_1: u32 = 30;
const SPLITMIX_SHIFT_2: u32 = 27;
const SPLITMIX_SHIFT_3: u32 = 31;
const DEFAULT_BAYESIAN_SEED: u64 = 0xBA7E_51A4_0000_0001;

const OS_WEIGHTS: [(OsType, u32); 5] = [
    (OsType::Windows, 52),
    (OsType::Macos, 24),
    (OsType::Linux, 8),
    (OsType::Android, 10),
    (OsType::Ios, 6),
];

const BROWSER_WEIGHTS_IOS: &[(BrowserType, u32)] = &[(BrowserType::MobileSafari, 100)];
const BROWSER_WEIGHTS_ANDROID: &[(BrowserType, u32)] =
    &[(BrowserType::Chromium, 92), (BrowserType::Firefox, 8)];
const BROWSER_WEIGHTS_MACOS: &[(BrowserType, u32)] = &[
    (BrowserType::Chromium, 64),
    (BrowserType::Safari, 26),
    (BrowserType::Firefox, 10),
];
const BROWSER_WEIGHTS_DESKTOP: &[(BrowserType, u32)] =
    &[(BrowserType::Chromium, 88), (BrowserType::Firefox, 12)];

const CHROMIUM_BRAND_WEIGHTS_WINDOWS: &[(BrowserBrand, u32)] = &[
    (BrowserBrand::Chrome, 70),
    (BrowserBrand::Edge, 16),
    (BrowserBrand::Brave, 6),
    (BrowserBrand::Opera, 5),
    (BrowserBrand::Vivaldi, 3),
];
const CHROMIUM_BRAND_WEIGHTS_MACOS: &[(BrowserBrand, u32)] = &[
    (BrowserBrand::Chrome, 76),
    (BrowserBrand::Edge, 10),
    (BrowserBrand::Brave, 7),
    (BrowserBrand::Opera, 4),
    (BrowserBrand::Vivaldi, 3),
];
const CHROMIUM_BRAND_WEIGHTS_LINUX: &[(BrowserBrand, u32)] = &[
    (BrowserBrand::Chrome, 74),
    (BrowserBrand::Brave, 10),
    (BrowserBrand::Vivaldi, 7),
    (BrowserBrand::Opera, 5),
    (BrowserBrand::Edge, 4),
];
const CHROMIUM_BRAND_WEIGHTS_ANDROID: &[(BrowserBrand, u32)] = &[
    (BrowserBrand::Chrome, 82),
    (BrowserBrand::Edge, 7),
    (BrowserBrand::Brave, 6),
    (BrowserBrand::Opera, 5),
];

const VIEWPORT_WEIGHTS_MACOS: &[((u32, u32, f64), u32)] = &[
    ((1440, 900, 2.0), 35),
    ((1512, 982, 2.0), 30),
    ((1728, 1117, 2.0), 20),
    ((2560, 1440, 2.0), 15),
];
const VIEWPORT_WEIGHTS_ANDROID: &[((u32, u32, f64), u32)] = &[
    ((412, 915, 2.625), 45),
    ((393, 873, 2.75), 35),
    ((360, 800, 3.0), 20),
];
const VIEWPORT_WEIGHTS_IOS: &[((u32, u32, f64), u32)] = &[
    ((390, 844, 3.0), 40),
    ((393, 852, 3.0), 35),
    ((430, 932, 3.0), 25),
];
const VIEWPORT_WEIGHTS_DESKTOP: &[((u32, u32, f64), u32)] = &[
    ((1920, 1080, 1.0), 50),
    ((2560, 1440, 1.0), 22),
    ((1536, 864, 1.25), 16),
    ((1366, 768, 1.0), 12),
];
const FALLBACK_VIEWPORT: (u32, u32, f64) = (1920, 1080, 1.0);

const HARDWARE_WEIGHTS_MACOS: &[((u32, u32), u32)] =
    &[((8, 8), 35), ((10, 16), 35), ((12, 16), 20), ((16, 32), 10)];
const HARDWARE_WEIGHTS_ANDROID: &[((u32, u32), u32)] = &[((8, 8), 55), ((8, 6), 30), ((8, 12), 15)];
const HARDWARE_WEIGHTS_IOS: &[((u32, u32), u32)] = &[((6, 4), 60), ((6, 6), 40)];
const HARDWARE_WEIGHTS_DESKTOP: &[((u32, u32), u32)] = &[
    ((8, 8), 35),
    ((12, 16), 30),
    ((16, 16), 20),
    ((4, 8), 10),
    ((24, 32), 5),
];
const FALLBACK_HARDWARE: (u32, u32) = (8, 8);

#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ SPLITMIX_GAMMA)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(SPLITMIX_GAMMA);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> SPLITMIX_SHIFT_1)).wrapping_mul(SPLITMIX_MUL_1);
        mixed = (mixed ^ (mixed >> SPLITMIX_SHIFT_2)).wrapping_mul(SPLITMIX_MUL_2);
        mixed ^ (mixed >> SPLITMIX_SHIFT_3)
    }

    fn pick_weighted<'a, T>(&mut self, items: &'a [(T, u32)]) -> Option<&'a T> {
        let total: u64 = items.iter().map(|(_, weight)| u64::from(*weight)).sum();
        if total == 0 {
            return None;
        }
        let mut target = self.next_u64() % total;
        for (item, weight) in items {
            let weight = u64::from(*weight);
            if target < weight {
                return Some(item);
            }
            target -= weight;
        }
        items.last().map(|(item, _)| item)
    }
}

/// Conditional statistical fingerprint sampler.
#[derive(Clone, Debug, Default)]
pub struct BayesianSampler;

impl BayesianSampler {
    /// Samples a coherent [`GeneratedFingerprint`] from conditional real-world distributions.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError::Incoherent`] when `constraints.strict` is `true` and
    /// the requested OS / device / browser / version combination has no valid real-world match.
    fn sample_os(
        rng: &mut Rng,
        constraints: &SampleConstraints,
    ) -> Result<OsType, FingerprintError> {
        let filtered_os: Vec<(OsType, u32)> = OS_WEIGHTS
            .into_iter()
            .filter(|(os, _)| {
                let device_ok = match constraints.device {
                    Some(DeviceCategory::Desktop) => !os.is_mobile(),
                    Some(DeviceCategory::Mobile) => os.is_mobile(),
                    None => true,
                };
                let list_ok = constraints.os.is_empty() || constraints.os.contains(os);
                device_ok && list_ok
            })
            .collect();

        if let Some(&picked) = rng.pick_weighted(&filtered_os) {
            Ok(picked)
        } else if constraints.strict {
            Err(FingerprintError::Incoherent {
                setting: "os",
                reason: "no operating system matches the requested OS and device filters"
                    .to_owned(),
            })
        } else {
            Ok(OsType::Windows)
        }
    }

    fn browser_matches_brand_filter(
        os: OsType,
        browser: BrowserType,
        brands: &[BrowserBrand],
    ) -> bool {
        if brands.is_empty() {
            return true;
        }
        Self::brand_table(os, browser)
            .iter()
            .any(|(brand, _)| brands.contains(brand))
    }

    fn brand_table(os: OsType, browser: BrowserType) -> &'static [(BrowserBrand, u32)] {
        match browser {
            BrowserType::Firefox => &[(BrowserBrand::Firefox, 100)],
            BrowserType::Safari | BrowserType::MobileSafari => &[(BrowserBrand::Safari, 100)],
            BrowserType::Chromium => match os {
                OsType::Windows => CHROMIUM_BRAND_WEIGHTS_WINDOWS,
                OsType::Macos => CHROMIUM_BRAND_WEIGHTS_MACOS,
                OsType::Linux => CHROMIUM_BRAND_WEIGHTS_LINUX,
                OsType::Android => CHROMIUM_BRAND_WEIGHTS_ANDROID,
                OsType::Ios => &[(BrowserBrand::Chrome, 100)],
            },
        }
    }

    fn sample_browser(
        rng: &mut Rng,
        os: OsType,
        constraints: &SampleConstraints,
    ) -> Result<BrowserType, FingerprintError> {
        let browser_candidates = match os {
            OsType::Ios => BROWSER_WEIGHTS_IOS,
            OsType::Android => BROWSER_WEIGHTS_ANDROID,
            OsType::Macos => BROWSER_WEIGHTS_MACOS,
            OsType::Windows | OsType::Linux => BROWSER_WEIGHTS_DESKTOP,
        };
        let filtered_browsers: Vec<(BrowserType, u32)> = browser_candidates
            .iter()
            .copied()
            .filter(|(browser, _)| {
                let family_ok =
                    constraints.browsers.is_empty() || constraints.browsers.contains(browser);
                let brand_ok =
                    Self::browser_matches_brand_filter(os, *browser, &constraints.brands);
                family_ok && brand_ok
            })
            .collect();
        if let Some(&picked) = rng.pick_weighted(&filtered_browsers) {
            Ok(picked)
        } else if constraints.strict {
            Err(FingerprintError::Incoherent {
                setting: "browsers",
                reason: format!("no requested browser is coherent with OS {os:?}"),
            })
        } else if os == OsType::Ios {
            Ok(BrowserType::MobileSafari)
        } else {
            Ok(BrowserType::Chromium)
        }
    }

    fn sample_brand(
        rng: &mut Rng,
        os: OsType,
        browser: BrowserType,
        constraints: &SampleConstraints,
    ) -> Result<BrowserBrand, FingerprintError> {
        let candidates = Self::brand_table(os, browser);
        let filtered: Vec<(BrowserBrand, u32)> = candidates
            .iter()
            .copied()
            .filter(|(brand, _)| {
                constraints.brands.is_empty() || constraints.brands.contains(brand)
            })
            .collect();
        if let Some(&picked) = rng.pick_weighted(&filtered) {
            Ok(picked)
        } else if constraints.strict {
            Err(FingerprintError::Incoherent {
                setting: "brands",
                reason: format!("no requested brand is coherent with {browser:?} on {os:?}"),
            })
        } else {
            Ok(browser.default_brand())
        }
    }

    fn sample_viewport(rng: &mut Rng, os: OsType) -> (u32, u32, f64) {
        let screen_table = match os {
            OsType::Macos => VIEWPORT_WEIGHTS_MACOS,
            OsType::Android => VIEWPORT_WEIGHTS_ANDROID,
            OsType::Ios => VIEWPORT_WEIGHTS_IOS,
            OsType::Windows | OsType::Linux => VIEWPORT_WEIGHTS_DESKTOP,
        };
        *rng.pick_weighted(screen_table)
            .unwrap_or(&FALLBACK_VIEWPORT)
    }

    fn sample_hardware(rng: &mut Rng, os: OsType) -> (u32, u32) {
        let hw_table = match os {
            OsType::Macos => HARDWARE_WEIGHTS_MACOS,
            OsType::Android => HARDWARE_WEIGHTS_ANDROID,
            OsType::Ios => HARDWARE_WEIGHTS_IOS,
            OsType::Windows | OsType::Linux => HARDWARE_WEIGHTS_DESKTOP,
        };
        *rng.pick_weighted(hw_table).unwrap_or(&FALLBACK_HARDWARE)
    }

    /// Samples a coherent [`GeneratedFingerprint`] matching `constraints`.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError::Incoherent`] when `constraints` specify an invalid version
    /// range (`min_version > max_version`) or mutually incompatible OS, browser, and brand sets.
    pub fn sample(
        constraints: &SampleConstraints,
    ) -> Result<GeneratedFingerprint, FingerprintError> {
        let seed = constraints.seed.unwrap_or(DEFAULT_BAYESIAN_SEED);
        let mut rng = Rng::new(seed);

        if let (Some(min_v), Some(max_v)) = (constraints.min_version, constraints.max_version)
            && min_v > max_v
        {
            return Err(FingerprintError::Incoherent {
                setting: "version_range",
                reason: "min_version cannot exceed max_version".to_owned(),
            });
        }

        let os = Self::sample_os(&mut rng, constraints)?;
        let browser = Self::sample_browser(&mut rng, os, constraints)?;
        let brand = Self::sample_brand(&mut rng, os, browser, constraints)?;
        let (width, height, dpr) = Self::sample_viewport(&mut rng, os);
        let (cores, mem_gb) = Self::sample_hardware(&mut rng, os);

        let min_v = constraints.min_version.unwrap_or(PRESET_CHROMIUM_MAJOR);
        let max_v = constraints
            .max_version
            .unwrap_or(min_v.max(PRESET_CHROMIUM_MAJOR));

        let mut builder = FingerprintOptions::builder()
            .os(os)
            .browser(browser)
            .browser_brand(brand)
            .min_version(min_v)
            .max_version(max_v)
            .window_size(width, height)
            .hardware_concurrency(cores)
            .device_memory(mem_gb)
            .seed(seed);

        let mut screen_cfg = constraints.screen.unwrap_or_default();
        if screen_cfg.device_pixel_ratio.is_none() {
            screen_cfg.device_pixel_ratio = Some(dpr);
        }
        builder = builder.screen(screen_cfg);

        if os == OsType::Macos {
            builder = builder.hdr_mode(HdrMode::High);
        }
        if let Some(locales) = &constraints.locales {
            builder = builder.locales(locales.clone());
        }
        if let Some(tz) = &constraints.timezone {
            builder = builder.timezone(tz.clone());
        }
        if let Some(scheme) = constraints.color_scheme {
            builder = builder.color_scheme(scheme);
        }

        let opts = builder.build()?;
        Ok(FingerprintGenerator::generate_with(&opts))
    }

    /// Generates `count` distinct, deterministically seeded personas satisfying `constraints`.
    ///
    /// # Errors
    ///
    /// Propagates any strict validation error from [`Self::sample`].
    pub fn sample_batch(
        constraints: &SampleConstraints,
        count: usize,
    ) -> Result<Vec<GeneratedFingerprint>, FingerprintError> {
        const DEFAULT_BATCH_SEED: u64 = 0xBA7E_51A4_0000_0001;
        let base_seed = constraints.seed.unwrap_or(DEFAULT_BATCH_SEED);
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let mut step = constraints.clone();
            step.seed = Some(base_seed.wrapping_add(u64::try_from(idx).unwrap_or(0)));
            out.push(Self::sample(&step)?);
        }
        Ok(out)
    }

    /// Samples a coherent [`GeneratedFingerprint`] along with ordered HTTP headers for `context`.
    ///
    /// # Errors
    ///
    /// Propagates any validation error from [`Self::sample`].
    pub fn sample_with_headers(
        constraints: &SampleConstraints,
        context: RequestContext,
    ) -> Result<(GeneratedFingerprint, Vec<(String, String)>), FingerprintError> {
        let fp = Self::sample(constraints)?;
        let headers = HeaderGenerator::generate(&fp, context, None);
        Ok((fp, headers))
    }
}

/// Ordered HTTP header generator matching real browser wire order per [`RequestContext`].
#[derive(Clone, Debug, Default)]
pub struct HeaderGenerator;

impl HeaderGenerator {
    /// Produces an ordered `Vec<(String, String)>` of HTTP headers matching browser wire order.
    #[must_use]
    pub fn generate(
        fp: &GeneratedFingerprint,
        context: RequestContext,
        referer: Option<&str>,
    ) -> Vec<(String, String)> {
        const TYPICAL_REQUEST_HEADER_CAPACITY: usize = 14;
        let mut ordered = Vec::with_capacity(TYPICAL_REQUEST_HEADER_CAPACITY);
        let browser = fp.profile.browser.unwrap_or(BrowserType::Chromium);

        if browser.is_gecko() {
            return Self::generate_gecko(fp, context, referer);
        }

        let is_chromium = browser.is_chromium() && fp.profile.os != Some(OsType::Ios);
        let is_safari = browser.is_webkit() || fp.profile.os == Some(OsType::Ios);

        if is_chromium {
            for key in ["Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform"] {
                if let Some(val) = fp.headers.get(key) {
                    ordered.push((key.to_owned(), val.clone()));
                }
            }
        }
        if context == RequestContext::Navigation {
            ordered.push(("Upgrade-Insecure-Requests".to_owned(), "1".to_owned()));
        }
        if let Some(ua) = fp.headers.get("User-Agent") {
            ordered.push(("User-Agent".to_owned(), ua.clone()));
        }
        let accept = match context {
            RequestContext::Navigation if is_safari => {
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            }
            RequestContext::Navigation => {
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"
            }
            RequestContext::Fetch | RequestContext::CrossOriginApi => {
                "application/json, text/plain, */*"
            }
            RequestContext::Subresource => "*/*",
        };
        ordered.push(("Accept".to_owned(), accept.to_owned()));

        let (site, mode, dest, user) = Self::sec_fetch_tuple(context, referer);
        ordered.push(("Sec-Fetch-Site".to_owned(), site.to_owned()));
        ordered.push(("Sec-Fetch-Mode".to_owned(), mode.to_owned()));
        if let Some(sec_user) = user {
            ordered.push(("Sec-Fetch-User".to_owned(), sec_user.to_owned()));
        }
        ordered.push(("Sec-Fetch-Dest".to_owned(), dest.to_owned()));

        if let Some(referer_url) = referer {
            ordered.push(("Referer".to_owned(), referer_url.to_owned()));
        }
        ordered.push((
            "Accept-Encoding".to_owned(),
            if is_safari {
                "gzip, deflate, br".to_owned()
            } else {
                "gzip, deflate, br, zstd".to_owned()
            },
        ));
        if let Some(al) = fp.headers.get("Accept-Language") {
            ordered.push(("Accept-Language".to_owned(), al.clone()));
        }
        if let Some(dnt) = fp.headers.get("DNT") {
            ordered.push(("DNT".to_owned(), dnt.clone()));
        }
        if let Some(gpc) = fp.headers.get("Sec-GPC") {
            ordered.push(("Sec-GPC".to_owned(), gpc.clone()));
        }
        if is_chromium {
            let prio = match context {
                RequestContext::Navigation => "u=0, i",
                RequestContext::Fetch | RequestContext::CrossOriginApi => "u=1, i",
                RequestContext::Subresource => "u=2",
            };
            ordered.push(("Priority".to_owned(), prio.to_owned()));
        }
        ordered
    }

    fn sec_fetch_tuple(
        context: RequestContext,
        referer: Option<&str>,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
    ) {
        match context {
            RequestContext::Navigation => (
                if referer.is_some() {
                    "cross-site"
                } else {
                    "none"
                },
                "navigate",
                "document",
                Some("?1"),
            ),
            RequestContext::Fetch => ("same-origin", "cors", "empty", None),
            RequestContext::Subresource => ("same-origin", "no-cors", "script", None),
            RequestContext::CrossOriginApi => ("cross-site", "cors", "empty", None),
        }
    }

    fn generate_gecko(
        fp: &GeneratedFingerprint,
        context: RequestContext,
        referer: Option<&str>,
    ) -> Vec<(String, String)> {
        const GECKO_HEADER_CAPACITY: usize = 13;
        let mut ordered = Vec::with_capacity(GECKO_HEADER_CAPACITY);
        if let Some(ua) = fp.headers.get("User-Agent") {
            ordered.push(("User-Agent".to_owned(), ua.clone()));
        }
        let accept = match context {
            RequestContext::Navigation => {
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            }
            RequestContext::Fetch
            | RequestContext::CrossOriginApi
            | RequestContext::Subresource => "*/*",
        };
        ordered.push(("Accept".to_owned(), accept.to_owned()));
        if let Some(al) = fp.headers.get("Accept-Language") {
            ordered.push(("Accept-Language".to_owned(), al.clone()));
        }
        ordered.push((
            "Accept-Encoding".to_owned(),
            "gzip, deflate, br, zstd".to_owned(),
        ));
        if let Some(referer_url) = referer {
            ordered.push(("Referer".to_owned(), referer_url.to_owned()));
        }
        if let Some(dnt) = fp.headers.get("DNT") {
            ordered.push(("DNT".to_owned(), dnt.clone()));
        }
        if let Some(gpc) = fp.headers.get("Sec-GPC") {
            ordered.push(("Sec-GPC".to_owned(), gpc.clone()));
        }
        if context == RequestContext::Navigation {
            ordered.push(("Upgrade-Insecure-Requests".to_owned(), "1".to_owned()));
        }
        let (site, mode, dest, user) = Self::sec_fetch_tuple(context, referer);
        ordered.push(("Sec-Fetch-Dest".to_owned(), dest.to_owned()));
        ordered.push(("Sec-Fetch-Mode".to_owned(), mode.to_owned()));
        ordered.push(("Sec-Fetch-Site".to_owned(), site.to_owned()));
        if let Some(sec_user) = user {
            ordered.push(("Sec-Fetch-User".to_owned(), sec_user.to_owned()));
        }
        let prio = match context {
            RequestContext::Navigation => Some("u=0, i"),
            RequestContext::Fetch | RequestContext::CrossOriginApi => Some("u=4"),
            RequestContext::Subresource => None,
        };
        if let Some(priority) = prio {
            ordered.push(("Priority".to_owned(), priority.to_owned()));
        }
        ordered.push(("TE".to_owned(), "trailers".to_owned()));
        ordered
    }
}

mod convert;

pub use self::convert::{CoherenceAudit, FingerprintConverter, audit_coherence};

#[cfg(test)]
mod tests;
