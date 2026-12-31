use super::super::settings::{HoverType, PointerType};
use super::super::{CoherenceReport, ColorGamut, KeyboardLayout, OsType, catalog, renderer_family};
use super::Fingerprint;

impl Fingerprint {
    /// Validates cross-field coherence and returns a [`CoherenceReport`].
    ///
    /// This catches common mismatches such as a macOS user-agent paired with a
    /// `Win32` platform, or a mobile user-agent without touch points, that make
    /// an otherwise convincing profile easy to detect. Only values that were
    /// given are checked; a `Natural` setting is the browser's own.
    pub fn validate(&self) -> CoherenceReport {
        const MAX_MOBILE_SCREEN_WIDTH: u32 = 1200;
        const MIN_MOBILE_PIXEL_RATIO: f64 = 1.5;

        let mut report = CoherenceReport::default();
        let ua = self.user_agent().as_str().unwrap_or("");
        let ua_lower = ua.to_lowercase();

        let os = self.os_type();
        let platform = self.platform().as_str().unwrap_or_else(|| os.platform());

        let platform_ok = match os {
            OsType::Windows => platform.starts_with("Win"),
            OsType::Macos => platform.contains("Mac"),
            OsType::Linux => platform.contains("Linux") && !platform.contains("arm"),
            OsType::Android => platform.contains("arm") || platform.contains("Linux"),
            OsType::Ios => {
                platform == "iPhone" || platform == "iPad" || platform.contains("iPhone")
            }
        };
        if !platform_ok {
            report.errors.push(format!(
                "navigator.platform '{platform}' does not match OS persona {os:?}"
            ));
        }

        if !ua.is_empty() {
            let ua_os_ok = match os {
                OsType::Windows => ua_lower.contains("windows"),
                OsType::Macos => ua_lower.contains("mac os"),
                OsType::Linux => ua_lower.contains("linux") || ua_lower.contains("x11"),
                OsType::Android => ua_lower.contains("android"),
                OsType::Ios => ua_lower.contains("iphone") || ua_lower.contains("ipad"),
            };
            if !ua_os_ok {
                report.errors.push(format!(
                    "user-agent does not contain a token for OS persona {os:?}"
                ));
            }
        }

        // Mobile user-agents need touch points; leave `Natural` unchecked.
        if let Some(&touch_points) = self.max_touch_points().value() {
            let is_mobile_ua = ua_lower.contains("mobile")
                || ua_lower.contains("android")
                || ua_lower.contains("iphone")
                || ua_lower.contains("ipad");
            if is_mobile_ua && touch_points == 0 {
                report
                    .warnings
                    .push("mobile user-agent but maxTouchPoints is 0".to_owned());
            }
            if !is_mobile_ua && touch_points > 0 {
                report
                    .warnings
                    .push("desktop user-agent but maxTouchPoints is greater than 0".to_owned());
            }
        }

        if let (Some(locale), Some(langs)) = (self.locale().as_str(), self.languages().as_str()) {
            let primary = langs.split(',').next().unwrap_or("").trim();
            if !primary.is_empty() && !primary.eq_ignore_ascii_case(locale) {
                report.warnings.push(format!(
                    "locale '{locale}' differs from primary language '{primary}'"
                ));
            }
        }

        // A time zone but no position, while the policy grants the geolocation
        // permission: a page is then handed the real position next to a made-up
        // time zone. Without the grant a request is only asked, as a real
        // browser asks it, so there is nothing to warn about (the presets leave
        // the position natural for that reason).
        if self.timezone().is_value()
            && self.geolocation().is_natural()
            && self.policy().grant_permissions
        {
            report.warnings.push(
                "timezone set without geolocation while permissions are granted; \
                 pages get the real position, consider matching coordinates"
                    .to_owned(),
            );
        }

        if let Some(size) = self.screen().value() {
            if size.width == 0 || size.height == 0 {
                report
                    .errors
                    .push("screen dimensions must be non-zero".to_owned());
            } else if os.is_mobile() && size.width > MAX_MOBILE_SCREEN_WIDTH {
                report.warnings.push(format!(
                    "mobile OS {os:?} with desktop-sized screen width {}",
                    size.width
                ));
            }
        }
        if os.is_mobile()
            && let Some(&dpr) = self.pixel_ratio().value()
            && dpr < MIN_MOBILE_PIXEL_RATIO
        {
            report.warnings.push(format!(
                "mobile OS {os:?} with desktop devicePixelRatio {dpr}"
            ));
        }

        self.check_media_features(&mut report);
        self.check_keyboard(&mut report);
        self.check_graphics(&mut report);
        self.check_browser_persona(ua, &mut report);
        self.check_client_hints(ua, &mut report);
        self.check_place(&mut report);
        self.check_mimics(&mut report);

        report
    }

    /// The display and preferences against the operating system: a Windows or
    /// Linux desktop is sRGB, and forced colours are Windows high contrast.
    fn check_media_features(&self, report: &mut CoherenceReport) {
        let Some(features) = self.media_features().value() else {
            return;
        };
        let os = self.os_type();
        if features.color_gamut != ColorGamut::Srgb && matches!(os, OsType::Windows | OsType::Linux)
        {
            report.warnings.push(format!(
                "color-gamut '{}' on a {os:?} persona, whose displays are sRGB",
                features.color_gamut.media_value()
            ));
        }
        if features.forced_colors && os != OsType::Windows {
            report.warnings.push(format!(
                "forced-colors is Windows high contrast, and the persona is {os:?}"
            ));
        }
        if os.is_mobile() && features.pointer == PointerType::Fine {
            report.warnings.push(format!(
                "pointer 'fine' on a mobile {os:?} persona, whose primary pointer is coarse"
            ));
        } else if !os.is_mobile() && features.pointer == PointerType::Coarse {
            report.warnings.push(format!(
                "pointer 'coarse' on a desktop {os:?} persona, whose primary pointer is fine"
            ));
        }
        if os.is_mobile() && features.hover == HoverType::Hover {
            report.warnings.push(format!(
                "hover 'hover' on a mobile {os:?} persona, whose touch display reports none"
            ));
        } else if !os.is_mobile() && features.hover == HoverType::None {
            report.warnings.push(format!(
                "hover 'none' on a desktop {os:?} persona, whose mouse/trackpad supports hover"
            ));
        }
    }

    /// The keyboard layout against the locale: a machine set up for a language
    /// has the layout everybody uses for it.
    fn check_keyboard(&self, report: &mut CoherenceReport) {
        let (Some(layout), Some(locale)) = (self.keyboard_layout().value(), self.locale().as_str())
        else {
            return;
        };
        if let Some(expected) = KeyboardLayout::for_locale(locale)
            && expected != *layout
        {
            report.warnings.push(format!(
                "keyboard layout '{}' on a '{locale}' machine, whose keyboards are {}",
                layout.as_str(),
                expected.as_str()
            ));
        }
    }

    /// The WebGL strings against the operating system: each graphics API is
    /// the one a single family of systems reports, so a renderer from another
    /// family gives the persona away.
    fn check_graphics(&self, report: &mut CoherenceReport) {
        let Some(webgl) = self.webgl().value() else {
            return;
        };
        let named = format!(
            "{} {}",
            webgl.vendor.as_deref().unwrap_or(""),
            webgl.renderer.as_deref().unwrap_or("")
        );
        if let Some((api, systems)) = renderer_family(&named)
            && !systems.contains(&self.os_type())
        {
            report.errors.push(format!(
                "WebGL renderer '{}' is a {api} renderer, which {:?} does not report",
                webgl.renderer.as_deref().unwrap_or(""),
                self.os_type()
            ));
        }
    }

    /// The browser persona against its user agent.
    fn check_browser_persona(&self, ua: &str, report: &mut CoherenceReport) {
        if self.browser_type().is_webkit() && ua.contains("Chrome/") {
            report.errors.push(format!(
                "browser persona {:?} but the user agent has a Chrome/ token",
                self.browser_type()
            ));
        } else if self.browser_type().is_gecko() && ua.contains("Chrome/") {
            report
                .errors
                .push("browser persona Firefox but the user agent has a Chrome/ token".to_owned());
        }
    }

    /// Client Hints coherence against the OS, mobile flag, form factors,
    /// core major version, and Chromium/Edge/Opera user agent brand.
    fn check_client_hints(&self, ua: &str, report: &mut CoherenceReport) {
        let Some(hints) = self.client_hints().value() else {
            return;
        };
        let os = self.os_type();
        if !self.browser_type().is_chromium() || os == OsType::Ios {
            report.warnings.push(format!(
                "client hints are only supported by non-iOS Chromium personas, not {:?} on {os:?}",
                self.browser_type()
            ));
        }
        if !hints.platform.is_empty() {
            let expected = match os {
                OsType::Windows => "Windows",
                OsType::Macos => "macOS",
                OsType::Linux => "Linux",
                OsType::Android => "Android",
                OsType::Ios => "iOS",
            };
            if !hints.platform.eq_ignore_ascii_case(expected) {
                report.warnings.push(format!(
                    "client hints platform '{}' differs from os_type {os:?}",
                    hints.platform
                ));
            }
        }
        if (!hints.platform.is_empty() || !hints.brands.is_empty())
            && hints.mobile != os.is_mobile()
        {
            report.warnings.push(format!(
                "client hints mobile={} disagrees with os_type {os:?}",
                hints.mobile
            ));
        }
        if !hints.form_factors.is_empty() {
            let has_mobile = hints
                .form_factors
                .iter()
                .any(|ff| ff.eq_ignore_ascii_case("Mobile") || ff.eq_ignore_ascii_case("Tablet"));
            if os.is_mobile() && !has_mobile {
                report.warnings.push(format!(
                    "mobile os_type {os:?} has non-mobile client hints form_factors {:?}",
                    hints.form_factors
                ));
            } else if !os.is_mobile()
                && hints
                    .form_factors
                    .iter()
                    .any(|ff| ff.eq_ignore_ascii_case("Mobile"))
            {
                report.warnings.push(format!(
                    "desktop os_type {os:?} has mobile client hints form_factors {:?}",
                    hints.form_factors
                ));
            }
        }
        if let Some(major) = self.core_version() {
            if let Some(full_major) = hints
                .ua_full_version
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                && full_major != major
            {
                report.warnings.push(format!(
                    "client hints ua_full_version '{}' disagrees with core_version {major}",
                    hints.ua_full_version
                ));
            }
            if let Some(chromium_brand) = hints.brands.iter().find(|b| b.brand == "Chromium")
                && let Ok(brand_major) = chromium_brand.version.parse::<u32>()
                && brand_major != major
            {
                report.warnings.push(format!(
                    "client hints Chromium brand version '{}' disagrees with core_version {major}",
                    chromium_brand.version
                ));
            }
        }
        let has_chrome_brand = hints.brands.iter().any(|b| b.brand == "Google Chrome");
        let has_edge_brand = hints.brands.iter().any(|b| b.brand == "Microsoft Edge");
        let has_opera_brand = hints.brands.iter().any(|b| b.brand == "Opera");
        let is_edge_ua = ua.contains("Edg/") || ua.contains("EdgA/");
        if is_edge_ua && has_chrome_brand {
            report.warnings.push(
                "user agent claims Microsoft Edge (Edg/) but client hints brand lists Google Chrome"
                    .to_owned(),
            );
        } else if !is_edge_ua && ua.contains("Chrome/") && has_edge_brand {
            report.warnings.push(
                "user agent claims Chrome without Edg/ but client hints brand lists Microsoft Edge"
                    .to_owned(),
            );
        }
        if ua.contains("OPR/") && has_chrome_brand {
            report.warnings.push(
                "user agent claims Opera (OPR/) but client hints brand lists Google Chrome"
                    .to_owned(),
            );
        } else if !ua.contains("OPR/") && ua.contains("Chrome/") && has_opera_brand {
            report.warnings.push(
                "user agent claims Chrome without OPR/ but client hints brand lists Opera"
                    .to_owned(),
            );
        }
    }

    /// The locale against the time zone: a locale is spoken in its own country,
    /// so a time zone the table of places puts in another one is a tell.
    fn check_place(&self, report: &mut CoherenceReport) {
        let (Some(locale), Some(zone)) = (self.locale().as_str(), self.timezone().as_str()) else {
            return;
        };
        let region = locale
            .rsplit_once('-')
            .map(|(_, region)| region)
            .filter(|region| region.len() == 2);
        let country = catalog::region_of_timezone(zone).map(|l| l.country);
        if let (Some(region), Some(country)) = (region, country)
            && !region.eq_ignore_ascii_case(country)
        {
            report.warnings.push(format!(
                "locale '{locale}' is not spoken in the country of time zone '{zone}' ({country})"
            ));
        }
    }

    /// Rejects any unresolved [`Spoof::Mimic`](super::super::Spoof::Mimic) setting whose
    /// specimen kind cannot supply that setting (e.g. mimicking a `Place` on `webgl`).
    fn check_mimics(&self, report: &mut CoherenceReport) {
        report
            .errors
            .extend(super::mimic_resolve::validate_mimic_fields(&self.fields));
    }
}
