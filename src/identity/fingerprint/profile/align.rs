use super::super::BrowserBrand;
use super::super::model::version::{
    AlignmentVersions, BrowserVersion, align_client_hints, rewrite_user_agent,
};
use super::ProfileFingerprint;

impl ProfileFingerprint {
    /// Returns a copy of this profile aligned to a live browser version string
    /// (such as `"Chrome/160.0.8190.12"`, `"Edg/162.0.3400.1"`, or `"Firefox/150.0"`).
    ///
    /// Rewrites `user_agent` and Chromium `client_hints` when present while
    /// preserving all OS/hardware metadata. Returns an unchanged clone if
    /// `version` cannot be parsed.
    #[must_use]
    pub fn align_to_browser_version(&self, version: &str) -> Self {
        let Some(aligned) = AlignmentVersions::parse(version) else {
            return self.clone();
        };
        self.apply_version_alignment(&aligned)
    }

    /// Returns a copy of this profile aligned to a parsed [`BrowserVersion`].
    #[must_use]
    pub fn align_to_version(&self, version: &BrowserVersion) -> Self {
        let aligned = AlignmentVersions {
            primary: version.clone(),
            opera_major: None,
            chrome_version: None,
        };
        self.apply_version_alignment(&aligned)
    }

    /// Returns a copy of this profile aligned to browser `major`.
    #[must_use]
    pub fn align_to_major(&self, major: u32) -> Self {
        if major == 0 {
            return self.clone();
        }
        self.align_to_version(&BrowserVersion::new(major))
    }

    fn apply_version_alignment(&self, aligned: &AlignmentVersions) -> Self {
        let mut updated = self.clone();
        let brand = self.inferred_brand();
        if let Some(ua) = &updated.user_agent {
            updated.user_agent = Some(rewrite_user_agent(ua, brand, aligned));
        }
        if brand.is_chromium()
            && let Some(hints) = &mut updated.client_hints
        {
            let aligned_core = align_client_hints(&hints.to_core(), brand, aligned);
            hints.brands = aligned_core.brands;
            hints.full_version_list = aligned_core.full_version_list;
            hints.ua_full_version = aligned_core.ua_full_version;
        }
        updated
    }

    fn inferred_brand(&self) -> BrowserBrand {
        if let Some(brand) = self.browser_brand {
            return brand;
        }
        if let Some(browser) = self.browser
            && !browser.is_chromium()
        {
            return browser.default_brand();
        }
        if let Some(ua) = self.user_agent.as_deref() {
            if ua.contains("Edg/")
                || ua.contains("EdgA/")
                || ua.contains("EdgiOS/")
                || ua.contains("HeadlessEdg/")
            {
                return BrowserBrand::Edge;
            }
            if ua.contains("OPR/") || ua.contains("OPT/") {
                return BrowserBrand::Opera;
            }
            if ua.contains("Firefox/") || ua.contains("FxiOS/") {
                return BrowserBrand::Firefox;
            }
            if ua.contains("Vivaldi/") {
                return BrowserBrand::Vivaldi;
            }
        }
        if let Some(hints) = &self.client_hints {
            for entry in &hints.brands {
                match entry.brand.as_str() {
                    "Microsoft Edge" => return BrowserBrand::Edge,
                    "Opera" => return BrowserBrand::Opera,
                    "Brave" => return BrowserBrand::Brave,
                    "Vivaldi" => return BrowserBrand::Vivaldi,
                    _ => {}
                }
            }
        }
        BrowserBrand::Chrome
    }
}
