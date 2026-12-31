//! Effective field resolution, launch arguments, and Firefox preference projection for
//! [`StealthLayer`].

use seleniumbase_rs::plugin_api::{PageHandle, Result as PluginResult};
use seleniumbase_rs::sb_cdp::{LaunchOptions, LaunchOptionsBuilder};

use super::firefox::{
    FirefoxBidiInput, FirefoxPrefsInput, RuntimeOverrideChannel, firefox_geolocation_state,
    firefox_oscpu_for_fingerprint,
};
use super::layer::StealthLayer;
#[cfg(test)]
use super::plan::family_for_fingerprint;
use super::plan::{client_hints_strip_rule, send_plan_overrides, worker_overrides_for_fingerprint};
use crate::client::evasions::launch_args;
use crate::identity::fingerprint::randomize::gecko_oscpu;
use crate::identity::fingerprint::{
    BrowserType, ColorScheme, Fingerprint, Geolocation, OsType, ProxyConfig, Spoof,
};

impl StealthLayer {
    /// Computes deduplicated Chromium launch arguments for this stealth layer.
    #[must_use]
    pub fn launch_args(&self) -> Vec<String> {
        fn push_unique(args: &mut Vec<String>, arg: String) {
            if !args.contains(&arg) {
                args.push(arg);
            }
        }

        let mut args = vec!["--disable-blink-features=AutomationControlled".to_owned()];

        if let Some(fp) = &self.fingerprint {
            for arg in launch_args(fp) {
                push_unique(&mut args, arg);
            }
        }

        if let Some(profile) = &self.profile {
            if let Some(ua) = &profile.user_agent
                && !args.iter().any(|a| a.starts_with("--user-agent="))
            {
                push_unique(&mut args, format!("--user-agent={ua}"));
            }
            if let Some(first_lang) = profile
                .languages
                .first()
                .and_then(|l| l.split(';').next())
                .map(str::trim)
                .filter(|l| !l.is_empty())
                && !args.iter().any(|a| a.starts_with("--lang="))
            {
                push_unique(&mut args, format!("--lang={first_lang}"));
            }
            if let (Some(width), Some(height)) = (profile.screen_width, profile.screen_height)
                && !args.iter().any(|a| a.starts_with("--window-size="))
            {
                push_unique(&mut args, format!("--window-size={width},{height}"));
            }
        } else if let Some(fp) = &self.fingerprint {
            if let Some(ua) = fp.user_agent().value()
                && !args.iter().any(|a| a.starts_with("--user-agent="))
            {
                push_unique(&mut args, format!("--user-agent={ua}"));
            }
            if let Some(lang) = fp.locale().value().map(String::as_str).or_else(|| {
                fp.languages()
                    .value()
                    .and_then(|s| s.split(',').next())
                    .and_then(|s| s.split(';').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            }) && !args.iter().any(|a| a.starts_with("--lang="))
            {
                push_unique(&mut args, format!("--lang={lang}"));
            }
            if let Some(screen) = fp.screen().value()
                && !args.iter().any(|a| a.starts_with("--window-size="))
            {
                push_unique(
                    &mut args,
                    format!("--window-size={},{}", screen.width, screen.height),
                );
            }
        }

        args
    }

    pub(crate) fn effective_user_agent(&self) -> Option<String> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.user_agent.clone())
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.user_agent().as_str().map(str::to_owned))
            })
    }

    pub(crate) fn effective_accept_languages(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| {
                fp.accept_languages()
                    .as_str()
                    .filter(|langs| !langs.is_empty())
                    .or_else(|| fp.languages().as_str().filter(|langs| !langs.is_empty()))
                    .or_else(|| fp.locale().as_str())
                    .map(str::to_owned)
            })
            .or_else(|| {
                self.profile
                    .as_ref()
                    .filter(|profile| !profile.languages.is_empty())
                    .map(|profile| profile.languages.join(","))
            })
    }

    pub(crate) fn effective_primary_lang(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.locale().value().cloned())
            .or_else(|| {
                self.profile.as_ref().and_then(|profile| {
                    profile
                        .languages
                        .first()
                        .and_then(|lang| lang.split(';').next())
                        .map(str::trim)
                        .filter(|lang| !lang.is_empty())
                        .map(str::to_owned)
                })
            })
    }

    pub(crate) fn effective_platform(&self) -> Option<String> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.platform.as_deref())
            .filter(|platform| !platform.is_empty())
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.platform().as_str())
                    .filter(|platform| !platform.is_empty())
            })
            .map(str::to_owned)
    }

    pub(crate) fn effective_oscpu(&self) -> Option<String> {
        if let Some(oscpu) = self
            .profile
            .as_ref()
            .and_then(|profile| profile.oscpu.as_deref())
            .filter(|oscpu| !oscpu.is_empty())
        {
            return Some(oscpu.to_owned());
        }
        if let Some(fp) = &self.fingerprint {
            return firefox_oscpu_for_fingerprint(fp);
        }
        self.profile.as_ref().and_then(|profile| {
            let is_gecko = profile.browser.is_some_and(BrowserType::is_gecko);
            is_gecko
                .then(|| gecko_oscpu(profile.os.unwrap_or(OsType::Windows)))
                .flatten()
                .map(str::to_owned)
        })
    }

    pub(crate) fn effective_build_id(&self) -> Option<String> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.build_id.as_deref())
            .filter(|build_id| !build_id.is_empty())
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.build_id().as_str())
                    .filter(|build_id| !build_id.is_empty())
            })
            .map(str::to_owned)
    }

    pub(crate) fn effective_timezone(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.timezone().as_str())
            .filter(|tz| !tz.is_empty())
            .or_else(|| {
                self.profile
                    .as_ref()
                    .and_then(|profile| profile.timezone.as_deref())
                    .filter(|tz| !tz.is_empty())
            })
            .map(str::to_owned)
    }

    pub(crate) fn effective_geolocation(&self) -> Option<Geolocation> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.geolocation().value().cloned())
    }

    pub(crate) fn effective_geolocation_spoof(&self) -> Option<&Spoof<Geolocation>> {
        self.fingerprint.as_ref().map(Fingerprint::geolocation)
    }

    pub(crate) fn effective_color_scheme(&self) -> Option<ColorScheme> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.color_scheme)
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.media_features().value().map(|mf| mf.color_scheme))
            })
    }

    pub(crate) fn effective_global_privacy_control(&self) -> Option<bool> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.global_privacy_control().value().copied())
            .or_else(|| {
                self.profile
                    .as_ref()
                    .and_then(|profile| profile.global_privacy_control)
            })
    }

    pub(crate) fn effective_do_not_track(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.do_not_track().as_str().map(str::to_owned))
            .or_else(|| {
                self.profile
                    .as_ref()
                    .and_then(|profile| profile.do_not_track.clone())
            })
    }

    pub(crate) fn effective_reduced_motion(&self) -> Option<bool> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.media_features().value().map(|mf| mf.reduced_motion))
            .or_else(|| {
                self.profile.as_ref().and_then(|profile| {
                    profile.reduced_motion.map(|motion| {
                        matches!(
                            motion,
                            crate::identity::fingerprint::profile::ReducedMotion::Reduce
                        )
                    })
                })
            })
    }

    pub(crate) fn effective_proxy(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.proxy().value().map(ProxyConfig::to_url))
    }

    pub(super) fn firefox_prefs_input(&self) -> FirefoxPrefsInput {
        FirefoxPrefsInput {
            disables_pdf_viewer: self.disables_pdf_viewer(),
            user_agent: self.effective_user_agent(),
            accept_languages: self.effective_accept_languages(),
            platform: self.effective_platform(),
            oscpu: self.effective_oscpu(),
            build_id: self.effective_build_id(),
            geolocation_state: self
                .effective_geolocation_spoof()
                .and_then(firefox_geolocation_state),
            color_scheme: self.effective_color_scheme(),
            reduced_motion: self.effective_reduced_motion(),
            webrtc_policy: self.webrtc_policy(),
            do_not_track: self.effective_do_not_track(),
            global_privacy_control: self.effective_global_privacy_control(),
        }
    }

    pub(super) async fn apply_to_page_handle(
        &self,
        page: &dyn PageHandle,
        channel: RuntimeOverrideChannel,
    ) -> PluginResult<()> {
        let script = self.bundle.script();
        if !script.is_empty() {
            page.add_init_script(script).await?;
        }
        match channel {
            RuntimeOverrideChannel::ChromiumCdp => {
                if let Some(plan) = &self.plan {
                    send_plan_overrides(page, plan, "applying stealth override failed").await?;
                }
            }
            RuntimeOverrideChannel::FirefoxBidi => {
                let input = FirefoxBidiInput::new(
                    self.effective_geolocation(),
                    self.effective_primary_lang(),
                    self.effective_timezone(),
                );
                for (method, params) in input.commands() {
                    if let Err(error) = page.send(method, params).await {
                        tracing::debug!(
                            method,
                            %error,
                            "Firefox BiDi emulation override unavailable; keeping launch prefs and init script"
                        );
                    }
                }
            }
            RuntimeOverrideChannel::ScriptOnly => {}
        }
        Ok(())
    }

    pub(super) fn apply_to_launch_builder(
        &self,
        base: &LaunchOptions,
        mut builder: LaunchOptionsBuilder,
    ) -> LaunchOptionsBuilder {
        if base.user_agent().is_none()
            && let Some(ua) = self.effective_user_agent()
        {
            builder = builder.user_agent(ua);
        }
        if base.lang().is_none()
            && let Some(lang) = self.effective_primary_lang()
        {
            builder = builder.lang(lang);
        }
        if base.timezone().is_none()
            && let Some(tz) = self.effective_timezone()
        {
            builder = builder.timezone(tz);
        }
        if base.geolocation().is_none()
            && let Some(geo) = self.effective_geolocation()
        {
            builder = builder.geolocation(geo.latitude, geo.longitude, geo.accuracy);
        }
        if base.platform().is_none()
            && let Some(platform) = self.effective_platform()
        {
            builder = builder.platform(platform);
        }
        if base.proxy().is_none()
            && let Some(proxy) = self.effective_proxy()
        {
            builder = builder.proxy(proxy);
        }
        if let Some(policy) = self.webrtc_policy() {
            builder = builder.webrtc_policy(policy.into());
        }
        if base.worker_overrides().is_none()
            && let Some(fp) = &self.fingerprint
        {
            builder = builder.worker_overrides(worker_overrides_for_fingerprint(fp));
        }
        let worker_script = self.bundle.worker_script();
        if !worker_script.is_empty() {
            builder = builder.worker_init_script(worker_script);
        }
        if self.should_strip_client_hints() {
            builder = builder.fallback_intercept_rule(client_hints_strip_rule());
        }
        builder
    }

    #[cfg(test)]
    pub(crate) fn target_browser_family(&self) -> seleniumbase_rs::plugin_api::BrowserFamily {
        self.fingerprint.as_ref().map_or(
            seleniumbase_rs::plugin_api::BrowserFamily::Chromium,
            family_for_fingerprint,
        )
    }
}
