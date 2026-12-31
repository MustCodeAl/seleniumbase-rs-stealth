use std::sync::Mutex;

use seleniumbase_rs::plugin_api::{
    BrowserHandle, Capability, HostScope, LaunchSettings, PageHandle, Plugin, PluginSet,
    Requirements, Result as PluginResult, WebRtcPolicy as ApiWebRtcPolicy, async_trait,
};
use serde_json::Value;

use super::launch::to_api_webrtc_policy;
use super::*;
use crate::client::evasions::{CREDENTIAL_HEADER_METHOD, raw_overrides};
use crate::client::providers::{EvasionContext, session_registry};
use crate::client::script::StealthScriptOptions;
use crate::identity::fingerprint::{
    BrowserType, ColorScheme, FingerprintGenerator, ProxyConfig, Spoof, WebRtcPolicy,
};
use crate::sync::locked;

fn methods(identity: &StealthPlan) -> Vec<&str> {
    identity
        .tab_commands()
        .iter()
        .map(|(m, _)| m.as_str())
        .collect()
}

#[test]
fn the_script_comes_first_then_the_network_domain_then_the_overrides() {
    let identity = StealthPlan::new(&Fingerprint::randomized(OsType::Windows, 7));
    let methods = methods(&identity);

    assert_eq!(methods[0], "Page.addScriptToEvaluateOnNewDocument");
    assert_eq!(methods[1], "Network.enable");
    assert!(methods.contains(&"Network.setUserAgentOverride"));
    assert!(methods.contains(&"Emulation.setTimezoneOverride"));
    assert!(methods.contains(&"Emulation.setLocaleOverride"));
}

#[test]
fn the_script_is_the_sessions_and_leaves_plugins_and_connection_to_the_browser() {
    let fingerprint = Fingerprint::randomized(OsType::Windows, 7);
    let identity = StealthPlan::new(&fingerprint);

    let source = identity.tab_commands()[0].1["source"]
        .as_str()
        .expect("expected string value");
    assert_eq!(
        source,
        session_registry().bootstrap(&EvasionContext::new(&fingerprint))
    );
    let owned = regex::Regex::new(r"\b(?:plugins|mimeTypes|pdfViewerEnabled|connection)\b")
        .expect("valid test regex");
    assert_eq!(owned.find(source), None, "a name Chrome answers for itself");
}

#[test]
fn proxy_credentials_are_never_included_in_stealth_plan() {
    let proxy = ProxyConfig {
        r#type: "http".to_owned(),
        host: "proxy.example.com".to_owned(),
        port: 8080,
        username: Some("alice".to_owned()),
        password: Some("secret".to_owned()),
        save_traffic: false,
    };
    let fp = Fingerprint::builder()
        .proxy(Spoof::Value(proxy))
        .build()
        .expect("valid fingerprint");
    assert!(
        raw_overrides(&fp)
            .iter()
            .any(|(m, _)| m == CREDENTIAL_HEADER_METHOD)
    );
    let plan = StealthPlan::new(&fp);
    assert!(!methods(&plan).contains(&CREDENTIAL_HEADER_METHOD));
}

#[test]
fn with_fingerprint_preserves_caller_overrides() {
    let fp = Fingerprint::randomized(OsType::Windows, 42);
    let base = LaunchOptions::builder()
        .user_agent("Custom/1.0")
        .lang("fr-FR")
        .build()
        .expect("valid base options");
    let layered = base.with_fingerprint(&fp).expect("layers fingerprint");
    assert_eq!(layered.user_agent(), Some("Custom/1.0"));
    assert_eq!(layered.lang(), Some("fr-FR"));
    assert_eq!(layered.timezone(), fp.timezone().as_str());
    assert!(layered.plugins().names().contains(&STEALTH_HOOK_NAME));
}

#[test]
fn with_fingerprint_applies_fingerprint_defaults_when_unset() {
    let fp = Fingerprint::randomized(OsType::Macos, 13);
    let layered = LaunchOptions::default()
        .with_fingerprint(&fp)
        .expect("layers fingerprint");
    assert_eq!(layered.user_agent(), fp.user_agent().as_str());
    assert_eq!(layered.lang(), fp.locale().as_str());
    assert_eq!(layered.timezone(), fp.timezone().as_str());
}

#[test]
fn stealth_layer_initializes_from_fingerprint_profile_and_generated() {
    let fp = Fingerprint::randomized(OsType::Windows, 123);
    let layer = StealthLayer::new(fp);
    assert!(layer.bundle().script().contains("navigator"));
    assert!(layer.fingerprint().is_some());
    assert!(layer.profile().is_some());
    assert!(layer.plan().is_some());

    let rand_layer = StealthLayer::randomized(456);
    assert!(rand_layer.bundle().script().contains("webdriver"));

    let layered_opts = LaunchOptions::default()
        .with_stealth(&rand_layer)
        .expect("layers stealth");
    assert!(layered_opts.plugins().names().contains(&STEALTH_HOOK_NAME));
    assert!(layered_opts.user_agent().is_some());

    let layered_cfg = BrowserConfig::default()
        .with_stealth(&rand_layer)
        .expect("layers browser config");
    assert!(layered_cfg.browser.user_agent.is_some());
}

#[test]
fn stealth_launch_hook_passes_capability_checks_and_sets_clean_args() {
    let layer = StealthLayer::randomized_for(OsType::Macos, 77);
    let hook = StealthLaunchHook::from_layer(layer);
    let meta = hook.metadata();
    assert!(meta.capabilities.covers(&Capability::LaunchArgs));
    assert!(meta.capabilities.covers(&Capability::LaunchNetwork));
    assert!(
        meta.capabilities
            .covers(&Capability::PageScript(HostScope::Everywhere))
    );
    assert!(meta.capabilities.covers(&Capability::Cdp("Network".into())));
    assert!(
        meta.capabilities
            .covers(&Capability::Cdp("Emulation".into()))
    );
    assert!(meta.capabilities.covers(&Capability::Cdp("Page".into())));

    let set = PluginSet::new().with(hook).expect("valid hook set");
    let mut settings = LaunchSettings::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(set.before_launch(&mut settings))
        .expect("before_launch passes capability checks");

    assert!(
        settings
            .args
            .iter()
            .any(|a| a == "--disable-blink-features=AutomationControlled")
    );
    assert!(
        !settings
            .prefs
            .contains_key("plugins.always_open_pdf_externally")
    );
    assert!(settings.args.iter().any(|a| a.starts_with("--user-agent=")));
    let lang_arg = settings
        .args
        .iter()
        .find(|a| a.starts_with("--lang="))
        .expect("--lang arg present");
    assert!(!lang_arg.contains(','), "single tag only: {lang_arg}");
    assert!(!lang_arg.contains(";q="), "no q-values: {lang_arg}");
    assert!(settings.webrtc_policy.is_some());
}

#[test]
fn stealth_layer_from_profile_script_options_and_webrtc_mapping() {
    struct RecordingTarget(std::sync::Mutex<Vec<String>>);
    impl PageScriptTarget for RecordingTarget {
        fn add_init_script(
            &self,
            script: &str,
        ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send {
            self.0
                .lock()
                .expect("test mutex is not poisoned")
                .push(script.to_owned());
            std::future::ready(Ok(()))
        }
    }

    let profile = ProfileFingerprint {
        user_agent: Some("CustomUA/1.0".to_owned()),
        languages: vec!["fr-FR;q=0.9".to_owned()],
        screen_width: Some(1280),
        screen_height: Some(720),
        webrtc_policy: Some(WebRtcPolicy::PublicInterfaceOnly),
        ..ProfileFingerprint::default()
    };

    let layer =
        StealthLayer::from_profile(profile).with_script_options(&StealthScriptOptions::minimal());
    assert!(layer.fingerprint().is_some());
    assert!(layer.plan().is_some());
    assert!(layer.profile().is_some());

    let hook = StealthLaunchHook::from_layer(layer.clone());
    assert_eq!(hook.requirements(), Requirements::empty());
    assert!(hook.per_launch().is_some());

    let mut launch = LaunchSettings::default();
    launch
        .args
        .push("--disable-blink-features=AutomationControlled".to_owned());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(hook.before_launch(&mut launch))
        .expect("before_launch");
    assert_eq!(
        launch
            .args
            .iter()
            .filter(|a| *a == "--disable-blink-features=AutomationControlled")
            .count(),
        1
    );
    assert!(launch.args.iter().any(|a| a == "--user-agent=CustomUA/1.0"));
    assert!(launch.args.iter().any(|a| a == "--lang=fr-FR"));
    assert!(
        launch
            .args
            .iter()
            .any(|a| a.starts_with("--window-size=1280,"))
    );
    assert_eq!(
        launch.webrtc_policy,
        Some(ApiWebRtcPolicy::DefaultPublicInterfaceOnly)
    );

    assert_eq!(
        to_api_webrtc_policy(WebRtcPolicy::DisableNonProxiedUdp),
        ApiWebRtcPolicy::DisableNonProxiedUdp
    );
    assert_eq!(
        to_api_webrtc_policy(WebRtcPolicy::PublicAndPrivateInterfaces),
        ApiWebRtcPolicy::DefaultPublicAndPrivateInterfaces
    );

    let target = RecordingTarget(std::sync::Mutex::new(Vec::new()));
    rt.block_on(layer.inject_script(&target))
        .expect("inject_script");
    assert_eq!(
        target.0.lock().expect("test mutex is not poisoned").len(),
        1
    );
}

#[test]
fn page_and_base_case_ext_execute_protocol_commands_on_mocked_page() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
        let page = browser.default_page().await.expect("mock page");

        let generated = FingerprintGenerator::new(77).os(OsType::Windows).generate();
        let bundle = StealthScriptBundle::from_generated(&generated);
        let layer = StealthLayer::from_generated(generated.clone());

        page.apply_stealth(&bundle).await.expect("apply_stealth");
        page.apply_profile(&generated.profile)
            .await
            .expect("apply_profile");
        page.apply_fingerprint(&generated.fingerprint)
            .await
            .expect("apply_fingerprint");
        page.apply_generated(&generated)
            .await
            .expect("apply_generated");
        page.apply_stealth_layer(&layer)
            .await
            .expect("apply_stealth_layer");

        let injected = mock.calls_to("Page.addScriptToEvaluateOnNewDocument");
        assert!(
            injected
                .iter()
                .filter(|c| c.params["source"] == bundle.script())
                .count()
                >= 3
        );
        assert!(injected.len() >= 5);

        #[cfg(feature = "webdriver")]
        {
            let session = seleniumbase_rs::BrowserSession::attach_page(page);
            let sb = BaseCase::with_session(BrowserConfig::default(), session);
            sb.apply_stealth(&bundle)
                .await
                .expect("base_case apply_stealth");
            sb.apply_profile(&generated.profile)
                .await
                .expect("base_case apply_profile");
            sb.apply_fingerprint(&generated.fingerprint)
                .await
                .expect("base_case apply_fingerprint");
            sb.apply_generated(&generated)
                .await
                .expect("base_case apply_generated");
            sb.apply_stealth_layer(&layer)
                .await
                .expect("base_case apply_stealth_layer");
        }
    });
}

#[test]
fn apply_stealth_layer_injects_bundle_once_without_duplicate_plan_init_script() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
        let page = browser.default_page().await.expect("mock page");
        let generated = FingerprintGenerator::new(91).os(OsType::Windows).generate();
        let layer = StealthLayer::from_generated(generated);

        let before = mock.calls_to("Page.addScriptToEvaluateOnNewDocument").len();

        page.apply_stealth_layer(&layer)
            .await
            .expect("apply_stealth_layer");

        let all_injected = mock.calls_to("Page.addScriptToEvaluateOnNewDocument");
        let injected = &all_injected[before..];
        assert_eq!(
            injected.len(),
            1,
            "expected a single init script registration for StealthLayer, got {}",
            injected.len()
        );
        assert_eq!(injected[0].params["source"], layer.bundle().script());
        assert_eq!(mock.calls_to("Network.enable").len(), 1);
        assert_eq!(mock.calls_to("Network.setUserAgentOverride").len(), 1);
    });
}

#[test]
fn firefox_and_safari_launch_hooks_respect_engine_capabilities() {
    use seleniumbase_rs::plugin_api::{Engine, HostInfo, LaunchContext, PluginError};

    struct RecordingPage {
        scripts: std::sync::Mutex<Vec<String>>,
        cdp_calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl PageHandle for RecordingPage {
        fn engine(&self) -> Engine {
            Engine::WebDriver
        }

        async fn send(&self, method: &str, _params: Value) -> PluginResult<Value> {
            self.cdp_calls
                .lock()
                .expect("test mutex is not poisoned")
                .push(method.to_owned());
            Err(PluginError::unsupported("cdp"))
        }

        async fn add_init_script(&self, source: &str) -> PluginResult<()> {
            self.scripts
                .lock()
                .expect("test mutex is not poisoned")
                .push(source.to_owned());
            Ok(())
        }

        async fn evaluate(&self, _expression: &str) -> PluginResult<Value> {
            Ok(Value::Null)
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let mut ff_base = BrowserConfig::default();
    ff_base.browser.kind = Browser::Firefox;
    let ff_fp = Fingerprint::firefox_desktop();
    let ff_cfg = ff_base
        .with_fingerprint(&ff_fp)
        .expect("layers firefox fingerprint");
    assert!(ff_cfg.session.bidi, "Firefox stealth auto-enables BiDi");
    ff_cfg
        .plugins
        .set()
        .check_with(
            &LaunchContext {
                engine: Engine::WebDriver,
                family: BrowserFamily::Firefox,
                headless: true,
                connecting: false,
            },
            &HostInfo::webdriver_firefox_bidi(),
        )
        .expect("Firefox WebDriver BiDi host accepts Firefox stealth hook");

    let ff_meta =
        StealthLaunchHook::for_browser_fingerprint(ff_fp.clone(), Browser::Firefox).metadata();
    assert!(ff_meta.capabilities.covers(&Capability::Bidi("emulation")));
    assert!(ff_meta.capabilities.covers(&Capability::Bidi("session")));

    let mut ff_launch = LaunchSettings::default();
    ff_launch.set_family(BrowserFamily::Firefox);
    rt.block_on(ff_cfg.plugins.set().before_launch(&mut ff_launch))
        .expect("firefox before_launch");
    assert!(ff_launch.args.is_empty(), "no Chromium flags on Firefox");
    assert!(
        ff_launch.webrtc_policy.is_none(),
        "no Chromium webrtc switch on Firefox"
    );
    assert_eq!(
        ff_launch.prefs.get("dom.webdriver.enabled"),
        Some(&Value::Bool(false))
    );
    assert!(ff_launch.prefs.contains_key("general.useragent.override"));
    assert!(ff_launch.prefs.contains_key("intl.accept_languages"));
    assert_eq!(
        ff_launch.prefs.get("general.platform.override"),
        Some(&Value::String("Win32".to_owned()))
    );
    assert_eq!(
        ff_launch.prefs.get("general.oscpu.override"),
        Some(&Value::String("Windows NT 10.0; Win64; x64".to_owned()))
    );
    assert_eq!(
        ff_launch.prefs.get("general.buildID.override"),
        Some(&Value::String("20181001000000".to_owned()))
    );
    assert!(
        !ff_launch
            .prefs
            .contains_key("privacy.globalprivacycontrol.enabled")
    );
    let gpc_ff_fp = Fingerprint::firefox_desktop()
        .to_builder()
        .global_privacy_control(true)
        .build()
        .expect("firefox gpc fingerprint");
    let mut gpc_ff_base = BrowserConfig::default();
    gpc_ff_base.browser.kind = Browser::Firefox;
    let gpc_ff_cfg = gpc_ff_base
        .with_fingerprint(&gpc_ff_fp)
        .expect("layers firefox gpc fingerprint");
    let mut gpc_ff_launch = LaunchSettings::default();
    rt.block_on(gpc_ff_cfg.plugins.set().before_launch(&mut gpc_ff_launch))
        .expect("firefox gpc before_launch");
    assert_eq!(
        gpc_ff_launch
            .prefs
            .get("privacy.globalprivacycontrol.enabled"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        ff_cfg.session.capabilities.get("moz:firefoxOptions"),
        Some(&json!({ "env": { "TZ": "America/New_York" } }))
    );

    let ff_page = RecordingPage {
        scripts: std::sync::Mutex::new(Vec::new()),
        cdp_calls: std::sync::Mutex::new(Vec::new()),
    };
    let ff_hook = StealthLaunchHook::for_browser_fingerprint(ff_fp, Browser::Firefox);
    rt.block_on(ff_hook.on_page_created(&ff_page))
        .expect("firefox on_page_created degrades cleanly when BiDi send is unsupported");
    assert_eq!(ff_page.scripts.lock().expect("scripts lock").len(), 1);
    let ff_calls = ff_page.cdp_calls.lock().expect("calls lock").clone();
    assert!(
        ff_calls
            .iter()
            .all(|method| method.starts_with("emulation.")),
        "Firefox must send only BiDi emulation.* calls, never Chromium CDP: {ff_calls:?}"
    );
    assert!(ff_calls.iter().any(|m| m == "emulation.setLocaleOverride"));
    assert!(
        ff_calls
            .iter()
            .any(|m| m == "emulation.setTimezoneOverride")
    );

    let mut safari_base = BrowserConfig::default();
    safari_base.browser.kind = Browser::Safari;
    let safari_fp = Fingerprint::safari_macos();
    let safari_cfg = safari_base
        .with_fingerprint(&safari_fp)
        .expect("layers safari fingerprint");
    assert!(!safari_cfg.session.bidi);
    safari_cfg
        .plugins
        .set()
        .check_with(
            &LaunchContext {
                engine: Engine::WebDriver,
                family: BrowserFamily::Safari,
                headless: false,
                connecting: false,
            },
            &HostInfo::webdriver(BrowserFamily::Safari),
        )
        .expect("Safari WebDriver host accepts Safari stealth hook");

    let mut safari_launch = LaunchSettings::default();
    rt.block_on(safari_cfg.plugins.set().before_launch(&mut safari_launch))
        .expect("safari before_launch");
    assert!(safari_launch.args.is_empty());
    assert!(safari_launch.prefs.is_empty());
    assert!(safari_launch.webrtc_policy.is_none());

    let safari_page = RecordingPage {
        scripts: std::sync::Mutex::new(Vec::new()),
        cdp_calls: std::sync::Mutex::new(Vec::new()),
    };
    let safari_hook = StealthLaunchHook::for_browser_fingerprint(safari_fp, Browser::Safari);
    rt.block_on(safari_hook.on_page_created(&safari_page))
        .expect("safari on_page_created");
    assert_eq!(
        safari_page
            .scripts
            .lock()
            .expect("test mutex is not poisoned")
            .len(),
        1
    );
    assert!(
        safari_page
            .cdp_calls
            .lock()
            .expect("test mutex is not poisoned")
            .is_empty()
    );

    for browser in [
        Browser::Vivaldi,
        Browser::Brave,
        Browser::Edge,
        Browser::Opera,
    ] {
        assert_eq!(family_for_browser(browser), BrowserFamily::Chromium);
    }
}

#[test]
fn stealth_launch_hook_adapts_unpinned_version_from_live_browser_and_respects_pinned() {
    use seleniumbase_rs::plugin_api::{Engine, PluginError};

    struct FakeBrowser {
        version: Value,
    }

    #[async_trait]
    impl BrowserHandle for FakeBrowser {
        fn engine(&self) -> Engine {
            Engine::Cdp
        }

        fn family(&self) -> BrowserFamily {
            BrowserFamily::Chromium
        }

        async fn send(&self, method: &str, _params: Value) -> PluginResult<Value> {
            if method == "Browser.getVersion" {
                Ok(self.version.clone())
            } else {
                Err(PluginError::unsupported(method))
            }
        }
    }

    struct CapturingPage {
        scripts: Mutex<Vec<String>>,
        cdp_calls: Mutex<Vec<(String, Value)>>,
    }

    #[async_trait]
    impl PageHandle for CapturingPage {
        fn engine(&self) -> Engine {
            Engine::Cdp
        }

        async fn send(&self, method: &str, params: Value) -> PluginResult<Value> {
            locked(&self.cdp_calls).push((method.to_owned(), params));
            Ok(Value::Null)
        }

        async fn add_init_script(&self, source: &str) -> PluginResult<()> {
            locked(&self.scripts).push(source.to_owned());
            Ok(())
        }

        async fn evaluate(&self, _expression: &str) -> PluginResult<Value> {
            Ok(Value::Null)
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let browser = FakeBrowser {
        version: json!({
            "product": "Chrome/165.0.8250.3",
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
        }),
    };

    let unpinned_hook =
        StealthLaunchHook::for_browser_layer(StealthLayer::default(), Browser::Chrome);
    assert!(
        unpinned_hook
            .metadata()
            .capabilities
            .covers(&Capability::Cdp("Browser".into()))
    );
    let page = CapturingPage {
        scripts: Mutex::new(Vec::new()),
        cdp_calls: Mutex::new(Vec::new()),
    };
    rt.block_on(async {
        unpinned_hook
            .on_browser(&browser)
            .await
            .expect("on_browser aligns unpinned layer");
        unpinned_hook
            .on_page_created(&page)
            .await
            .expect("on_page_created applies aligned layer");
    });
    let cdp_calls = locked(&page.cdp_calls).clone();
    let ua_override = cdp_calls
        .iter()
        .find(|(method, _)| method == "Network.setUserAgentOverride")
        .expect("Network.setUserAgentOverride must be sent");
    let applied_ua = ua_override.1["userAgent"]
        .as_str()
        .expect("userAgent string");
    assert!(
        applied_ua.contains("Chrome/165.0.0.0"),
        "expected live Chrome 165 UA, got {applied_ua}"
    );
    let script = locked(&page.scripts).first().cloned().expect("init script");
    assert!(
        script.contains("165"),
        "init script should carry aligned major"
    );

    let pinned_fp = Fingerprint::randomized_with_major(OsType::Macos, 7, 150);
    let pinned_hook = StealthLaunchHook::for_browser_fingerprint(pinned_fp, Browser::Chrome);
    let pinned_page = CapturingPage {
        scripts: Mutex::new(Vec::new()),
        cdp_calls: Mutex::new(Vec::new()),
    };
    rt.block_on(async {
        pinned_hook
            .on_browser(&browser)
            .await
            .expect("on_browser respects pin");
        pinned_hook
            .on_page_created(&pinned_page)
            .await
            .expect("on_page_created applies pinned fp");
    });
    let pinned_calls = locked(&pinned_page.cdp_calls).clone();
    let pinned_ua = pinned_calls
        .iter()
        .find(|(method, _)| method == "Network.setUserAgentOverride")
        .and_then(|(_, params)| params["userAgent"].as_str())
        .expect("pinned userAgent");
    assert!(
        pinned_ua.contains("Chrome/150.0.0.0"),
        "explicitly pinned major must not be overwritten: {pinned_ua}"
    );
}

#[test]
fn page_apply_fingerprint_aligned_syncs_to_live_browser_version() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
        mock.reply(
            "Browser.getVersion",
            json!({ "product": "Chrome/160.0.8190.12" }),
        );
        let page = browser.default_page().await.expect("mock page");
        let detected = page
            .detect_browser_version()
            .await
            .expect("detect version")
            .expect("parsed version");
        assert_eq!(detected.major, 160);
        assert_eq!(detected.full.as_deref(), Some("160.0.8190.12"));

        let preset = Fingerprint::macos_desktop();
        let applied = page
            .apply_fingerprint_aligned(&preset)
            .await
            .expect("apply aligned");
        assert_eq!(applied.core_version(), Some(160));
        assert!(
            applied
                .user_agent()
                .as_str()
                .is_some_and(|ua| ua.contains("Chrome/160.0.0.0"))
        );

        let minimal = StealthLayer::minimal(OsType::Macos, 11)
            .align_to_browser_version("Chrome/165.0.8250.3");
        assert_eq!(
            minimal.fingerprint().and_then(Fingerprint::core_version),
            Some(165)
        );
    });
}

#[test]
fn mobile_persona_disables_browser_pdf_viewer_at_launch() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let android = Fingerprint::android_mobile();
    let chrome_hook = StealthLaunchHook::for_browser_fingerprint(android.clone(), Browser::Chrome);
    assert!(
        chrome_hook
            .metadata()
            .capabilities
            .covers(&Capability::LaunchPrefs)
    );
    let chrome_set = PluginSet::new()
        .with_trusted(chrome_hook, &[Capability::Cdp("Browser".into())])
        .expect("trusted chrome hook");
    let mut chrome_launch = LaunchSettings::default();
    rt.block_on(chrome_set.before_launch(&mut chrome_launch))
        .expect("chrome before_launch");
    assert_eq!(
        chrome_launch
            .prefs
            .get("plugins.always_open_pdf_externally"),
        Some(&Value::Bool(true))
    );

    let ff_hook = StealthLaunchHook::for_browser_fingerprint(android, Browser::Firefox);
    let ff_set = PluginSet::new().with(ff_hook).expect("firefox hook");
    let mut ff_launch = LaunchSettings::default();
    rt.block_on(ff_set.before_launch(&mut ff_launch))
        .expect("firefox before_launch");
    assert_eq!(
        ff_launch.prefs.get("pdfjs.disabled"),
        Some(&Value::Bool(true))
    );
}

#[test]
fn spoof_off_client_hints_installs_fallback_strip_rules_on_launch() {
    let firefox_layer = StealthLayer::new(Fingerprint::firefox_desktop());
    assert_eq!(firefox_layer.client_hints_strip_rules().len(), 1);
    let ff_opts = LaunchOptions::default()
        .with_stealth(&firefox_layer)
        .expect("firefox launch options");
    assert_eq!(ff_opts.fallback_intercept_rules().len(), 1);
    assert!(ff_opts.intercept_new_tabs());

    let ff_fp_opts = LaunchOptions::default()
        .with_fingerprint(&Fingerprint::firefox_desktop())
        .expect("firefox fingerprint launch options");
    assert_eq!(ff_fp_opts.fallback_intercept_rules().len(), 1);

    let chrome_layer = StealthLayer::new(Fingerprint::windows_desktop());
    assert!(chrome_layer.client_hints_strip_rules().is_empty());
    let chrome_opts = LaunchOptions::default()
        .with_stealth(&chrome_layer)
        .expect("chrome launch options");
    assert!(chrome_opts.fallback_intercept_rules().is_empty());
}

#[test]
fn firefox_prefs_cover_platform_oscpu_build_id_geo_color_scheme_and_user_overrides() {
    use crate::identity::fingerprint::{ColorGamut, Geolocation, MediaFeatures};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let mut dark_media = MediaFeatures::new(ColorGamut::Srgb);
    dark_media.color_scheme = ColorScheme::Dark;
    let fp_dark = Fingerprint::firefox_desktop()
        .to_builder()
        .os_type(OsType::Linux)
        .platform("Linux x86_64")
        .oscpu("Linux x86_64")
        .build_id("20181001000000")
        .geolocation(Geolocation::new(52.52, 13.405).accuracy(15.0))
        .media_features(dark_media)
        .build()
        .expect("firefox dark fingerprint");

    let mut launch = LaunchSettings::default();
    let hook = StealthLaunchHook::for_browser_fingerprint(fp_dark.clone(), Browser::Firefox);
    rt.block_on(hook.before_launch(&mut launch))
        .expect("before_launch");
    assert_eq!(
        launch.prefs.get("general.platform.override"),
        Some(&Value::String("Linux x86_64".to_owned()))
    );
    assert_eq!(
        launch.prefs.get("general.oscpu.override"),
        Some(&Value::String("Linux x86_64".to_owned()))
    );
    assert_eq!(
        launch.prefs.get("general.buildID.override"),
        Some(&Value::String("20181001000000".to_owned()))
    );
    assert_eq!(launch.prefs.get("geo.enabled"), Some(&Value::Bool(true)));
    assert_eq!(
        launch.prefs.get("geo.prompt.testing"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        launch.prefs.get("geo.prompt.testing.allow"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        launch
            .prefs
            .get("layout.css.prefers-color-scheme.content-override"),
        Some(&Value::from(0_i64))
    );

    let mut custom_launch = LaunchSettings::default();
    custom_launch.prefs.insert(
        "general.platform.override".to_owned(),
        Value::String("CustomPlatform".to_owned()),
    );
    custom_launch.prefs.insert(
        "layout.css.prefers-color-scheme.content-override".to_owned(),
        Value::from(1_i64),
    );
    rt.block_on(hook.before_launch(&mut custom_launch))
        .expect("before_launch preserves caller prefs");
    assert_eq!(
        custom_launch.prefs.get("general.platform.override"),
        Some(&Value::String("CustomPlatform".to_owned()))
    );
    assert_eq!(
        custom_launch
            .prefs
            .get("layout.css.prefers-color-scheme.content-override"),
        Some(&Value::from(1_i64))
    );

    for (scheme, expected_pref) in [
        (ColorScheme::Light, 1_i64),
        (ColorScheme::NoPreference, 2_i64),
    ] {
        let mut media = MediaFeatures::new(ColorGamut::Srgb);
        media.color_scheme = scheme;
        let fp = Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Macos)
            .platform("MacIntel")
            .geolocation(Spoof::Off)
            .media_features(media)
            .build()
            .expect("firefox fingerprint without build_id");
        let mut prefs_launch = LaunchSettings::default();
        let scheme_hook = StealthLaunchHook::for_browser_fingerprint(fp, Browser::Firefox);
        rt.block_on(scheme_hook.before_launch(&mut prefs_launch))
            .expect("before_launch");
        assert!(!prefs_launch.prefs.contains_key("general.buildID.override"));
        assert_eq!(
            prefs_launch.prefs.get("general.oscpu.override"),
            Some(&Value::String("Intel Mac OS X 10.15".to_owned()))
        );
        assert_eq!(
            prefs_launch.prefs.get("geo.enabled"),
            Some(&Value::Bool(false))
        );
        assert!(!prefs_launch.prefs.contains_key("geo.prompt.testing"));
        assert_eq!(
            prefs_launch
                .prefs
                .get("layout.css.prefers-color-scheme.content-override"),
            Some(&Value::from(expected_pref))
        );
    }

    let profile = ProfileFingerprint {
        os: Some(OsType::Linux),
        browser: Some(BrowserType::Firefox),
        platform: Some("Linux x86_64".to_owned()),
        oscpu: Some("Linux x86_64".to_owned()),
        build_id: Some("20181001000000".to_owned()),
        color_scheme: Some(ColorScheme::Dark),
        ..ProfileFingerprint::default()
    };
    let layer_hook =
        StealthLaunchHook::for_browser_layer(StealthLayer::from_profile(profile), Browser::Firefox);
    let mut layer_launch = LaunchSettings::default();
    rt.block_on(layer_hook.before_launch(&mut layer_launch))
        .expect("layer before_launch");
    assert_eq!(
        layer_launch.prefs.get("general.platform.override"),
        Some(&Value::String("Linux x86_64".to_owned()))
    );
    assert_eq!(
        layer_launch.prefs.get("general.oscpu.override"),
        Some(&Value::String("Linux x86_64".to_owned()))
    );
    assert_eq!(
        layer_launch.prefs.get("general.buildID.override"),
        Some(&Value::String("20181001000000".to_owned()))
    );
    assert_eq!(
        layer_launch
            .prefs
            .get("layout.css.prefers-color-scheme.content-override"),
        Some(&Value::from(0_i64))
    );
}

#[test]
fn firefox_tz_env_propagation_sets_moz_firefox_options_env_and_respects_overrides() {
    use seleniumbase_rs::browser::options::CapabilityOverrides;

    let mut ff_base = BrowserConfig::default();
    ff_base.browser.kind = Browser::Firefox;
    let ff_fp = Fingerprint::firefox_desktop()
        .to_builder()
        .timezone("Europe/Berlin")
        .build()
        .expect("firefox berlin fp");
    let ff_cfg = ff_base
        .with_fingerprint(&ff_fp)
        .expect("firefox with_fingerprint");
    assert_eq!(ff_cfg.browser.timezone.as_deref(), Some("Europe/Berlin"));
    assert_eq!(
        ff_cfg.session.capabilities.get("moz:firefoxOptions"),
        Some(&json!({ "env": { "TZ": "Europe/Berlin" } }))
    );

    let mut with_sibling_env = BrowserConfig::default();
    with_sibling_env.browser.kind = Browser::Firefox;
    with_sibling_env.session.capabilities =
        CapabilityOverrides::from_text(r#"{"moz:firefoxOptions":{"env":{"MOZ_LOG":"timestamp"}}}"#)
            .expect("sibling env capabilities");
    let tokyo_layer = StealthLayer::new(
        Fingerprint::firefox_desktop()
            .to_builder()
            .timezone("Asia/Tokyo")
            .build()
            .expect("tokyo fp"),
    );
    let layered = with_sibling_env
        .with_stealth(&tokyo_layer)
        .expect("firefox with_stealth");
    assert_eq!(
        layered.session.capabilities.get("moz:firefoxOptions"),
        Some(&json!({ "env": { "MOZ_LOG": "timestamp", "TZ": "Asia/Tokyo" } }))
    );

    let mut explicit_env = BrowserConfig::default();
    explicit_env.browser.kind = Browser::Firefox;
    explicit_env.session.capabilities =
        CapabilityOverrides::from_text(r#"{"moz:firefoxOptions":{"env":{"TZ":"UTC"}}}"#)
            .expect("explicit tz capabilities");
    let kept_env = explicit_env
        .with_fingerprint(&ff_fp)
        .expect("preserves explicit TZ");
    assert_eq!(
        kept_env.session.capabilities.get("moz:firefoxOptions"),
        Some(&json!({ "env": { "TZ": "UTC" } }))
    );

    let mut explicit_cfg_tz = BrowserConfig::default();
    explicit_cfg_tz.browser.kind = Browser::Firefox;
    explicit_cfg_tz.browser.timezone = Some("America/Chicago".to_owned());
    let kept_cfg_tz = explicit_cfg_tz
        .with_fingerprint(&ff_fp)
        .expect("preserves config timezone");
    assert_eq!(
        kept_cfg_tz.browser.timezone.as_deref(),
        Some("America/Chicago")
    );
    assert_eq!(
        kept_cfg_tz.session.capabilities.get("moz:firefoxOptions"),
        Some(&json!({ "env": { "TZ": "America/Chicago" } }))
    );

    for browser in [Browser::Chrome, Browser::Safari] {
        let mut cfg = BrowserConfig::default();
        cfg.browser.kind = browser;
        let applied = cfg
            .with_fingerprint(&ff_fp)
            .expect("non-firefox with_fingerprint");
        assert!(
            applied
                .session
                .capabilities
                .get("moz:firefoxOptions")
                .is_none(),
            "{browser:?} must not set moz:firefoxOptions"
        );
    }

    let params: crate::identity::profile_payloads::ProfileParams = serde_json::from_value(json!({
        "name": "FirefoxParis",
        "browser_type": "firefox",
        "os_type": "linux",
        "parameters": {
            "flags": {
                "timezone": "Europe/Paris"
            }
        }
    }))
    .expect("firefox profile params");
    let profile_cfg = params.to_browser_config("http://localhost:4444");
    assert_eq!(profile_cfg.browser.kind, Browser::Firefox);
    assert!(profile_cfg.session.bidi);
    assert_eq!(
        profile_cfg.browser.timezone.as_deref(),
        Some("Europe/Paris")
    );
    assert_eq!(
        profile_cfg.session.capabilities.get("moz:firefoxOptions"),
        Some(&json!({ "env": { "TZ": "Europe/Paris" } }))
    );
}

#[test]
fn cross_layer_cdp_metadata_client_hints_stripping_worker_lang_and_firefox_prefs() {
    use crate::client::apply::plan::worker_overrides_for_fingerprint;
    use crate::client::evasions::safe_cdp_overrides;
    use crate::identity::fingerprint::MediaFeatures;

    // Non-Chromium and iOS personas strip Client Hints even when client_hints is Spoof::Natural.
    let natural_ff = Fingerprint::builder()
        .browser_type(BrowserType::Firefox)
        .os_type(OsType::Windows)
        .build()
        .expect("natural firefox fp");
    assert!(StealthLayer::new(natural_ff).should_strip_client_hints());

    let natural_ios = Fingerprint::builder()
        .os_type(OsType::Ios)
        .browser_type(BrowserType::MobileSafari)
        .build()
        .expect("natural ios fp");
    assert!(StealthLayer::new(natural_ios).should_strip_client_hints());

    let natural_chrome = Fingerprint::builder()
        .os_type(OsType::Windows)
        .browser_type(BrowserType::Chromium)
        .build()
        .expect("natural chrome fp");
    assert!(!StealthLayer::new(natural_chrome).should_strip_client_hints());

    // Worker overrides carry full accept_languages rather than collapsing to bare locale.
    let de_fp = Fingerprint::windows_desktop()
        .to_builder()
        .locale("de-DE")
        .languages("de-DE,de,en-US")
        .accept_languages("de-DE,de;q=0.9,en-US;q=0.8")
        .build()
        .expect("german fp");
    let worker_ov = worker_overrides_for_fingerprint(&de_fp);
    let worker_ov_debug = format!("{worker_ov:?}");
    assert!(
        worker_ov_debug.contains("de-DE,de;q=0.9,en-US;q=0.8"),
        "expected full accept_languages in worker overrides: {worker_ov_debug}"
    );
    assert!(
        worker_ov_debug.contains("locale: Some(\"de-DE\")"),
        "expected locale in worker overrides: {worker_ov_debug}"
    );
    let de_layer = StealthLayer::new(de_fp);
    assert_eq!(
        de_layer.effective_accept_languages().as_deref(),
        Some("de-DE,de;q=0.9,en-US;q=0.8")
    );

    // Android and iOS CDP metadata reports wow64=false, bitness/formFactors, and coarse/none media.
    let android_fallback = Fingerprint::android_mobile()
        .to_builder()
        .client_hints(Spoof::Natural)
        .build()
        .expect("android fallback fp");
    let android_overrides: std::collections::HashMap<_, _> =
        safe_cdp_overrides(&android_fallback).into_iter().collect();
    let ua_meta = &android_overrides["Network.setUserAgentOverride"]["userAgentMetadata"];
    assert_eq!(ua_meta["wow64"], json!(false));
    assert_eq!(ua_meta["bitness"], json!(""));
    assert_eq!(ua_meta["formFactors"], json!(["Mobile"]));

    let android_explicit = Fingerprint::randomized(OsType::Android, 11);
    let explicit_overrides: std::collections::HashMap<_, _> =
        safe_cdp_overrides(&android_explicit).into_iter().collect();
    let explicit_meta = &explicit_overrides["Network.setUserAgentOverride"]["userAgentMetadata"];
    assert_eq!(explicit_meta["wow64"], json!(false));
    assert_eq!(explicit_meta["formFactors"], json!(["Mobile"]));
    let media_features = explicit_overrides["Emulation.setEmulatedMedia"]["features"]
        .as_array()
        .expect("emulated media array");
    assert!(
        media_features
            .iter()
            .any(|f| f["name"] == "pointer" && f["value"] == "coarse")
    );
    assert!(
        media_features
            .iter()
            .any(|f| f["name"] == "hover" && f["value"] == "none")
    );

    // StealthPlan keeps plugins/connection masks in init_script and worker_script for non-Chromium/mobile.
    let android_plan = StealthPlan::new(&android_explicit);
    assert!(android_plan.init_script().contains("emptyPlugins"));
    let ff_plan = StealthPlan::new(&Fingerprint::firefox_desktop());
    assert!(ff_plan.init_script().contains("delete proto.connection"));
    assert!(ff_plan.worker_script().contains("delete proto.connection"));

    // Firefox launch prefs propagate do_not_track, global_privacy_control (true & false), and reduced_motion.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut reduced_mf = MediaFeatures::for_os(OsType::Linux);
    reduced_mf.reduced_motion = true;
    let ff_prefs_fp = Fingerprint::firefox_desktop()
        .to_builder()
        .os_type(OsType::Linux)
        .platform("Linux x86_64")
        .user_agent("Mozilla/5.0 (X11; Linux x86_64; rv:157.0) Gecko/20100101 Firefox/157.0")
        .do_not_track("1")
        .global_privacy_control(false)
        .media_features(reduced_mf)
        .build()
        .expect("firefox prefs fp");
    let hook = StealthLaunchHook::for_browser_fingerprint(ff_prefs_fp, Browser::Firefox);
    let mut launch = LaunchSettings::default();
    rt.block_on(hook.before_launch(&mut launch))
        .expect("firefox prefs before_launch");
    assert_eq!(
        launch.prefs.get("privacy.donottrackheader.enabled"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        launch.prefs.get("privacy.globalprivacycontrol.enabled"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        launch.prefs.get("ui.prefersReducedMotion"),
        Some(&Value::from(1_i64))
    );
}

#[test]
fn firefox_on_browser_aligns_unpinned_version_and_respects_pin_and_fallbacks() {
    use seleniumbase_rs::plugin_api::{Engine, PluginError};

    struct FakeFirefoxBrowser {
        session_status: Option<Value>,
        get_version: Option<Value>,
    }

    #[async_trait]
    impl BrowserHandle for FakeFirefoxBrowser {
        fn engine(&self) -> Engine {
            Engine::WebDriver
        }

        fn family(&self) -> BrowserFamily {
            BrowserFamily::Firefox
        }

        async fn send(&self, method: &str, _params: Value) -> PluginResult<Value> {
            match method {
                "session.status" => self
                    .session_status
                    .clone()
                    .ok_or_else(|| PluginError::unsupported(method)),
                "Browser.getVersion" => self
                    .get_version
                    .clone()
                    .ok_or_else(|| PluginError::unsupported(method)),
                _ => Err(PluginError::unsupported(method)),
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let status_browser = FakeFirefoxBrowser {
        session_status: Some(json!({
            "capabilities": { "browserName": "firefox", "browserVersion": "159.0.2" }
        })),
        get_version: None,
    };
    let hook = StealthLaunchHook::for_browser_fingerprint(
        Fingerprint::firefox_desktop(),
        Browser::Firefox,
    );
    rt.block_on(hook.on_browser(&status_browser))
        .expect("firefox on_browser via session.status");
    let mut launch = LaunchSettings::default();
    rt.block_on(hook.before_launch(&mut launch))
        .expect("before_launch after align");
    let aligned_ua = launch
        .prefs
        .get("general.useragent.override")
        .and_then(Value::as_str)
        .expect("aligned UA pref");
    assert!(
        aligned_ua.contains("Firefox/159.0") && aligned_ua.contains("rv:159.0"),
        "expected Firefox 159 UA, got {aligned_ua}"
    );

    let fallback_browser = FakeFirefoxBrowser {
        session_status: None,
        get_version: Some(json!({ "browserVersion": "160.0" })),
    };
    let layer_hook = StealthLaunchHook::for_browser_layer(
        StealthLayer::new(Fingerprint::firefox_desktop()),
        Browser::Firefox,
    );
    rt.block_on(layer_hook.on_browser(&fallback_browser))
        .expect("firefox on_browser fallback");
    let mut fallback_launch = LaunchSettings::default();
    rt.block_on(layer_hook.before_launch(&mut fallback_launch))
        .expect("before_launch after fallback align");
    let fallback_ua = fallback_launch
        .prefs
        .get("general.useragent.override")
        .and_then(Value::as_str)
        .expect("fallback UA pref");
    assert!(
        fallback_ua.contains("Firefox/160.0"),
        "expected Firefox 160 UA, got {fallback_ua}"
    );

    let pinned_hook = StealthLaunchHook::for_browser_fingerprint(
        Fingerprint::firefox_desktop().align_to_major(155),
        Browser::Firefox,
    );
    rt.block_on(pinned_hook.on_browser(&status_browser))
        .expect("pinned firefox on_browser");
    let mut pinned_launch = LaunchSettings::default();
    rt.block_on(pinned_hook.before_launch(&mut pinned_launch))
        .expect("pinned before_launch");
    let pinned_ua = pinned_launch
        .prefs
        .get("general.useragent.override")
        .and_then(Value::as_str)
        .expect("pinned UA pref");
    assert!(
        pinned_ua.contains("Firefox/155.0"),
        "pinned major must not be overwritten: {pinned_ua}"
    );

    let unavailable = FakeFirefoxBrowser {
        session_status: None,
        get_version: None,
    };
    let untouched_hook = StealthLaunchHook::for_browser_fingerprint(
        Fingerprint::firefox_desktop(),
        Browser::Firefox,
    );
    rt.block_on(untouched_hook.on_browser(&unavailable))
        .expect("unavailable browser channel degrades cleanly");
    let mut untouched_launch = LaunchSettings::default();
    rt.block_on(untouched_hook.before_launch(&mut untouched_launch))
        .expect("untouched before_launch");
    let untouched_ua = untouched_launch
        .prefs
        .get("general.useragent.override")
        .and_then(Value::as_str)
        .expect("preset UA pref");
    assert!(
        untouched_ua.contains("Firefox/157.0"),
        "preset major should stay intact: {untouched_ua}"
    );
}

#[test]
fn firefox_on_page_created_wires_bidi_emulation_overrides_and_degrades_gracefully() {
    use crate::identity::fingerprint::Geolocation;
    use seleniumbase_rs::plugin_api::{Engine, PluginError};

    struct FakeBidiPage {
        scripts: Mutex<Vec<String>>,
        calls: Mutex<Vec<(String, Value)>>,
        fail_method: Option<&'static str>,
    }

    #[async_trait]
    impl PageHandle for FakeBidiPage {
        fn engine(&self) -> Engine {
            Engine::WebDriver
        }

        async fn send(&self, method: &str, params: Value) -> PluginResult<Value> {
            locked(&self.calls).push((method.to_owned(), params));
            if self.fail_method == Some(method) {
                return Err(PluginError::other(format!("{method} unsupported")));
            }
            Ok(json!({}))
        }

        async fn add_init_script(&self, source: &str) -> PluginResult<()> {
            locked(&self.scripts).push(source.to_owned());
            Ok(())
        }

        async fn evaluate(&self, _expression: &str) -> PluginResult<Value> {
            Ok(Value::Null)
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let geo = Geolocation {
        latitude: 48.8566,
        longitude: 2.3522,
        accuracy: Some(25.0),
        altitude: Some(35.0),
    };
    let fp = Fingerprint::firefox_desktop()
        .to_builder()
        .geolocation(geo)
        .locale("fr-FR")
        .timezone("Europe/Paris")
        .build()
        .expect("firefox paris fp");

    for hook in [
        StealthLaunchHook::for_browser_fingerprint(fp.clone(), Browser::Firefox),
        StealthLaunchHook::for_browser_layer(StealthLayer::new(fp), Browser::Firefox),
    ] {
        let page = FakeBidiPage {
            scripts: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            fail_method: None,
        };
        rt.block_on(hook.on_page_created(&page))
            .expect("firefox BiDi on_page_created");
        assert_eq!(locked(&page.scripts).len(), 1);
        let calls = locked(&page.calls).clone();
        assert_eq!(
            calls,
            vec![
                (
                    "emulation.setGeolocationOverride".to_owned(),
                    json!({
                        "coordinates": {
                            "latitude": 48.8566,
                            "longitude": 2.3522,
                            "accuracy": 25.0,
                            "altitude": 35.0
                        }
                    }),
                ),
                (
                    "emulation.setLocaleOverride".to_owned(),
                    json!({ "locale": "fr-FR" }),
                ),
                (
                    "emulation.setTimezoneOverride".to_owned(),
                    json!({ "timezone": "Europe/Paris" }),
                ),
            ]
        );
    }

    let partial_page = FakeBidiPage {
        scripts: Mutex::new(Vec::new()),
        calls: Mutex::new(Vec::new()),
        fail_method: Some("emulation.setLocaleOverride"),
    };
    let hook = StealthLaunchHook::for_browser_fingerprint(
        Fingerprint::firefox_desktop()
            .to_builder()
            .geolocation(Geolocation::new(35.68, 139.76).accuracy(20.0))
            .locale("ja-JP")
            .timezone("Asia/Tokyo")
            .build()
            .expect("tokyo fp"),
        Browser::Firefox,
    );
    rt.block_on(hook.on_page_created(&partial_page))
        .expect("partial BiDi support succeeds");
    let methods: Vec<String> = locked(&partial_page.calls)
        .iter()
        .map(|(m, _)| m.clone())
        .collect();
    assert_eq!(
        methods,
        vec![
            "emulation.setGeolocationOverride",
            "emulation.setLocaleOverride",
            "emulation.setTimezoneOverride",
        ]
    );
}

#[test]
fn stealth_script_bundle_and_firefox_prefs_resolve_spoof_mimic_fields() {
    use crate::identity::fingerprint::mimic::{Build, Machine, Place, Rendering};

    let build = Build::named("firefox-157-linux").expect("firefox build");
    let machine = Machine::named("linux-uhd-630").expect("linux machine");
    let place = Place::named("de-de-berlin").expect("place");

    let unresolved = Fingerprint::builder()
        .user_agent(Spoof::mimic(build))
        .platform(Spoof::mimic(machine))
        .locale(Spoof::mimic(place))
        .languages(Spoof::mimic(place))
        .timezone(Spoof::mimic(place))
        .geolocation(Spoof::mimic(place))
        .webgl(Spoof::mimic(machine))
        .client_hints(Spoof::mimic(build))
        .build()
        .expect("mimic fingerprint builds");

    let bundle = StealthScriptBundle::new(&unresolved);
    assert!(bundle.script().contains("Firefox/157.0"));
    assert!(bundle.script().contains("Linux x86_64"));
    assert!(bundle.script().contains("Europe/Berlin"));
    assert!(bundle.script().contains("Mesa Intel(R) UHD Graphics 630"));

    let mut launch = LaunchSettings::default();
    let hook = StealthLaunchHook::for_browser_fingerprint(unresolved.clone(), Browser::Firefox);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(hook.before_launch(&mut launch))
        .expect("before_launch");
    assert_eq!(
        launch
            .prefs
            .get("general.useragent.override")
            .and_then(Value::as_str),
        Some("Mozilla/5.0 (X11; Linux x86_64; rv:157.0) Gecko/20100101 Firefox/157.0")
    );
    assert_eq!(
        launch
            .prefs
            .get("general.platform.override")
            .and_then(Value::as_str),
        Some("Linux x86_64")
    );
    assert_eq!(
        launch
            .prefs
            .get("general.oscpu.override")
            .and_then(Value::as_str),
        Some("Linux x86_64")
    );
    assert_eq!(launch.prefs.get("geo.enabled"), Some(&Value::Bool(true)));
    assert_eq!(
        launch
            .prefs
            .get("intl.accept_languages")
            .and_then(Value::as_str),
        Some("de-DE,de,en-US,en")
    );

    // Rendering specimen also drives StealthPlan / StealthScriptBundle / LaunchOptions cleanly.
    let rendering = Rendering::named("chrome-159-macos-aarch64").expect("shipped rendering");
    let rendering_fp = Fingerprint::from_specimen(rendering).expect("rendering fp");
    let rendering_bundle = StealthScriptBundle::new(&rendering_fp);
    assert!(rendering_bundle.script().contains("Apple M1"));
    let rendering_opts = LaunchOptions::default()
        .with_fingerprint(&rendering_fp)
        .expect("launch options from rendering");
    assert_eq!(
        rendering_opts.user_agent(),
        rendering.recording().user_agent.as_deref()
    );
}

#[test]
fn proxy_forwarding_feature_merging_and_grant_permissions_wire_cleanly() {
    use crate::identity::fingerprint::Geolocation;
    use seleniumbase_rs::plugin_api::{ContextId, Engine};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let proxy = ProxyConfig {
        r#type: "http".to_owned(),
        host: "proxy.example.com".to_owned(),
        port: 8443,
        username: Some("alice".to_owned()),
        password: Some("s3cr3t".to_owned()),
        save_traffic: false,
    };
    let expected_proxy = proxy.to_url();
    let fp = Fingerprint::windows_desktop()
        .to_builder()
        .proxy(Spoof::Value(proxy))
        .geolocation(Geolocation::new(51.5074, -0.1278).accuracy(12.0))
        .build()
        .expect("fingerprint with proxy and geolocation");

    // 1. LaunchOptions::with_fingerprint & BrowserConfig::with_fingerprint forward typed proxy
    //    and preserve caller-supplied proxy when already set.
    let opts = LaunchOptions::default()
        .with_fingerprint(&fp)
        .expect("launch options with proxy");
    assert!(
        opts.proxy().is_some(),
        "LaunchOptions must receive typed proxy"
    );

    let cfg = BrowserConfig::default()
        .with_fingerprint(&fp)
        .expect("browser config with proxy");
    assert_eq!(
        cfg.browser.proxy.server.as_deref(),
        Some(expected_proxy.as_str())
    );

    let mut custom_cfg = BrowserConfig::default();
    custom_cfg.browser.proxy.server = Some("http://caller.local:3128".to_owned());
    let preserved_cfg = custom_cfg
        .with_fingerprint(&fp)
        .expect("preserve caller proxy");
    assert_eq!(
        preserved_cfg.browser.proxy.server.as_deref(),
        Some("http://caller.local:3128")
    );

    // 2. StealthLaunchHook forwards proxy via LaunchSettings::proxy (not refused --proxy-server=),
    //    splits/filters --disable-features into launch.disable_features without clobbering existing
    //    entries, and passes PluginSet capability verification.
    let hook = StealthLaunchHook::for_browser_fingerprint(fp.clone(), Browser::Chrome);
    assert!(
        hook.metadata()
            .capabilities
            .covers(&Capability::LaunchProxy)
    );
    let set = PluginSet::new()
        .with(hook)
        .expect("valid plugin set with proxy");
    let mut launch = LaunchSettings::default();
    launch.disable_features.push("CallerFeature".to_owned());
    rt.block_on(set.before_launch(&mut launch))
        .expect("before_launch passes policy checks with proxy and merged features");
    assert_eq!(launch.proxy.as_deref(), Some(expected_proxy.as_str()));
    assert!(
        !launch.args.iter().any(|a| a.starts_with("--proxy-server=")),
        "refused raw --proxy-server switch must not appear in launch.args"
    );
    assert!(
        !launch
            .args
            .iter()
            .any(|a| a.starts_with("--disable-features=")),
        "--disable-features must be routed into typed launch.disable_features"
    );
    assert!(launch.disable_features.iter().any(|f| f == "CallerFeature"));
    assert!(launch.disable_features.iter().any(|f| f == "Translate"));
    assert!(
        launch
            .disable_features
            .iter()
            .any(|f| f == "DownloadBubble")
    );
    assert!(
        !launch
            .disable_features
            .iter()
            .any(|f| f.eq_ignore_ascii_case("IsolateOrigins")
                || f.eq_ignore_ascii_case("site-per-process")),
        "refused isolation features must be stripped: {:?}",
        launch.disable_features
    );

    // 3. send_plan_overrides sends Browser.grantPermissions with page.context() browserContextId.
    struct CdpRecordingPage {
        context: Option<ContextId>,
        calls: Mutex<Vec<(String, Value)>>,
    }

    #[async_trait]
    impl PageHandle for CdpRecordingPage {
        fn engine(&self) -> Engine {
            Engine::Cdp
        }
        fn context(&self) -> Option<ContextId> {
            self.context.clone()
        }
        async fn send(&self, method: &str, params: Value) -> PluginResult<Value> {
            locked(&self.calls).push((method.to_owned(), params));
            Ok(json!({}))
        }
        async fn add_init_script(&self, _source: &str) -> PluginResult<()> {
            Ok(())
        }
        async fn evaluate(&self, _expression: &str) -> PluginResult<Value> {
            Ok(Value::Null)
        }
    }

    let cdp_hook = StealthLaunchHook::for_browser_fingerprint(fp, Browser::Chrome);
    let page_with_ctx = CdpRecordingPage {
        context: Some(ContextId::new("ctx-42")),
        calls: Mutex::new(Vec::new()),
    };
    rt.block_on(cdp_hook.on_page_created(&page_with_ctx))
        .expect("on_page_created sends Browser.grantPermissions");
    let calls = locked(&page_with_ctx.calls).clone();
    let grant = calls
        .iter()
        .find(|(method, _)| method == "Browser.grantPermissions")
        .expect("Browser.grantPermissions must be sent for geolocation fingerprint");
    assert_eq!(grant.1["browserContextId"], json!("ctx-42"));
    assert_eq!(grant.1["permissions"], json!(["geolocation"]));
}

#[test]
fn stealth_layer_from_conversions_and_unified_with_and_apply_stealth_work() {
    let generated = FingerprintGenerator::new(105)
        .os(OsType::Windows)
        .generate();
    let fp = generated.fingerprint.clone();
    let profile = generated.profile.clone();
    let bundle = StealthScriptBundle::from_generated(&generated);
    let layer = StealthLayer::from_generated(generated.clone());

    // All From impls convert cleanly into LaunchOptions::with_stealth and BrowserConfig::with_stealth.
    let _ = LaunchOptions::default()
        .with_stealth(&layer)
        .expect("with_stealth(&StealthLayer)");
    let _ = LaunchOptions::default()
        .with_stealth(layer.clone())
        .expect("with_stealth(StealthLayer)");
    let _ = LaunchOptions::default()
        .with_stealth(fp.clone())
        .expect("with_stealth(Fingerprint)");
    let _ = LaunchOptions::default()
        .with_stealth(profile.clone())
        .expect("with_stealth(ProfileFingerprint)");
    let _ = LaunchOptions::default()
        .with_stealth(generated.clone())
        .expect("with_stealth(GeneratedFingerprint)");

    let _ = BrowserConfig::default()
        .with_stealth(&layer)
        .expect("BrowserConfig::with_stealth(&StealthLayer)");
    let _ = BrowserConfig::default()
        .with_stealth(profile.clone())
        .expect("BrowserConfig::with_stealth(ProfileFingerprint)");
    let _ = BrowserConfig::default()
        .with_stealth(generated.clone())
        .expect("BrowserConfig::with_stealth(GeneratedFingerprint)");

    #[cfg(feature = "network")]
    {
        use crate::network::policy::StealthPreset;
        let _ = LaunchOptions::default()
            .with_stealth(StealthPreset::Balanced)
            .expect("with_stealth(StealthPreset::Balanced)");
        let _ = BrowserConfig::default()
            .with_stealth(StealthPreset::Strict)
            .expect("BrowserConfig::with_stealth(StealthPreset::Strict)");
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
        let page = browser.default_page().await.expect("mock page");

        page.apply_stealth(&bundle)
            .await
            .expect("apply_stealth(&StealthScriptBundle)");
        page.apply_stealth(&layer)
            .await
            .expect("apply_stealth(&StealthLayer)");
        page.apply_stealth(layer.clone())
            .await
            .expect("apply_stealth(StealthLayer)");
        page.apply_stealth(fp.clone())
            .await
            .expect("apply_stealth(Fingerprint)");
        page.apply_stealth(profile.clone())
            .await
            .expect("apply_stealth(ProfileFingerprint)");
        page.apply_stealth(generated.clone())
            .await
            .expect("apply_stealth(GeneratedFingerprint)");

        assert!(
            mock.calls_to("Page.addScriptToEvaluateOnNewDocument").len() >= 6,
            "all unified apply_stealth calls should register init scripts"
        );

        #[cfg(feature = "webdriver")]
        {
            let session = seleniumbase_rs::BrowserSession::attach_page(page);
            let sb = BaseCase::with_session(BrowserConfig::default(), session);
            sb.apply_stealth(&layer)
                .await
                .expect("BaseCase::apply_stealth(&StealthLayer)");
            sb.apply_stealth(fp)
                .await
                .expect("BaseCase::apply_stealth(Fingerprint)");
        }
    });
}

#[tokio::test(start_paused = true)]
async fn apply_to_cdp_page_propagates_worker_overrides_and_init_script() {
    let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
    let page = browser.default_page().await.expect("mock page");
    let generated = FingerprintGenerator::new(109)
        .os(OsType::Windows)
        .generate();
    let expected_ua = generated
        .fingerprint
        .user_agent()
        .as_str()
        .expect("generated UA")
        .to_owned();
    let expected_platform = generated
        .fingerprint
        .platform()
        .as_str()
        .expect("generated platform")
        .to_owned();
    let expected_cores = *generated
        .fingerprint
        .hardware_concurrency()
        .value()
        .expect("generated cores");
    let expected_locale = generated
        .fingerprint
        .locale()
        .as_str()
        .expect("generated locale")
        .to_owned();
    let expected_tz = generated
        .fingerprint
        .timezone()
        .as_str()
        .expect("generated timezone")
        .to_owned();
    let layer = StealthLayer::from_generated(generated);
    let expected_worker_script = layer.bundle().worker_script().to_owned();
    assert!(
        !expected_worker_script.is_empty(),
        "generated desktop layer should compile a worker bootstrap script"
    );

    page.apply_stealth(&layer)
        .await
        .expect("apply_stealth(&StealthLayer)");

    assert_eq!(
        mock.calls_to("Target.setAutoAttach").len(),
        1,
        "apply_to_cdp_page must enable Target.setAutoAttach for workers"
    );

    mock.emit(
        "Target.attachedToTarget",
        serde_json::json!({
            "sessionId": "WS-LAYER",
            "waitingForDebugger": true,
            "targetInfo": { "targetId": "W-LAYER", "type": "worker" }
        }),
        None,
    );
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    let calls = mock.calls();
    let find_idx = |method: &str| {
        calls
            .iter()
            .position(|c| c.method == method && c.session_id.as_deref() == Some("WS-LAYER"))
            .unwrap_or_else(|| panic!("expected {method} on worker session WS-LAYER"))
    };
    let ua_idx = find_idx("Emulation.setUserAgentOverride");
    let hc_idx = find_idx("Emulation.setHardwareConcurrencyOverride");
    let loc_idx = find_idx("Emulation.setLocaleOverride");
    let tz_idx = find_idx("Emulation.setTimezoneOverride");
    let eval_idx = find_idx("Runtime.evaluate");
    let resume_idx = find_idx("Runtime.runIfWaitingForDebugger");

    for idx in [ua_idx, hc_idx, loc_idx, tz_idx, eval_idx] {
        assert!(
            idx < resume_idx,
            "worker command at {idx} must run before resume at {resume_idx}"
        );
    }
    assert_eq!(calls[ua_idx].params["userAgent"], expected_ua);
    assert_eq!(calls[ua_idx].params["platform"], expected_platform);
    assert_eq!(calls[hc_idx].params["hardwareConcurrency"], expected_cores);
    assert_eq!(calls[loc_idx].params["locale"], expected_locale);
    assert_eq!(calls[tz_idx].params["timezoneId"], expected_tz);
    assert_eq!(calls[eval_idx].params["expression"], expected_worker_script);
}

#[tokio::test(start_paused = true)]
async fn apply_to_cdp_page_respects_worker_spoofing_toggle_and_script_only_bundles() {
    // Minimal layer disables worker_spoofing JS while still propagating CDP worker overrides.
    let (minimal_browser, minimal_mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
    let minimal_page = minimal_browser.default_page().await.expect("mock page");
    let minimal_layer = StealthLayer::minimal(OsType::Windows, 55);
    assert!(minimal_layer.bundle().worker_script().is_empty());

    minimal_page
        .apply_stealth(&minimal_layer)
        .await
        .expect("apply_stealth minimal");
    minimal_mock.emit(
        "Target.attachedToTarget",
        serde_json::json!({
            "sessionId": "WS-MIN",
            "waitingForDebugger": true,
            "targetInfo": { "targetId": "W-MIN", "type": "worker" }
        }),
        None,
    );
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let min_calls = minimal_mock.calls();
    assert!(
        min_calls.iter().any(|c| {
            c.method == "Emulation.setUserAgentOverride"
                && c.session_id.as_deref() == Some("WS-MIN")
        }),
        "minimal layer should still apply CDP worker overrides"
    );
    assert!(
        !min_calls
            .iter()
            .any(|c| c.method == "Runtime.evaluate" && c.session_id.as_deref() == Some("WS-MIN")),
        "minimal layer with worker_spoofing=false must not evaluate a worker init script"
    );

    // Script-only bundle propagates its worker_script without requiring a Fingerprint.
    let (bundle_browser, bundle_mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
    let bundle_page = bundle_browser.default_page().await.expect("mock page");
    let bundle = StealthScriptBundle::from_profile(&ProfileFingerprint::from_fingerprint(
        &Fingerprint::windows_desktop(),
    ));
    let expected_script = bundle.worker_script().to_owned();
    assert!(!expected_script.is_empty());

    bundle_page
        .apply_stealth(&bundle)
        .await
        .expect("apply_stealth bundle");
    bundle_mock.emit(
        "Target.attachedToTarget",
        serde_json::json!({
            "sessionId": "WS-BUNDLE",
            "waitingForDebugger": true,
            "targetInfo": { "targetId": "W-BUNDLE", "type": "worker" }
        }),
        None,
    );
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let bundle_calls = bundle_mock.calls();
    let eval_call = bundle_calls
        .iter()
        .find(|c| c.method == "Runtime.evaluate" && c.session_id.as_deref() == Some("WS-BUNDLE"))
        .expect("script-only bundle should evaluate worker_script on attached worker");
    assert_eq!(eval_call.params["expression"], expected_script);
}
