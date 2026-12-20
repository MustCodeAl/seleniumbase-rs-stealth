use super::*;
use crate::client::evasions::{CREDENTIAL_HEADER_METHOD, raw_overrides};
use crate::client::providers::{EvasionContext, session_registry};
use crate::identity::fingerprint::{ProxyConfig, Spoof};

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

    let source = identity.tab_commands()[0].1["source"].as_str().unwrap();
    assert_eq!(
        source,
        session_registry().bootstrap(&EvasionContext::new(&fingerprint))
    );
    let owned =
        regex::Regex::new(r"\b(?:plugins|mimeTypes|pdfViewerEnabled|connection)\b").unwrap();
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
            self.0.lock().unwrap().push(script.to_owned());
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
    assert!(layer.fingerprint().is_none());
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
    assert!(launch.args.iter().any(|a| a == "--window-size=1280,720"));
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
    assert_eq!(target.0.lock().unwrap().len(), 1);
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
            self.cdp_calls.lock().unwrap().push(method.to_owned());
            Err(PluginError::unsupported("cdp"))
        }

        async fn add_init_script(&self, source: &str) -> PluginResult<()> {
            self.scripts.lock().unwrap().push(source.to_owned());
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
            &HostInfo::webdriver(BrowserFamily::Firefox),
        )
        .expect("Firefox WebDriver host accepts Firefox stealth hook");

    let mut ff_launch = LaunchSettings::default();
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

    let ff_page = RecordingPage {
        scripts: std::sync::Mutex::new(Vec::new()),
        cdp_calls: std::sync::Mutex::new(Vec::new()),
    };
    let ff_hook = StealthLaunchHook::for_browser_fingerprint(ff_fp, Browser::Firefox);
    rt.block_on(ff_hook.on_page_created(&ff_page))
        .expect("firefox on_page_created");
    assert_eq!(ff_page.scripts.lock().unwrap().len(), 1);
    assert!(ff_page.cdp_calls.lock().unwrap().is_empty());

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
    assert_eq!(safari_page.scripts.lock().unwrap().len(), 1);
    assert!(safari_page.cdp_calls.lock().unwrap().is_empty());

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
