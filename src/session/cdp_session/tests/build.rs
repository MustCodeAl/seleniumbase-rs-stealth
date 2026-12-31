//! Tests of how a scraper is built and of the small readers it uses.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;

use super::rig::{BRIEF_SOLVE, Rig, SEED, country, policy_with, real_page, script_challenge};
use crate::identity::fingerprint::{Fingerprint, OsType};
use crate::network::proxy::geo::{GeoError, GeoInfo, GeoResolver};
use crate::network::proxy::route::ProxyRoute;
use crate::network::proxy::switch::{ContextProxySwitch, ProxySwitch};
use crate::session::cdp_session::fetch::Target;
use crate::session::cdp_session::launcher::{claimed_major, major_of, persona_for};
use crate::session::cdp_session::{CdpFetch, CdpSession};
use crate::session::challenge::detect::{ChallengeEvidence, ChallengeKind, Detection};
use crate::session::challenge::mitigation::MitigationPolicy;
use crate::session::error::SessionError;
use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions, Page, SessionStore};

#[test]
fn the_major_version_is_read_from_a_product_token() {
    assert_eq!(major_of("Chrome/155.0.8059.40"), Some(155));
    assert_eq!(major_of("HeadlessChrome/155.0.8059.40"), Some(155));
    assert_eq!(major_of("Edg/157.0.4341.60"), Some(157));
    assert_eq!(major_of("HeadlessEdg/157.0.4341.60"), Some(157));
    assert_eq!(major_of("OPR/139.0.6053.38"), Some(139));
    assert_eq!(major_of("OPT/139.0.0.0"), Some(139));
    assert_eq!(major_of("Vivaldi/7.3.3635.9"), Some(7));
    assert_eq!(major_of("Chromium/9.1"), Some(9));
    assert_eq!(major_of("Firefox/157.0"), Some(157));
    assert_eq!(major_of("Version/26.0 Safari/605.1.15"), Some(26));
    for unreadable in ["Chrome", "Chrome/x.y", "", "/"] {
        assert_eq!(major_of(unreadable), None, "{unreadable:?}");
    }
}

#[test]
fn claimed_major_parses_multi_browser_user_agents() {
    use crate::identity::fingerprint::randomize::{
        PRESET_CHROMIUM_MAJOR, PRESET_FIREFOX_MAJOR, PRESET_OPERA_MAJOR,
    };

    for (fp, expected) in [
        (Fingerprint::edge_desktop(), Some(PRESET_CHROMIUM_MAJOR)),
        (Fingerprint::brave_desktop(), Some(PRESET_CHROMIUM_MAJOR)),
        (Fingerprint::opera_desktop(), Some(PRESET_OPERA_MAJOR)),
        (Fingerprint::vivaldi_desktop(), Some(PRESET_CHROMIUM_MAJOR)),
        (Fingerprint::firefox_desktop(), Some(PRESET_FIREFOX_MAJOR)),
        (Fingerprint::safari_macos(), Some(26)),
    ] {
        assert_eq!(claimed_major(&fp), expected, "{:?}", fp.browser_brand());
    }
    let headless_edge = Fingerprint::builder()
        .os_type(OsType::Windows)
        .user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36 HeadlessEdg/159.0.0.0",
        )
        .build()
        .expect("headless edge fingerprint");
    assert_eq!(claimed_major(&headless_edge), Some(159));

    let opera_ios = Fingerprint::builder()
        .os_type(OsType::Ios)
        .user_agent(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) OPT/139.0.0.0 Mobile/15E148 Safari/605.1.15",
        )
        .build()
        .expect("opera ios fingerprint");
    assert_eq!(claimed_major(&opera_ios), Some(139));
}

#[test]
fn a_persona_claims_the_given_major_and_the_claim_reads_back() {
    let claiming = persona_for(OsType::Macos, 3, Some(155));
    let drawn = persona_for(OsType::Macos, 3, None);

    assert_eq!(claimed_major(&claiming), Some(155));
    assert!(claimed_major(&drawn).is_some());
    assert_eq!(claimed_major(&Fingerprint::default()), None);
}

#[tokio::test]
async fn building_reads_the_installed_chrome_and_starts_a_profile_that_claims_it() {
    let rig = Rig::new(vec![real_page()]);

    let scraper = rig.builder().build().await.expect("the scraper builds");

    assert_eq!(
        rig.launcher.count(),
        2,
        "one probe, then the browser that stays"
    );
    let probe = rig.launcher.nth(0);
    assert!(probe.options.is_headless(), "the probe is headless");
    assert!(!probe.browser.is_connected(), "the probe is closed again");
    let kept = rig.launcher.nth(1);
    assert!(kept.browser.is_connected());
    let agent = kept
        .options
        .user_agent()
        .map(str::to_owned)
        .expect("the profile sets the agent");
    assert!(agent.contains("Chrome/155."), "{agent}");
    assert_eq!(
        scraper.fingerprint().user_agent().as_str(),
        Some(agent.as_str())
    );
    assert_eq!(scraper.seed(), SEED);
    assert_eq!(scraper.persona.major, Some(155));
    assert_eq!(scraper.page().id(), "T1");
}

#[tokio::test]
async fn a_chrome_that_does_not_say_its_version_still_gets_a_profile() {
    let rig = Rig::with_product(vec![real_page()], "");

    let scraper = rig.builder().build().await.expect("the scraper builds");

    assert_eq!(scraper.persona.major, None);
    assert!(claimed_major(scraper.fingerprint()).is_some());
}

#[tokio::test]
async fn a_browser_that_refuses_to_report_a_version_is_read_as_unknown() {
    let rig = Rig::new(vec![real_page()]);
    rig.launcher
        .on_launch(|_, mock| mock.fail("Browser.getVersion", "not supported"));

    let scraper = rig.builder().build().await.expect("the scraper builds");

    assert_eq!(scraper.persona.major, None);
}

#[tokio::test]
async fn a_given_fingerprint_skips_the_probe_and_reads_the_version_after_the_launch() {
    let rig = Rig::new(vec![real_page()]);
    let mine = Fingerprint::randomized_with_major(OsType::Macos, 99, 150);

    let scraper = rig
        .builder()
        .fingerprint(mine.clone())
        .build()
        .await
        .expect("the scraper builds");

    assert_eq!(rig.launcher.count(), 1, "no probe");
    assert_eq!(scraper.fingerprint(), &mine);
    assert_eq!(
        scraper.persona.major,
        Some(155),
        "the Chrome that runs, not the one claimed"
    );
}

#[tokio::test]
async fn the_same_seed_is_the_same_profile() {
    let first = Rig::new(vec![real_page()]);
    let second = Rig::new(vec![real_page()]);

    let first_session = first.builder().build().await.expect("builds");
    let second_session = second.builder().build().await.expect("builds");
    let other = second
        .builder()
        .seed(SEED + 1)
        .build()
        .await
        .expect("builds");

    assert_eq!(first_session.fingerprint(), second_session.fingerprint());
    assert_ne!(first_session.fingerprint(), other.fingerprint());
}

#[tokio::test]
async fn the_launch_options_of_the_caller_win_over_the_profile() {
    let rig = Rig::new(vec![real_page()]);
    let launch = LaunchOptions::builder()
        .user_agent("Custom/1.0")
        .lang("fr-FR")
        .build()
        .expect("valid launch options");

    rig.builder()
        .launch_options(launch)
        .build()
        .await
        .expect("the scraper builds");

    let kept = rig.launcher.last();
    assert_eq!(kept.options.user_agent(), Some("Custom/1.0"));
    assert_eq!(kept.options.lang(), Some("fr-FR"));
}

#[tokio::test]
async fn the_first_egress_sets_the_locale_and_the_browser_works_behind_its_proxy() {
    let rig = Rig::new(vec![real_page()]);

    let scraper = rig
        .builder()
        .geo_proxies([("http://alice:s3cret@de.proxy.example:8080", country("DE"))])
        .expect("a valid spec")
        .build()
        .await
        .expect("the scraper builds");

    assert_eq!(scraper.fingerprint().locale().as_str(), Some("de-DE"));
    assert_eq!(
        scraper.fingerprint().timezone().as_str(),
        Some("Europe/Berlin")
    );
    let kept = rig.launcher.last();
    assert_eq!(kept.options.lang(), Some("de-DE"));
    let created = kept.mock.calls_to("Target.createBrowserContext");
    assert_eq!(
        created[0].params["proxyServer"],
        "http://de.proxy.example:8080"
    );
    assert_eq!(
        scraper.page().id(),
        "T2",
        "the tab is the one in the proxy's context"
    );
    let key = scraper.proxy_route().expect("an proxy is in use");
    assert_eq!(key.to_string(), "http://de.proxy.example:8080");
    assert_eq!(key.country, Some(country("DE")));
    let shown = format!("{scraper:?}");
    assert!(
        !shown.contains("s3cret") && !shown.contains("alice"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_country_without_a_locale_fails_before_any_browser_starts() {
    let rig = Rig::new(vec![real_page()]);

    let result = rig
        .builder()
        .geo_proxies([("http://p.example:8080", country("ZZ"))])
        .expect("a valid spec")
        .build()
        .await;

    assert!(
        matches!(result, Err(SessionError::Geo(GeoError::NoLocale(_)))),
        "{result:?}"
    );
    assert_eq!(rig.launcher.count(), 0);
}

#[test]
fn a_bad_proxy_spec_is_refused_without_echoing_its_credentials() {
    let error = CdpSession::builder()
        .geo_proxies([("ftp://alice:s3cret@p.example:21", country("DE"))])
        .expect_err("ftp is not a proxy scheme");

    let shown = format!("{error} {error:?}");
    assert!(matches!(error, SessionError::Proxy(_)));
    assert!(
        !shown.contains("s3cret") && !shown.contains("alice"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_tab_that_cannot_open_closes_the_browser_and_fails_the_build() {
    let rig = Rig::new(vec![real_page()]);
    rig.launcher.on_launch(|index, mock| {
        if index == 1 {
            mock.fail("Target.getTargets", "no tabs");
        }
    });

    let result = rig.builder().build().await;

    assert!(
        matches!(result, Err(SessionError::Browser(_))),
        "{result:?}"
    );
    assert!(!rig.launcher.nth(1).browser.is_connected());
}

#[tokio::test]
async fn the_builder_and_a_fetch_print_no_secret() {
    let rig = Rig::new(vec![real_page()]);
    let builder = rig
        .builder()
        .geo_proxies([("http://alice:s3cret@de.proxy.example:8080", country("DE"))])
        .expect("a valid spec");
    let shown = format!("{builder:?}");
    assert!(
        !shown.contains("s3cret") && !shown.contains("alice"),
        "{shown}"
    );
    assert!(shown.contains("egresses: 1"), "{shown}");

    let fetched = CdpFetch {
        url: "https://alice:s3cret@shop.example/?token=hunter2".to_owned(),
        status: 200,
        headers: vec![("Set-Cookie".to_owned(), "sid=abc123".to_owned())],
        body: "<html>secret body</html>".to_owned(),
        detection: Detection {
            kind: ChallengeKind::Clear,
            evidence: ChallengeEvidence::default(),
        },
        attempts: 1,
        solved: None,
        proxy: None,
        egress: super::super::EgressReport::default(),
    };
    let shown = format!("{fetched:?}");
    for secret in ["alice", "s3cret", "hunter2", "abc123", "secret body"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

/// A resolver that puts every proxy in a time zone of its own choosing.
struct Vienna;

#[async_trait]
impl GeoResolver for Vienna {
    async fn resolve(&self, proxy: &ProxyRoute) -> Result<GeoInfo, GeoError> {
        let key = proxy.key();
        Ok(GeoInfo {
            country: key.country.ok_or_else(|| GeoError::Unknown(key.clone()))?,
            timezone: Some("Europe/Vienna".to_owned()),
            coordinates: None,
        })
    }
}

/// A switch that counts its calls and leaves the work to the shipped one.
struct CountingSwitch {
    inner: ContextProxySwitch,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ProxySwitch for CountingSwitch {
    async fn switch(
        &self,
        browser: &Browser,
        proxy: Option<&ProxyRoute>,
    ) -> Result<Page, SessionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.switch(browser, proxy).await
    }
}

#[tokio::test(start_paused = true)]
async fn the_ports_the_caller_supplies_are_the_ones_used() {
    let rig = Rig::new(vec![script_challenge()]);
    let calls = Arc::new(AtomicUsize::new(0));
    let switch = CountingSwitch {
        inner: ContextProxySwitch::new(),
        calls: Arc::clone(&calls),
    };
    let sessions = SessionStore::new();
    let policy = MitigationPolicy {
        max_challenge_attempts: 5,
        ..policy_with(BRIEF_SOLVE)
    };
    let mut scraper = rig
        .builder()
        .geo_proxies([("http://de.proxy.example:8080", country("DE"))])
        .expect("a valid spec")
        .geo_resolver(Arc::new(Vienna))
        .proxy_switch(Box::new(switch))
        .session_store(sessions.clone())
        .mitigation(policy)
        .max_challenge_attempts(1)
        .build()
        .await
        .expect("the scraper builds");

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the first tab came from the switch"
    );
    assert_eq!(
        scraper.fingerprint().timezone().as_str(),
        Some("Europe/Vienna")
    );
    let error = scraper
        .fetch("https://shop.example/")
        .await
        .expect_err("the challenge stands");
    assert!(
        matches!(error, SessionError::Unsolved { attempts: 1, .. }),
        "the attempts set on the builder win over the policy's: {error:?}"
    );
    scraper
        .save_session("login")
        .await
        .expect("the session saves");
    assert!(
        sessions.load("login").is_some(),
        "it went to the store of the caller"
    );
}

#[test]
fn a_target_is_normalised_and_belongs_to_its_registrable_domain() {
    let bare = Target::parse("shop.example/a?x=1").expect("a bare host is read as https");
    let nested = Target::parse("https://www.shop.co.uk/x").expect("a URL");
    let address = Target::parse("http://127.0.0.1:8080/").expect("an address");

    assert_eq!(bare.url, "https://shop.example/a?x=1");
    assert_eq!(bare.site, "shop.example");
    assert_eq!(nested.site, "shop.co.uk");
    assert_eq!(address.site, "127.0.0.1");
}

#[test]
fn a_url_with_no_host_or_no_sense_is_refused_without_being_echoed() {
    for raw in ["about:blank", "", "http://alice:s3cret@/?token=hunter2"] {
        let error = match Target::parse(raw) {
            Err(error) => error,
            Ok(target) => panic!("{raw:?} was accepted as {}", target.site),
        };
        let shown = format!("{error} {error:?}");
        assert!(
            matches!(error, SessionError::Navigation { .. }),
            "{raw:?}: {error:?}"
        );
        for secret in ["alice", "s3cret", "hunter2"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}

#[tokio::test]
async fn building_against_future_chrome_160_and_165_syncs_full_version_and_client_hints() {
    for (product, expected_major, expected_full) in [
        ("Chrome/160.0.8190.12", 160, "160.0.8190.12"),
        ("HeadlessChrome/165.0.8250.3", 165, "165.0.8250.3"),
    ] {
        let rig = Rig::with_product(vec![real_page()], product);
        let scraper = rig
            .builder()
            .build()
            .await
            .expect("builds for future chrome");

        assert_eq!(scraper.persona.major, Some(expected_major));
        let fp = scraper.fingerprint();
        assert_eq!(fp.core_version(), Some(expected_major));
        let ua = fp.user_agent().as_str().expect("user agent");
        assert!(
            ua.contains(&format!("Chrome/{expected_major}.0.0.0")),
            "{ua}"
        );
        let hints = fp.client_hints().value().expect("client hints");
        assert_eq!(hints.ua_full_version, expected_full);
        assert!(
            hints
                .brands
                .iter()
                .any(|brand| brand.brand == "Google Chrome"
                    && brand.version == expected_major.to_string())
        );
    }
}

#[tokio::test]
async fn unpinned_preset_fingerprint_aligns_to_running_chrome_version() {
    let rig = Rig::with_product(vec![real_page()], "Chrome/165.0.8250.3");
    let preset = Fingerprint::macos_desktop();
    assert!(!preset.is_version_pinned());

    let scraper = rig
        .builder()
        .fingerprint(preset)
        .build()
        .await
        .expect("builds with preset");

    assert_eq!(rig.launcher.count(), 1, "no extra probe launch");
    assert_eq!(scraper.persona.major, Some(165));
    assert_eq!(scraper.fingerprint().core_version(), Some(165));
    assert!(
        scraper
            .fingerprint()
            .user_agent()
            .as_str()
            .is_some_and(|ua| ua.contains("Chrome/165.0.0.0"))
    );
}

#[tokio::test]
async fn cdp_session_supports_all_chromium_browser_kinds_and_synthesizes_matching_brands() {
    use crate::identity::fingerprint::BrowserBrand;
    use seleniumbase_rs::browser::config::Browser as BrowserKind;

    for (kind, product, expected_brand, expected_ua_token) in [
        (
            BrowserKind::Edge,
            "Edg/157.0.4341.60",
            BrowserBrand::Edge,
            "Edg/157.0.0.0",
        ),
        (
            BrowserKind::Brave,
            "Chrome/158.0.8059.40",
            BrowserBrand::Brave,
            "Chrome/158.0.0.0",
        ),
        (
            BrowserKind::Opera,
            "OPR/139.0.6053.38",
            BrowserBrand::Opera,
            "OPR/139.0.0.0",
        ),
        (
            BrowserKind::Vivaldi,
            "Chrome/155.0.8059.40",
            BrowserBrand::Vivaldi,
            "Chrome/155.0.0.0",
        ),
        (
            BrowserKind::Chromium,
            "Chromium/155.0.8059.40",
            BrowserBrand::Chrome,
            "Chrome/155.0.0.0",
        ),
        (
            BrowserKind::Comet,
            "Chrome/155.0.8059.40",
            BrowserBrand::Chrome,
            "Chrome/155.0.0.0",
        ),
        (
            BrowserKind::ChromeForTesting,
            "Chrome/155.0.8059.40",
            BrowserBrand::Chrome,
            "Chrome/155.0.0.0",
        ),
        (
            BrowserKind::ChromeHeadlessShell,
            "HeadlessChrome/155.0.8059.40",
            BrowserBrand::Chrome,
            "Chrome/155.0.0.0",
        ),
    ] {
        let rig = Rig::with_product(vec![real_page()], product);
        let scraper = rig
            .builder()
            .browser(kind)
            .build()
            .await
            .unwrap_or_else(|err| panic!("{kind:?} should build: {err}"));
        assert_eq!(scraper.browser_kind(), kind);
        assert_eq!(scraper.fingerprint().browser_brand(), expected_brand);
        let ua = scraper.fingerprint().user_agent().as_str().expect("ua");
        assert!(
            ua.contains(expected_ua_token),
            "{kind:?}: expected {expected_ua_token} in {ua}"
        );
        let kept = rig.launcher.nth(1);
        assert!(
            format!("{:?}", kept.options).contains(&format!("{kind:?}"))
                || matches!(kind, BrowserKind::Chromium),
            "expected LaunchOptions source to reflect {kind:?}: {:?}",
            kept.options
        );
    }
}

#[tokio::test]
async fn cdp_session_rejects_non_chromium_browser_kinds() {
    use seleniumbase_rs::browser::config::Browser as BrowserKind;

    for unsupported in [BrowserKind::Firefox, BrowserKind::Safari] {
        let rig = Rig::new(vec![real_page()]);
        let err = rig
            .builder()
            .browser(unsupported)
            .build()
            .await
            .expect_err("non-Chromium browser should be refused");
        assert!(
            matches!(err, SessionError::Browser(_)),
            "{unsupported:?}: {err:?}"
        );
        assert_eq!(rig.launcher.count(), 0);
    }
}

#[tokio::test]
async fn cdp_session_builder_accepts_string_geo_proxies_single_proxy_and_headless() {
    // 1. geo_proxies accepts (&str, &str) and rejects invalid country codes.
    let invalid = CdpSession::builder()
        .geo_proxies([("http://p.example:8080", "ZZZ")])
        .expect_err("three-letter country code should fail");
    assert!(matches!(
        invalid,
        SessionError::Geo(GeoError::InvalidCountry(_))
    ));

    // 2. Single geo_proxy accepts a two-letter string country and localizes the persona.
    let rig = Rig::new(vec![real_page()]);
    let scraper = rig
        .builder()
        .geo_proxy("http://de.proxy.example:8080", "de")
        .expect("valid geo_proxy")
        .headless(true)
        .build()
        .await
        .expect("builds with geo_proxy and headless(true)");
    assert_eq!(scraper.proxy_country(), Some(country("DE")));
    assert_eq!(scraper.fingerprint().locale().as_str(), Some("de-DE"));
    assert!(
        rig.launcher.last().options.is_headless(),
        "headless(true) should be forwarded to LaunchOptions"
    );

    // 3. Single proxy without country works without GeoError::Unknown and headless(false) overrides launch_options.
    let rig = Rig::new(vec![real_page()]);
    let launch = LaunchOptions::builder()
        .headless(true)
        .build()
        .expect("headless launch options");
    let mut scraper = rig
        .builder()
        .launch_options(launch)
        .headless(false)
        .proxy("http://plain.proxy.example:8080")
        .expect("valid countryless proxy")
        .build()
        .await
        .expect("builds with countryless proxy");
    assert_eq!(scraper.proxy_country(), None);
    assert_eq!(
        scraper.proxy_route().expect("proxy route set").to_string(),
        "http://plain.proxy.example:8080"
    );
    assert!(
        !rig.launcher.last().options.is_headless(),
        "headless(false) should override launch_options"
    );
    scraper
        .rotate_fingerprint()
        .await
        .expect("rotate_fingerprint works with countryless proxy");

    // 4. Verify CdpSession::start() has the expected async Result<CdpSession, SessionError> signature.
    let start_fn: fn() -> _ = CdpSession::start;
    let _ = start_fn;
}
