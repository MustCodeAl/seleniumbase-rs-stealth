//! Multi-browser parity tests for `HybridSession` across Edge, Brave, Opera, Vivaldi,
//! Firefox (WebDriver/`BiDi`), and unsupported browser refusal.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use seleniumbase_rs::ErrorKind;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs_stealth::identity::fingerprint::BrowserBrand;
use seleniumbase_rs_stealth::session::challenge::mitigation::FetchKind;
use seleniumbase_rs_stealth::session::error::SessionError;
use seleniumbase_rs_stealth::session::hybrid::{HybridError, HybridSession, HybridSessionBuilder};

use crate::world::{SEED, World};

fn bare_session(world: &World) -> HybridSessionBuilder {
    let clock = Arc::clone(&world.clock);
    let launcher = Arc::clone(&world.launcher);
    HybridSession::builder()
        .launcher(move |options| {
            let launcher = Arc::clone(&launcher);
            async move { launcher.launch(options) }
        })
        .event_sink(Arc::new(world.sink.clone()))
        .ledger(Arc::new(world.store.clone()))
        .clock(Arc::new(move || clock.load(Ordering::SeqCst)))
        .http_session_options(world.site.http_session_options())
        .mitm_options(world.site.mitm_options())
        .seed(SEED)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chromium_family_browsers_preserve_brand_wire_and_rotate_cleanly() {
    let world = World::new().await;
    for (browser, product, expected_brand, expected_wire_kind) in [
        (
            Browser::Edge,
            "Edg/157.0.3200.12",
            BrowserBrand::Edge,
            Browser::Edge,
        ),
        (
            Browser::Brave,
            "Chrome/158.0.0.0",
            BrowserBrand::Brave,
            Browser::Brave,
        ),
        (
            Browser::Opera,
            "Chrome/155.0.0.0",
            BrowserBrand::Opera,
            Browser::Opera,
        ),
        (
            Browser::Vivaldi,
            "Chrome/155.0.0.0",
            BrowserBrand::Vivaldi,
            Browser::Chrome,
        ),
    ] {
        world.launcher.set_product(product);
        let mut session = bare_session(&world)
            .browser(browser)
            .build()
            .await
            .expect("multi-browser HybridSession builds");

        assert_eq!(session.browser_kind(), browser);
        assert_eq!(
            session.identity().fingerprint.browser_brand(),
            expected_brand
        );
        assert_eq!(session.identity().wire_measurement.kind, expected_wire_kind);

        let fetched = session
            .fetch(&world.site.url("/"))
            .await
            .expect("fetch succeeds after browser solve and HTTP demotion");
        assert_eq!(fetched.fetch_kind, FetchKind::Http);

        session
            .rotate_fingerprint()
            .await
            .expect("rotate_fingerprint succeeds");
        assert_eq!(
            session.identity().fingerprint.browser_brand(),
            expected_brand
        );
        assert_eq!(session.identity().wire_measurement.kind, expected_wire_kind);

        let exported = session.export_identity().await.expect("exports identity");
        session.close().await.expect("closes session");

        let restored = bare_session(&world)
            .identity(exported)
            .build()
            .await
            .expect("restores multi-browser identity");
        assert_eq!(restored.browser_kind(), browser);
        assert_eq!(
            restored.identity().fingerprint.browser_brand(),
            expected_brand
        );
        restored.close().await.expect("closes restored session");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_browsers_are_refused_cleanly() {
    for unsupported in [Browser::Safari, Browser::InternetExplorer, Browser::Remote] {
        let result = HybridSession::builder().browser(unsupported).build().await;
        assert!(
            matches!(
                result,
                Err(HybridError::Scrape(SessionError::Browser(ref err)))
                    if matches!(err.kind(), ErrorKind::Unsupported(_))
            ),
            "expected Unsupported error for {unsupported:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_session_builder_accepts_custom_puzzle_solver() {
    use std::sync::atomic::AtomicUsize;

    use async_trait::async_trait;
    use seleniumbase_rs_stealth::session::{
        CaptchaPuzzleSolver, PuzzleChallenge, PuzzleResolution, PuzzleTarget,
    };

    struct NoopPuzzleSolver(Arc<AtomicUsize>);

    #[async_trait]
    impl CaptchaPuzzleSolver for NoopPuzzleSolver {
        async fn solve_puzzle(
            &self,
            _target: PuzzleTarget<'_>,
            _challenge: &PuzzleChallenge,
        ) -> Result<PuzzleResolution, SessionError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(PuzzleResolution::Solved)
        }
    }

    let world = World::new().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let solver: Arc<dyn CaptchaPuzzleSolver> = Arc::new(NoopPuzzleSolver(Arc::clone(&calls)));

    let mut session = bare_session(&world)
        .puzzle_solver(solver)
        .build()
        .await
        .expect("HybridSession with custom puzzle_solver builds");
    let fetched = session
        .fetch(&world.site.url("/"))
        .await
        .expect("fetch completes with custom puzzle_solver installed");
    assert_eq!(fetched.fetch_kind, FetchKind::Http);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    session.close().await.expect("closes session");
}

#[cfg(feature = "webdriver")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn firefox_session_configures_bidi_proxy_trust_and_preserves_brand() {
    use std::sync::Mutex;

    use seleniumbase_rs::BrowserConfig;
    use seleniumbase_rs::browser::options::FirefoxPreference;

    let world = World::new().await;
    let captured: Arc<Mutex<Option<BrowserConfig>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&captured);

    let mut session = bare_session(&world)
        .browser(Browser::Firefox)
        .webdriver_launcher(move |config| {
            let slot = Arc::clone(&slot);
            async move {
                *slot.lock().expect("test mutex") = Some(config);
                Err(SeleniumBaseError::unsupported(
                    "offline test stops before spawning geckodriver",
                ))
            }
        })
        .build()
        .await
        .expect("HTTP-first Firefox HybridSession builds offline");

    assert_eq!(session.browser_kind(), Browser::Firefox);
    assert_eq!(
        session.identity().fingerprint.browser_brand(),
        BrowserBrand::Firefox
    );
    assert_eq!(session.identity().wire_measurement.kind, Browser::Firefox);

    session
        .rotate_fingerprint()
        .await
        .expect("Firefox persona rotation succeeds over HTTP");
    assert_eq!(
        session.identity().fingerprint.browser_brand(),
        BrowserBrand::Firefox
    );

    let err = session
        .escalate()
        .await
        .expect_err("offline webdriver launcher returns sentinel error");
    assert!(matches!(
        err,
        HybridError::Scrape(SessionError::Browser(ref inner))
            if matches!(inner.kind(), ErrorKind::Unsupported(_))
    ));

    let config = captured
        .lock()
        .expect("test mutex")
        .take()
        .expect("Firefox BrowserConfig should be passed to webdriver_launcher");
    assert_eq!(config.browser.kind, Browser::Firefox);
    assert!(config.session.bidi);
    assert!(config.browser.tls.accepts_insecure_certs_capability());
    assert!(
        config
            .browser
            .proxy
            .server
            .as_deref()
            .is_some_and(|server| {
                server.starts_with("http://127.0.0.1:") && !server.contains('@')
            }),
        "Firefox MITM proxy server must not embed credentials: {:?}",
        config.browser.proxy.server
    );
    assert_eq!(
        config
            .session
            .firefox
            .preferences()
            .get("network.proxy.allow_hijacking_localhost"),
        Some(&FirefoxPreference::Bool(true))
    );
    session.close().await.expect("closes session");
}
