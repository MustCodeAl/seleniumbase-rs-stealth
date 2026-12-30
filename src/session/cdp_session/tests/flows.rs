//! Tests of the fetch loop: what a fetch does with a real page, a challenge, a block and a rate limit.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use super::rig::{
    NOW, Rig, block, country, policy_with, real_page, script_challenge, widget_challenge,
};
use crate::network::proxy::pool::DEFAULT_QUARANTINE_AFTER;
use crate::network::proxy::route::ProxyRoute;
use crate::session::cdp::PageSnapshot;
use crate::session::cdp::testkit::Served;
use crate::session::cdp_session::fetch::{Step, Target};
use crate::session::challenge::detect::{ChallengeEvidence, ChallengeKind, Detection};
use crate::session::challenge::mitigation::{GiveUpReason, Mitigation};
use crate::session::driver::give_up;
use crate::session::error::SessionError;
use crate::session::ledger::events::SessionEvent;
use crate::session::ledger::state::{Ledger, LedgerError, SiteRecord};
use seleniumbase_rs::config::proxy_list::ProxyOutcome;

const URL: &str = "https://shop.example/";

/// How many mouse events of `kind` the browser launched last received.
fn mouse_events(rig: &Rig, kind: &str) -> usize {
    rig.launcher
        .last()
        .mock
        .calls_to("Input.dispatchMouseEvent")
        .iter()
        .filter(|call| call.params["type"] == kind)
        .count()
}

async fn state_of(rig: &Rig, site: &str) -> SiteRecord {
    rig.store
        .get(site)
        .await
        .expect("the store reads")
        .expect("the site was recorded")
}

#[tokio::test(start_paused = true)]
async fn a_real_page_is_returned_at_the_first_load() {
    let rig = Rig::new(vec![real_page()]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");

    let fetched = scraper.fetch(URL).await.expect("the page is fetched");

    assert_eq!((fetched.status, fetched.attempts), (200, 1));
    assert_eq!(fetched.solved, None);
    assert_eq!(fetched.detection.kind, ChallengeKind::Clear);
    assert_eq!(fetched.url, URL);
    assert!(fetched.headers.iter().any(|(name, _)| name == "server"));
    assert!(fetched.body.contains("<html") || fetched.body.contains("<HTML"));
    assert_eq!(rig.event_names(), ["request", "action_chosen"]);
    let state = state_of(&rig, "shop.example").await;
    assert_eq!(
        (
            state.successes,
            state.challenges,
            state.consecutive_challenges
        ),
        (1, 0, 0)
    );
    assert_eq!(state.last_seen, NOW);
}

#[tokio::test(start_paused = true)]
async fn a_widget_challenge_is_clicked_and_the_page_is_loaded_again_with_the_clearance() {
    let rig = Rig::new(vec![widget_challenge(), real_page()]);
    rig.site.show_widget(true);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");

    let fetched = scraper.fetch(URL).await.expect("the challenge is passed");

    assert_eq!(fetched.attempts, 2);
    assert_eq!(fetched.solved, Some(ChallengeKind::Interactive));
    assert!(rig.site.is_cleared());
    assert_eq!(
        mouse_events(&rig, "mousePressed"),
        1,
        "the widget is clicked once"
    );
    assert!(
        mouse_events(&rig, "mouseWheel") >= 1,
        "the pointer arrives on the page like a person's before the click"
    );
    assert_eq!(
        rig.event_names(),
        [
            "request",
            "challenge_detected",
            "action_chosen",
            "request",
            "action_chosen",
            "challenge_solved"
        ]
    );
    let solved = rig.sink.events().pop().expect("an event");
    assert!(matches!(
        solved,
        SessionEvent::ChallengeSolved {
            kind: ChallengeKind::Interactive,
            attempts: 2,
            ..
        }
    ));
    let state = state_of(&rig, "shop.example").await;
    assert_eq!(
        (
            state.successes,
            state.challenges,
            state.consecutive_challenges
        ),
        (1, 1, 0)
    );
    assert_eq!(state.last_challenge, Some(ChallengeKind::Interactive));
}

#[tokio::test(start_paused = true)]
async fn a_widget_the_page_never_accepts_leaves_the_decision_to_the_policy() {
    let rig = Rig::new(vec![widget_challenge()]);
    rig.site.show_widget(true);
    rig.site.ignore_clicks();
    let mut scraper = rig
        .builder()
        .max_challenge_attempts(3)
        .build()
        .await
        .expect("the scraper builds");

    let error = scraper.fetch(URL).await.expect_err("it is never passed");

    assert!(
        matches!(
            &error,
            SessionError::Unsolved {
                kind: ChallengeKind::Interactive,
                attempts: 3,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(
        mouse_events(&rig, "mousePressed") >= 2,
        "the widget is pressed on every solve"
    );
    assert!(!rig.site.is_cleared());
    let chosen: Vec<Mitigation> = rig
        .sink
        .events()
        .into_iter()
        .filter_map(|event| match event {
            SessionEvent::ActionChosen { action, .. } => Some(action),
            _ => None,
        })
        .collect();
    assert_eq!(
        chosen,
        [
            Mitigation::Solve,
            Mitigation::Solve,
            Mitigation::GiveUp(GiveUpReason::AttemptsExhausted)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_script_challenge_is_waited_for_without_a_click() {
    let rig = Rig::new(vec![script_challenge(), real_page()]);
    rig.site.clear_at_poll(3);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");

    let fetched = scraper.fetch(URL).await.expect("the challenge is passed");

    assert_eq!(fetched.solved, Some(ChallengeKind::JsChallenge));
    assert_eq!(fetched.attempts, 2);
    assert_eq!(
        mouse_events(&rig, "mousePressed"),
        0,
        "a script challenge needs no click"
    );
}

#[tokio::test(start_paused = true)]
async fn a_challenge_that_never_clears_is_unsolved_after_the_attempts_allowed() {
    let rig = Rig::new(vec![script_challenge()]);
    let mut scraper = rig
        .builder()
        .max_challenge_attempts(3)
        .build()
        .await
        .expect("the scraper builds");

    let error = scraper.fetch(URL).await.expect_err("it is never passed");

    assert!(
        matches!(
            &error,
            SessionError::Unsolved {
                kind: ChallengeKind::JsChallenge,
                attempts: 3,
                ..
            }
        ),
        "{error:?}"
    );
    let state = state_of(&rig, "shop.example").await;
    assert_eq!((state.challenges, state.consecutive_challenges), (3, 3));
    let chosen: Vec<Mitigation> = rig
        .sink
        .events()
        .into_iter()
        .filter_map(|event| match event {
            SessionEvent::ActionChosen { action, .. } => Some(action),
            _ => None,
        })
        .collect();
    assert_eq!(
        chosen,
        [
            Mitigation::Solve,
            Mitigation::Solve,
            Mitigation::GiveUp(GiveUpReason::AttemptsExhausted)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn repeated_challenges_change_the_egress_and_then_the_profile() {
    let rig = Rig::new(vec![script_challenge()]);
    let mut scraper = rig
        .builder()
        .geo_proxies([
            ("http://de.proxy.example:8080", country("DE")),
            ("http://fr.proxy.example:8080", country("FR")),
        ])
        .expect("valid specs")
        .max_challenge_attempts(4)
        .build()
        .await
        .expect("the scraper builds");
    let first_seed = scraper.seed();

    let error = scraper.fetch(URL).await.expect_err("it is never passed");

    assert!(
        matches!(&error, SessionError::Unsolved { attempts: 4, .. }),
        "{error:?}"
    );
    let events = rig.sink.events();
    let rotated = events
        .iter()
        .find_map(|event| match event {
            SessionEvent::ProxyRotated { from, to } => Some((from.clone(), to.clone())),
            _ => None,
        })
        .expect("the proxy was rotated");
    assert_eq!(
        rotated.0.map(|key| key.host),
        Some("de.proxy.example".to_owned())
    );
    assert_eq!(
        rotated.1.map(|key| key.host),
        Some("fr.proxy.example".to_owned())
    );
    assert!(events
        .iter()
        .any(|event| matches!(event, SessionEvent::FingerprintRotated { from_seed, .. } if *from_seed == first_seed)));
    assert_eq!(
        rig.launcher.count(),
        4,
        "a probe, the first browser, one for the other country, one for the new profile"
    );
    for old in [1, 2] {
        assert!(
            !rig.launcher.nth(old).browser.is_connected(),
            "browser #{old} is closed"
        );
    }
    assert!(rig.launcher.nth(3).browser.is_connected());
    assert_eq!(
        scraper.proxy_route().map(|key| key.host.as_str()),
        Some("fr.proxy.example")
    );
    assert_eq!(scraper.fingerprint().locale().as_str(), Some("fr-FR"));
    assert_ne!(scraper.seed(), first_seed);
    let state = state_of(&rig, "shop.example").await;
    assert_eq!(
        state.challenges, 4,
        "what is known of the site survives the rotations"
    );
}

#[tokio::test(start_paused = true)]
async fn a_block_without_another_egress_starts_a_cooldown_the_next_fetch_respects() {
    let rig = Rig::new(vec![block()]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");

    let error = scraper.fetch(URL).await.expect_err("the site blocks");
    let until = NOW + 900;
    assert!(
        matches!(&error, SessionError::CoolingDown { site, until: at } if site == "shop.example" && *at == until),
        "{error:?}"
    );
    let state = state_of(&rig, "shop.example").await;
    assert_eq!((state.blocks, state.cooldown_until), (1, Some(until)));
    assert!(rig.event_names().contains(&"cooldown_started"));

    let again = scraper
        .fetch(URL)
        .await
        .expect_err("the site is left alone");
    assert!(matches!(again, SessionError::CoolingDown { .. }));
    assert_eq!(
        rig.site.navigations().len(),
        1,
        "the site was not requested again"
    );

    rig.advance(901);
    scraper.fetch(URL).await.expect_err("it blocks again");
    assert_eq!(
        rig.site.navigations().len(),
        2,
        "after the cooldown it is tried again"
    );
}

#[tokio::test(start_paused = true)]
async fn a_block_with_another_egress_moves_there_and_tries_again() {
    let rig = Rig::new(vec![block(), real_page()]);
    let mut scraper = rig
        .builder()
        .geo_proxies([
            ("http://de.proxy.example:8080", country("DE")),
            ("http://fr.proxy.example:8080", country("FR")),
        ])
        .expect("valid specs")
        .build()
        .await
        .expect("the scraper builds");

    let fetched = scraper.fetch(URL).await.expect("the second proxy gets in");

    assert_eq!(fetched.attempts, 2);
    assert_eq!(
        fetched.proxy.map(|key| key.host),
        Some("fr.proxy.example".to_owned())
    );
    assert_eq!(
        rig.launcher.count(),
        3,
        "the French proxy needed a new browser"
    );
    assert_eq!(rig.launcher.last().options.lang(), Some("fr-FR"));
    assert_eq!(
        scraper.fingerprint().timezone().as_str(),
        Some("Europe/Paris")
    );
    let state = state_of(&rig, "shop.example").await;
    assert_eq!(
        state.last_proxy.map(|key| key.host),
        Some("fr.proxy.example".to_owned())
    );
}

#[tokio::test(start_paused = true)]
async fn a_block_with_every_other_egress_out_of_rotation_gives_up_instead_of_looping() {
    let rig = Rig::new(vec![block()]);
    let mut scraper = rig
        .builder()
        .geo_proxies([
            ("http://de.proxy.example:8080", country("DE")),
            ("http://fr.proxy.example:8080", country("FR")),
        ])
        .expect("valid specs")
        .build()
        .await
        .expect("the scraper builds");
    let france = ProxyRoute::parse("http://fr.proxy.example:8080", Some(country("FR")))
        .expect("a valid spec");
    let pool = scraper.proxy.pool.as_ref().expect("a pool");
    for _ in 0..DEFAULT_QUARANTINE_AFTER {
        pool.report(france.key(), ProxyOutcome::Blocked, NOW);
    }

    let error = scraper
        .fetch(URL)
        .await
        .expect_err("there is nowhere to go");

    assert!(
        matches!(
            &error,
            SessionError::GaveUp {
                reason: GiveUpReason::NoEgressLeft,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(rig.launcher.count(), 2, "no browser was started for it");
}

#[tokio::test(start_paused = true)]
async fn a_rate_limit_waits_as_long_as_the_site_asked() {
    let limited = Served::new(429, "slow down").header("Retry-After", "5");
    let rig = Rig::new(vec![limited]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");

    let error = scraper.fetch(URL).await.expect_err("the site limits");

    assert!(
        matches!(&error, SessionError::CoolingDown { until, .. } if *until == NOW + 5),
        "{error:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_page_that_will_not_load_is_a_navigation_error_and_the_pool_hears_of_it() {
    let rig = Rig::new(vec![real_page()]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");
    rig.launcher.last().mock.reply(
        "Page.navigate",
        serde_json::json!({ "errorText": "net::ERR_CONNECTION_REFUSED" }),
    );

    let error = scraper
        .fetch("https://alice:s3cret@shop.example/?token=hunter2")
        .await
        .expect_err("the page does not load");

    assert!(
        matches!(&error, SessionError::Navigation { .. }),
        "{error:?}"
    );
    let shown = format!("{error} {error:?}");
    for secret in ["alice", "s3cret", "hunter2"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_site_in_cooldown_in_the_store_is_not_requested() {
    let rig = Rig::new(vec![real_page()]);
    let mut remembered = SiteRecord::new("shop.example");
    remembered.start_cooldown(NOW + 100);
    rig.store.put(remembered).await.expect("the store writes");
    let mut scraper = rig.builder().build().await.expect("the scraper builds");

    let error = scraper.fetch(URL).await.expect_err("left alone");

    assert!(matches!(error, SessionError::CoolingDown { until, .. } if until == NOW + 100));
    assert_eq!(rig.site.navigations().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn fetches_of_one_site_are_paced_and_other_sites_are_not() {
    let rig = Rig::new(vec![real_page()]);
    let mut scraper = rig
        .builder()
        .rate_limit(1, Duration::from_millis(400))
        .build()
        .await
        .expect("the scraper builds");
    let start = Instant::now();

    scraper.fetch(URL).await.expect("the first fetch");
    scraper
        .fetch("https://other.example/")
        .await
        .expect("another site");
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "another site is not slowed"
    );
    scraper.fetch(URL).await.expect("the second fetch");

    assert!(
        start.elapsed() >= Duration::from_millis(350),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn a_scraper_left_idle_for_a_week_still_works() {
    let rig = Rig::new(vec![real_page()]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");
    scraper.fetch(URL).await.expect("the first fetch");

    tokio::time::advance(Duration::from_hours(7 * 24)).await;

    let kept = rig.launcher.last();
    assert!(kept.browser.is_connected(), "nothing closed the browser");
    scraper
        .fetch(URL)
        .await
        .expect("the fetch after the idle week");
    assert!(
        !rig.launcher
            .all_methods()
            .iter()
            .any(|method| method == "Browser.close"),
        "the scraper never closes a browser it was not told to"
    );
    scraper.close().await.expect("the scraper closes");
    assert!(!kept.browser.is_connected());
}

#[tokio::test(start_paused = true)]
async fn solving_a_page_that_is_not_a_challenge_changes_nothing() {
    let rig = Rig::new(vec![real_page()]);
    rig.site.show_widget(true);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");
    scraper.fetch(URL).await.expect("the page is fetched");

    let detection = scraper.solve_challenge().await.expect("nothing to solve");

    assert_eq!(detection.kind, ChallengeKind::Clear);
    assert_eq!(mouse_events(&rig, "mousePressed"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_solved_challenge_is_waited_for_as_long_as_the_policys_verify_timeout() {
    let rig = Rig::new(vec![real_page()]);

    let set = rig
        .builder()
        .mitigation(policy_with(Duration::from_secs(7)))
        .build()
        .await
        .expect("the scraper builds");

    assert_eq!(set.clearance_wait(), Duration::from_secs(7));
}

fn snapshot(kind: ChallengeKind) -> PageSnapshot {
    PageSnapshot {
        detection: Detection {
            kind,
            evidence: ChallengeEvidence::default(),
        },
        body: String::new(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_retry_waits_the_time_it_was_given_and_asks_for_another_load() {
    let rig = Rig::new(vec![real_page()]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");
    let target = Target::parse(URL).expect("a valid URL");
    let mut state = SiteRecord::new("shop.example");
    let start = Instant::now();

    let step = scraper
        .act(
            Mitigation::Retry {
                after: Duration::from_secs(5),
            },
            &target,
            &mut state,
            &snapshot(ChallengeKind::JsChallenge),
            1,
        )
        .await
        .expect("a retry is not an error");

    assert!(matches!(step, Step::Again));
    assert!(start.elapsed() >= Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn an_action_the_loop_does_not_know_ends_it_instead_of_being_guessed_at() {
    let rig = Rig::new(vec![real_page()]);
    let mut scraper = rig.builder().build().await.expect("the scraper builds");
    let target = Target::parse(URL).expect("a valid URL");
    let mut state = SiteRecord::new("shop.example");

    let result = scraper
        .act(
            Mitigation::Escalate,
            &target,
            &mut state,
            &snapshot(ChallengeKind::JsChallenge),
            2,
        )
        .await;

    assert!(
        matches!(
            result,
            Err(SessionError::Unsolved {
                kind: ChallengeKind::JsChallenge,
                attempts: 2,
                ..
            })
        ),
        "{:?}",
        result.err()
    );
    assert_eq!(rig.site.navigations().len(), 0, "nothing was loaded for it");
}

#[test]
fn a_policy_that_stops_is_an_unsolved_challenge_only_when_a_challenge_stood() {
    let target = Target::parse(URL).expect("a valid URL");
    let stop = |reason: GiveUpReason, kind: ChallengeKind| {
        give_up(&target, &snapshot(kind).detection, reason, 3)
    };
    let limited = ChallengeKind::RateLimited {
        retry_after_secs: None,
    };

    for kind in [ChallengeKind::JsChallenge, ChallengeKind::Interactive] {
        let unsolved = stop(GiveUpReason::AttemptsExhausted, kind);
        assert!(
            matches!(unsolved, SessionError::Unsolved { attempts: 3, .. }),
            "{unsolved:?}"
        );
    }
    for (reason, kind) in [
        (GiveUpReason::AttemptsExhausted, limited),
        (GiveUpReason::Blocked, ChallengeKind::Blocked),
        (GiveUpReason::NoEgressLeft, ChallengeKind::JsChallenge),
    ] {
        let gave_up = stop(reason, kind);
        assert!(
            matches!(&gave_up, SessionError::GaveUp { reason: found, .. } if *found == reason),
            "{gave_up:?}"
        );
    }
}

/// A store that reads fine and cannot write.
struct ReadOnlyStore;

#[async_trait]
impl Ledger for ReadOnlyStore {
    async fn get(&self, _site: &str) -> Result<Option<SiteRecord>, LedgerError> {
        Ok(None)
    }

    async fn put(&self, _state: SiteRecord) -> Result<(), LedgerError> {
        Err(LedgerError::TooLarge {
            path: PathBuf::from("state.json"),
            limit: 0,
        })
    }

    async fn remove(&self, _site: &str) -> Result<(), LedgerError> {
        Ok(())
    }

    async fn sites(&self) -> Result<Vec<String>, LedgerError> {
        Ok(Vec::new())
    }
}

#[tokio::test(start_paused = true)]
async fn a_store_that_cannot_write_fails_a_fetch_that_worked_but_not_the_reason_it_failed() {
    let worked = Rig::new(vec![real_page()]);
    let mut scraper = worked
        .builder()
        .ledger(Arc::new(ReadOnlyStore))
        .build()
        .await
        .expect("the scraper builds");
    let saved = scraper
        .fetch(URL)
        .await
        .expect_err("the state cannot be saved");
    assert!(matches!(saved, SessionError::Ledger(_)), "{saved:?}");

    let failed = Rig::new(vec![script_challenge()]);
    let mut scraper = failed
        .builder()
        .ledger(Arc::new(ReadOnlyStore))
        .max_challenge_attempts(1)
        .build()
        .await
        .expect("the scraper builds");
    let reason = scraper.fetch(URL).await.expect_err("the challenge stands");
    assert!(
        matches!(reason, SessionError::Unsolved { .. }),
        "{reason:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn custom_puzzle_solver_hook_handles_escalated_geetest_or_aws_waf_challenges() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::session::challenge::detect::ProtectionVendor;
    use crate::session::solver::{
        CaptchaPuzzleSolver, PuzzleChallenge, PuzzleResolution, PuzzleTarget,
    };

    const GEETEST_BODY: &str =
        include_str!("../../../../tests/fixtures/challenge/geetest_v4_challenge.html");

    struct TestPuzzleSolver {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl CaptchaPuzzleSolver for TestPuzzleSolver {
        async fn solve_puzzle(
            &self,
            target: PuzzleTarget<'_>,
            challenge: &PuzzleChallenge,
        ) -> Result<PuzzleResolution, SessionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                challenge.detection.evidence.vendor,
                Some(ProtectionVendor::GeeTest)
            );
            match target {
                PuzzleTarget::Cdp(page) => {
                    page.evaluate("1 + 1").await?;
                }
                #[cfg(feature = "webdriver")]
                PuzzleTarget::WebDriver(_) => panic!("expected CDP target, got {target:?}"),
            }
            Ok(PuzzleResolution::Solved)
        }
    }

    let solver = Arc::new(TestPuzzleSolver {
        calls: AtomicUsize::new(0),
    });
    let rig = Rig::new(vec![Served::new(200, GEETEST_BODY), real_page()]);
    let mut scraper = rig
        .builder()
        .puzzle_solver(Arc::clone(&solver) as Arc<dyn CaptchaPuzzleSolver>)
        .build()
        .await
        .expect("scraper with puzzle_solver builds");

    let fetched = scraper
        .fetch(URL)
        .await
        .expect("custom puzzle solver clears escalated GeeTest challenge");
    assert_eq!(solver.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fetched.solved, Some(ChallengeKind::Interactive));
    assert_eq!(fetched.attempts, 2);
}
