//! The fetch loop of the session: load, detect, decide, act, and load again, in whichever mode the
//! session is in.

use std::fmt;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

use super::{HybridError, HybridSession, Leg};
use crate::network::proxy::redact::RedactedUrl;
use crate::network::proxy::route::ProxyKey;
use crate::network::wire::WireProtocol;
pub(super) use crate::session::cdp::Target;
use crate::session::cdp::{NavResponse, PageSnapshot};
use crate::session::challenge::detect::{ChallengeKind, Detection};
use crate::session::challenge::mitigation::{FetchKind, GiveUpReason, Mitigation};
#[cfg(test)]
use crate::session::driver::saturating_ms;
use crate::session::driver::{Solved, give_up, outcome_of};
use crate::session::error::SessionError;
use crate::session::http::{HttpAttempt, HttpFetch, HttpResponse, HttpSession};
use crate::session::ledger::events::SessionEvent;
use crate::session::ledger::state::SiteRecord;
use crate::session::passport::policy::{EscalateReason, Escalation};
use seleniumbase_rs::config::proxy_list::ProxyOutcome;

/// A page fetched by a [`HybridSession`](super::HybridSession), by whichever leg got it.
#[derive(Clone)]
pub struct HybridFetch {
    /// The URL the answer came from, after redirects.
    pub url: String,
    /// The HTTP status of the answer.
    pub status: u16,
    /// The response headers as (name, value) pairs.
    pub headers: Vec<(String, String)>,
    /// The page: the body of the response in HTTP mode, the rendered page in browser mode.
    pub body: String,
    /// What detection found. The kind is [`ChallengeKind::Clear`] for a page returned by a fetch.
    pub detection: Detection,
    /// The mode the page was got in. A page that took a challenge to reach is usually an HTTP
    /// page: the browser earned the clearance and the session went back to HTTP to use it.
    pub fetch_kind: FetchKind,
    /// How many loads the fetch took, counting from one.
    pub attempts: u32,
    /// The challenge that was solved on the way, if one was.
    pub solved: Option<ChallengeKind>,
    /// The egress the page came through; `None` for the direct connection.
    pub proxy: Option<ProxyKey>,
    protocol: Option<WireProtocol>,
}

impl fmt::Debug for HybridFetch {
    /// The URL redacted, the body and headers counted: either can hold a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridFetch")
            .field("url", &RedactedUrl::new(&self.url))
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("detection", &self.detection.kind)
            .field("fetch_kind", &self.fetch_kind)
            .field("attempts", &self.attempts)
            .field("solved", &self.solved)
            .field("proxy", &self.proxy)
            .field("protocol", &self.protocol)
            .finish()
    }
}

impl HybridFetch {
    /// Returns the negotiated wire protocol when fetched over [`FetchKind::Http`], or `None`
    /// when loaded by the browser leg.
    #[must_use]
    pub fn protocol(&self) -> Option<WireProtocol> {
        self.protocol
    }

    /// A page got over HTTP. A body that is not UTF-8 is read lossily: the bytes of a page that
    /// is not text are not what a fetch is for.
    fn from_reply(reply: &HttpResponse, detection: Detection, egress: Option<ProxyKey>) -> Self {
        Self {
            url: reply.url().as_str().to_owned(),
            status: reply.status(),
            headers: reply.headers().as_pairs().to_vec(),
            body: String::from_utf8_lossy(reply.bytes()).into_owned(),
            detection,
            fetch_kind: FetchKind::Http,
            attempts: 0,
            solved: None,
            proxy: egress,
            protocol: Some(reply.protocol()),
        }
    }

    /// A page got through the browser.
    fn from_page(response: NavResponse, snapshot: PageSnapshot, egress: Option<ProxyKey>) -> Self {
        Self {
            url: response.url,
            status: response.status,
            headers: response.headers,
            body: snapshot.body,
            detection: snapshot.detection,
            fetch_kind: FetchKind::Browser,
            attempts: 0,
            solved: None,
            proxy: egress,
            protocol: None,
        }
    }
}

/// How far a fetch has got.
#[derive(Default)]
struct Progress {
    /// The load now under way, counting from one.
    attempt: u32,
    solved: Option<Solved>,
}

/// One load and what the policies made of it.
struct Loaded {
    fetch: HybridFetch,
    action: Mitigation,
    /// What the session policy said about the load: only an HTTP verdict carries one.
    transition: Escalation,
}

/// What a loop does after an action was carried out.
enum Step {
    /// The page is real; return it.
    Finish(Box<HybridFetch>),
    /// Load the page again, in whatever mode the session is in now.
    Again,
}

/// What `load_once` takes out of the leg before it lets go of it.
enum Raw {
    Http(HttpSession),
    Browser(Result<(NavResponse, PageSnapshot), SessionError>),
}

impl HybridSession {
    /// Fetches `url` in whichever mode the session is in, moving between HTTP and the browser as
    /// the policies decide. See the [module documentation](super) for the loop.
    ///
    /// A site in cooldown is not requested at all. The state of the site (successes, challenges,
    /// cooldown) is read before the first load and saved after the last, whether the fetch worked
    /// or not.
    ///
    /// # Errors
    ///
    /// - [`SessionError::CoolingDown`] when the site is to be left alone, before or because of this
    ///   fetch;
    /// - [`SessionError::Unsolved`] when a challenge was still there after the attempts allowed;
    /// - [`SessionError::GaveUp`] when the policy stopped for another reason;
    /// - [`SessionError::Navigation`] when the URL is not valid or the browser could not load it;
    /// - [`HybridError::Http`] when an HTTP request failed, and [`HybridError::Mitm`],
    ///   [`HybridError::WireFormat`] and [`HybridError::Scrape`] when a change of mode, a
    ///   rotation, the store or the browser failed.
    #[tracing::instrument(skip_all, fields(url = %RedactedUrl::new(url)))]
    pub async fn fetch(&mut self, url: &str) -> Result<HybridFetch, HybridError> {
        let target = Target::parse(url)?;
        self.wiring.driver.acquire_limit(&target.site).await;
        let mut state = self
            .wiring
            .driver
            .load_site_or_cooldown(&target.site)
            .await?;
        self.egress.site = Some(target.site.clone());
        let outcome = Box::pin(self.attempts(&target, &mut state)).await;
        let saved = self.wiring.driver.save_site(state).await;
        let fetched = outcome?;
        saved?;
        Ok(fetched)
    }

    /// Loads, decides and acts until the page is real or the policy stops.
    async fn attempts(
        &mut self,
        target: &Target,
        state: &mut SiteRecord,
    ) -> Result<HybridFetch, HybridError> {
        Box::pin(self.preflight(target, state)).await?;
        let mut progress = Progress::default();
        loop {
            progress.attempt = progress.attempt.saturating_add(1);
            let loaded = self.load_once(target, state, progress.attempt).await?;
            match Box::pin(self.step(loaded, target, state, &mut progress)).await? {
                Step::Finish(fetched) => return Ok(*fetched),
                Step::Again => {}
            }
        }
    }

    /// Asks the session policy, before the request, whether the browser should take it.
    async fn preflight(&mut self, target: &Target, state: &SiteRecord) -> Result<(), HybridError> {
        if !self.wiring.allow_browser_escalation {
            return Ok(());
        }
        let transition = match &self.leg {
            Leg::Http(http) => {
                http.preflight(&target.url, &self.identity, Some(state), &self.wiring.rules)?
            }
            Leg::Browser(_) => Escalation::Stay,
        };
        if matches!(transition, Escalation::Escalate(_)) {
            Box::pin(self.switch_to(FetchKind::Browser, transition)).await?;
        }
        Ok(())
    }

    /// Navigates `url` explicitly through the browser leg (escalating first if currently on HTTP).
    pub(crate) async fn load_via_browser(&mut self, url: &str) -> Result<HybridFetch, HybridError> {
        let target = Target::parse(url)?;
        self.wiring.driver.acquire_limit(&target.site).await;
        let mut state = self
            .wiring
            .driver
            .load_site_or_cooldown(&target.site)
            .await?;
        self.egress.site = Some(target.site.clone());
        Box::pin(self.escalate()).await?;
        let loaded = match &mut self.leg {
            Leg::Browser(leg) => leg.load(&target.url).await,
            Leg::Http(_) => {
                return Err(SessionError::Navigation {
                    url: target.redacted,
                    reason: "browser leg is not active".to_owned(),
                }
                .into());
            }
        };
        let (response, snapshot) = match loaded {
            Ok(page) => page,
            Err(error) => {
                self.report(ProxyOutcome::ConnectFailed);
                return Err(error.into());
            }
        };
        state.record(&snapshot.detection, FetchKind::Browser, self.now());
        state.last_proxy = self.egress_key().cloned();
        self.report(outcome_of(snapshot.detection.kind));
        let mut fetch = HybridFetch::from_page(response, snapshot, self.egress_key().cloned());
        fetch.attempts = 1;
        self.wiring.driver.save_site(state).await?;
        Ok(fetch)
    }

    /// One load by the leg in use, judged by the policies.
    async fn load_once(
        &mut self,
        target: &Target,
        state: &mut SiteRecord,
        attempt: u32,
    ) -> Result<Loaded, HybridError> {
        let raw = match &mut self.leg {
            Leg::Http(http) => Raw::Http(http.clone()),
            Leg::Browser(leg) => Raw::Browser(leg.load(&target.url).await),
        };
        match raw {
            Raw::Http(http) => self.http_load(&http, target, state, attempt).await,
            Raw::Browser(loaded) => self.browser_judge(loaded, target, state, attempt),
        }
    }

    /// One request over HTTP. The HTTP session detects the challenge, asks the mitigation policy
    /// and the session policy, and reports the request and the challenge to the sink.
    async fn http_load(
        &mut self,
        http: &HttpSession,
        target: &Target,
        state: &mut SiteRecord,
        attempt: u32,
    ) -> Result<Loaded, HybridError> {
        let context = HttpAttempt {
            number: attempt,
            previous_challenges: state.consecutive_challenges,
            can_rotate_proxy: self.egress.size > 1,
            can_escalate: self.wiring.allow_browser_escalation,
        };
        let fetched = http
            .fetch(&target.url, &context, &self.wiring.rules, &self.identity)
            .await;
        let HttpFetch { reply, verdict } = match fetched {
            Ok(fetched) => fetched,
            Err(error) => {
                self.report(ProxyOutcome::ConnectFailed);
                return Err(error.into());
            }
        };
        state.record(&verdict.detection, FetchKind::Http, self.now());
        state.last_proxy = self.egress_key().cloned();
        self.report(outcome_of(verdict.detection.kind));
        Ok(Loaded {
            fetch: HybridFetch::from_reply(
                &reply,
                verdict.detection.clone(),
                self.egress_key().cloned(),
            ),
            action: verdict.action,
            transition: verdict.escalation,
        })
    }

    /// Judges a page the browser loaded. The requests themselves are reported by the MITM proxy,
    /// which sees every one the browser makes.
    fn browser_judge(
        &mut self,
        loaded: Result<(NavResponse, PageSnapshot), SessionError>,
        target: &Target,
        state: &mut SiteRecord,
        attempt: u32,
    ) -> Result<Loaded, HybridError> {
        let (response, snapshot) = match loaded {
            Ok(page) => page,
            Err(error) => {
                self.report(ProxyOutcome::ConnectFailed);
                return Err(error.into());
            }
        };
        let detection = &snapshot.detection;
        state.record(detection, FetchKind::Browser, self.now());
        state.last_proxy = self.egress_key().cloned();
        if detection.kind != ChallengeKind::Clear {
            self.emit(&SessionEvent::ChallengeDetected {
                url: target.redacted.clone(),
                kind: detection.kind,
                vendor: detection.evidence.vendor,
                fetch_kind: FetchKind::Browser,
            });
        }
        self.report(outcome_of(detection.kind));
        let action = self.decide_in_browser(target, state, detection, attempt);
        Ok(Loaded {
            fetch: HybridFetch::from_page(response, snapshot, self.egress_key().cloned()),
            action,
            transition: Escalation::Stay,
        })
    }

    /// Asks the mitigation policy what to do about a page the browser loaded, and says so.
    fn decide_in_browser(
        &self,
        target: &Target,
        state: &SiteRecord,
        detection: &Detection,
        attempt: u32,
    ) -> Mitigation {
        self.wiring.driver.decide_browser_action(
            &self.wiring.rules.mitigation,
            target,
            state,
            detection,
            attempt,
            self.egress.size > 1,
        )
    }

    /// Carries out the action chosen for a load.
    async fn step(
        &mut self,
        loaded: Loaded,
        target: &Target,
        state: &mut SiteRecord,
        progress: &mut Progress,
    ) -> Result<Step, HybridError> {
        let Loaded {
            fetch,
            action,
            transition,
        } = loaded;
        let detection = &fetch.detection;
        let attempt = progress.attempt;
        match action {
            Mitigation::Proceed => {
                return Ok(Step::Finish(Box::new(
                    self.finished(target, fetch, progress),
                )));
            }
            Mitigation::Solve => Box::pin(self.solve(detection, progress)).await?,
            Mitigation::Escalate => {
                Box::pin(self.hand_over(state, detection, transition)).await?;
            }
            Mitigation::Retry { after } => tokio::time::sleep(after).await,
            Mitigation::RotateProxy => self.rotate_or_give_up(target, detection, attempt).await?,
            Mitigation::RotateFingerprint => self.rotate_fingerprint().await?,
            Mitigation::Cooldown { until } => return Err(self.cool_down(target, state, until)),
            Mitigation::GiveUp(reason) => {
                return Err(give_up(target, detection, reason, attempt).into());
            }
        }
        Ok(Step::Again)
    }

    /// Solves the challenge in the browser, moves the cookies it earned into the identity, and
    /// goes back to HTTP when the session policy says the identity can carry on from there.
    async fn solve(
        &mut self,
        detection: &Detection,
        progress: &mut Progress,
    ) -> Result<(), HybridError> {
        progress.solved.get_or_insert_with(|| Solved {
            kind: detection.kind,
            since: Instant::now(),
        });
        let seed = self.persona.seed;
        let solve_options = self.wiring.rules.mitigation.solve.clone();
        let puzzle_solver = self.wiring.driver.puzzle_solver.as_deref();
        let Leg::Browser(leg) = &mut self.leg else {
            return Ok(());
        };
        leg.solve(detection, seed, &solve_options, puzzle_solver)
            .await?;
        let identity = self.synced_identity().await?;
        let transition = self.wiring.rules.escalation.after_fetch(
            FetchKind::Browser,
            detection,
            &Mitigation::Solve,
            &identity,
        );
        if matches!(transition, Escalation::Demote(_)) {
            self.move_to(identity, FetchKind::Http, transition).await?;
        }
        Ok(())
    }

    /// Hands the request to the browser after a challenge met over HTTP.
    ///
    /// The challenge streak starts again: the hand-over is not a failure the rotation ladder
    /// should count against the browser.
    async fn hand_over(
        &mut self,
        state: &mut SiteRecord,
        detection: &Detection,
        transition: Escalation,
    ) -> Result<(), HybridError> {
        if self.fetch_kind() == FetchKind::Browser || !self.wiring.allow_browser_escalation {
            return Ok(());
        }
        let reason = match transition {
            Escalation::Escalate(reason) => reason,
            _ => EscalateReason::Challenge(detection.kind),
        };
        state.consecutive_challenges = 0;
        Box::pin(self.switch_to(FetchKind::Browser, Escalation::Escalate(reason))).await
    }

    /// Rotates the egress; with none left to rotate to, the fetch gives up.
    async fn rotate_or_give_up(
        &mut self,
        target: &Target,
        detection: &Detection,
        attempt: u32,
    ) -> Result<(), HybridError> {
        match self.rotate_proxy().await {
            Err(HybridError::Scrape(SessionError::NoProxyLeft)) => {
                Err(give_up(target, detection, GiveUpReason::NoEgressLeft, attempt).into())
            }
            other => other,
        }
    }

    /// Leaves the site alone until `until`, and says so.
    fn cool_down(&self, target: &Target, state: &mut SiteRecord, until: u64) -> HybridError {
        self.wiring
            .driver
            .start_cooldown(target, state, until)
            .into()
    }

    /// The result of a fetch that ended on a real page.
    fn finished(
        &self,
        target: &Target,
        mut fetch: HybridFetch,
        progress: &Progress,
    ) -> HybridFetch {
        self.wiring.driver.emit_challenge_solved(
            target,
            progress.attempt,
            progress.solved.as_ref(),
        );
        fetch.attempts = progress.attempt;
        fetch.solved = progress.solved.as_ref().map(|solved| solved.kind);
        fetch
    }

    /// Tells the pool how the egress in use fared.
    fn report(&self, outcome: ProxyOutcome) {
        if let (Some(pool), Some(current)) = (&self.egress.pool, &self.egress.current) {
            pool.report(current.key(), outcome, self.now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::challenge::detect::ChallengeEvidence;

    const SECRET_URL: &str = "https://alice:s3cret@www.shop.co.uk/cart?token=hunter2&page=2";

    fn detection(kind: ChallengeKind) -> Detection {
        Detection {
            kind,
            evidence: ChallengeEvidence::default(),
        }
    }

    fn target() -> Target {
        Target::parse(SECRET_URL).expect("a target")
    }

    #[test]
    fn a_bare_host_gets_https_and_its_site_is_the_registrable_domain() {
        let target = Target::parse("www.shop.co.uk/cart").expect("a target");
        assert_eq!(target.url, "https://www.shop.co.uk/cart");
        assert_eq!(target.site, "shop.co.uk");
    }

    #[test]
    fn an_address_is_its_own_site() {
        let target = Target::parse("http://127.0.0.1:8080/x").expect("a target");
        assert_eq!(target.site, "127.0.0.1");
    }

    #[test]
    fn a_url_that_cannot_be_fetched_is_refused_without_echoing_it() {
        for raw in [
            "",
            "https://",
            "https://alice:s3cret@/cart?token=hunter2",
            "ht tp://alice:s3cret@shop.example/",
        ] {
            let error = Target::parse(raw)
                .err()
                .unwrap_or_else(|| panic!("{raw:?} was fetched"));
            assert!(
                matches!(error, SessionError::Navigation { .. }),
                "{error:?}"
            );
            let shown = format!("{error} | {error:?}");
            for secret in ["s3cret", "hunter2", "alice"] {
                assert!(!shown.contains(secret), "{secret} in {shown}");
            }
        }
    }

    #[test]
    fn a_passable_challenge_that_ran_out_of_attempts_is_unsolved() {
        for kind in [ChallengeKind::JsChallenge, ChallengeKind::Interactive] {
            let error = give_up(
                &target(),
                &detection(kind),
                GiveUpReason::AttemptsExhausted,
                4,
            );
            assert!(
                matches!(error, SessionError::Unsolved { kind: found, attempts: 4, .. } if found == kind),
                "{error:?}"
            );
        }
    }

    #[test]
    fn every_other_way_to_stop_is_a_give_up_with_its_reason() {
        let cases = [
            (ChallengeKind::Blocked, GiveUpReason::Blocked),
            (ChallengeKind::JsChallenge, GiveUpReason::NoEgressLeft),
            (ChallengeKind::Blocked, GiveUpReason::AttemptsExhausted),
        ];
        for (kind, reason) in cases {
            let error = give_up(&target(), &detection(kind), reason, 2);
            assert!(
                matches!(error, SessionError::GaveUp { reason: found, .. } if found == reason),
                "{error:?}"
            );
        }
    }

    #[test]
    fn the_egress_fares_by_what_the_site_answered() {
        assert_eq!(outcome_of(ChallengeKind::Clear), ProxyOutcome::Success);
        assert_eq!(outcome_of(ChallengeKind::Blocked), ProxyOutcome::Blocked);
        for kind in [
            ChallengeKind::JsChallenge,
            ChallengeKind::Interactive,
            ChallengeKind::RateLimited {
                retry_after_secs: None,
            },
        ] {
            assert_eq!(outcome_of(kind), ProxyOutcome::Challenged);
        }
    }

    #[test]
    fn a_fetch_shows_its_url_redacted_and_counts_what_may_hold_a_credential() {
        let fetch = HybridFetch {
            url: SECRET_URL.to_owned(),
            status: 200,
            headers: vec![("set-cookie".to_owned(), "cf_clearance=s3cret".to_owned())],
            body: "<p>hunter2</p>".to_owned(),
            detection: detection(ChallengeKind::Clear),
            fetch_kind: FetchKind::Http,
            attempts: 1,
            solved: None,
            proxy: None,
            protocol: Some(WireProtocol::Http2),
        };
        assert_eq!(fetch.protocol(), Some(WireProtocol::Http2));
        let shown = format!("{fetch:?}");
        for secret in ["alice", "s3cret", "hunter2"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        assert!(
            shown.contains("page=2") && shown.contains("body_bytes: 14"),
            "{shown}"
        );
    }

    #[test]
    fn the_time_a_challenge_took_saturates_instead_of_wrapping() {
        assert_eq!(saturating_ms(Duration::from_millis(250)), 250);
        assert_eq!(saturating_ms(Duration::MAX), u64::MAX);
    }

    #[test]
    fn hybrid_fetch_from_page_has_no_wire_protocol() {
        let nav = NavResponse {
            url: "https://example.test/".to_owned(),
            status: 200,
            headers: Vec::new(),
        };
        let snapshot = PageSnapshot {
            body: "<html>ok</html>".to_owned(),
            detection: detection(ChallengeKind::Clear),
        };
        let fetch = HybridFetch::from_page(nav, snapshot, None);
        assert_eq!(fetch.protocol(), None);
        assert_eq!(fetch.fetch_kind, FetchKind::Browser);
    }
}
