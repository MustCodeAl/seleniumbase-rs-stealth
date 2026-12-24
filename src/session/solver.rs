//! Pluggable async CAPTCHA puzzle solver hook for escalated challenges.
//!
//! Built-in click, slider, and press-and-hold handling covers Turnstile,
//! `DataDome` sliders, `FriendlyCaptcha`, and `PerimeterX` `#px-captcha`.
//! Callers can attach an implementation of [`CaptchaPuzzleSolver`] to
//! [`CdpSessionBuilder::puzzle_solver`](crate::session::cdp_session::CdpSessionBuilder::puzzle_solver)
//! or `HybridSessionBuilder::puzzle_solver` (feature `network`)
//! to solve escalated image/audio/token challenges such as AWS WAF CAPTCHA,
//! `GeeTest` v3/v4, `hCaptcha`, or `reCAPTCHA` puzzles.

use std::fmt;

use async_trait::async_trait;
#[cfg(feature = "webdriver")]
use seleniumbase_rs::BrowserSession;
use seleniumbase_rs::sb_cdp::Page;

use crate::session::challenge::detect::Detection;
use crate::session::error::SessionError;

/// Browser handle passed to [`CaptchaPuzzleSolver::solve_puzzle`].
#[non_exhaustive]
pub enum PuzzleTarget<'a> {
    /// Chromium pure CDP tab.
    Cdp(&'a Page),
    /// WebDriver / `BiDi` session (such as Firefox inside `HybridSession`).
    #[cfg(feature = "webdriver")]
    WebDriver(&'a BrowserSession),
}

impl fmt::Debug for PuzzleTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cdp(_) => f.write_str("PuzzleTarget::Cdp(..)"),
            #[cfg(feature = "webdriver")]
            Self::WebDriver(_) => f.write_str("PuzzleTarget::WebDriver(..)"),
        }
    }
}

/// Snapshot of the challenged response passed to [`CaptchaPuzzleSolver::solve_puzzle`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PuzzleChallenge {
    /// Final URL of the challenged page.
    pub url: String,
    /// Challenge detection verdict and vendor evidence.
    pub detection: Detection,
    /// Deterministic seed of the active browser persona.
    pub seed: u64,
}

impl PuzzleChallenge {
    /// Creates a [`PuzzleChallenge`] for the current page `url`, `detection`, and persona `seed`.
    #[must_use]
    pub fn new(url: impl Into<String>, detection: Detection, seed: u64) -> Self {
        Self {
            url: url.into(),
            detection,
            seed,
        }
    }
}

/// Outcome returned by [`CaptchaPuzzleSolver::solve_puzzle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PuzzleResolution {
    /// The custom solver acted on the puzzle; the session should check or wait for clearance.
    Solved,
    /// This solver does not handle the current challenge; fall through to standard clearance wait.
    Unsupported,
}

/// Optional async hook invoked when an interactive challenge escalates or requires custom puzzle
/// solving (for example AWS WAF, `GeeTest`, `hCaptcha`, or `reCAPTCHA`).
#[async_trait]
pub trait CaptchaPuzzleSolver: Send + Sync {
    /// Attempts to solve `challenge` on the active browser `target`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] when communicating with the browser fails or the solver aborts
    /// with a fatal session error.
    async fn solve_puzzle(
        &self,
        target: PuzzleTarget<'_>,
        challenge: &PuzzleChallenge,
    ) -> Result<PuzzleResolution, SessionError>;
}
