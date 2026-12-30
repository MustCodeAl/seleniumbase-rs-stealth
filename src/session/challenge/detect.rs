//! Detects bot-protection challenges in a response, with the evidence that supports each verdict.
//!
//! Backed by `antibot_detector::challenge` (canonical marker tables in
//! `antibot_detector::challenge::markers` and a single-pass zero-allocation Aho-Corasick DFA
//! scanner). A vendor header, a CAPTCHA widget, or a bare 403 is evidence and nothing more:
//! [`detect`] returns [`ChallengeKind::Clear`] with that evidence attached.

use antibot_detector::challenge::WidgetKind;
pub use antibot_detector::challenge::{
    ChallengeKind, MAX_SCAN_BYTES, ProtectionVendor, ResponseView, clearance_cookie,
};
use seleniumbase_rs::sb_cdp::Captcha;

/// What the scan found, kept with the verdict so a caller can log why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChallengeEvidence {
    /// The vendor behind the verdict, or the vendor a header says fronts the site when there is
    /// no verdict.
    pub vendor: Option<ProtectionVendor>,
    /// The markers and header names that matched, in table order. A header such as `cf-ray`
    /// appears here too, though it never decides anything.
    pub markers: Vec<&'static str>,
    /// The CAPTCHA widget on the page, when one is present, whether or not the page is a challenge.
    pub widget: Option<Captcha>,
}

/// A verdict and the evidence behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    /// What the response asks of the client.
    pub kind: ChallengeKind,
    /// What the scan saw.
    pub evidence: ChallengeEvidence,
}

/// Maps `antibot-detector`'s [`WidgetKind`] onto core's [`Captcha`] enum.
const fn widget_to_captcha(widget: WidgetKind) -> Option<Captcha> {
    match widget {
        WidgetKind::Turnstile => Some(Captcha::Turnstile),
        WidgetKind::Recaptcha => Some(Captcha::Recaptcha),
        WidgetKind::Hcaptcha => Some(Captcha::Hcaptcha),
        WidgetKind::FriendlyCaptcha => Some(Captcha::FriendlyCaptcha),
        WidgetKind::DataDome => Some(Captcha::DataDome),
        _ => None,
    }
}

/// Decides what `view` asks of the client.
///
/// Markers are matched in the first [`MAX_SCAN_BYTES`] of the body and in the headers, without
/// regard to case. A vendor header or a widget alone is evidence, not a verdict; so is a status
/// such as 403 with no marker. Status 429 without a marker is [`ChallengeKind::RateLimited`].
#[must_use]
pub fn detect(view: &ResponseView<'_>) -> Detection {
    let found = antibot_detector::challenge::detect(view);
    Detection {
        kind: found.kind,
        evidence: ChallengeEvidence {
            vendor: found.evidence.vendor,
            markers: found.evidence.markers,
            widget: found.evidence.widget.and_then(widget_to_captcha),
        },
    }
}

#[cfg(test)]
mod cases;
#[cfg(test)]
mod tests;
