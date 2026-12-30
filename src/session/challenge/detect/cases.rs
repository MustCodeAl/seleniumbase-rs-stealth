//! Fixture table for [`super::tests`], pairing every HTML fixture with its expected verdict.

use super::{ChallengeKind, ProtectionVendor};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../../tests/fixtures/challenge/", $name))
    };
}

pub(super) type Headers = &'static [(&'static str, &'static str)];

pub(super) struct Case {
    pub(super) name: &'static str,
    pub(super) body: &'static str,
    pub(super) status: u16,
    pub(super) headers: Headers,
    pub(super) kind: ChallengeKind,
    pub(super) vendor: Option<ProtectionVendor>,
}

pub(super) const CF_HEADERS: Headers = &[
    ("Server", "cloudflare"),
    ("CF-RAY", "8a1b2c3d4e5f6071-AMS"),
    ("cf-mitigated", "challenge"),
];
pub(super) const CF_PLAIN: Headers =
    &[("server", "cloudflare"), ("cf-ray", "8a1b2c3d4e5f6071-AMS")];

fn case(
    name: &'static str,
    body: &'static str,
    status: u16,
    headers: Headers,
    kind: ChallengeKind,
    vendor: Option<ProtectionVendor>,
) -> Case {
    Case {
        name,
        body,
        status,
        headers,
        kind,
        vendor,
    }
}

const JS: ChallengeKind = ChallengeKind::JsChallenge;
const NONE: ChallengeKind = ChallengeKind::Clear;

/// The Cloudflare fixtures, with the response each was served in.
fn cloudflare_cases() -> Vec<Case> {
    let cloudflare = Some(ProtectionVendor::Cloudflare);
    vec![
        case(
            "cloudflare_managed",
            fixture!("cloudflare_managed.html"),
            403,
            CF_HEADERS,
            JS,
            cloudflare,
        ),
        case(
            "cloudflare_legacy_js",
            fixture!("cloudflare_legacy_js.html"),
            503,
            CF_PLAIN,
            JS,
            cloudflare,
        ),
        case(
            "cloudflare_turnstile_challenge",
            fixture!("cloudflare_turnstile_challenge.html"),
            403,
            CF_PLAIN,
            ChallengeKind::Interactive,
            cloudflare,
        ),
        case(
            "cloudflare_blocked",
            fixture!("cloudflare_blocked.html"),
            403,
            CF_PLAIN,
            ChallengeKind::Blocked,
            cloudflare,
        ),
        case(
            "cloudflare_normal_page",
            fixture!("cloudflare_normal_page.html"),
            200,
            CF_PLAIN,
            NONE,
            cloudflare,
        ),
    ]
}

/// The fixtures of the other vendors' challenge and block pages.
fn vendor_cases() -> Vec<Case> {
    vec![
        case(
            "datadome_captcha",
            fixture!("datadome_captcha.html"),
            403,
            &[("x-datadome", "protected")],
            ChallengeKind::Interactive,
            Some(ProtectionVendor::DataDome),
        ),
        case(
            "perimeterx_block",
            fixture!("perimeterx_block.html"),
            403,
            &[],
            ChallengeKind::Interactive,
            Some(ProtectionVendor::PerimeterX),
        ),
        case(
            "akamai_bm_verify",
            fixture!("akamai_bm_verify.html"),
            200,
            &[("server", "AkamaiGHost")],
            JS,
            Some(ProtectionVendor::Akamai),
        ),
        case(
            "akamai_access_denied",
            fixture!("akamai_access_denied.html"),
            403,
            &[("Server", "AkamaiGHost")],
            ChallengeKind::Blocked,
            Some(ProtectionVendor::Akamai),
        ),
        case(
            "imperva_incident",
            fixture!("imperva_incident.html"),
            403,
            &[("x-iinfo", "12-34-56 NNNN CT(0 0 0) RT(1 2)")],
            ChallengeKind::Blocked,
            Some(ProtectionVendor::Imperva),
        ),
        case(
            "imperva_pardon",
            fixture!("imperva_pardon.html"),
            200,
            &[],
            JS,
            Some(ProtectionVendor::Imperva),
        ),
        case(
            "geetest_v3_challenge",
            fixture!("geetest_v3_challenge.html"),
            200,
            &[],
            ChallengeKind::Interactive,
            Some(ProtectionVendor::GeeTest),
        ),
        case(
            "geetest_v4_challenge",
            fixture!("geetest_v4_challenge.html"),
            200,
            &[],
            ChallengeKind::Interactive,
            Some(ProtectionVendor::GeeTest),
        ),
    ]
}

/// Kasada and AWS WAF, a rate limit, and the pages that are not challenges.
fn other_cases() -> Vec<Case> {
    vec![
        case(
            "kasada_challenge",
            fixture!("kasada_challenge.html"),
            429,
            &[],
            JS,
            Some(ProtectionVendor::Kasada),
        ),
        case(
            "aws_waf_challenge",
            fixture!("aws_waf_challenge.html"),
            202,
            &[("x-amzn-waf-action", "challenge")],
            JS,
            Some(ProtectionVendor::AwsWaf),
        ),
        case(
            "aws_waf_captcha",
            fixture!("aws_waf_captcha.html"),
            405,
            &[("x-amzn-waf-action", "captcha")],
            ChallengeKind::Interactive,
            Some(ProtectionVendor::AwsWaf),
        ),
        case(
            "rate_limited",
            fixture!("rate_limited.html"),
            429,
            &[("Retry-After", "30")],
            ChallengeKind::RateLimited {
                retry_after_secs: Some(30),
            },
            None,
        ),
        case(
            "turnstile_login_form",
            fixture!("turnstile_login_form.html"),
            200,
            &[],
            NONE,
            None,
        ),
        case(
            "kasada_sdk_on_normal_page",
            fixture!("kasada_sdk_on_normal_page.html"),
            200,
            &[],
            NONE,
            None,
        ),
        case(
            "plain_article",
            fixture!("plain_article.html"),
            200,
            &[],
            NONE,
            None,
        ),
    ]
}

/// Every fixture, with the response it was served in and the verdict it must get.
pub(super) fn cases() -> Vec<Case> {
    let mut all = cloudflare_cases();
    all.extend(vendor_cases());
    all.extend(other_cases());
    all
}
