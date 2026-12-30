//! Unit tests verifying stealth's challenge detection facade over `antibot_detector::challenge`.

use antibot_detector::challenge::contains_ascii_ignore_case;
use antibot_detector::challenge::markers::{
    BODY_MARKERS, BodyMarker, Gate, HEADER_MARKERS, WIDGET_MARKERS,
};
use seleniumbase_rs::sb_cdp::Captcha;
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

use super::cases::{CF_PLAIN, cases};
use super::{
    ChallengeKind, Detection, MAX_SCAN_BYTES, ProtectionVendor, ResponseView, clearance_cookie,
    detect, widget_to_captcha,
};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../../tests/fixtures/challenge/", $name))
    };
}

fn owned(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn detect_with(body: &str, status: u16, headers: &[(&str, &str)]) -> Detection {
    let headers = owned(headers);
    detect(&ResponseView {
        url: "https://example.test/",
        status,
        headers: &headers,
        body,
    })
}

#[test]
fn every_fixture_gets_its_kind_and_vendor() {
    for case in cases() {
        let found = detect_with(case.body, case.status, case.headers);
        assert_eq!(found.kind, case.kind, "{}: {:?}", case.name, found.evidence);
        assert_eq!(
            found.evidence.vendor, case.vendor,
            "{}: {:?}",
            case.name, found.evidence
        );
    }
}

#[test]
fn every_marker_is_proven_by_a_fixture() {
    let mut seen: Vec<&'static str> = Vec::new();
    for case in cases() {
        seen.extend(
            detect_with(case.body, case.status, case.headers)
                .evidence
                .markers,
        );
    }
    for marker in &BODY_MARKERS {
        assert!(
            seen.contains(&marker.text),
            "no fixture matches {:?}",
            marker.text
        );
    }
    for marker in &HEADER_MARKERS {
        assert!(
            seen.contains(&marker.label),
            "no fixture sets {:?}",
            marker.label
        );
    }
}

#[test]
fn every_marker_is_lower_case_and_listed_once() {
    let mut texts: Vec<&str> = BODY_MARKERS.iter().map(|m| m.text).collect();
    for text in &texts {
        assert_eq!(
            *text,
            text.to_ascii_lowercase(),
            "{text} must be lower case"
        );
        assert!(text.len() >= 5, "{text} is too short to be a marker");
    }
    texts.sort_unstable();
    let total = texts.len();
    texts.dedup();
    assert_eq!(texts.len(), total, "a marker is listed twice");
}

#[test]
fn a_bare_cf_ray_is_not_a_challenge() {
    let found = detect_with("", 200, &[("cf-ray", "8a1b2c3d4e5f6071-AMS")]);
    assert_eq!(found.kind, ChallengeKind::Clear);
    assert_eq!(found.evidence.vendor, Some(ProtectionVendor::Cloudflare));
    assert_eq!(found.evidence.markers, ["cf-ray"]);
    assert_eq!(found.evidence.widget, None);
}

#[test]
fn a_cloudflare_page_with_its_beacon_script_is_not_a_challenge() {
    let found = detect_with(fixture!("cloudflare_normal_page.html"), 200, CF_PLAIN);
    assert_eq!(found.kind, ChallengeKind::Clear);
    assert_eq!(found.evidence.markers, ["cf-ray", "server: cloudflare"]);
}

#[test]
fn a_bare_turnstile_widget_is_not_a_challenge() {
    let found = detect_with(fixture!("turnstile_login_form.html"), 200, &[]);
    assert_eq!(found.kind, ChallengeKind::Clear);
    assert_eq!(found.evidence.widget, Some(Captcha::Turnstile));
    assert_eq!(found.evidence.markers, Vec::<&str>::new());
    assert_eq!(found.evidence.vendor, None);
}

#[test]
fn a_forbidden_status_alone_is_not_a_challenge() {
    for status in [401, 403, 404, 500, 503] {
        let found = detect_with("Forbidden", status, &[("server", "cloudflare")]);
        assert_eq!(found.kind, ChallengeKind::Clear, "{status}");
        assert_eq!(found.evidence.vendor, Some(ProtectionVendor::Cloudflare));
    }
}

#[test]
fn words_in_an_article_are_not_markers() {
    let found = detect_with(fixture!("plain_article.html"), 200, &[]);
    assert_eq!(found.kind, ChallengeKind::Clear);
    assert_eq!(found.evidence.markers, Vec::<&str>::new());
}

#[test]
fn a_vendor_sdk_on_a_normal_page_is_not_a_challenge() {
    let normal = detect_with(fixture!("kasada_sdk_on_normal_page.html"), 200, &[]);
    assert_eq!(normal.kind, ChallengeKind::Clear);
    let challenge = detect_with(fixture!("kasada_sdk_on_normal_page.html"), 429, &[]);
    assert_eq!(challenge.kind, ChallengeKind::JsChallenge);
    assert_eq!(challenge.evidence.vendor, Some(ProtectionVendor::Kasada));
}

#[test]
fn a_header_marker_decides_without_any_body() {
    let found = detect_with("", 403, &[("CF-Mitigated", " Challenge ")]);
    assert_eq!(found.kind, ChallengeKind::JsChallenge);
    assert_eq!(found.evidence.markers, ["cf-mitigated: challenge"]);
    let other = detect_with("", 403, &[("cf-mitigated", "block")]);
    assert_eq!(other.kind, ChallengeKind::Clear);
}

#[test]
fn markers_and_headers_match_in_any_case() {
    let body = "<HTML><TITLE>JUST A MOMENT...</TITLE></HTML>";
    let found = detect_with(body, 503, &[("SERVER", "CloudFlare")]);
    assert_eq!(found.kind, ChallengeKind::JsChallenge);
    assert_eq!(
        found.evidence.markers,
        ["<title>just a moment", "server: cloudflare"]
    );
    let waf = detect_with("", 202, &[("X-Amzn-Waf-Action", "CHALLENGE")]);
    assert_eq!(waf.kind, ChallengeKind::JsChallenge);
}

#[test]
fn a_repeated_header_is_read_on_every_line() {
    let found = detect_with(
        "",
        403,
        &[("cf-mitigated", "block"), ("cf-mitigated", "challenge")],
    );
    assert_eq!(found.kind, ChallengeKind::JsChallenge);
}

#[test]
fn a_widget_turns_a_script_challenge_or_a_block_into_an_interactive_one() {
    let found = detect_with(fixture!("cloudflare_turnstile_challenge.html"), 403, &[]);
    assert_eq!(found.kind, ChallengeKind::Interactive);
    assert_eq!(found.evidence.widget, Some(Captcha::Turnstile));
    let block = format!(
        "{}<div class=\"g-recaptcha\" data-sitekey=\"x\"></div>",
        fixture!("cloudflare_blocked.html")
    );
    let found = detect_with(&block, 403, &[]);
    assert_eq!(found.kind, ChallengeKind::Interactive);
    assert_eq!(found.evidence.widget, Some(Captcha::Recaptcha));
}

#[test]
fn the_strongest_marker_names_the_vendor() {
    let body = format!(
        "{}{}",
        fixture!("imperva_incident.html"),
        fixture!("cloudflare_managed.html")
    );
    let found = detect_with(&body, 403, &[]);
    assert_eq!(found.kind, ChallengeKind::JsChallenge);
    assert_eq!(found.evidence.vendor, Some(ProtectionVendor::Cloudflare));
    assert!(found.evidence.markers.contains(&"incapsula incident id"));
}

#[test]
fn a_challenge_wins_over_a_rate_limit_status() {
    let found = detect_with(
        fixture!("cloudflare_managed.html"),
        429,
        &[("Retry-After", "5")],
    );
    assert_eq!(found.kind, ChallengeKind::JsChallenge);
}

#[test]
fn a_rate_limit_reads_only_a_plain_number_of_seconds() {
    let wait = |value: &'static str| match detect_with("", 429, &[("retry-after", value)]).kind {
        ChallengeKind::RateLimited { retry_after_secs } => retry_after_secs,
        other => panic!("expected a rate limit, got {other:?}"),
    };
    assert_eq!(wait("30"), Some(30));
    assert_eq!(wait(" 120 "), Some(120));
    assert_eq!(wait("0"), Some(0));
    for bad in [
        "",
        "-1",
        "+5",
        "abc",
        "1.5",
        "1e3",
        "Wed, 21 Oct 2026 07:28:00 GMT",
        "99999999999999999999999",
    ] {
        assert_eq!(wait(bad), None, "{bad:?}");
    }
    let missing = detect_with("", 429, &[]);
    assert_eq!(
        missing.kind,
        ChallengeKind::RateLimited {
            retry_after_secs: None
        }
    );
}

#[test]
fn retry_after_means_nothing_without_a_429() {
    let found = detect_with("", 200, &[("Retry-After", "30")]);
    assert_eq!(found.kind, ChallengeKind::Clear);
    let unavailable = detect_with("", 503, &[("Retry-After", "30")]);
    assert_eq!(unavailable.kind, ChallengeKind::Clear);
}

#[test]
fn a_rate_limit_keeps_the_vendor_evidence() {
    let found = detect_with("", 429, &[("cf-ray", "x"), ("Retry-After", "9")]);
    assert_eq!(found.evidence.vendor, Some(ProtectionVendor::Cloudflare));
    assert_eq!(
        found.kind,
        ChallengeKind::RateLimited {
            retry_after_secs: Some(9)
        }
    );
}

#[test]
fn the_status_gate_admits_only_its_listed_statuses() {
    assert!(Gate::Any.allows(0) && Gate::Any.allows(599));
    let gate = Gate::Statuses(&[202, 405]);
    assert!(gate.allows(202) && gate.allows(405));
    assert!(!gate.allows(200) && !gate.allows(403));
    let marker: &BodyMarker = &BODY_MARKERS[0];
    assert!(
        marker.gate.allows(200),
        "a Cloudflare marker counts at any status"
    );
}

#[test]
fn a_marker_past_the_scan_window_is_ignored() {
    let marker = "cf_chl_opt";
    let after = format!("{}{marker}", "a".repeat(MAX_SCAN_BYTES));
    assert_eq!(detect_with(&after, 403, &[]).kind, ChallengeKind::Clear);
    let before = format!("{marker}{}", "a".repeat(MAX_SCAN_BYTES * 4));
    assert_eq!(
        detect_with(&before, 403, &[]).kind,
        ChallengeKind::JsChallenge
    );
    let last_fit = format!("{}{marker}", "a".repeat(MAX_SCAN_BYTES - marker.len()));
    assert_eq!(
        detect_with(&last_fit, 403, &[]).kind,
        ChallengeKind::JsChallenge
    );
    let straddling = format!(
        "{}cf_chl{}_opt",
        "a".repeat(MAX_SCAN_BYTES - 6),
        "a".repeat(10)
    );
    assert_eq!(
        detect_with(&straddling, 403, &[]).kind,
        ChallengeKind::Clear
    );
}

#[test]
fn a_widget_past_the_scan_window_is_ignored_too() {
    let body = format!("{}cf-turnstile", "a".repeat(MAX_SCAN_BYTES));
    assert_eq!(detect_with(&body, 200, &[]).evidence.widget, None);
}

#[test]
fn single_pass_matcher_maps_all_widgets_and_mixed_case_inputs() {
    let samples = [
        "",
        "plain text without any indicators",
        "<TITLE>JUST A MOMENT...</TITLE><div class=\"CF-TURNSTILE\"></div>",
        "prefix id=\"challenge-id=\"challenge-form\" /CDN-CGI/CHALLENGE-PLATFORM/H/G/ORCHESTRATE",
        "CAPTCHA-DELIVERY.COM + AWSWAFINTEGRATION + INITGEETEST4 + FRC-CAPTCHA",
        "g-recaptcha h-captcha friendlycaptcha captcha-delivery.com",
    ];
    for sample in samples {
        let found = detect_with(sample, 202, &[]);
        let bytes = sample.as_bytes();
        let expected_markers: Vec<&'static str> = BODY_MARKERS
            .iter()
            .filter(|m| m.gate.allows(202) && contains_ascii_ignore_case(bytes, m.text.as_bytes()))
            .map(|m| m.text)
            .collect();
        assert_eq!(
            found.evidence.markers, expected_markers,
            "sample {sample:?}"
        );
        let expected_widget = WIDGET_MARKERS
            .iter()
            .find(|w| {
                w.patterns
                    .iter()
                    .any(|p| contains_ascii_ignore_case(bytes, p.as_bytes()))
            })
            .and_then(|w| widget_to_captcha(w.widget));
        assert_eq!(found.evidence.widget, expected_widget, "sample {sample:?}");
    }
}

#[test]
fn the_window_never_cuts_a_character_in_two() {
    for lead in [
        MAX_SCAN_BYTES - 3,
        MAX_SCAN_BYTES - 2,
        MAX_SCAN_BYTES - 1,
        MAX_SCAN_BYTES,
    ] {
        let body = format!("{}é€😀cf_chl_opt", "a".repeat(lead));
        let found = detect_with(&body, 403, &[]);
        assert_eq!(found.kind, ChallengeKind::Clear, "lead {lead}");
    }
    let body = format!("{}cf_chl_opté", "a".repeat(MAX_SCAN_BYTES - 11));
    assert_eq!(
        detect_with(&body, 403, &[]).kind,
        ChallengeKind::JsChallenge
    );
}

#[test]
fn a_huge_body_is_scanned_in_bounded_time_and_memory() {
    let body = "x".repeat(16 * 1024 * 1024);
    let found = detect_with(&body, 200, &[]);
    assert_eq!(found.kind, ChallengeKind::Clear);
}

#[test]
fn binary_junk_and_control_characters_never_panic_or_match() {
    let mut rng = Rng::new(0x00C0_FFEE);
    for _ in 0..64 {
        let bytes: Vec<u8> = (0..4096).map(|_| rng.next_u64().to_le_bytes()[0]).collect();
        let junk = String::from_utf8_lossy(&bytes).into_owned();
        let found = detect_with(&junk, 200, &[]);
        assert_eq!(found.kind, ChallengeKind::Clear);
        assert_eq!(found.evidence.markers, Vec::<&str>::new());
    }
    let nul = "\u{0}".repeat(2 * MAX_SCAN_BYTES);
    assert_eq!(detect_with(&nul, 403, &[]).kind, ChallengeKind::Clear);
    let controls = "\u{1}\u{7}\u{8}\u{1b}[0m\u{feff}\u{202e}cf_chl_opt";
    assert_eq!(
        detect_with(controls, 403, &[]).kind,
        ChallengeKind::JsChallenge
    );
}

#[test]
fn hostile_headers_never_panic() {
    let weird: Vec<(String, String)> = vec![
        (String::new(), String::new()),
        ("cf-ray".to_owned(), "\u{0}".to_owned()),
        ("SERVER".to_owned(), "é".repeat(100_000)),
        ("retry-after".to_owned(), "9".repeat(100_000)),
        ("cf-mitigated\n".to_owned(), "challenge".to_owned()),
    ];
    let found = detect(&ResponseView {
        url: "",
        status: 429,
        headers: &weird,
        body: "",
    });
    assert_eq!(
        found.kind,
        ChallengeKind::RateLimited {
            retry_after_secs: None
        }
    );
    assert_eq!(found.evidence.vendor, Some(ProtectionVendor::Cloudflare));
    let many: Vec<(String, String)> = (0..20_000)
        .map(|i| (format!("x-h-{i}"), "v".to_owned()))
        .collect();
    let found = detect(&ResponseView {
        url: "",
        status: 200,
        headers: &many,
        body: "",
    });
    assert_eq!(found.kind, ChallengeKind::Clear);
}

#[test]
fn detection_is_a_pure_function_of_the_response() {
    for case in cases() {
        let first = detect_with(case.body, case.status, case.headers);
        assert_eq!(
            first,
            detect_with(case.body, case.status, case.headers),
            "{}",
            case.name
        );
    }
}

#[test]
fn each_vendor_has_the_cookie_that_proves_clearance() {
    let table = [
        (ProtectionVendor::Cloudflare, Some("cf_clearance")),
        (ProtectionVendor::DataDome, Some("datadome")),
        (ProtectionVendor::PerimeterX, Some("_px3")),
        (ProtectionVendor::Akamai, Some("_abck")),
        (ProtectionVendor::AwsWaf, Some("aws-waf-token")),
        (ProtectionVendor::Imperva, Some("reese84")),
        (ProtectionVendor::Kasada, None),
        (ProtectionVendor::GeeTest, None),
    ];
    for (vendor, cookie) in table {
        assert_eq!(clearance_cookie(vendor), cookie, "{vendor:?}");
    }
}

#[test]
fn kinds_and_vendors_survive_serde() {
    let kinds = [
        ChallengeKind::Clear,
        ChallengeKind::JsChallenge,
        ChallengeKind::Interactive,
        ChallengeKind::Blocked,
        ChallengeKind::RateLimited {
            retry_after_secs: Some(7),
        },
        ChallengeKind::RateLimited {
            retry_after_secs: None,
        },
    ];
    for kind in kinds {
        let json = serde_json::to_string(&kind).expect("serializes");
        assert_eq!(
            serde_json::from_str::<ChallengeKind>(&json).expect("parses"),
            kind
        );
    }
    let json = serde_json::to_string(&ProtectionVendor::AwsWaf).expect("serializes");
    assert_eq!(
        serde_json::from_str::<ProtectionVendor>(&json).expect("parses"),
        ProtectionVendor::AwsWaf
    );
}

#[test]
fn ascii_ignore_case_search_handles_edge_cases_and_mixed_case() {
    assert!(contains_ascii_ignore_case(b"", b""));
    assert!(contains_ascii_ignore_case(b"abc", b""));
    assert!(!contains_ascii_ignore_case(b"", b"a"));
    assert!(!contains_ascii_ignore_case(b"ab", b"abc"));
    assert!(contains_ascii_ignore_case(b"A", b"a"));
    assert!(contains_ascii_ignore_case(b"CF_CHL_OPT", b"cf_chl_opt"));
    assert!(contains_ascii_ignore_case(
        b"prefix <TITLE>Just A Moment</TITLE> suffix",
        b"<title>just a moment"
    ));
    assert!(contains_ascii_ignore_case(
        "ééClOuDfLaRe".as_bytes(),
        b"cloudflare"
    ));
    assert!(!contains_ascii_ignore_case(b"cf_chl_op", b"cf_chl_opt"));

    let mixed = detect_with(
        "<HTML><TITLE>JUST A MOMENT...</TITLE><DIV CLASS=\"CF-TURNSTILE\"></DIV></HTML>",
        403,
        &[("SERVER", "Edge/ClOuDfLaRe-Proxy")],
    );
    assert_eq!(mixed.kind, ChallengeKind::Interactive);
    assert_eq!(mixed.evidence.vendor, Some(ProtectionVendor::Cloudflare));
    assert_eq!(mixed.evidence.widget, Some(Captcha::Turnstile));
    assert!(mixed.evidence.markers.contains(&"server: cloudflare"));
}
