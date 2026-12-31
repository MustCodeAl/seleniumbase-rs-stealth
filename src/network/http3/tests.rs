//! Unit tests for `Http3Policy` semantics and RFC 7838 `Alt-Svc` cache behavior.

use std::time::Duration;

use super::alt_svc::{AltSvcCache, AltSvcOutcome, Http3Target, parse_alt_svc_for_origin};
use crate::network::policy::Http3Policy;

#[test]
fn http3_policy_defaults_and_predicates() {
    assert_eq!(Http3Policy::default(), Http3Policy::Auto);
    assert!(Http3Policy::Auto.allows_http3());
    assert!(Http3Policy::Prefer.allows_http3());
    assert!(Http3Policy::Force.allows_http3());
    assert!(!Http3Policy::Disabled.allows_http3());

    assert!(!Http3Policy::Auto.is_forced());
    assert!(!Http3Policy::Prefer.is_forced());
    assert!(Http3Policy::Force.is_forced());
    assert!(!Http3Policy::Disabled.is_forced());
}

#[test]
fn alt_svc_cache_honors_http3_policy_and_cooldown() {
    let cache = AltSvcCache::default();
    let origin = "https://example.test:443";

    assert_eq!(
        cache.target_port(Http3Policy::Disabled, origin, 100),
        Http3Target::Skip
    );
    assert_eq!(
        cache.target_port(Http3Policy::Auto, origin, 100),
        Http3Target::Skip
    );
    assert_eq!(
        cache.target_port(Http3Policy::Prefer, origin, 100),
        Http3Target::Use { alt_port: None }
    );
    assert_eq!(
        cache.target_port(Http3Policy::Force, origin, 100),
        Http3Target::Use { alt_port: None }
    );

    cache.record(origin, "example.test", 443, [r#"h3=":8443"; ma=300"#], 100);
    assert_eq!(
        cache.target_port(Http3Policy::Auto, origin, 100),
        Http3Target::Use {
            alt_port: Some(8443)
        }
    );

    cache.record_failure(origin, 110, Duration::from_secs(60));
    assert!(cache.is_in_cooldown(origin, 110));
    assert_eq!(
        cache.target_port(Http3Policy::Auto, origin, 110),
        Http3Target::Skip
    );
    assert_eq!(
        cache.target_port(Http3Policy::Force, origin, 110),
        Http3Target::Use { alt_port: None }
    );
}

#[test]
fn alt_svc_parser_rejects_cross_host_entries() {
    assert_eq!(
        parse_alt_svc_for_origin(r#"h3="other.test:443"; ma=600"#, "example.test", 443),
        AltSvcOutcome::None
    );
    assert_eq!(
        parse_alt_svc_for_origin("clear", "example.test", 443),
        AltSvcOutcome::Clear
    );
}
