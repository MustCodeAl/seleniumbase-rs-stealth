//! Egress identities: a proxy spec parsed once, with its credentials kept out of every `Debug`, `Display` and serialized form.

pub use crate::domain::proxy::{ProxyKey, ProxyRoute, ProxyRouteError};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::proxy::{CountryCode, Secret};
    use seleniumbase_rs::sb_cdp::human::humanize::Rng;
    use serde::Serialize;

    /// Compiles only for a type that does not implement `Serialize`.
    trait AmbiguousIfSerialize<A> {
        fn check() -> bool {
            true
        }
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    impl<T: ?Sized + Serialize> AmbiguousIfSerialize<u8> for T {}

    #[test]
    fn an_egress_cannot_be_serialized() {
        assert!(<ProxyRoute as AmbiguousIfSerialize<_>>::check());
        assert!(<Secret as AmbiguousIfSerialize<_>>::check());
    }

    #[test]
    fn credentials_leave_every_view_but_the_launch_spec() {
        let egress =
            ProxyRoute::parse("http://alice:s3cret@proxy.example:8080", None).expect("valid spec");
        let key_json = serde_json::to_string(egress.key()).expect("serializes");
        for view in [
            format!("{egress:?}"),
            format!("{egress:#?}"),
            format!("{egress}"),
            format!("{:?}", egress.proxy()),
            format!("{:?}", egress.launch_spec()),
            key_json,
        ] {
            assert!(!view.contains("s3cret"), "password in {view}");
            assert!(!view.contains("alice"), "user in {view}");
        }
        assert!(egress.proxy().has_credentials());
        assert!(egress.launch_spec().expose().contains("alice:s3cret"));
    }

    #[test]
    fn random_credentials_never_reach_a_view_in_a_seeded_run() {
        let mut rng = Rng::new(99);
        for _ in 0..64 {
            let user = format!("u{:x}", rng.next_u64());
            let pass = format!("p{:x}", rng.next_u64());
            let spec = format!("socks5h://{user}:{pass}@10.1.2.3:1080");
            let egress = ProxyRoute::parse(&spec, None).expect("valid spec");
            let json = serde_json::to_string(egress.key()).expect("serializes");
            let shown = format!(
                "{egress:?} {egress} {:?} {} {json}",
                egress.proxy(),
                egress.proxy()
            );
            assert!(!shown.contains(&user) && !shown.contains(&pass), "{shown}");
        }
    }

    #[test]
    fn a_bare_host_and_port_default_to_http() {
        let egress = ProxyRoute::parse("proxy.example:8080", None).expect("valid spec");
        assert_eq!(egress.key().scheme, "http");
        assert_eq!(egress.key().host, "proxy.example");
        assert_eq!(egress.key().port, 8080);
        assert_eq!(egress.proxy().server(), "http://proxy.example:8080");
    }

    #[test]
    fn the_http_schemes_take_their_default_ports() {
        let http = ProxyRoute::parse("http://proxy.example", None).expect("valid spec");
        let https = ProxyRoute::parse("https://proxy.example", None).expect("valid spec");
        assert_eq!((http.key().port, https.key().port), (80, 443));
    }

    #[test]
    fn socks5h_is_accepted_with_an_explicit_port() {
        let egress = ProxyRoute::parse("socks5h://10.0.0.1:1080", None).expect("valid spec");
        assert_eq!(egress.key().scheme, "socks5h");
        assert_eq!(egress.key().host, "10.0.0.1");
        assert_eq!(egress.key().port, 1080);
    }

    #[test]
    fn socks5_without_a_port_has_no_default_and_is_refused() {
        for spec in ["socks5://proxy.example", "socks5h://proxy.example"] {
            let err = ProxyRoute::parse(spec, None).expect_err("refused");
            assert!(matches!(err, ProxyRouteError::Address(_)), "{spec}");
        }
    }

    #[test]
    fn a_scheme_outside_the_allowed_four_is_refused() {
        for scheme in ["ftp", "ws", "socks4", "gopher"] {
            let err =
                ProxyRoute::parse(&format!("{scheme}://proxy.example:21"), None).expect_err("no");
            assert!(
                matches!(&err, ProxyRouteError::Scheme(found) if found == scheme),
                "{scheme}: {err}"
            );
        }
    }

    #[test]
    fn the_host_is_lower_cased() {
        let egress = ProxyRoute::parse("HTTP://Proxy.EXAMPLE:8080", None).expect("valid spec");
        assert_eq!(egress.key().host, "proxy.example");
        assert_eq!(egress.key().scheme, "http");
    }

    #[test]
    fn a_socks_host_is_lower_cased_too() {
        // `url` lower-cases only the hosts of special schemes (http, https);
        // for socks5 and socks5h the host is opaque and keeps its case.
        for scheme in ["socks5", "socks5h"] {
            let upper = ProxyRoute::parse(&format!("{scheme}://Proxy.EXAMPLE:1080"), None)
                .expect("valid spec");
            let lower = ProxyRoute::parse(&format!("{scheme}://proxy.example:1080"), None)
                .expect("valid spec");
            assert_eq!(upper.key().host, "proxy.example", "{scheme}");
            assert_eq!(upper.key(), lower.key(), "{scheme}");

            let upper = ProxyRoute::parse(&format!("{scheme}://al:pw@Proxy.EXAMPLE:1080"), None)
                .expect("valid spec");
            assert_eq!(
                upper.launch_spec().expose(),
                format!("{scheme}://al:pw@proxy.example:1080"),
                "{scheme}"
            );
        }
    }

    #[test]
    fn an_ipv6_host_loses_its_brackets_in_the_key_and_gets_them_back_when_shown() {
        let egress = ProxyRoute::parse("http://[2001:db8::1]:3128", None).expect("valid spec");
        assert_eq!(egress.key().host, "2001:db8::1");
        assert_eq!(egress.key().to_string(), "http://[2001:db8::1]:3128");
        assert_eq!(egress.proxy().server(), "http://[2001:db8::1]:3128");
        let again = ProxyRoute::parse("[::1]:8080", None).expect("valid spec");
        assert_eq!(again.key().host, "::1");
    }

    #[test]
    fn two_specs_for_one_address_have_one_key_whatever_their_credentials() {
        let plain = ProxyRoute::parse("proxy.example:8080", None).expect("valid spec");
        let a = ProxyRoute::parse("http://alice:one@proxy.example:8080", None).expect("valid");
        let b = ProxyRoute::parse("http://bob:two@proxy.example:8080", None).expect("valid");
        assert_eq!(plain.key(), a.key());
        assert_eq!(a.key(), b.key());
    }

    #[test]
    fn a_path_a_query_or_a_fragment_is_refused() {
        for spec in [
            "http://proxy.example:8080/pac",
            "http://proxy.example:8080/?x=1",
            "http://proxy.example:8080#f",
        ] {
            let err = ProxyRoute::parse(spec, None).expect_err("refused");
            assert!(matches!(err, ProxyRouteError::Address(_)), "{spec}");
        }
    }

    #[test]
    fn an_empty_spec_is_refused() {
        for spec in ["", "   ", "http://", "http://:8080"] {
            let err = ProxyRoute::parse(spec, None).expect_err("refused");
            assert!(matches!(err, ProxyRouteError::Address(_)), "{spec:?}");
        }
    }

    #[test]
    fn an_address_error_never_echoes_a_credential() {
        for spec in [
            "socks5://alice:s3cret@:1",
            "alice:s3cret@:1",
            "alice:s3cret@",
            "http://alice:s3cret@proxy.example:notaport",
            "http://alice:s3cret@proxy.example:8080/pac?token=s3cret",
            "alice:s3cret@host://x",
            "http://alice:s3cret@",
        ] {
            let err = ProxyRoute::parse(spec, None).expect_err("refused");
            let shown = format!("{err} {err:?}");
            assert!(
                !shown.contains("s3cret") && !shown.contains("alice"),
                "{spec}: {shown}"
            );
        }
    }

    #[test]
    fn the_country_travels_with_the_key() {
        let de = CountryCode::try_new("de").expect("valid");
        let egress = ProxyRoute::parse("proxy.example:8080", Some(de)).expect("valid spec");
        assert_eq!(egress.key().country, Some(de));
        let json = serde_json::to_string(egress.key()).expect("serializes");
        assert!(json.contains("\"country\":\"DE\""), "{json}");
        let back: ProxyKey = serde_json::from_str(&json).expect("round trips");
        assert_eq!(&back, egress.key());
    }

    #[test]
    fn a_key_is_shown_without_its_country() {
        let de = CountryCode::try_new("de").expect("valid");
        let egress = ProxyRoute::parse("https://proxy.example", Some(de)).expect("valid spec");
        assert_eq!(egress.to_string(), "https://proxy.example:443");
    }
}
