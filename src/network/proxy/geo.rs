//! Country codes, the locale table, and the geo resolver trait that picks a locale from the egress country.

use async_trait::async_trait;

use crate::domain::proxy::ProxyRoute;
pub use crate::domain::proxy::{CountryCode, GeoError};
use crate::identity::fingerprint::catalog::jittered_coordinates;
pub use crate::identity::fingerprint::catalog::{LOCALES, Locale};
use crate::identity::fingerprint::{Fingerprint, FingerprintError, Geolocation};
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

/// What the scrape layer adds to the core's [`Locale`].
///
/// That is lookups in [`LOCALES`] by country and by tag, and the move of an identity to a
/// locale. Bring the trait into scope to call `Locale::for_country`, `Locale::by_tag` and
/// `locale.localize(..)`.
///
/// This trait is sealed and cannot be implemented for types outside `seleniumbase-rs-stealth`.
pub trait LocaleExt: private::LocaleTarget {
    /// The first locale of `country` in [`LOCALES`]. The US has four time zones under one
    /// country code; the first of them is returned.
    #[must_use]
    fn for_country(country: CountryCode) -> Option<&'static Locale>;

    /// The locale whose tag is `tag`, such as `de-DE`. BCP 47 tags are case-insensitive, so
    /// `de-de` finds it too.
    #[must_use]
    fn by_tag(tag: &str) -> Option<&'static Locale>;

    /// The fingerprint `fingerprint` becomes in this locale: the language list, the
    /// `Accept-Language` header, the time zone and a position near the city are this locale's,
    /// and every other setting is kept. The position is a function of the fingerprint's seed, so
    /// the same identity always reports the same spot. A fingerprint that denies geolocation
    /// (`Spoof::Off`) keeps denying it.
    ///
    /// A built fingerprint is never changed, so this returns the next one; `fingerprint` is left
    /// as it was.
    ///
    /// # Errors
    ///
    /// Returns the [`FingerprintError`] of the core when the changed settings do not build into a
    /// fingerprint. A fingerprint that was built before does not fail.
    fn localize(&self, fingerprint: &Fingerprint) -> Result<Fingerprint, FingerprintError>;
}

mod private {
    use super::Locale;

    pub trait LocaleTarget {}

    impl LocaleTarget for Locale {}
}

impl LocaleExt for Locale {
    fn for_country(country: CountryCode) -> Option<&'static Locale> {
        Locale::for_country_code(country.as_str())
    }

    fn by_tag(tag: &str) -> Option<&'static Locale> {
        Locale::find_by_tag(tag)
    }

    fn localize(&self, fingerprint: &Fingerprint) -> Result<Fingerprint, FingerprintError> {
        placed_in(
            self.tag,
            self.accept_language(),
            self.latitude,
            self.longitude,
            self.timezone,
            fingerprint,
        )
    }
}

/// `fingerprint` moved to `(tag, accept_language, latitude, longitude)` in `timezone` (the one the
/// egress reported, which may differ from the locale's own).
pub(crate) fn placed_in(
    tag: &str,
    languages: String,
    latitude: f64,
    longitude: f64,
    timezone: &str,
    fingerprint: &Fingerprint,
) -> Result<Fingerprint, FingerprintError> {
    let mut builder = fingerprint
        .to_builder()
        .locale(tag)
        .languages(languages.clone())
        .accept_languages(languages)
        .timezone(timezone);
    // A position answers a request without a prompt; a denial must stay one.
    if !fingerprint.geolocation().is_off() {
        let (lat, lon, accuracy) =
            jittered_coordinates(latitude, longitude, &mut Rng::new(fingerprint.seed()));
        builder = builder.geolocation(Geolocation::new(lat, lon).accuracy(accuracy));
    }
    builder.build()
}

/// What a geo lookup learned about an egress.
#[derive(Clone, Debug, PartialEq)]
pub struct GeoInfo {
    /// The country of the egress.
    pub country: CountryCode,
    /// The IANA time zone, when known.
    pub timezone: Option<String>,
    /// The position (core's [`Geolocation`]), when known.
    pub coordinates: Option<Geolocation>,
}

/// Resolves the country, time zone and position of an egress. The shipped implementation,
/// [`StaticGeoResolver`], answers from the proxy spec and the locale table, and never looks up an
/// address.
#[async_trait]
pub trait GeoResolver: Send + Sync {
    /// Looks up the geo information for `egress`.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] when the egress has no country or the country has no locale.
    async fn resolve(&self, egress: &ProxyRoute) -> Result<GeoInfo, GeoError>;
}

/// Answers from the country given with the proxy spec, through the locale table. No network lookup
/// ships.
#[derive(Clone, Copy, Debug, Default)]
pub struct StaticGeoResolver;

#[async_trait]
impl GeoResolver for StaticGeoResolver {
    async fn resolve(&self, egress: &ProxyRoute) -> Result<GeoInfo, GeoError> {
        let country = egress.country_or_key().map_err(GeoError::Unknown)?;
        let locale = Locale::for_country(country).ok_or(GeoError::NoLocale(country))?;
        Ok(GeoInfo {
            country,
            timezone: Some(locale.timezone.to_owned()),
            coordinates: Some(Geolocation::new(locale.latitude, locale.longitude)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::fingerprint::{OsType, Spoof};
    use futures_util::FutureExt;

    fn country(code: &str) -> CountryCode {
        CountryCode::try_new(code).expect("valid code")
    }

    fn resolve(egress: &ProxyRoute) -> Result<GeoInfo, GeoError> {
        // The resolver awaits nothing, so one poll finishes it. No runtime is needed, which
        // keeps this pure module free of tokio, even in its tests.
        StaticGeoResolver
            .resolve(egress)
            .now_or_never()
            .expect("resolves in one poll")
    }

    #[test]
    fn a_country_code_is_two_letters_upper_cased() {
        assert_eq!(country("de").as_str(), "DE");
        assert_eq!(country("Gb").to_string(), "GB");
        for bad in ["", "D", "DEU", "1A", "D-", "é", "ÄÖ", " D", "D\n"] {
            assert!(CountryCode::try_new(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_rejected_code_is_named_in_the_error() {
        let err = CountryCode::try_new("DEU").expect_err("three letters");
        assert!(matches!(&err, GeoError::InvalidCountry(code) if code == "DEU"));
        assert!(err.to_string().contains("DEU"));
    }

    #[test]
    fn a_country_code_is_read_with_from_str_as_with_new() {
        assert_eq!("de".parse::<CountryCode>().expect("valid"), country("DE"));
        let err = "DEU".parse::<CountryCode>().expect_err("three letters");
        assert!(matches!(err, GeoError::InvalidCountry(code) if code == "DEU"));
    }

    #[test]
    fn a_country_code_round_trips_as_its_text() {
        let code: CountryCode = serde_json::from_str("\"de\"").expect("valid");
        assert_eq!(serde_json::to_string(&code).expect("serializes"), "\"DE\"");
        assert!(serde_json::from_str::<CountryCode>("\"DEU\"").is_err());
        assert!(serde_json::from_str::<CountryCode>("42").is_err());
    }

    #[test]
    fn every_locale_has_a_valid_country_tag_and_iana_zone() {
        for locale in LOCALES {
            assert!(
                CountryCode::try_new(locale.country).is_ok(),
                "{}",
                locale.country
            );
            assert!(
                locale.tag.contains('-'),
                "{} is not a BCP 47 tag",
                locale.tag
            );
            assert!(
                locale.timezone.contains('/'),
                "{} is not IANA",
                locale.timezone
            );
        }
    }

    #[test]
    fn every_country_in_the_table_is_found_at_its_first_entry() {
        for locale in LOCALES {
            let found = Locale::for_country(country(locale.country)).expect("listed");
            let first = LOCALES
                .iter()
                .find(|l| l.country == locale.country)
                .expect("listed");
            assert_eq!(found, first, "{}", locale.country);
        }
    }

    #[test]
    fn the_table_is_looked_up_by_country_and_by_tag() {
        assert_eq!(
            Locale::for_country(country("DE")).map(|l| l.timezone),
            Some("Europe/Berlin")
        );
        assert_eq!(
            Locale::for_country(country("kr")).map(|l| l.timezone),
            Some("Asia/Seoul")
        );
        assert_eq!(Locale::by_tag("ja-JP").map(|l| l.country), Some("JP"));
        assert_eq!(Locale::by_tag("ja-jp").map(|l| l.country), Some("JP"));
        assert!(Locale::by_tag("xx-XX").is_none());
        assert!(Locale::for_country(country("ZZ")).is_none());
    }

    #[test]
    fn the_us_is_found_in_new_york_first() {
        let us = Locale::for_country(country("US")).expect("listed");
        assert_eq!(us.timezone, "America/New_York");
    }

    #[test]
    fn applying_a_locale_sets_the_language_zone_and_position() {
        let before = Fingerprint::randomized(OsType::Windows, 3);
        let locale = Locale::by_tag("de-DE").expect("present");
        let fingerprint = locale.localize(&before).expect("builds");
        assert_eq!(fingerprint.locale().as_str(), Some("de-DE"));
        assert_eq!(fingerprint.timezone().as_str(), Some("Europe/Berlin"));
        assert_eq!(
            fingerprint.accept_languages().as_str(),
            Some("de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7")
        );
        assert_eq!(fingerprint.languages(), fingerprint.accept_languages());
        let place = fingerprint.geolocation().value().expect("set");
        assert!((place.latitude - 52.52).abs() <= 0.05, "{}", place.latitude);
        assert!(
            (place.longitude - 13.405).abs() <= 0.05,
            "{}",
            place.longitude
        );
        assert!(place.accuracy.is_some());
        assert!(fingerprint.validate().is_coherent());
    }

    #[test]
    fn applying_a_locale_leaves_the_fingerprint_it_was_given_as_it_was() {
        let before = Fingerprint::randomized(OsType::Windows, 3);
        let kept = before.clone();
        let locale = Locale::by_tag("ja-JP").expect("present");
        let moved = locale.localize(&before).expect("builds");
        assert_eq!(before, kept);
        assert_ne!(moved, before);
    }

    #[test]
    fn applying_a_locale_keeps_every_other_setting() {
        let before = Fingerprint::randomized(OsType::Macos, 9);
        let locale = Locale::by_tag("ja-JP").expect("present");
        let moved = locale.localize(&before).expect("builds");
        assert_eq!(moved.user_agent(), before.user_agent());
        assert_eq!(moved.platform(), before.platform());
        assert_eq!(moved.screen(), before.screen());
        assert_eq!(moved.webgl(), before.webgl());
        assert_eq!(moved.client_hints(), before.client_hints());
        assert_eq!(moved.policy(), before.policy());
        assert_eq!(moved.seed(), before.seed());
        assert_eq!(moved.os_type(), before.os_type());
    }

    #[test]
    fn a_fingerprint_that_denies_geolocation_keeps_denying_it() {
        let denying = Fingerprint::randomized(OsType::Linux, 4)
            .to_builder()
            .geolocation(Spoof::Off)
            .build()
            .expect("geolocation can be off");
        let locale = Locale::by_tag("fr-FR").expect("present");
        let moved = locale.localize(&denying).expect("builds");
        assert!(moved.geolocation().is_off());
        assert_eq!(moved.timezone().as_str(), Some(locale.timezone));
    }

    #[test]
    fn a_fingerprint_with_the_natural_position_gets_the_position_of_the_locale() {
        let natural = Fingerprint::randomized(OsType::Linux, 4)
            .to_builder()
            .geolocation(Spoof::Natural)
            .build()
            .expect("geolocation can be natural");
        assert!(natural.geolocation().is_natural());
        let locale = Locale::by_tag("fr-FR").expect("present");

        let moved = locale.localize(&natural).expect("builds");

        let place = moved.geolocation().value().expect("a position is set");
        assert!((place.latitude - locale.latitude).abs() <= 0.05);
        assert!((place.longitude - locale.longitude).abs() <= 0.05);
        assert!(natural.geolocation().is_natural(), "the input is unchanged");
    }

    #[test]
    fn the_position_is_a_function_of_the_seed() {
        let locale = Locale::by_tag("fr-FR").expect("present");
        let place = |seed| {
            let fingerprint = locale
                .localize(&Fingerprint::randomized(OsType::Linux, seed))
                .expect("builds");
            fingerprint.geolocation().clone()
        };
        assert!(place(11).is_value());
        assert_eq!(place(11), place(11));
        assert_ne!(place(11), place(12));
    }

    #[test]
    fn the_egress_time_zone_replaces_the_one_of_the_locale() {
        let locale = Locale::by_tag("de-DE").expect("present");
        let before = Fingerprint::randomized(OsType::Windows, 3);
        let moved = placed_in(
            locale.tag,
            locale.accept_language(),
            locale.latitude,
            locale.longitude,
            "Europe/Vienna",
            &before,
        )
        .expect("builds");
        assert_eq!(moved.timezone().as_str(), Some("Europe/Vienna"));
        assert_eq!(moved.locale().as_str(), Some("de-DE"));
    }

    #[test]
    fn a_locale_can_move_an_identity_to_any_listed_country() {
        for locale in LOCALES {
            let fingerprint = locale
                .localize(&Fingerprint::randomized(OsType::Macos, 5))
                .expect("builds");
            assert_eq!(fingerprint.locale().as_str(), Some(locale.tag));
            assert_eq!(fingerprint.timezone().as_str(), Some(locale.timezone));
        }
    }

    #[test]
    fn the_static_resolver_answers_from_the_spec_country() {
        let de = country("DE");
        let egress = ProxyRoute::parse("proxy.example:8080", Some(de)).expect("valid spec");
        let info = resolve(&egress).expect("resolves");
        assert_eq!(info.country, de);
        assert_eq!(info.timezone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(info.coordinates, Some(Geolocation::new(52.52, 13.405)));
    }

    #[test]
    fn the_static_resolver_refuses_an_egress_without_a_country() {
        let egress = ProxyRoute::parse("proxy.example:8080", None).expect("valid spec");
        let err = resolve(&egress).expect_err("no country");
        assert!(matches!(err, GeoError::Unknown(_)));
    }

    #[test]
    fn the_static_resolver_refuses_a_country_with_no_locale() {
        let zz = country("ZZ");
        let egress = ProxyRoute::parse("proxy.example:8080", Some(zz)).expect("valid spec");
        let err = resolve(&egress).expect_err("no locale");
        assert!(matches!(err, GeoError::NoLocale(code) if code == zz));
    }

    #[test]
    fn a_geo_error_names_the_egress_but_not_its_credentials() {
        let egress =
            ProxyRoute::parse("http://alice:s3cret@proxy.example:8080", None).expect("valid spec");
        let err = resolve(&egress).expect_err("no country");
        let shown = format!("{err} {err:?}");
        assert!(shown.contains("proxy.example"), "{shown}");
        assert!(
            !shown.contains("s3cret") && !shown.contains("alice"),
            "{shown}"
        );
    }
}
