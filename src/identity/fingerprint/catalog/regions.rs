use seleniumbase_rs::sb_cdp::human::humanize::Rng;

/// How far a reported position may sit from the city centre, in degrees
/// (about four kilometres).
pub(in crate::identity::fingerprint) const POSITION_JITTER_DEGREES: f64 = 0.04;

/// The least a reported position may claim to be off by, in metres.
pub(in crate::identity::fingerprint) const MIN_ACCURACY_METRES: f64 = 20.0;

/// The most a reported position may claim to be off by, in metres.
pub(in crate::identity::fingerprint) const MAX_ACCURACY_METRES: f64 = 150.0;

/// The `q` value, in tenths, of the second language in an `Accept-Language` header. Each later
/// language drops by one tenth, down to a floor of one.
const SECOND_LANGUAGE_Q_TENTHS: usize = 9;

/// How many languages of a raw list [`Locale::accept_language_list`] keeps. The tenth carries
/// the lowest `q` Chrome writes, one tenth.
const MAX_ACCEPT_LANGUAGES: usize = 10;

/// The `q` of the language at `index` (counting from zero) of an `Accept-Language` list, in
/// tenths: [`SECOND_LANGUAGE_Q_TENTHS`] for the second, one less for each later one, never
/// below one.
fn quality_tenths(index: usize) -> usize {
    (SECOND_LANGUAGE_Q_TENTHS + 1).saturating_sub(index).max(1)
}

/// A spot near a city, as a browser would report it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Position {
    pub(crate) latitude: f64,
    pub(crate) longitude: f64,
    pub(crate) accuracy: f64,
}

/// Internal region row backing [`Draw`](super::super::randomize::Draw),
/// [`Pins`](super::super::randomize::Pins), [`LOCALES`], and [`PLACES`] without linking the
/// fingerprint builder back to `LocaleExt`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct RegionRow {
    pub(crate) tag: &'static str,
    pub(crate) country: &'static str,
    pub(crate) languages: &'static [&'static str],
    pub(crate) timezone: &'static str,
    pub(crate) latitude: f64,
    pub(crate) longitude: f64,
}

impl RegionRow {
    pub(in crate::identity::fingerprint) const fn new(
        tag: &'static str,
        country: &'static str,
        languages: &'static [&'static str],
        timezone: &'static str,
        latitude: f64,
        longitude: f64,
    ) -> Self {
        Self {
            tag,
            country,
            languages,
            timezone,
            latitude,
            longitude,
        }
    }

    pub(crate) fn accept_language(&self) -> String {
        accept_language_of(self.languages, self.tag)
    }

    pub(crate) fn position(&self, rng: &mut Rng) -> Position {
        position_near(self.latitude, self.longitude, rng)
    }
}

/// Formats a locale's `Accept-Language` string cleanly (`de-DE,de;q=0.9,en-US;q=0.8`).
fn accept_language_of(languages: &[&str], fallback_tag: &str) -> String {
    if languages.is_empty() {
        return fallback_tag.to_owned();
    }
    let mut header = String::new();
    for (index, language) in languages.iter().enumerate() {
        if index > 0 {
            let tenths = quality_tenths(index);
            header.push_str(&format!(",{language};q=0.{tenths}"));
        } else {
            header.push_str(language);
        }
    }
    header
}

/// Formats raw language tags (trimmed, deduplicated, capped) with quality factors.
pub(crate) fn accept_language_list_of<S: AsRef<str>>(languages: &[S]) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    for language in languages {
        let language = language.as_ref().trim();
        if !language.is_empty() && !kept.contains(&language) {
            kept.push(language);
        }
    }
    let header = kept
        .iter()
        .take(MAX_ACCEPT_LANGUAGES)
        .enumerate()
        .map(|(index, language)| {
            if index == 0 {
                (*language).to_owned()
            } else {
                format!("{language};q=0.{}", quality_tenths(index))
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    (!header.is_empty()).then_some(header)
}

/// Picks a jittered `(latitude, longitude, accuracy)` spot near `(latitude, longitude)`.
#[cfg(feature = "network-spec")]
pub(crate) fn jittered_coordinates(
    latitude: f64,
    longitude: f64,
    rng: &mut Rng,
) -> (f64, f64, f64) {
    let pos = position_near(latitude, longitude, rng);
    (pos.latitude, pos.longitude, pos.accuracy)
}

/// Picks a jittered position near `(latitude, longitude)`.
fn position_near(latitude: f64, longitude: f64, rng: &mut Rng) -> Position {
    let latitude =
        round_degrees(latitude + rng.range(-POSITION_JITTER_DEGREES, POSITION_JITTER_DEGREES));
    let longitude =
        round_degrees(longitude + rng.range(-POSITION_JITTER_DEGREES, POSITION_JITTER_DEGREES));
    let accuracy = rng.range(MIN_ACCURACY_METRES, MAX_ACCURACY_METRES).round();
    Position {
        latitude,
        longitude,
        accuracy,
    }
}

/// How many leading entries of [`LOCALES`] a generated identity may be placed in. Changing it
/// changes every seeded identity, so it only grows by editing the table on purpose.
pub(in crate::identity::fingerprint) const RANDOM_REGION_COUNT: usize = 17;

/// The places an identity may be in, and the countries a proxy may exit from. The first
/// [`RANDOM_REGION_COUNT`] entries are the places [`generate`] draws from; the US appears once
/// per time zone there, so that it is the most common, as it is on the web. The entries after
/// them only serve a lookup by country or tag. A country with several entries (the US) is
/// found at its first.
pub(in crate::identity::fingerprint) const REGION_TABLE: &[RegionRow] = &[
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/New_York",
        40.7128,
        -74.0060,
    ),
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/Chicago",
        41.8781,
        -87.6298,
    ),
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/Denver",
        39.7392,
        -104.9903,
    ),
    RegionRow::new(
        "en-US",
        "US",
        &["en-US", "en"],
        "America/Los_Angeles",
        34.0522,
        -118.2437,
    ),
    RegionRow::new(
        "en-GB",
        "GB",
        &["en-GB", "en"],
        "Europe/London",
        51.5074,
        -0.1278,
    ),
    RegionRow::new(
        "en-CA",
        "CA",
        &["en-CA", "en"],
        "America/Toronto",
        43.6532,
        -79.3832,
    ),
    RegionRow::new(
        "en-AU",
        "AU",
        &["en-AU", "en"],
        "Australia/Sydney",
        -33.8688,
        151.2093,
    ),
    RegionRow::new(
        "en-IN",
        "IN",
        &["en-IN", "en"],
        "Asia/Kolkata",
        19.0760,
        72.8777,
    ),
    RegionRow::new(
        "de-DE",
        "DE",
        &["de-DE", "de", "en-US", "en"],
        "Europe/Berlin",
        52.5200,
        13.4050,
    ),
    RegionRow::new(
        "fr-FR",
        "FR",
        &["fr-FR", "fr", "en-US", "en"],
        "Europe/Paris",
        48.8566,
        2.3522,
    ),
    RegionRow::new(
        "es-ES",
        "ES",
        &["es-ES", "es", "en-US", "en"],
        "Europe/Madrid",
        40.4168,
        -3.7038,
    ),
    RegionRow::new(
        "it-IT",
        "IT",
        &["it-IT", "it", "en-US", "en"],
        "Europe/Rome",
        41.9028,
        12.4964,
    ),
    RegionRow::new(
        "nl-NL",
        "NL",
        &["nl-NL", "nl", "en-US", "en"],
        "Europe/Amsterdam",
        52.3676,
        4.9041,
    ),
    RegionRow::new(
        "pt-BR",
        "BR",
        &["pt-BR", "pt", "en-US", "en"],
        "America/Sao_Paulo",
        -23.5505,
        -46.6333,
    ),
    RegionRow::new(
        "ja-JP",
        "JP",
        &["ja-JP", "ja", "en-US", "en"],
        "Asia/Tokyo",
        35.6762,
        139.6503,
    ),
    RegionRow::new(
        "pl-PL",
        "PL",
        &["pl-PL", "pl", "en-US", "en"],
        "Europe/Warsaw",
        52.2297,
        21.0122,
    ),
    RegionRow::new(
        "sv-SE",
        "SE",
        &["sv-SE", "sv", "en-US", "en"],
        "Europe/Stockholm",
        59.3293,
        18.0686,
    ),
    // Placed past RANDOM_REGION_COUNT because locale lookups need these entries while random draws exclude them.
    RegionRow::new(
        "es-MX",
        "MX",
        &["es-MX", "es", "en-US", "en"],
        "America/Mexico_City",
        19.4326,
        -99.1332,
    ),
    RegionRow::new(
        "es-AR",
        "AR",
        &["es-AR", "es", "en-US", "en"],
        "America/Argentina/Buenos_Aires",
        -34.6037,
        -58.3816,
    ),
    RegionRow::new(
        "es-CO",
        "CO",
        &["es-CO", "es", "en-US", "en"],
        "America/Bogota",
        4.7110,
        -74.0721,
    ),
    RegionRow::new(
        "es-CL",
        "CL",
        &["es-CL", "es", "en-US", "en"],
        "America/Santiago",
        -33.4489,
        -70.6693,
    ),
    RegionRow::new(
        "pt-PT",
        "PT",
        &["pt-PT", "pt", "en-US", "en"],
        "Europe/Lisbon",
        38.7223,
        -9.1393,
    ),
    RegionRow::new(
        "ko-KR",
        "KR",
        &["ko-KR", "ko", "en-US", "en"],
        "Asia/Seoul",
        37.5665,
        126.9780,
    ),
    RegionRow::new(
        "zh-TW",
        "TW",
        &["zh-TW", "zh", "en-US", "en"],
        "Asia/Taipei",
        25.0330,
        121.5654,
    ),
    RegionRow::new(
        "tr-TR",
        "TR",
        &["tr-TR", "tr", "en-US", "en"],
        "Europe/Istanbul",
        41.0082,
        28.9784,
    ),
    RegionRow::new(
        "ru-RU",
        "RU",
        &["ru-RU", "ru", "en-US", "en"],
        "Europe/Moscow",
        55.7558,
        37.6173,
    ),
    RegionRow::new(
        "uk-UA",
        "UA",
        &["uk-UA", "uk", "en-US", "en"],
        "Europe/Kyiv",
        50.4501,
        30.5234,
    ),
    RegionRow::new(
        "cs-CZ",
        "CZ",
        &["cs-CZ", "cs", "en-US", "en"],
        "Europe/Prague",
        50.0755,
        14.4378,
    ),
    RegionRow::new(
        "da-DK",
        "DK",
        &["da-DK", "da", "en-US", "en"],
        "Europe/Copenhagen",
        55.6761,
        12.5683,
    ),
    RegionRow::new(
        "fi-FI",
        "FI",
        &["fi-FI", "fi", "en-US", "en"],
        "Europe/Helsinki",
        60.1699,
        24.9384,
    ),
    RegionRow::new(
        "nb-NO",
        "NO",
        &["nb-NO", "nb", "en-US", "en"],
        "Europe/Oslo",
        59.9139,
        10.7522,
    ),
    RegionRow::new(
        "de-AT",
        "AT",
        &["de-AT", "de", "en-US", "en"],
        "Europe/Vienna",
        48.2082,
        16.3738,
    ),
    RegionRow::new(
        "de-CH",
        "CH",
        &["de-CH", "de", "en-US", "en"],
        "Europe/Zurich",
        47.3769,
        8.5417,
    ),
    RegionRow::new(
        "nl-BE",
        "BE",
        &["nl-BE", "nl", "en-US", "en"],
        "Europe/Brussels",
        50.8503,
        4.3517,
    ),
    RegionRow::new(
        "en-IE",
        "IE",
        &["en-IE", "en"],
        "Europe/Dublin",
        53.3498,
        -6.2603,
    ),
    RegionRow::new(
        "en-NZ",
        "NZ",
        &["en-NZ", "en"],
        "Pacific/Auckland",
        -36.8485,
        174.7633,
    ),
    RegionRow::new(
        "en-SG",
        "SG",
        &["en-SG", "en"],
        "Asia/Singapore",
        1.3521,
        103.8198,
    ),
    RegionRow::new(
        "en-ZA",
        "ZA",
        &["en-ZA", "en"],
        "Africa/Johannesburg",
        -26.2041,
        28.0473,
    ),
    RegionRow::new(
        "en-PH",
        "PH",
        &["en-PH", "en"],
        "Asia/Manila",
        14.5995,
        120.9842,
    ),
    RegionRow::new(
        "id-ID",
        "ID",
        &["id-ID", "id", "en-US", "en"],
        "Asia/Jakarta",
        -6.2088,
        106.8456,
    ),
    RegionRow::new(
        "th-TH",
        "TH",
        &["th-TH", "th", "en-US", "en"],
        "Asia/Bangkok",
        13.7563,
        100.5018,
    ),
    RegionRow::new(
        "vi-VN",
        "VN",
        &["vi-VN", "vi", "en-US", "en"],
        "Asia/Ho_Chi_Minh",
        10.8231,
        106.6297,
    ),
    RegionRow::new(
        "ar-AE",
        "AE",
        &["ar-AE", "ar", "en-US", "en"],
        "Asia/Dubai",
        25.2048,
        55.2708,
    ),
    RegionRow::new(
        "he-IL",
        "IL",
        &["he-IL", "he", "en-US", "en"],
        "Asia/Jerusalem",
        31.7683,
        35.2137,
    ),
    RegionRow::new(
        "el-GR",
        "GR",
        &["el-GR", "el", "en-US", "en"],
        "Europe/Athens",
        37.9838,
        23.7275,
    ),
    RegionRow::new(
        "hu-HU",
        "HU",
        &["hu-HU", "hu", "en-US", "en"],
        "Europe/Budapest",
        47.4979,
        19.0402,
    ),
    RegionRow::new(
        "ro-RO",
        "RO",
        &["ro-RO", "ro", "en-US", "en"],
        "Europe/Bucharest",
        44.4268,
        26.1025,
    ),
];

/// A place a generated identity may be in: a locale, its country, the time zone it is spoken
/// in, and a city in that zone. The table is [`LOCALES`]; the geo code of `seleniumbase-rs-scrape`
/// reads it too.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Locale {
    /// The BCP 47 tag that `navigator.language` reports, such as `de-DE`.
    pub tag: &'static str,
    /// The ISO 3166-1 alpha-2 country code, upper case.
    pub country: &'static str,
    /// `navigator.languages`, most preferred first. The first entry is the tag.
    pub languages: &'static [&'static str],
    /// The IANA time zone.
    pub timezone: &'static str,
    /// Latitude of the city centre, in degrees.
    pub latitude: f64,
    /// Longitude of the city centre, in degrees.
    pub longitude: f64,
}

impl Locale {
    const fn from_region(row: &RegionRow) -> Self {
        Self::new(
            row.tag,
            row.country,
            row.languages,
            row.timezone,
            row.latitude,
            row.longitude,
        )
    }

    const fn new(
        tag: &'static str,
        country: &'static str,
        languages: &'static [&'static str],
        timezone: &'static str,
        latitude: f64,
        longitude: f64,
    ) -> Self {
        Self {
            tag,
            country,
            languages,
            timezone,
            latitude,
            longitude,
        }
    }

    /// `Accept-Language`, most preferred first, in the shape Chrome sends it: the first language
    /// bare, then each later one with a `q` that falls by a tenth from `0.9`.
    #[must_use]
    pub fn accept_language(&self) -> String {
        accept_language_of(self.languages, self.tag)
    }

    /// `Accept-Language` for a raw list of languages, such as the list a page reports in
    /// `navigator.languages`, in the shape Chrome sends it: the first language bare, then each
    /// later one with a `q` that falls by a tenth from `0.9` down to `0.1`.
    ///
    /// This is the list form of [`accept_language`](Self::accept_language), which writes the
    /// curated list of a locale. A raw list is cleaned first: each entry is trimmed, an empty
    /// entry and a repeat are dropped, and only the first ten are kept (the tenth carries
    /// `q=0.1`, the lowest value Chrome writes). Returns `None` when no language is left.
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_stealth::identity::fingerprint::randomize::Locale;
    ///
    /// assert_eq!(
    ///     Locale::accept_language_list(&["de-DE", " de ", "de", "en-US"]).as_deref(),
    ///     Some("de-DE,de;q=0.9,en-US;q=0.8")
    /// );
    /// assert_eq!(Locale::accept_language_list(&[" ", ""]), None);
    /// ```
    #[must_use]
    pub fn accept_language_list<S: AsRef<str>>(languages: &[S]) -> Option<String> {
        accept_language_list_of(languages)
    }

    #[cfg(feature = "network-spec")]
    pub(crate) fn for_country_code(code: &str) -> Option<&'static Self> {
        LOCALES.iter().find(|locale| locale.country == code)
    }

    #[cfg(feature = "network-spec")]
    pub(crate) fn find_by_tag(tag: &str) -> Option<&'static Self> {
        LOCALES
            .iter()
            .find(|locale| locale.tag.eq_ignore_ascii_case(tag))
    }
}

const REGION_TABLE_LEN: usize = REGION_TABLE.len();

const fn make_locale_table() -> [Locale; REGION_TABLE_LEN] {
    let mut table = [Locale::from_region(&REGION_TABLE[0]); REGION_TABLE_LEN];
    let mut index = 0;
    while index < REGION_TABLE_LEN {
        table[index] = Locale::from_region(&REGION_TABLE[index]);
        index += 1;
    }
    table
}

const LOCALE_TABLE: [Locale; REGION_TABLE_LEN] = make_locale_table();

/// The table, for lookups by country and tag and for the geo resolver.
pub static LOCALES: &[Locale] = &LOCALE_TABLE;

/// The places [`draw`](super::super::randomize::draw) draws from: the first [`RANDOM_REGION_COUNT`] entries of `REGION_TABLE`.
pub(in crate::identity::fingerprint) static REGIONS: [RegionRow; RANDOM_REGION_COUNT] =
    first_regions();

/// Copies the leading entries of the table, so that the drawn places and the table cannot drift.
const fn first_regions() -> [RegionRow; RANDOM_REGION_COUNT] {
    let mut regions = [REGION_TABLE[0]; RANDOM_REGION_COUNT];
    let mut index = 0;
    while index < RANDOM_REGION_COUNT {
        regions[index] = REGION_TABLE[index];
        index += 1;
    }
    regions
}

/// Rounds a coordinate to four decimal places (about eleven metres).
fn round_degrees(degrees: f64) -> f64 {
    const COORDINATE_PRECISION_SCALE: f64 = 10_000.0;
    (degrees * COORDINATE_PRECISION_SCALE).round() / COORDINATE_PRECISION_SCALE
}

/// The internal region whose tag is `tag`, ignoring case.
#[must_use]
pub(in crate::identity::fingerprint) fn region_by_tag(tag: &str) -> Option<&'static RegionRow> {
    REGION_TABLE
        .iter()
        .find(|r| r.tag.eq_ignore_ascii_case(tag))
}

/// The first internal region whose time zone is `timezone`.
#[must_use]
pub(in crate::identity::fingerprint) fn region_of_timezone(
    timezone: &str,
) -> Option<&'static RegionRow> {
    REGION_TABLE.iter().find(|r| r.timezone == timezone)
}

/// The first place in [`LOCALES`] whose time zone is `timezone`: its locale,
/// country and the coordinates of its city, so a fixed identity can be given a
/// position that agrees with its time zone.
#[must_use]
pub fn locale_of_timezone(timezone: &str) -> Option<&'static Locale> {
    LOCALES.iter().find(|l| l.timezone == timezone)
}

pub(in crate::identity::fingerprint) static PLACES: std::sync::LazyLock<
    Vec<(String, &'static RegionRow)>,
> = std::sync::LazyLock::new(|| {
    REGION_TABLE
        .iter()
        .map(|loc| {
            let tag = loc.tag.to_ascii_lowercase();
            let city = loc
                .timezone
                .rsplit('/')
                .next()
                .unwrap_or(loc.timezone)
                .to_ascii_lowercase()
                .replace('_', "-");
            (format!("{tag}-{city}"), loc)
        })
        .collect()
});
