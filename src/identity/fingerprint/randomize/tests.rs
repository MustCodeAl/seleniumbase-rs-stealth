use super::super::catalog::*;
use super::*;

fn brands(major: u32) -> Vec<(String, String)> {
    chromium_hints(major)
        .brands
        .into_iter()
        .map(|b| (b.brand, b.version))
        .collect()
}

fn pair(brand: &str, version: &str) -> (String, String) {
    (brand.to_owned(), version.to_owned())
}

#[test]
fn a_drawn_display_follows_the_system() {
    use super::super::Fingerprint;

    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
        OsType::Ios,
    ] {
        for seed in 0..100 {
            let fp = Fingerprint::randomized(os, seed);
            let features = fp
                .media_features()
                .value()
                .copied()
                .unwrap_or_else(|| panic!("{os:?} {seed}: a drawn persona has a display"));
            let gamut = if matches!(os, OsType::Macos | OsType::Ios) {
                ColorGamut::P3
            } else {
                ColorGamut::Srgb
            };
            assert_eq!(features.color_gamut, gamut, "{os:?} {seed}");
            assert!(!features.forced_colors, "{os:?} {seed}");
            assert!(!features.reduced_transparency, "{os:?} {seed}");
            assert_eq!(
                features.contrast,
                super::super::settings::Contrast::NoPreference
            );
        }
    }
}

#[test]
fn a_drawn_quota_is_sixty_percent_of_a_disk_of_the_machine_s_kind() {
    use super::super::Fingerprint;

    let gib = 1024_u64 * 1024 * 1024;
    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
        OsType::Ios,
    ] {
        // The smallest disk with the most the system keeps, and the largest with the least.
        let (smallest, largest) = if os.is_mobile() {
            (quota_for_disk(128, 40 * gib), quota_for_disk(512, 8 * gib))
        } else {
            (quota_for_disk(256, 40 * gib), quota_for_disk(2000, 8 * gib))
        };
        let mut seen = std::collections::HashSet::new();
        for seed in 0..100 {
            let fp = Fingerprint::randomized(os, seed);
            let quota = *fp
                .storage_quota()
                .value()
                .unwrap_or_else(|| panic!("{os:?} {seed}: a drawn persona has a quota"));
            assert!(
                (smallest..=largest).contains(&quota),
                "{os:?} {seed}: {quota} is not 60 % of a disk of its kind"
            );
            assert_ne!(
                quota % 1_000_000_000,
                0,
                "{os:?} {seed}: the system keeps some of the disk, so no round number"
            );
            seen.insert(quota);
        }
        assert!(seen.len() > 50, "{os:?}: the draw varies: {}", seen.len());
    }
}

#[test]
fn a_preset_claims_the_quota_of_a_512_gb_desktop_and_a_128_gb_phone() {
    let gib = 1024_u64 * 1024 * 1024;

    assert_eq!(
        storage_quota_for(OsType::Windows),
        quota_for_disk(512, 20 * gib)
    );
    assert_eq!(
        storage_quota_for(OsType::Android),
        quota_for_disk(128, 20 * gib)
    );
    assert_eq!(
        storage_quota_for(OsType::Macos),
        storage_quota_for(OsType::Linux)
    );
    assert_eq!(
        storage_quota_for(OsType::Ios),
        storage_quota_for(OsType::Android)
    );
    // 60 % of (512 GB less 20 GiB), the order of magnitude Chrome reports.
    assert_eq!(storage_quota_for(OsType::Windows), 294_315_098_112);
}

#[test]

fn brand_lists_match_the_ones_real_chromium_builds() {
    // Brand lists that Chrome 120, 124, 130 and 131 are known to send.
    assert_eq!(
        brands(120),
        [
            pair("Not_A Brand", "8"),
            pair("Chromium", "120"),
            pair("Google Chrome", "120"),
        ]
    );
    assert_eq!(
        brands(124),
        [
            pair("Chromium", "124"),
            pair("Google Chrome", "124"),
            pair("Not-A.Brand", "99"),
        ]
    );
    assert_eq!(
        brands(130),
        [
            pair("Chromium", "130"),
            pair("Google Chrome", "130"),
            pair("Not?A_Brand", "99"),
        ]
    );
    assert_eq!(
        brands(131),
        [
            pair("Google Chrome", "131"),
            pair("Chromium", "131"),
            pair("Not_A Brand", "24"),
        ]
    );
    // Measured: Chrome 155.0.8059.40 on macOS 27.0.1
    // (`tests/client_hints_chrome.rs`).
    assert_eq!(
        brands(155),
        [
            pair("Google Chrome", "155"),
            pair("Chromium", "155"),
            pair("Not(A:Brand", "24"),
        ]
    );
}

#[test]
fn the_full_version_list_of_155_is_the_one_chrome_155_sent_on_this_mac() {
    let hints = chromium_hints(155);
    let full: Vec<(String, String)> = hints
        .full_version_list
        .into_iter()
        .map(|b| (b.brand, b.version))
        .collect();
    assert_eq!(
        full,
        [
            pair("Google Chrome", "155.0.8059.40"),
            pair("Chromium", "155.0.8059.40"),
            pair("Not(A:Brand", "24.0.0.0"),
        ]
    );
    assert_eq!(hints.ua_full_version, "155.0.8059.40");
}

#[test]
fn full_version_list_mirrors_the_brand_list() {
    for major in CHROMIUM_MAJORS {
        let hints = chromium_hints(major);
        let short: Vec<&str> = hints.brands.iter().map(|b| b.brand.as_str()).collect();
        let full: Vec<&str> = hints
            .full_version_list
            .iter()
            .map(|b| b.brand.as_str())
            .collect();
        assert_eq!(short, full, "same brands in the same order for {major}");
        let known = known_full_version(major).expect("every claimable major is in the table");
        assert_eq!(hints.ua_full_version, known.full_version);
        for brand in ["Chromium", "Google Chrome"] {
            assert!(
                hints
                    .full_version_list
                    .iter()
                    .any(|b| b.brand == brand && b.version == known.full_version),
                "{brand} carries the full version of {major}"
            );
        }
    }
}

#[test]
fn every_known_full_version_is_a_real_four_part_build_of_its_major() {
    for row in KNOWN_FULL_VERSIONS {
        let parts: Vec<&str> = row.full_version.split('.').collect();
        assert_eq!(parts.len(), 4, "{row:?}");
        assert_eq!(parts[0], row.major.to_string(), "{row:?}");
        assert!(parts.iter().all(|p| p.parse::<u32>().is_ok()), "{row:?}");
        assert_ne!(parts[2], "0", "a real build number, not .0.0: {row:?}");
    }
    let majors: Vec<u32> = KNOWN_FULL_VERSIONS.iter().map(|row| row.major).collect();
    assert!(
        majors.windows(2).all(|pair| pair[0] < pair[1]),
        "one row per major, oldest first: {majors:?}"
    );
    assert_eq!(
        KNOWN_FULL_VERSIONS
            .iter()
            .filter(|row| row.source == FullVersionSource::MeasuredOnMac)
            .map(|row| row.major)
            .collect::<Vec<_>>(),
        [155, 157],
        "Chrome 155 and 157 were measured on this Mac"
    );
}

#[test]
fn the_full_version_of_157_to_159_matches_the_known_table() {
    let v157 = known_full_version(157).expect("157 must be known");
    assert_eq!(v157.full_version, "157.0.8103.39");
    assert_eq!(v157.source, FullVersionSource::MeasuredOnMac);

    let v158 = known_full_version(158).expect("158 must be known");
    assert_eq!(v158.full_version, "158.0.8127.110");
    assert_eq!(v158.source, FullVersionSource::GooglePublished);

    let v159 = known_full_version(159).expect("159 must be known");
    assert_eq!(v159.full_version, "159.0.8154.59");
    assert_eq!(v159.source, FullVersionSource::GooglePublished);
    assert_eq!(CURRENT_STABLE_MAJOR, 159);
    assert_eq!(PRESET_CHROMIUM_MAJOR, 159);
}

#[test]
fn a_major_the_table_does_not_know_keeps_the_zero_build() {
    assert!(known_full_version(161).is_none());
    let hints = chromium_hints(161);
    assert_eq!(hints.ua_full_version, "161.0.0.0");
    assert!(
        hints
            .full_version_list
            .iter()
            .any(|b| b.brand == "Google Chrome" && b.version == "161.0.0.0")
    );
}

#[test]
fn the_table_is_not_older_than_the_current_stable_major() {
    let newest = KNOWN_FULL_VERSIONS.iter().map(|row| row.major).max();
    assert!(
        newest >= Some(CURRENT_STABLE_MAJOR),
        "KNOWN_FULL_VERSIONS stops at {newest:?}; add a row for {CURRENT_STABLE_MAJOR}"
    );
    assert!(
        CHROMIUM_MAJORS.iter().max() >= Some(&CURRENT_STABLE_MAJOR),
        "CHROMIUM_MAJORS must draw {CURRENT_STABLE_MAJOR}"
    );
}

#[test]

fn the_presets_claim_the_newest_major_that_may_be_drawn() {
    assert_eq!(Some(&PRESET_CHROMIUM_MAJOR), CHROMIUM_MAJORS.iter().max());
}

#[test]
fn safari_26_on_an_iphone_names_the_frozen_ios_version() {
    let safari_26 = MOBILE_SAFARI_VERSIONS
        .iter()
        .find(|(version, _)| *version == "26.0")
        .expect("Safari 26.0 is listed");
    assert_eq!(safari_26.1, "18_6");
    for (version, os) in MOBILE_SAFARI_VERSIONS {
        if version.starts_with("18.") {
            assert_eq!(os, version.replace('.', "_"), "Safari 18 names its own iOS");
        }
    }
    // Some seed draws Safari 26, and its user agent is the one WebKit bug
    // 298717 quotes.
    let agent = (0..200)
        .map(|seed| draw(OsType::Ios, seed, &Pins::default()).profile.user_agent)
        .find(|ua| ua.contains("Version/26.0"))
        .expect("a seed draws Safari 26");
    assert_eq!(
        agent,
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
    );
}

#[test]
fn user_agents_follow_chromiums_frozen_format() {
    assert_eq!(
        chromium_user_agent("Windows NT 10.0; Win64; x64", 155, UserAgentForm::Desktop),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
         (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
    );
    assert!(
        chromium_user_agent("Linux; Android 10; K", 155, UserAgentForm::Mobile)
            .ends_with("Chrome/155.0.0.0 Mobile Safari/537.36")
    );
}

/// Rows of a table must be distinct: a repeated row is a copy-paste slip
/// that silently doubles a machine's weight.
fn assert_distinct<T: PartialEq + std::fmt::Debug>(rows: &[T], table: &str) {
    for (i, row) in rows.iter().enumerate() {
        assert!(
            !rows[..i].contains(row),
            "{table} lists {row:?} more than once"
        );
    }
}

#[test]
fn the_tables_have_no_repeated_rows() {
    let windows: Vec<_> = WINDOWS_ADAPTERS
        .iter()
        .map(|a| (a.vendor.pci_id(), a.device_id, a.name))
        .collect();
    assert_distinct(&windows, "WINDOWS_ADAPTERS");
    let win_slugs: Vec<_> = WINDOWS_ADAPTERS.iter().map(|a| a.slug).collect();
    assert_distinct(&win_slugs, "WINDOWS_ADAPTERS slugs");
    let linux: Vec<_> = LINUX_ADAPTERS
        .iter()
        .map(|a| (a.vendor.pci_id(), a.device_id, a.name))
        .collect();
    assert_distinct(&linux, "LINUX_ADAPTERS");
    let lin_slugs: Vec<_> = LINUX_ADAPTERS.iter().map(|a| a.slug).collect();
    assert_distinct(&lin_slugs, "LINUX_ADAPTERS slugs");
    let macs: Vec<_> = MAC_MODELS
        .iter()
        .map(|m| (m.chip, m.cores, m.screen.width))
        .collect();
    assert_distinct(&macs, "MAC_MODELS");
    let mac_names: Vec<_> = MAC_MODELS.iter().map(|m| m.name).collect();
    assert_distinct(&mac_names, "MAC_MODELS names");
    let phones: Vec<_> = ANDROID_DEVICES.iter().map(|d| d.model).collect();
    assert_distinct(&phones, "ANDROID_DEVICES");
    let android_names: Vec<_> = ANDROID_DEVICES.iter().map(|d| d.name).collect();
    assert_distinct(&android_names, "ANDROID_DEVICES names");
    let iphone_names: Vec<_> = IPHONE_SCREENS.iter().map(|i| i.name).collect();
    assert_distinct(&iphone_names, "IPHONE_SCREENS names");
    let places: Vec<_> = LOCALES.iter().map(|r| r.timezone).collect();
    assert_distinct(&places, "LOCALES");
}

/// The wording of the header before the table carried a language list per entry.
fn accept_language_of_the_first_seventeen(tag: &str) -> String {
    let language = tag.split('-').next().unwrap_or(tag);
    if language == "en" {
        format!("{tag},en;q=0.9")
    } else {
        format!("{tag},{language};q=0.9,en-US;q=0.8,en;q=0.7")
    }
}

#[test]
fn languages_take_the_shape_chrome_sends() {
    let region = |languages| RegionRow::new("xx-XX", "XX", languages, "Zone/Name", 0.0, 0.0);
    assert_eq!(region(&["en-US", "en"]).accept_language(), "en-US,en;q=0.9");
    assert_eq!(
        region(&["de-DE", "de", "en-US", "en"]).accept_language(),
        "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
    );
    assert_eq!(region(&["fr"]).accept_language(), "fr");
    assert_eq!(region(&[]).accept_language(), "xx-XX");
}

#[test]
fn the_q_value_falls_a_tenth_per_language_down_to_a_floor() {
    const MANY: &[&str] = &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
    let header = RegionRow::new("a", "XX", MANY, "Zone/Name", 0.0, 0.0).accept_language();
    assert!(header.starts_with("a,b;q=0.9,c;q=0.8,d;q=0.7"), "{header}");
    assert!(
        header.contains("i;q=0.2") && header.contains("j;q=0.1"),
        "{header}"
    );
    assert!(
        header.ends_with("l;q=0.1"),
        "the floor is one tenth: {header}"
    );
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn a_raw_list_takes_the_shape_chrome_sends() {
    assert_eq!(
        Locale::accept_language_list(&list(&["en-US", "en"])).as_deref(),
        Some("en-US,en;q=0.9")
    );
    assert_eq!(
        Locale::accept_language_list(&list(&["de-DE", "de", "en-US", "en"])).as_deref(),
        Some("de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7")
    );
    assert_eq!(
        Locale::accept_language_list(&list(&["fr"])).as_deref(),
        Some("fr")
    );
    assert_eq!(
        Locale::accept_language_list(&["de-DE", "de"]).as_deref(),
        Some("de-DE,de;q=0.9"),
        "a list of &str is a list too"
    );
}

#[test]
fn a_raw_list_with_no_language_gives_no_header() {
    assert_eq!(Locale::accept_language_list(&list(&[" ", ""])), None);
    assert_eq!(Locale::accept_language_list(&list(&[])), None);
}

#[test]
fn a_raw_list_is_trimmed_and_its_repeats_collapse() {
    assert_eq!(
        Locale::accept_language_list(&list(&["en", "en", " en "])).as_deref(),
        Some("en")
    );
    assert_eq!(
        Locale::accept_language_list(&list(&[" de-DE ", "", "de", "de-DE", "en"])).as_deref(),
        Some("de-DE,de;q=0.9,en;q=0.8"),
        "an empty entry and a repeat do not take a place in the quality order"
    );
}

#[test]
fn a_raw_list_keeps_ten_languages_and_the_tenth_is_a_tenth() {
    let many: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
    let header = Locale::accept_language_list(&many).expect("a header");
    assert_eq!(header.matches(',').count(), 9, "{header}");
    assert!(header.starts_with("l0,l1;q=0.9,l2;q=0.8"), "{header}");
    assert!(header.ends_with("l9;q=0.1"), "{header}");
    assert!(!header.contains("l10"), "{header}");
}

#[test]
fn the_two_forms_agree_on_a_curated_list() {
    for locale in LOCALES {
        assert_eq!(
            Locale::accept_language_list(locale.languages),
            Some(locale.accept_language()),
            "{}",
            locale.tag
        );
    }
}

#[test]
fn every_locale_keeps_the_wording_the_first_seventeen_always_had() {
    for locale in LOCALES {
        assert_eq!(
            locale.accept_language(),
            accept_language_of_the_first_seventeen(locale.tag),
            "{}",
            locale.tag
        );
    }
}

#[test]
fn the_drawn_regions_are_the_leading_locales() {
    assert_eq!(REGIONS.as_slice(), &REGION_TABLE[..RANDOM_REGION_COUNT]);
    assert!(
        REGION_TABLE.len() > RANDOM_REGION_COUNT,
        "the table is a superset of the drawn places"
    );
}

#[test]
fn a_position_stays_near_its_city_and_repeats_for_a_seed() {
    let berlin = REGION_TABLE
        .iter()
        .find(|l| l.tag == "de-DE")
        .expect("present");
    let first = berlin.position(&mut Rng::new(5));
    assert_eq!(first, berlin.position(&mut Rng::new(5)));
    assert!((first.latitude - berlin.latitude).abs() <= POSITION_JITTER_DEGREES + 1e-4);
    assert!((first.longitude - berlin.longitude).abs() <= POSITION_JITTER_DEGREES + 1e-4);
    assert!((MIN_ACCURACY_METRES..=MAX_ACCURACY_METRES).contains(&first.accuracy));
}

#[test]
fn a_forced_major_changes_the_version_and_keeps_the_rest_of_the_seed() {
    let free = draw(OsType::Windows, 9, &Pins::default());
    let pinned = draw(
        OsType::Windows,
        9,
        &Pins {
            major: Some(155),
            ..Pins::default()
        },
    );
    assert_eq!(pinned.profile.core_version, Some(155));
    assert!(pinned.profile.user_agent.contains("Chrome/155."));
    assert_eq!(free.profile.screen, pinned.profile.screen);
    assert_eq!(free.profile.graphics, pinned.profile.graphics);
    assert_eq!(free.position, pinned.position);
}

#[test]
fn a_given_place_replaces_the_region_and_keeps_the_rest_of_the_seed() {
    let berlin = *region_of_timezone("Europe/Berlin").expect("a known zone");
    for seed in 0..30 {
        let free = draw(OsType::Macos, seed, &Pins::default());
        let placed = draw(
            OsType::Macos,
            seed,
            &Pins {
                place: Some(&berlin),
                ..Pins::default()
            },
        );
        assert_eq!(placed.region, berlin, "seed {seed}");
        assert_eq!(placed.profile.user_agent, free.profile.user_agent);
        assert_eq!(placed.profile.graphics, free.profile.graphics);
        assert_eq!(placed.profile.screen, free.profile.screen);
        assert!(
            (placed.position.latitude - berlin.latitude).abs() <= POSITION_JITTER_DEGREES + 1e-4
        );
    }
}

#[test]
fn a_pinned_machine_replaces_the_drawn_one_and_keeps_the_rest_of_the_seed() {
    for seed in [1, 7, 42] {
        // Windows
        let win_adapter = &WINDOWS_ADAPTERS[0];
        let win_row = MachineRow::Pc(OsType::Windows, win_adapter);
        let free = draw(OsType::Windows, seed, &Pins::default());
        let pinned = draw(
            OsType::Windows,
            seed,
            &Pins {
                machine: Some(win_row),
                ..Pins::default()
            },
        );
        assert_eq!(pinned.region, free.region);
        assert_eq!(pinned.position, free.position);
        assert_eq!(pinned.profile.core_version, free.profile.core_version);
        assert_eq!(pinned.profile.graphics, win_row.webgl());
        assert_eq!(pinned.profile.cores, win_adapter.tier.spec().cores[0]);

        // Mac
        let mac_model = &MAC_MODELS[0];
        let mac_row = MachineRow::Mac(mac_model);
        let free = draw(OsType::Macos, seed, &Pins::default());
        let pinned = draw(
            OsType::Macos,
            seed,
            &Pins {
                machine: Some(mac_row),
                ..Pins::default()
            },
        );
        assert_eq!(pinned.region, free.region);
        assert_eq!(pinned.position, free.position);
        assert_eq!(pinned.profile.core_version, free.profile.core_version);
        assert_eq!(pinned.profile.graphics, mac_row.webgl());
        assert_eq!(pinned.profile.cores, mac_model.cores);
        assert_eq!(pinned.profile.screen, mac_model.screen);

        // Linux
        let lin_adapter = &LINUX_ADAPTERS[0];
        let lin_row = MachineRow::Pc(OsType::Linux, lin_adapter);
        let free = draw(OsType::Linux, seed, &Pins::default());
        let pinned = draw(
            OsType::Linux,
            seed,
            &Pins {
                machine: Some(lin_row),
                ..Pins::default()
            },
        );
        assert_eq!(pinned.region, free.region);
        assert_eq!(pinned.position, free.position);
        assert_eq!(pinned.profile.core_version, free.profile.core_version);
        assert_eq!(pinned.profile.graphics, lin_row.webgl());
        assert_eq!(pinned.profile.cores, lin_adapter.tier.spec().cores[0]);

        // Android
        let dev = &ANDROID_DEVICES[0];
        let android_row = MachineRow::Android(dev);
        let free = draw(OsType::Android, seed, &Pins::default());
        let pinned = draw(
            OsType::Android,
            seed,
            &Pins {
                machine: Some(android_row),
                ..Pins::default()
            },
        );
        assert_eq!(pinned.region, free.region);
        assert_eq!(pinned.position, free.position);
        assert_eq!(pinned.profile.core_version, free.profile.core_version);
        assert_eq!(pinned.profile.graphics, android_row.webgl());
        assert_eq!(pinned.profile.screen, dev.screen);

        let iphone = &IPHONE_SCREENS[0];
        let iphone_row = MachineRow::Iphone(iphone);
        let free = draw(OsType::Ios, seed, &Pins::default());
        let pinned = draw(
            OsType::Ios,
            seed,
            &Pins {
                machine: Some(iphone_row),
                ..Pins::default()
            },
        );
        assert_eq!(pinned.region, free.region);
        assert_eq!(pinned.position, free.position);
        assert_eq!(pinned.profile.graphics, iphone_row.webgl());
        assert_eq!(pinned.profile.cores, 6);
        assert_eq!(pinned.profile.screen, iphone.screen);
    }
}

#[test]
fn a_pinned_pc_takes_the_first_values_of_its_tier() {
    let adapter = &WINDOWS_ADAPTERS[0];
    let spec = adapter.tier.spec();
    let mac = MachineRow::Pc(OsType::Windows, adapter);
    let pinned = draw(
        OsType::Windows,
        42,
        &Pins {
            machine: Some(mac),
            ..Pins::default()
        },
    );
    assert_eq!(pinned.profile.cores, spec.cores[0]);
    assert_eq!(pinned.profile.memory_gb, Some(spec.memory_gb[0]));
    assert_eq!(pinned.profile.screen, spec.windows_screens[0]);
}

#[test]
fn a_pinned_edge_build_draws_an_edge_user_agent() {
    let edge_build = BUILDS
        .iter()
        .find(|b| b.name == "edge-156-windows")
        .expect("edge build");
    let pinned = draw(
        OsType::Windows,
        42,
        &Pins {
            build: Some(edge_build),
            ..Pins::default()
        },
    );
    assert!(pinned.profile.user_agent.contains("Edg/156.0.0.0"));
}

#[test]
fn a_pinned_safari_build_draws_its_version() {
    let safari_build = BUILDS
        .iter()
        .find(|b| b.name == "safari-26-0-ios")
        .expect("safari build");
    let pinned = draw(
        OsType::Ios,
        42,
        &Pins {
            build: Some(safari_build),
            ..Pins::default()
        },
    );
    assert!(pinned.profile.user_agent.contains("Version/26.0"));
    assert!(
        pinned
            .profile
            .user_agent
            .contains("CPU iPhone OS 18_6 like Mac OS X")
    );
}

#[test]
fn the_extras_repeat_for_a_seed_and_do_not_depend_on_each_other() {
    let first = draw(OsType::Windows, 12, &Pins::default());
    let second = draw(OsType::Windows, 12, &Pins::default());
    assert_eq!(first.fonts(), second.fonts());
    assert_eq!(first.media_devices(), second.media_devices());
    assert_eq!(first.webrtc(), second.webrtc());
    assert_eq!(first.battery(), second.battery());
    assert_eq!(first.connection(), second.connection());
    assert_eq!(first.bluetooth(), second.bluetooth());
    assert_ne!(
        first.webrtc(),
        draw(OsType::Windows, 13, &Pins::default()).webrtc()
    );
}

#[test]
fn the_extras_are_what_the_system_and_the_browser_have() {
    for seed in 0..30 {
        let windows = draw(OsType::Windows, seed, &Pins::default());
        assert!(windows.fonts().iter().any(|f| f == "Segoe UI"));
        assert!(
            windows
                .battery()
                .is_some_and(|b| (0.0..=1.0).contains(&b.level))
        );
        let webrtc = windows.webrtc();
        assert!(
            webrtc
                .local_ip
                .as_deref()
                .is_some_and(|ip| ip.starts_with("192.168."))
        );
        let phone = draw(OsType::Android, seed, &Pins::default());
        assert_eq!(phone.media_devices(), MediaDevices::counts(1, 1, 2));
        let safari = draw(OsType::Ios, seed, &Pins::default());
        assert!(safari.battery().is_none() && safari.connection().is_none());
        assert!(safari.bluetooth().is_none());
        assert!(!safari.speech_voices().is_empty());
    }
}

#[test]
fn a_forced_major_reaches_the_user_agent_and_the_client_hints_alike() {
    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
    ] {
        let profile = draw(
            os,
            4,
            &Pins {
                major: Some(161),
                ..Pins::default()
            },
        )
        .profile;
        assert_eq!(profile.core_version, Some(161), "{os:?}");
        let ua = profile.user_agent.as_str();
        assert!(ua.contains("Chrome/161.0.0.0"), "{os:?}: {ua}");
        let hints = profile.client_hints.expect("Chromium has client hints");
        assert_eq!(hints.ua_full_version, "161.0.0.0", "{os:?}");
        for name in ["Chromium", "Google Chrome"] {
            assert!(
                hints
                    .brands
                    .iter()
                    .any(|b| b.brand == name && b.version == "161"),
                "{os:?}: {name} must claim 161"
            );
        }
    }
}

#[test]
fn ios_has_no_chromium_major_to_force() {
    let free = draw(OsType::Ios, 4, &Pins::default()).profile;
    let forced = draw(
        OsType::Ios,
        4,
        &Pins {
            major: Some(161),
            ..Pins::default()
        },
    )
    .profile;
    assert_eq!(free.user_agent, forced.user_agent);
    assert_eq!(forced.core_version, None);
}

#[test]
fn every_region_is_internally_consistent() {
    for region in LOCALES {
        assert!(
            region.accept_language().starts_with(region.tag),
            "{} must lead its own language list",
            region.tag
        );
        assert_eq!(region.languages.first(), Some(&region.tag));
        assert_eq!(region.country.len(), 2);
        assert!(region.country.bytes().all(|b| b.is_ascii_uppercase()));
        assert!(
            region.timezone.contains('/'),
            "{} is not IANA",
            region.timezone
        );
        assert!((-90.0..=90.0).contains(&region.latitude));
        assert!((-180.0..=180.0).contains(&region.longitude));
    }
}

#[test]
fn every_screen_is_sane() {
    let tiers = [&ENTRY, &MID, &HIGH];
    let screens = tiers
        .iter()
        .flat_map(|t| t.windows_screens.iter().chain(t.linux_screens.iter()))
        .chain(MAC_MODELS.iter().map(|m| &m.screen))
        .chain(ANDROID_DEVICES.iter().map(|d| &d.screen))
        .chain(IPHONE_SCREENS.iter().map(|m| &m.screen));
    for screen in screens {
        assert!(screen.width >= 360 && screen.height >= 640, "{screen:?}");
        assert!((1.0..=4.0).contains(&screen.pixel_ratio), "{screen:?}");
    }
}

#[test]
fn device_memory_never_exceeds_the_cap_chromium_applies() {
    for tier in [&ENTRY, &MID, &HIGH] {
        assert!(tier.memory_gb.iter().all(|gb| (0.25..=8.0).contains(gb)));
    }
}

#[test]
fn every_os_produces_an_identity() {
    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
        OsType::Ios,
    ] {
        let fp = crate::identity::fingerprint::Fingerprint::randomized(os, 1);
        assert_eq!(fp.os_type(), os);
        assert!(fp.validate().is_coherent());
    }
}

#[test]
fn the_noise_seed_of_an_identity_is_the_seed_it_was_drawn_from() {
    for os in [OsType::Windows, OsType::Ios] {
        for seed in [0, 3, 42, u64::MAX] {
            let fp = crate::identity::fingerprint::Fingerprint::randomized(os, seed);
            assert_eq!(fp.seed(), seed, "{os:?}");
        }
    }
}

fn brand_names(hints: &ClientHints) -> Vec<&str> {
    hints.brands.iter().map(|b| b.brand.as_str()).collect()
}

#[test]
fn edge_names_itself_where_chrome_would_and_keeps_chromiums_order() {
    for major in CHROMIUM_MAJORS {
        let edge = edge_hints(major);
        let chrome = chromium_hints(major);
        let names = brand_names(&edge);
        assert!(names.contains(&"Microsoft Edge"), "{names:?}");
        assert!(names.contains(&"Chromium"), "{names:?}");
        assert!(!names.contains(&"Google Chrome"), "{names:?}");
        let renamed: Vec<&str> = brand_names(&chrome)
            .into_iter()
            .map(|b| {
                if b == "Google Chrome" {
                    "Microsoft Edge"
                } else {
                    b
                }
            })
            .collect();
        assert_eq!(names, renamed, "{major}");
    }
}

#[test]
fn edges_full_versions_are_the_frozen_form_not_a_chrome_build() {
    let edge = edge_hints(155);
    assert_eq!(edge.ua_full_version, "155.0.0.0");
    for brand in &edge.full_version_list {
        if brand.brand == "Chromium" || brand.brand == "Microsoft Edge" {
            assert_eq!(brand.version, "155.0.0.0", "{}", brand.brand);
        }
    }
    assert!(!edge.full_version_list.is_empty());
}

#[test]
fn the_edge_user_agent_is_the_chromium_one_with_edges_token() {
    assert_eq!(
        edge_user_agent("Windows NT 10.0; Win64; x64", 155),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0"
    );
}

#[test]
fn a_time_zone_finds_its_city() {
    let berlin = locale_of_timezone("Europe/Berlin").expect("a known zone");
    assert_eq!((berlin.country, berlin.tag), ("DE", "de-DE"));
    assert!(locale_of_timezone("Pacific/Honolulu").is_none());
    let chicago = locale_of_timezone("America/Chicago").expect("a US zone");
    assert!((chicago.latitude - 41.88).abs() < 0.1);
}

#[test]
fn the_linux_and_mac_presets_word_webgl_as_a_generated_identity_does() {
    let (vendor, renderer) = linux_preset_webgl();
    assert_eq!(vendor, "Google Inc. (NVIDIA Corporation)");
    assert!(
        renderer.starts_with("ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 4070"),
        "{renderer}"
    );
    assert!(!renderer.contains("Direct3D"), "{renderer}");
    assert!((0..200).any(|seed| {
        let profile = draw(OsType::Linux, seed, &Pins::default()).profile;
        profile.graphics.renderer.as_deref() == Some(renderer.as_str())
    }));

    let (vendor, renderer) = macos_webgl("Apple M3");
    assert_eq!(vendor, "Google Inc. (Apple)");
    assert_eq!(
        renderer,
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"
    );
}

#[test]
fn firefox_user_agent_and_gecko_metadata_match_each_os() {
    assert_eq!(
        firefox_user_agent(OsType::Windows, 134),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0"
    );
    assert_eq!(
        firefox_user_agent(OsType::Macos, 134),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:134.0) Gecko/20100101 Firefox/134.0"
    );
    assert_eq!(
        firefox_user_agent(OsType::Linux, 130),
        "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
    );
    assert_eq!(
        firefox_user_agent(OsType::Android, 134),
        "Mozilla/5.0 (Android 14; Mobile; rv:134.0) Gecko/134.0 Firefox/134.0"
    );
    assert!(firefox_user_agent(OsType::Ios, 134).contains("FxiOS/134.0"));

    assert_eq!(
        gecko_oscpu(OsType::Windows),
        Some("Windows NT 10.0; Win64; x64")
    );
    assert_eq!(gecko_oscpu(OsType::Macos), Some("Intel Mac OS X 10.15"));
    assert_eq!(gecko_oscpu(OsType::Linux), Some("Linux x86_64"));
    assert_eq!(gecko_oscpu(OsType::Android), Some("Linux aarch64"));
    assert_eq!(gecko_oscpu(OsType::Ios), None);
    assert_eq!(gecko_build_id(), "20181001000000");

    let ff = crate::identity::fingerprint::Fingerprint::builder()
        .browser_type(BrowserType::Firefox)
        .os_type(OsType::Linux)
        .user_agent(firefox_user_agent(OsType::Linux, 134))
        .platform("Linux x86_64")
        .oscpu(gecko_oscpu(OsType::Linux).expect("Linux Firefox has oscpu"))
        .build_id(gecko_build_id())
        .locale("en-US")
        .languages("en-US,en;q=0.9")
        .timezone("America/New_York")
        .build()
        .expect("valid Firefox profile");
    let report = ff.validate();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn chromium_and_edge_helpers_and_form_factors_are_coherent() {
    assert!(chromium_user_agent_for_os(OsType::Windows, 157).contains("Chrome/157.0.0.0"));
    assert!(chromium_user_agent_for_os(OsType::Android, 157).contains("Android 10; K"));
    assert!(chromium_user_agent_for_os(OsType::Ios, 157).contains("CriOS/157.0.0.0"));
    assert!(edge_user_agent_for_os(OsType::Macos, 157).ends_with("Edg/157.0.0.0"));
    assert!(edge_user_agent_for_os(OsType::Android, 157).ends_with("EdgA/157.0.0.0"));
    assert!(edge_user_agent_for_os(OsType::Ios, 157).contains("EdgiOS/157.0.0.0"));

    assert_eq!(chromium_hints(157).form_factors, ["Desktop"]);
    assert_eq!(edge_hints(157).form_factors, ["Desktop"]);

    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
        OsType::Ios,
    ] {
        for seed in 1..=25 {
            let fp = crate::identity::fingerprint::Fingerprint::randomized(os, seed);
            let report = fp.validate();
            assert!(
                report.errors.is_empty(),
                "{os:?} seed {seed}: {:?}",
                report.errors
            );
            assert!(
                report.warnings.is_empty(),
                "{os:?} seed {seed}: {:?}",
                report.warnings
            );
            if os == OsType::Android {
                let ch = fp.client_hints().value().expect("Android client hints");
                assert_eq!(ch.form_factors, ["Mobile"]);
                assert!(ch.mobile);
            } else if os != OsType::Ios {
                let ch = fp.client_hints().value().expect("Desktop client hints");
                assert_eq!(ch.form_factors, ["Desktop"]);
                assert!(!ch.mobile);
            }
        }
    }
}

#[test]
fn weighted_draws_favor_common_hardware_over_legacy_tail() {
    let mut rtx_common = 0usize;
    let mut legacy_gt1030 = 0usize;
    for seed in 0..300 {
        let renderer = draw(OsType::Windows, seed, &Pins::default())
            .profile
            .graphics
            .renderer
            .unwrap_or_default();
        if renderer.contains("RTX 4060") || renderer.contains("RTX 3060") {
            rtx_common += 1;
        }
        if renderer.contains("GT 1030") {
            legacy_gt1030 += 1;
        }
    }
    assert!(
        rtx_common > legacy_gt1030,
        "expected weighted common GPUs ({rtx_common}) to outnumber GT 1030 ({legacy_gt1030})"
    );
}
