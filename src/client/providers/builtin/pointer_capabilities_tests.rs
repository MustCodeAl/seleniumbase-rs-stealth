use super::super::EvasionContext;
use super::*;
use crate::client::evasions::session_script;
use crate::client::script::{StealthScriptBundle, StealthScriptOptions};
use crate::identity::fingerprint::settings::{HoverType, MediaFeatures, PointerType};
use crate::identity::fingerprint::{
    ColorGamut, Fingerprint, FingerprintBuilder, OsType, StealthPolicy,
};

fn ctx_for(fp: &Fingerprint) -> EvasionContext<'_> {
    EvasionContext::new(fp)
}

fn built(builder: FingerprintBuilder) -> Fingerprint {
    builder.build().expect("the builder builds")
}

#[test]
fn pointer_capabilities_provider_matches_desktop_mobile_and_explicit_media_features() {
    let linux_desktop = built(
        Fingerprint::builder()
            .os_type(OsType::Linux)
            .screen(1920, 1080),
    );
    for desktop in [
        Fingerprint::windows_desktop(),
        Fingerprint::macos_desktop(),
        linux_desktop,
    ] {
        assert!(PointerCapabilitiesProvider.applies(&desktop));
        let script = PointerCapabilitiesProvider
            .script(&ctx_for(&desktop))
            .expect("desktop pointer capabilities script");
        assert!(
            script.contains("const expectedPointer = 'fine';"),
            "{script}"
        );
        assert!(
            script.contains("const expectedHover = 'hover';"),
            "{script}"
        );
        assert!(script.contains("any-pointer"), "{script}");
        assert!(script.contains("any-hover"), "{script}");
        assert!(script.contains("MediaQueryList.prototype"), "{script}");
        assert!(
            script.contains("window.matchMedia = sb.native("),
            "{script}"
        );
        for untouched in [
            "prefers-color-scheme",
            "color-gamut",
            "prefers-reduced-motion",
            "forced-colors",
        ] {
            assert!(
                !script.contains(untouched),
                "pointer guard must leave {untouched} untouched: {script}"
            );
        }
    }

    for mobile in [
        Fingerprint::android_mobile(),
        Fingerprint::ios_mobile_safari(),
    ] {
        assert!(PointerCapabilitiesProvider.applies(&mobile));
        let script = PointerCapabilitiesProvider
            .script(&ctx_for(&mobile))
            .expect("mobile pointer capabilities script");
        assert!(
            script.contains("const expectedPointer = 'coarse';"),
            "{script}"
        );
        assert!(script.contains("const expectedHover = 'none';"), "{script}");
    }

    let explicit_media = built(
        Fingerprint::builder()
            .policy(StealthPolicy::native_only())
            .media_features(MediaFeatures {
                pointer: PointerType::None,
                hover: HoverType::None,
                ..MediaFeatures::new(ColorGamut::Srgb)
            }),
    );
    assert!(PointerCapabilitiesProvider.applies(&explicit_media));
    let explicit_script = PointerCapabilitiesProvider
        .script(&ctx_for(&explicit_media))
        .expect("explicit media pointer capabilities script");
    assert!(explicit_script.contains("const expectedPointer = 'none';"));
    assert!(explicit_script.contains("const expectedHover = 'none';"));

    let unmasked = built(Fingerprint::builder().policy(StealthPolicy::native_only()));
    assert!(!PointerCapabilitiesProvider.applies(&unmasked));

    let win_session = session_script(&Fingerprint::windows_desktop());
    assert!(
        win_session.contains("const expectedPointer = 'fine';")
            && win_session.contains("const expectedHover = 'hover';"),
        "session_script must keep pointer_capabilities active for desktop personas"
    );
}

#[test]
fn pointer_capabilities_option_controls_bundle_independently_of_css_media_queries() {
    let fp = Fingerprint::windows_desktop();

    let enabled_opts = StealthScriptOptions::minimal().pointer_capabilities(true);
    let enabled_bundle = StealthScriptBundle::from_fingerprint_with(&fp, &enabled_opts);
    assert!(
        enabled_bundle
            .script()
            .contains("const expectedPointer = 'fine';")
    );
    assert!(
        enabled_bundle
            .script()
            .contains("const expectedHover = 'hover';")
    );
    assert!(enabled_bundle.script().contains("'modernizr'"));

    let disabled_opts = StealthScriptOptions::strict().pointer_capabilities(false);
    let disabled_bundle = StealthScriptBundle::from_fingerprint_with(&fp, &disabled_opts);
    assert!(
        !disabled_bundle.script().contains("expectedPointer"),
        "disabling pointer_capabilities must omit PointerCapabilitiesProvider"
    );
    assert!(
        disabled_bundle.script().contains("'modernizr'"),
        "hairline remains active when css_media_queries is enabled"
    );
}
