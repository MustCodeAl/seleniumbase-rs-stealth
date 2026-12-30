//! The capability probe.
//!
//! The seed lists of `network::spec::ids` (`BORINGSSL_*`, `H2_SETTINGS_ACCEPTED`) say what the
//! client can send. This module checks each of them against the wire: it builds a `phantom` client
//! for every id the registries name, captures the `ClientHello` or HTTP/2 start it sends, and
//! fails when a list claims an id that does not appear or leaves out one that does. The probe, not
//! the table, decides.

use std::collections::{BTreeMap, BTreeSet};

use phantom::profile::{
    AlpsSettings, CertificateCompression, CipherSuite, EchGreaseSettings, EchSettings,
    Http2Setting, Http2Settings, NamedGroup, SignatureScheme, TlsSettings, TlsVersion,
    TlsVersionRange,
};
use seleniumbase_rs_stealth::network::spec::client_hello::{ClientHello, ext_id, without_grease};
use seleniumbase_rs_stealth::network::spec::h2_spec::{ALWAYS_SENT_SETTINGS, EMITTABLE_SETTINGS};
use seleniumbase_rs_stealth::network::spec::ids::{
    BORINGSSL_ALWAYS_SENT_EXTENSIONS, BORINGSSL_CIPHERS, BORINGSSL_CLIENT_EXTENSIONS,
    BORINGSSL_GROUPS, BORINGSSL_KEY_SHARE_GROUPS, BORINGSSL_LEGACY_ONLY_EXTENSIONS,
    BORINGSSL_SIGALGS, BORINGSSL_TLS13_ONLY_EXTENSIONS, CIPHER_SUITES, EXTENSIONS, GROUPS,
    H2_SETTINGS_ACCEPTED, HTTP2_SETTINGS, ML_DSA_SIGALGS, SIGNATURE_ALGORITHMS, TLS13_CIPHERS,
};

use crate::exchange::{ExchangeError, h2c_of, hello_of, minimal_http2, minimal_tls};

/// What a client did when asked to send one id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// The id is in the hello.
    Sent,
    /// The client was built, and the id is not in the hello.
    Dropped,
    /// The client could not be built: `BoringSSL` or `phantom` refused the request.
    Refused(String),
}

/// Prints what each id did, for `--nocapture`.
fn report(label: &str, outcomes: &BTreeMap<u16, Outcome>) {
    for (id, outcome) in outcomes {
        eprintln!("{label} {id:#06x}: {outcome:?}");
    }
}

/// The ids that appeared on the wire.
fn sent(outcomes: &BTreeMap<u16, Outcome>) -> BTreeSet<u16> {
    outcomes
        .iter()
        .filter(|(_, outcome)| **outcome == Outcome::Sent)
        .map(|(id, _)| *id)
        .collect()
}

/// Fails when `seed` claims an id that did not appear, or leaves out one of the probed ids that
/// did. Ids that were not probed are not judged.
fn assert_seed(label: &str, seed: &[u16], outcomes: &BTreeMap<u16, Outcome>) {
    assert_seed_with_policy(label, seed, &[], outcomes);
}

/// Like [`assert_seed`], but `policy_refused` lists ids that do reach the wire and that the spec
/// layer refuses anyway. Each of them must really reach the wire: a policy exception that the
/// wire contradicts is stale.
fn assert_seed_with_policy(
    label: &str,
    seed: &[u16],
    policy_refused: &[u16],
    outcomes: &BTreeMap<u16, Outcome>,
) {
    report(label, outcomes);
    let probed: BTreeSet<u16> = outcomes.keys().copied().collect();
    let claimed: BTreeSet<u16> = seed
        .iter()
        .copied()
        .filter(|id| probed.contains(id))
        .collect();
    let policy: BTreeSet<u16> = policy_refused.iter().copied().collect();
    let on_the_wire = sent(outcomes);
    let false_claims: Vec<String> = claimed
        .difference(&on_the_wire)
        .map(|id| format!("{id:#06x}"))
        .collect();
    let missing: Vec<String> = on_the_wire
        .difference(&claimed)
        .filter(|id| !policy.contains(id))
        .map(|id| format!("{id:#06x}"))
        .collect();
    let stale: Vec<String> = policy
        .difference(&on_the_wire)
        .map(|id| format!("{id:#06x}"))
        .collect();
    assert!(
        false_claims.is_empty() && missing.is_empty() && stale.is_empty(),
        "{label}: the seed claims {false_claims:?} which the wire does not carry, leaves out \
         {missing:?} which it does, and the policy refuses {stale:?} which the wire does not carry"
    );
}

/// `min` and `max` as the TLS settings of a probe client.
fn versions(min: TlsVersion, max: TlsVersion) -> TlsSettings {
    let mut tls = minimal_tls();
    tls.versions = TlsVersionRange::new(min, max).expect("valid version range");
    if max < TlsVersion::Tls13 {
        tls.key_shares.clear();
        tls.cipher_suites = vec![
            CipherSuite::EcdheEcdsaAes128GcmSha256,
            CipherSuite::EcdheRsaAes128GcmSha256,
        ];
    } else if min >= TlsVersion::Tls13 {
        tls.cipher_suites = vec![
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::Chacha20Poly1305Sha256,
        ];
    }
    tls
}

/// Builds a client from the TLS settings and captures its hello.
async fn hello_with(options: TlsSettings) -> Result<ClientHello, ExchangeError> {
    hello_of(options).await
}

/// Judges one id against the hello a probe produced.
fn judge(
    hello: Result<ClientHello, ExchangeError>,
    present: impl FnOnce(&ClientHello) -> bool,
) -> Outcome {
    match hello {
        Ok(hello) if present(&hello) => Outcome::Sent,
        Ok(_) => Outcome::Dropped,
        Err(reason) => Outcome::Refused(reason.to_string()),
    }
}

// ===== Ciphers =====

async fn probe_cipher(id: u16) -> Outcome {
    let Some(suite) = CipherSuite::from_iana_id(id) else {
        return Outcome::Refused("not in phantom-profile CipherSuite".to_owned());
    };
    let tls13 = TLS13_CIPHERS.contains(&id) || id == 0x1304 || id == 0x1305;
    let mut options = if tls13 {
        versions(TlsVersion::Tls12, TlsVersion::Tls13)
    } else {
        versions(TlsVersion::Tls12, TlsVersion::Tls12)
    };
    options.cipher_suites = if tls13 {
        vec![suite, CipherSuite::EcdheRsaAes128GcmSha256]
    } else {
        vec![suite]
    };
    judge(hello_with(options).await, |hello| {
        hello.cipher_suites.contains(&id)
    })
}

#[tokio::test]
async fn the_cipher_seed_is_what_the_wire_carries() {
    let mut outcomes = BTreeMap::new();
    for &(id, _) in CIPHER_SUITES.rows() {
        outcomes.insert(id, probe_cipher(id).await);
    }
    assert_seed("cipher", BORINGSSL_CIPHERS, &outcomes);
}

// ===== Groups =====

/// Maps a group id to `phantom-profile`'s [`NamedGroup`].
const fn phantom_group(id: u16) -> Option<NamedGroup> {
    match id {
        0x001D => Some(NamedGroup::X25519),
        0x0017 => Some(NamedGroup::Secp256r1),
        0x0018 => Some(NamedGroup::Secp384r1),
        0x0019 => Some(NamedGroup::Secp521r1),
        0x11EC => Some(NamedGroup::X25519MlKem768),
        0x0100 => Some(NamedGroup::Ffdhe2048),
        0x0101 => Some(NamedGroup::Ffdhe3072),
        _ => None,
    }
}

/// Asks for one group next to x25519, so the hello has a group to send a key share for.
///
/// With `with_share` the hello must also carry a key share for the group; without it, only the
/// `supported_groups` entry is judged, and the key share is x25519's.
async fn probe_group(id: u16, with_share: bool) -> Outcome {
    let Some(group) = phantom_group(id) else {
        return Outcome::Refused("not in phantom-profile NamedGroup".to_owned());
    };
    let companion = id != 0x001D;
    let mut options = versions(TlsVersion::Tls12, TlsVersion::Tls13);
    options.groups = if companion {
        vec![NamedGroup::X25519, group]
    } else {
        vec![group]
    };
    options.key_shares = if companion && with_share {
        vec![NamedGroup::X25519, group]
    } else {
        vec![NamedGroup::X25519]
    };
    judge(hello_with(options).await, |hello| {
        let offered = without_grease(&hello.supported_groups).contains(&id);
        offered && (!with_share || without_grease(&hello.key_share_groups).contains(&id))
    })
}

/// Every group the registry names, and the one `BoringSSL` adds that the registry lacks.
fn group_candidates() -> BTreeSet<u16> {
    GROUPS
        .rows()
        .iter()
        .map(|&(id, _)| id)
        .chain([0xFE32])
        .collect()
}

#[tokio::test]
async fn the_group_seed_is_what_the_wire_carries() {
    let mut outcomes = BTreeMap::new();
    for id in group_candidates() {
        outcomes.insert(id, probe_group(id, false).await);
    }
    assert_seed("group", BORINGSSL_GROUPS, &outcomes);
}

#[tokio::test]
async fn the_key_share_seed_is_what_the_wire_carries() {
    let mut outcomes = BTreeMap::new();
    for id in group_candidates() {
        outcomes.insert(id, probe_group(id, true).await);
    }
    assert_seed("key share", BORINGSSL_KEY_SHARE_GROUPS, &outcomes);
}

// ===== Signature algorithms =====

/// Maps a signature scheme id to `phantom-profile`'s [`SignatureScheme`].
const fn phantom_sigalg(id: u16) -> Option<SignatureScheme> {
    match id {
        0x0904 => Some(SignatureScheme::MlDsa44),
        0x0905 => Some(SignatureScheme::MlDsa65),
        0x0906 => Some(SignatureScheme::MlDsa87),
        0x0403 => Some(SignatureScheme::EcdsaSecp256r1Sha256),
        0x0804 => Some(SignatureScheme::RsaPssRsaeSha256),
        0x0401 => Some(SignatureScheme::RsaPkcs1Sha256),
        0x0503 => Some(SignatureScheme::EcdsaSecp384r1Sha384),
        0x0603 => Some(SignatureScheme::EcdsaSecp521r1Sha512),
        0x0805 => Some(SignatureScheme::RsaPssRsaeSha384),
        0x0501 => Some(SignatureScheme::RsaPkcs1Sha384),
        0x0806 => Some(SignatureScheme::RsaPssRsaeSha512),
        0x0601 => Some(SignatureScheme::RsaPkcs1Sha512),
        0x0203 => Some(SignatureScheme::EcdsaSha1),
        0x0201 => Some(SignatureScheme::RsaPkcs1Sha1),
        _ => None,
    }
}

async fn probe_sigalg(id: u16) -> Outcome {
    let Some(scheme) = phantom_sigalg(id) else {
        return Outcome::Refused("not in phantom-profile SignatureScheme".to_owned());
    };
    let mut options = versions(TlsVersion::Tls12, TlsVersion::Tls13);
    options.signature_schemes = vec![scheme];
    judge(hello_with(options).await, |hello| {
        without_grease(&hello.signature_algorithms).contains(&id)
    })
}

#[tokio::test]
async fn the_signature_algorithm_seed_is_what_the_wire_carries() {
    let mut outcomes = BTreeMap::new();
    for &(id, _) in SIGNATURE_ALGORITHMS.rows() {
        outcomes.insert(id, probe_sigalg(id).await);
    }
    assert_seed_with_policy("sigalg", BORINGSSL_SIGALGS, ML_DSA_SIGALGS, &outcomes);
}

// ===== Extensions =====

/// Options that ask for one extension, when an option for it exists.
fn options_asking_for(id: u16) -> Option<TlsSettings> {
    let mut both = versions(TlsVersion::Tls12, TlsVersion::Tls13);
    match id {
        ext_id::SERVER_NAME
        | ext_id::SUPPORTED_GROUPS
        | ext_id::EC_POINT_FORMATS
        | ext_id::SIGNATURE_ALGORITHMS
        | ext_id::ALPN
        | ext_id::EXTENDED_MASTER_SECRET
        | ext_id::SESSION_TICKET
        | ext_id::SUPPORTED_VERSIONS
        | ext_id::PSK_KEY_EXCHANGE_MODES
        | ext_id::KEY_SHARE
        | ext_id::RENEGOTIATION_INFO => {}
        ext_id::STATUS_REQUEST => both.request_ocsp_staple = true,
        ext_id::SIGNED_CERT_TIMESTAMP => both.request_signed_certificate_timestamps = true,
        ext_id::COMPRESS_CERTIFICATE => {
            both.certificate_compression = vec![CertificateCompression::Brotli];
        }
        ext_id::RECORD_SIZE_LIMIT => both.record_size_limit = Some(16_384),
        ext_id::DELEGATED_CREDENTIAL => {
            both.delegated_credential_schemes = vec![SignatureScheme::EcdsaSecp256r1Sha256];
        }
        ext_id::ALPS => {
            both.alps = Some(AlpsSettings {
                protocol: Box::from(&b"h2"[..]),
                settings: Box::default(),
                use_new_codepoint: true,
            });
        }
        ext_id::ALPS_OLD => {
            both.alps = Some(AlpsSettings {
                protocol: Box::from(&b"h2"[..]),
                settings: Box::default(),
                use_new_codepoint: false,
            });
        }
        ext_id::ENCRYPTED_CLIENT_HELLO => {
            both.ech = EchSettings::Grease(EchGreaseSettings::backend_default());
        }
        ext_id::PADDING => return Some(padding_options()),
        _ => return None,
    }
    Some(both)
}

/// A TLS 1.2 + 1.3 hello whose encoded length lands in `256..512` bytes: the length window in
/// which `BoringSSL` appends the RFC 7685 `padding` extension up to 512 bytes.
fn padding_options() -> TlsSettings {
    let mut tls = versions(TlsVersion::Tls12, TlsVersion::Tls13);
    tls.grease = false;
    tls.cipher_suites = BORINGSSL_CIPHERS
        .iter()
        .filter_map(|&id| CipherSuite::from_iana_id(id))
        .collect();
    tls.groups = vec![
        NamedGroup::Secp521r1,
        NamedGroup::Secp384r1,
        NamedGroup::Secp256r1,
        NamedGroup::X25519,
    ];
    tls.key_shares = vec![NamedGroup::Secp521r1, NamedGroup::Secp384r1];
    tls
}

async fn probe_extension(id: u16) -> Outcome {
    let Some(options) = options_asking_for(id) else {
        return Outcome::Dropped;
    };
    judge(hello_with(options).await, |hello| hello.has_extension(id))
}

#[tokio::test]
async fn the_extension_seed_is_what_the_wire_carries() {
    let mut outcomes = BTreeMap::new();
    for &(id, _) in EXTENSIONS.rows() {
        outcomes.insert(id, probe_extension(id).await);
    }
    assert_seed("extension", BORINGSSL_CLIENT_EXTENSIONS, &outcomes);
}

#[tokio::test]
async fn padding_is_added_by_boringssls_own_rule_and_not_on_request() {
    let hello = hello_with(padding_options()).await.expect("a hello");
    let order = hello.extension_ids();
    assert_eq!(
        order.last(),
        Some(&ext_id::PADDING),
        "a 256..511-byte hello makes BoringSSL append padding: {order:?}"
    );
    let short_hello = hello_with(versions(TlsVersion::Tls12, TlsVersion::Tls13))
        .await
        .expect("a hello");
    assert!(!short_hello.has_extension(ext_id::PADDING));
}

/// What a hello offers, by extension, for one range of protocol versions.
async fn extensions_for(min: TlsVersion, max: TlsVersion) -> BTreeSet<u16> {
    let mut options = versions(min, max);
    if max >= TlsVersion::Tls13 {
        options.alps = Some(AlpsSettings {
            protocol: Box::from(&b"h2"[..]),
            settings: Box::default(),
            use_new_codepoint: true,
        });
        options.ech = EchSettings::Grease(EchGreaseSettings::backend_default());
    }
    let hello = hello_with(options).await.expect("a hello");
    hello.extension_ids().into_iter().collect()
}

#[tokio::test]
async fn the_version_rules_of_the_extensions_hold_on_the_wire() {
    let tls12 = extensions_for(TlsVersion::Tls12, TlsVersion::Tls12).await;
    let both = extensions_for(TlsVersion::Tls12, TlsVersion::Tls13).await;
    let tls13 = extensions_for(TlsVersion::Tls13, TlsVersion::Tls13).await;
    eprintln!("TLS 1.2 only: {tls12:x?}\nTLS 1.2 to 1.3: {both:x?}\nTLS 1.3 only: {tls13:x?}");
    for &id in BORINGSSL_ALWAYS_SENT_EXTENSIONS {
        for (label, set) in [("1.2", &tls12), ("1.2-1.3", &both), ("1.3", &tls13)] {
            assert!(
                set.contains(&id),
                "{id:#06x} is missing from a TLS {label} hello"
            );
        }
    }
    for &id in BORINGSSL_LEGACY_ONLY_EXTENSIONS {
        assert!(tls12.contains(&id) && both.contains(&id), "{id:#06x}");
        assert!(!tls13.contains(&id), "{id:#06x} is in a TLS 1.3-only hello");
    }
    for &id in BORINGSSL_TLS13_ONLY_EXTENSIONS {
        assert!(both.contains(&id) && tls13.contains(&id), "{id:#06x}");
        assert!(!tls12.contains(&id), "{id:#06x} is in a TLS 1.2-only hello");
    }
    assert!(!tls12.contains(&ext_id::ALPS), "ALPS needs TLS 1.3");
    assert!(
        !tls13.contains(&ext_id::SESSION_TICKET),
        "the session ticket extension is TLS 1.2 only"
    );
}

#[tokio::test]
async fn the_tls13_suites_always_come_first() {
    let mut options = versions(TlsVersion::Tls12, TlsVersion::Tls13);
    options.cipher_suites = vec![
        CipherSuite::EcdheRsaAes128GcmSha256,
        CipherSuite::Aes256GcmSha384,
        CipherSuite::EcdheRsaAes256GcmSha384,
        CipherSuite::Aes128GcmSha256,
    ];
    let hello = hello_with(options).await.expect("a hello");
    let suites = without_grease(&hello.cipher_suites);
    assert_eq!(
        suites,
        [0x1302, 0x1301, 0xC02F, 0xC030],
        "TLS 1.3 suites first, each group in the order asked for"
    );
}

// ===== HTTP/2 =====

/// The value each SETTINGS id is probed with: distinct from every default.
fn probe_value(id: u16) -> u32 {
    match id {
        1 => 8_192,
        2 | 8 | 9 => 1,
        3 => 77,
        4 => 1_000_000,
        5 => 32_768,
        _ => 65_537,
    }
}

fn http2_with(id: u16, value: u32) -> Option<Http2Settings> {
    let setting = match id {
        1 => Http2Setting::HeaderTableSize(value),
        2 => Http2Setting::EnablePush(value != 0),
        3 => Http2Setting::MaxConcurrentStreams(value),
        4 => Http2Setting::InitialWindowSize(value),
        5 => Http2Setting::MaxFrameSize(value),
        6 => Http2Setting::MaxHeaderListSize(value),
        8 => Http2Setting::EnableConnectProtocol(value != 0),
        9 => Http2Setting::NoRfc7540Priorities(value != 0),
        _ => return None,
    };
    let mut h2 = minimal_http2();
    h2.initial_settings = if id == 4 {
        vec![setting]
    } else {
        vec![setting, Http2Setting::InitialWindowSize(65_535)]
    };
    Some(h2)
}

#[tokio::test]
async fn the_settings_phantom_can_send_are_the_ones_the_spec_accepts() {
    let mut outcomes = BTreeMap::new();
    for &(id, _) in HTTP2_SETTINGS.rows() {
        let value = probe_value(id);
        let outcome = match http2_with(id, value) {
            None => Outcome::Refused("not in phantom-profile Http2Setting".to_owned()),
            Some(settings) => match h2c_of(settings).await {
                Ok(captured) if captured.preface.settings.contains(&(id, value)) => Outcome::Sent,
                Ok(_) => Outcome::Dropped,
                Err(reason) => Outcome::Refused(reason.to_string()),
            },
        };
        outcomes.insert(id, outcome);
    }
    assert_seed("setting", H2_SETTINGS_ACCEPTED, &outcomes);
    assert_seed("setting", &EMITTABLE_SETTINGS, &outcomes);
}

#[tokio::test]
async fn the_settings_phantom_always_sends_are_the_ones_the_spec_knows() {
    let captured = h2c_of(minimal_http2()).await.expect("a connection start");
    let mut always: Vec<u16> = captured
        .preface
        .settings
        .iter()
        .map(|(id, _)| *id)
        .collect();
    always.sort_unstable();
    assert_eq!(
        always, ALWAYS_SENT_SETTINGS,
        "{:?}",
        captured.preface.settings
    );
}

#[tokio::test]
async fn a_connection_window_of_65535_sends_no_window_update() {
    let mut options = minimal_http2();
    options.initial_connection_window_size = 65_535;
    let captured = h2c_of(options).await.expect("a connection start");
    assert_eq!(captured.preface.window_update, 0);
}

#[tokio::test]
async fn minimal_phantom_offers_h2_then_http11() {
    let hello = hello_with(minimal_tls()).await.expect("a hello");
    assert_eq!(hello.alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
}
