//! The capability probe.
//!
//! The seed lists of `network::spec::ids` (`BORINGSSL_*`, `H2_SETTINGS_ACCEPTED`) say what the
//! client can send. This module checks each of them against the wire: it builds a `rama` client
//! for every id the registries name, captures the `ClientHello` or HTTP/2 start it sends, and
//! fails when a list claims an id that does not appear or leaves out one that does. The probe, not
//! the table, decides.

use std::collections::{BTreeMap, BTreeSet};

use rama::net::tls::ApplicationProtocol;
use rama::tls::boring::client::BoringClientConfigExt as _;
use rama::tls::boring::client::ech::EchGrease;
use rama::tls::boring::core::nid::Nid;
use rama::tls::boring::core::ssl::SslCipher;
use rama::tls::client::TlsClientConfig;
use rama::tls::{
    CertificateCompressionAlgorithm, CipherSuite, ProtocolVersion, SignatureScheme, SupportedGroup,
};
use seleniumbase_rs_stealth::network::spec::client_hello::{ClientHello, ext_id, without_grease};
use seleniumbase_rs_stealth::network::spec::h2_spec::{ALWAYS_SENT_SETTINGS, EMITTABLE_SETTINGS};
use seleniumbase_rs_stealth::network::spec::ids::{
    BORINGSSL_ALWAYS_SENT_EXTENSIONS, BORINGSSL_CIPHERS, BORINGSSL_CLIENT_EXTENSIONS,
    BORINGSSL_GROUPS, BORINGSSL_KEY_SHARE_GROUPS, BORINGSSL_LEGACY_ONLY_EXTENSIONS,
    BORINGSSL_SIGALGS, BORINGSSL_TLS13_ONLY_EXTENSIONS, CIPHER_SUITES, EXTENSIONS, GROUPS,
    H2_SETTINGS_ACCEPTED, HTTP2_SETTINGS, ML_DSA_SIGALGS, SIGNATURE_ALGORITHMS, TLS13_CIPHERS,
};

use crate::exchange::{
    ExchangeError, H2ProbeSettings, h2c_of, hello_of, minimal_http2, minimal_tls,
};

/// What a client did when asked to send one id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// The id is in the hello.
    Sent,
    /// The client was built, and the id is not in the hello.
    Dropped,
    /// The client could not be built: BoringSSL or `rama` refused the request.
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
fn versions(min: ProtocolVersion, max: ProtocolVersion) -> TlsClientConfig {
    let mut tls = minimal_tls().with_min_version(min).with_max_version(max);
    if max == ProtocolVersion::TLSv1_2 {
        tls.set_key_shares(Vec::new());
        tls.set_cipher_suites(vec![
            CipherSuite::from(0xC02B_u16),
            CipherSuite::from(0xC02F_u16),
        ]);
    } else if min == ProtocolVersion::TLSv1_3 {
        tls.set_cipher_suites(vec![
            CipherSuite::from(0x1301_u16),
            CipherSuite::from(0x1302_u16),
            CipherSuite::from(0x1303_u16),
        ]);
    }
    tls
}

/// Builds a client from the TLS config and captures its hello.
async fn hello_with(options: TlsClientConfig) -> Result<ClientHello, ExchangeError> {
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

async fn probe_cipher(id: u16) -> Outcome {
    // `rama-boring` writes raw cipher vectors verbatim; verify BoringSSL implements the suite
    // and does not require a PSK callback before probing wire emission.
    let Some(cipher) = SslCipher::from_value(id) else {
        return Outcome::Refused("unimplemented by BoringSSL".to_owned());
    };
    if cipher.cipher_auth_nid() == Some(Nid::AUTH_PSK) {
        return Outcome::Dropped;
    }
    let suite = CipherSuite::from(id);
    let tls13 = TLS13_CIPHERS.contains(&id) || id == 0x1304 || id == 0x1305;
    let mut options = if tls13 {
        versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
    } else {
        versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
    };
    let suites = if tls13 {
        vec![suite, CipherSuite::from(0xC02F_u16)]
    } else {
        vec![suite]
    };
    options.set_cipher_suites(suites);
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

/// Asks for one group next to x25519, so the hello has a group to send a key share for.
///
/// With `with_share` the hello must also carry a key share for the group; without it, only the
/// `supported_groups` entry is judged, and the key share is x25519's.
async fn probe_group(id: u16, with_share: bool) -> Outcome {
    let group = SupportedGroup::from(id);
    let x25519 = SupportedGroup::from(0x001D_u16);
    let companion = id != 0x001D;
    let mut options = versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    options.set_supported_groups(if companion {
        vec![x25519, group]
    } else {
        vec![group]
    });
    options.set_key_shares(if companion && with_share {
        vec![x25519, group]
    } else {
        vec![x25519]
    });
    judge(hello_with(options).await, |hello| {
        let offered = without_grease(&hello.supported_groups).contains(&id);
        offered && (!with_share || without_grease(&hello.key_share_groups).contains(&id))
    })
}

/// Every group the registry names, and the one BoringSSL adds that the registry lacks.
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

async fn probe_sigalg(id: u16) -> Outcome {
    let mut options = versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    options.set_signature_schemes(vec![SignatureScheme::from(id)]);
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

/// Options that ask for one extension, when an option for it exists.
fn options_asking_for(id: u16) -> Option<TlsClientConfig> {
    let mut both = versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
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
        ext_id::STATUS_REQUEST => {
            both.set_ocsp_stapling(true);
        }
        ext_id::SIGNED_CERT_TIMESTAMP => {
            both.set_signed_cert_timestamps(true);
        }
        ext_id::COMPRESS_CERTIFICATE => {
            both.set_cert_compression(vec![CertificateCompressionAlgorithm::Brotli]);
        }
        ext_id::RECORD_SIZE_LIMIT => {
            both.set_record_size_limit(16_384);
        }
        ext_id::DELEGATED_CREDENTIAL => {
            both.set_delegated_credentials(vec![SignatureScheme::from(0x0403_u16)]);
        }
        ext_id::ALPS => {
            both.set_alps(vec![ApplicationProtocol::HTTP_2], true);
        }
        ext_id::ALPS_OLD => {
            both.set_alps(vec![ApplicationProtocol::HTTP_2], false);
        }
        ext_id::ENCRYPTED_CLIENT_HELLO => {
            both.set_encrypted_client_hello(true);
            both.set_ech_grease(EchGrease::Native);
        }
        ext_id::PADDING => return Some(padding_options()),
        _ => return None,
    }
    Some(both)
}

/// A TLS 1.2 + 1.3 hello whose encoded length lands in `256..512` bytes: the length window in
/// which BoringSSL appends the RFC 7685 `padding` extension up to 512 bytes.
fn padding_options() -> TlsClientConfig {
    let mut tls = versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    tls.set_grease(false);
    tls.set_cipher_suites(
        BORINGSSL_CIPHERS
            .iter()
            .copied()
            .map(CipherSuite::from)
            .collect(),
    );
    tls.set_supported_groups(vec![
        SupportedGroup::from(0x0019_u16),
        SupportedGroup::from(0x0018_u16),
        SupportedGroup::from(0x0017_u16),
        SupportedGroup::from(0x001D_u16),
    ]);
    tls.set_key_shares(vec![
        SupportedGroup::from(0x0019_u16),
        SupportedGroup::from(0x0018_u16),
    ]);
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
    let short_hello = hello_with(versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3))
        .await
        .expect("a hello");
    assert!(!short_hello.has_extension(ext_id::PADDING));
}

/// What a hello offers, by extension, for one range of protocol versions.
async fn extensions_for(min: ProtocolVersion, max: ProtocolVersion) -> BTreeSet<u16> {
    let mut options = versions(min, max);
    if max == ProtocolVersion::TLSv1_3 {
        options.set_alps(vec![ApplicationProtocol::HTTP_2], true);
        options.set_encrypted_client_hello(true);
        options.set_ech_grease(EchGrease::Native);
    }
    let hello = hello_with(options).await.expect("a hello");
    hello.extension_ids().into_iter().collect()
}

#[tokio::test]
async fn the_version_rules_of_the_extensions_hold_on_the_wire() {
    let tls12 = extensions_for(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2).await;
    let both = extensions_for(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3).await;
    let tls13 = extensions_for(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3).await;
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
async fn cipher_suites_preserve_exact_wire_order() {
    // `rama-boring` writes raw cipher suites in exact requested order; `check_emittable`
    // separately enforces `ConvertError::Tls13SuitesNotFirst` for specs.
    let mut options = versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    options.set_cipher_suites(vec![
        CipherSuite::from(0xC02F_u16),
        CipherSuite::from(0x1302_u16),
        CipherSuite::from(0xC030_u16),
        CipherSuite::from(0x1301_u16),
    ]);
    let hello = hello_with(options).await.expect("a hello");
    let suites = without_grease(&hello.cipher_suites);
    assert_eq!(
        suites,
        [0xC02F, 0x1302, 0xC030, 0x1301],
        "rama-boring emits raw cipher suites in exact requested order"
    );
}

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

fn http2_with(id: u16, value: u32) -> Option<H2ProbeSettings> {
    if !matches!(id, 1 | 2 | 3 | 4 | 5 | 6 | 8 | 9) {
        return None;
    }
    let mut h2 = minimal_http2();
    h2.initial_settings = if id == 4 {
        vec![(id, value)]
    } else {
        vec![(id, value), (4, 65_535)]
    };
    Some(h2)
}

#[tokio::test]
async fn the_settings_rama_can_send_are_the_ones_the_spec_accepts() {
    let mut outcomes = BTreeMap::new();
    for &(id, _) in HTTP2_SETTINGS.rows() {
        let value = probe_value(id);
        let outcome = match http2_with(id, value) {
            None => Outcome::Refused("not in emittable HTTP/2 settings".to_owned()),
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
async fn the_settings_rama_always_sends_are_the_ones_the_spec_knows() {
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
async fn minimal_rama_offers_h2_then_http11() {
    let hello = hello_with(minimal_tls()).await.expect("a hello");
    assert_eq!(hello.alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
}
