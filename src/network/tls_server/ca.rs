//! Ephemeral in-memory CA for loopback MITM backed by `rama-tls-boring`'s
//! `ServerCertIssuerData` (`ServerCertIssuerKind::ProvidedCa`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
#[cfg(test)]
use rama::net::tls::ApplicationProtocol;
use rama::tls::boring::core::asn1::Asn1Time;
use rama::tls::boring::core::bn::{BigNum, MsbOption};
use rama::tls::boring::core::ec::{EcGroup, EcKey};
use rama::tls::boring::core::hash::MessageDigest;
use rama::tls::boring::core::nid::Nid;
use rama::tls::boring::core::pkey::{PKey, Private};
use rama::tls::boring::core::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use rama::tls::boring::core::x509::{X509, X509Builder, X509Name, X509Ref};
use rama::tls::boring::proxy::cert_issuer::{
    CachedBoringMitmCertIssuer, InMemoryBoringMitmCertIssuer,
};
use rama::tls::boring::server::{
    BoringServerConfigExt, ServerCertIssuerData, ServerCertIssuerKind,
};
use rama::tls::server::{
    CertificateAuthorityData, LeafCertConfig, ServerAuthData, TlsServerConfig,
};
use ring::digest::{SHA256, digest};
use url::Host;

use super::{CaOptions, TlsServerError};
use crate::sync::locked;

const ORGANIZATION: &str = "seleniumbase-rs";
const CA_COMMON_NAME: &str = "seleniumbase-rs ephemeral loopback CA";
const CHROME_SPKI_SWITCH: &str = "--ignore-certificate-errors-spki-list";
const REDACTED: &str = "<redacted>";
const MAX_LOCAL_LEAF_CACHE: usize = 256;

/// One signed leaf certificate paired with the CA certificate and leaf key.
pub(crate) struct LeafCert {
    pub(crate) host: String,
    pub(crate) cert: X509,
    pub(crate) ca_cert: X509,
    pub(crate) key: PKey<Private>,
}

impl fmt::Debug for LeafCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeafCert")
            .field("host", &self.host)
            .field("key", &REDACTED)
            .finish_non_exhaustive()
    }
}

/// Computes the Base64 SHA-256 SPKI pin of an X.509 certificate.
pub(crate) fn spki_pin_of(cert: &X509Ref) -> Result<String, TlsServerError> {
    let pubkey = cert.public_key().map_err(TlsServerError::ssl)?;
    let spki_der = pubkey.public_key_to_der().map_err(TlsServerError::ssl)?;
    let spki_hash = digest(&SHA256, &spki_der);
    Ok(base64::engine::general_purpose::STANDARD.encode(spki_hash.as_ref()))
}

/// An in-memory P-256 CA that feeds Rama's dynamic leaf certificate issuer.
pub struct EphemeralCa {
    cert: X509,
    key: PKey<Private>,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    ca_spki_pin: String,
    options: CaOptions,
    local_leaves: Mutex<HashMap<String, Arc<LeafCert>>>,
}

impl EphemeralCa {
    /// Generates a new ephemeral P-256 CA with default options.
    ///
    /// # Errors
    ///
    /// Returns [`TlsServerError`] if key generation or certificate signing fails.
    pub fn generate() -> Result<Self, TlsServerError> {
        Self::generate_with(CaOptions::default())
    }

    /// Generates a new ephemeral P-256 CA with explicit `options`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsServerError::InvalidOptions`] when `options` is out of bounds or
    /// [`TlsServerError::Ssl`] if BoringSSL rejects certificate construction.
    pub fn generate_with(options: CaOptions) -> Result<Self, TlsServerError> {
        options.validate()?;

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(TlsServerError::ssl)?;
        let ec_key = EcKey::generate(&group).map_err(TlsServerError::ssl)?;
        let key: PKey<Private> = PKey::from_ec_key(ec_key).map_err(TlsServerError::ssl)?;

        let mut name_builder = X509Name::builder().map_err(TlsServerError::ssl)?;
        name_builder
            .append_entry_by_nid(Nid::ORGANIZATIONNAME, ORGANIZATION)
            .map_err(TlsServerError::ssl)?;
        name_builder
            .append_entry_by_nid(Nid::COMMONNAME, CA_COMMON_NAME)
            .map_err(TlsServerError::ssl)?;
        let name = name_builder.build();

        let mut builder = X509Builder::new().map_err(TlsServerError::ssl)?;
        builder.set_version(2).map_err(TlsServerError::ssl)?;

        let mut serial_bn = BigNum::new().map_err(TlsServerError::ssl)?;
        serial_bn
            .rand(127, MsbOption::ONE, false)
            .map_err(TlsServerError::ssl)?;
        let serial = serial_bn.to_asn1_integer().map_err(TlsServerError::ssl)?;
        builder
            .set_serial_number(&serial)
            .map_err(TlsServerError::ssl)?;
        builder
            .set_subject_name(&name)
            .map_err(TlsServerError::ssl)?;
        builder
            .set_issuer_name(&name)
            .map_err(TlsServerError::ssl)?;
        builder.set_pubkey(&key).map_err(TlsServerError::ssl)?;

        let not_before = Asn1Time::days_from_now(0).map_err(TlsServerError::ssl)?;
        let not_after =
            Asn1Time::days_from_now(options.validity_days()).map_err(TlsServerError::ssl)?;
        builder
            .set_not_before(&not_before)
            .map_err(TlsServerError::ssl)?;
        builder
            .set_not_after(&not_after)
            .map_err(TlsServerError::ssl)?;

        let bc = BasicConstraints::new()
            .critical()
            .ca()
            .pathlen(0)
            .build()
            .map_err(TlsServerError::ssl)?;
        builder.append_extension(&bc).map_err(TlsServerError::ssl)?;

        let ku = KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .map_err(TlsServerError::ssl)?;
        builder.append_extension(&ku).map_err(TlsServerError::ssl)?;

        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .map_err(TlsServerError::ssl)?;
        builder
            .append_extension(&ski)
            .map_err(TlsServerError::ssl)?;

        builder
            .sign(&key, MessageDigest::sha256())
            .map_err(TlsServerError::ssl)?;
        let cert: X509 = builder.build();

        let ca_spki_pin = spki_pin_of(&cert)?;
        let cert_pem = cert.to_pem().map_err(TlsServerError::ssl)?;
        let key_pem = key
            .private_key_to_pem_pkcs8()
            .map_err(TlsServerError::ssl)?;

        Ok(Self {
            cert,
            key,
            cert_pem,
            key_pem,
            ca_spki_pin,
            options,
            local_leaves: Mutex::new(HashMap::new()),
        })
    }

    /// Base64 SHA-256 SPKI pin of the CA key.
    #[must_use]
    pub fn spki_pin(&self) -> &str {
        &self.ca_spki_pin
    }

    /// Base64 SHA-256 SPKI pins for clients pinning the CA chain.
    #[must_use]
    pub fn spki_pins(&self) -> [String; 1] {
        [self.ca_spki_pin.clone()]
    }

    /// Chrome CLI switch trusting this ephemeral CA's SPKI pin.
    #[must_use]
    pub fn chrome_spki_switch(&self) -> String {
        format!("{CHROME_SPKI_SWITCH}={}", self.ca_spki_pin)
    }

    /// Alias for [`Self::chrome_spki_switch`].
    #[must_use]
    pub fn spki_launch_arg(&self) -> String {
        self.chrome_spki_switch()
    }

    /// Raw PEM-encoded CA certificate bytes.
    #[must_use]
    pub fn cert_pem(&self) -> &[u8] {
        &self.cert_pem
    }

    /// UTF-8 PEM-encoded CA certificate (for Firefox enterprise policy or test clients).
    ///
    /// # Errors
    ///
    /// Returns [`TlsServerError::Ssl`] if the PEM encoding is not valid UTF-8.
    pub fn certificate_pem(&self) -> Result<String, TlsServerError> {
        String::from_utf8(self.cert_pem.clone()).map_err(TlsServerError::ssl)
    }

    /// DER-encoded CA certificate bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TlsServerError::Ssl`] if DER serialization fails.
    pub fn certificate_der(&self) -> Result<Vec<u8>, TlsServerError> {
        self.cert.to_der().map_err(TlsServerError::ssl)
    }

    /// Number of locally cached leaf certificates issued by this CA.
    #[must_use]
    pub fn cached_leaves(&self) -> usize {
        locked(&self.local_leaves).len()
    }

    /// Issues (or returns from cache) a P-256 leaf certificate for `host`, signed by this CA.
    pub(crate) fn leaf_for(&self, host: &Host<String>) -> Result<Arc<LeafCert>, TlsServerError> {
        let canonical = host.to_string().to_ascii_lowercase();
        let bare = canonical
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if let Some(existing) = locked(&self.local_leaves).get(&bare).cloned() {
            return Ok(existing);
        }

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(TlsServerError::ssl)?;
        let ec_key = EcKey::generate(&group).map_err(TlsServerError::ssl)?;
        let leaf_key: PKey<Private> = PKey::from_ec_key(ec_key).map_err(TlsServerError::ssl)?;

        let mut name_builder = X509Name::builder().map_err(TlsServerError::ssl)?;
        name_builder
            .append_entry_by_nid(Nid::COMMONNAME, &bare)
            .map_err(TlsServerError::ssl)?;
        let subject = name_builder.build();

        let mut builder = X509Builder::new().map_err(TlsServerError::ssl)?;
        builder.set_version(2).map_err(TlsServerError::ssl)?;

        let mut serial_bn = BigNum::new().map_err(TlsServerError::ssl)?;
        serial_bn
            .rand(127, MsbOption::ONE, false)
            .map_err(TlsServerError::ssl)?;
        let serial = serial_bn.to_asn1_integer().map_err(TlsServerError::ssl)?;
        builder
            .set_serial_number(&serial)
            .map_err(TlsServerError::ssl)?;
        builder
            .set_subject_name(&subject)
            .map_err(TlsServerError::ssl)?;
        builder
            .set_issuer_name(self.cert.subject_name())
            .map_err(TlsServerError::ssl)?;
        builder.set_pubkey(&leaf_key).map_err(TlsServerError::ssl)?;

        let not_before = Asn1Time::days_from_now(0).map_err(TlsServerError::ssl)?;
        let not_after = Asn1Time::days_from_now(self.options.validity_days().min(7))
            .map_err(TlsServerError::ssl)?;
        builder
            .set_not_before(&not_before)
            .map_err(TlsServerError::ssl)?;
        builder
            .set_not_after(&not_after)
            .map_err(TlsServerError::ssl)?;

        let bc = BasicConstraints::new()
            .critical()
            .build()
            .map_err(TlsServerError::ssl)?;
        builder.append_extension(&bc).map_err(TlsServerError::ssl)?;

        let ku = KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .map_err(TlsServerError::ssl)?;
        builder.append_extension(&ku).map_err(TlsServerError::ssl)?;

        let eku = ExtendedKeyUsage::new()
            .server_auth()
            .build()
            .map_err(TlsServerError::ssl)?;
        builder
            .append_extension(&eku)
            .map_err(TlsServerError::ssl)?;

        let mut san = SubjectAlternativeName::new();
        match host {
            Host::Domain(_) => {
                san.dns(&bare);
            }
            Host::Ipv4(_) | Host::Ipv6(_) => {
                san.ip(&bare);
            }
        }
        let san_ext = san
            .build(&builder.x509v3_context(Some(&self.cert), None))
            .map_err(TlsServerError::ssl)?;
        builder
            .append_extension(&san_ext)
            .map_err(TlsServerError::ssl)?;

        let aki = AuthorityKeyIdentifier::new()
            .keyid(false)
            .issuer(false)
            .build(&builder.x509v3_context(Some(&self.cert), None))
            .map_err(TlsServerError::ssl)?;
        builder
            .append_extension(&aki)
            .map_err(TlsServerError::ssl)?;

        builder
            .sign(&self.key, MessageDigest::sha256())
            .map_err(TlsServerError::ssl)?;

        let leaf = Arc::new(LeafCert {
            host: bare.clone(),
            cert: builder.build(),
            ca_cert: self.cert.clone(),
            key: leaf_key,
        });
        let mut cache = locked(&self.local_leaves);
        if cache.len() >= MAX_LOCAL_LEAF_CACHE {
            cache.clear();
        }
        cache.insert(bare, Arc::clone(&leaf));
        Ok(leaf)
    }

    fn rama_ca_data(&self) -> Result<CertificateAuthorityData, TlsServerError> {
        let auth =
            ServerAuthData::from_pem(&self.cert_pem, &self.key_pem).map_err(TlsServerError::ssl)?;
        CertificateAuthorityData::try_new(auth.cert_chain, auth.private_key)
            .map_err(TlsServerError::ssl)
    }

    /// Builds a `rama` [`TlsServerConfig`] with dynamic on-the-fly leaf issuance
    /// and in-memory `moka` caching configured from this CA.
    pub(crate) fn rama_tls_server_config(&self) -> Result<TlsServerConfig, TlsServerError> {
        let issuer = ServerCertIssuerData::new(ServerCertIssuerKind::ProvidedCa {
            ca: self.rama_ca_data()?,
            leaf: LeafCertConfig::default(),
        });
        Ok(TlsServerConfig::new()
            .with_cert_issuer(issuer)
            .with_alpn_http_auto())
    }

    /// Builds a `rama` [`TlsServerConfig`] configured for HTTP/3 (`h3` ALPN) over QUIC.
    #[cfg(test)]
    pub(crate) fn rama_quic_tls_server_config(&self) -> Result<TlsServerConfig, TlsServerError> {
        let issuer = ServerCertIssuerData::new(ServerCertIssuerKind::ProvidedCa {
            ca: self.rama_ca_data()?,
            leaf: LeafCertConfig::default(),
        });
        Ok(TlsServerConfig::new()
            .with_cert_issuer(issuer)
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect()))
    }

    /// Builds a cached BoringSSL MITM certificate issuer for `QuicMitmRelay`.
    pub(crate) fn rama_mitm_cert_issuer(
        &self,
    ) -> CachedBoringMitmCertIssuer<InMemoryBoringMitmCertIssuer> {
        CachedBoringMitmCertIssuer::new(InMemoryBoringMitmCertIssuer::new(
            self.cert.clone(),
            self.key.clone(),
        ))
    }
}

impl fmt::Debug for EphemeralCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralCa")
            .field("ca_spki_pin", &self.ca_spki_pin)
            .field("key_pem", &REDACTED)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}
