//! Ephemeral Mozilla Enterprise `policies.json` generation for Firefox MITM trust.
//!
//! Firefox trusts custom root certificates via `distribution/policies.json` (`Certificates.Install`)
//! without needing an external NSS `certutil` binary. [`FirefoxMitmPolicy`] exports an
//! [`EphemeralCa`]'s public certificate PEM alongside a valid `policies.json` document referencing
//! that file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::json;

use super::super::tls_server::{EphemeralCa, TlsServerError};

/// Default file name for the exported ephemeral CA PEM certificate.
pub const DEFAULT_CA_FILENAME: &str = "sbrs-ephemeral-ca.pem";
/// Mozilla Enterprise Policies file name loaded by Firefox from its distribution directory.
pub const POLICIES_FILENAME: &str = "policies.json";

/// Files written by [`FirefoxMitmPolicy::write_to_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FirefoxMitmFiles {
    /// Path to the written ephemeral CA PEM certificate.
    pub ca_cert_path: PathBuf,
    /// Path to the written `policies.json` file referencing [`Self::ca_cert_path`].
    pub policies_path: PathBuf,
}

/// Generates Mozilla Enterprise `policies.json` (`Certificates.Install`) for an [`EphemeralCa`].
///
/// Only the public CA certificate PEM is held; private key material is never exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirefoxMitmPolicy {
    ca_pem: String,
    cert_filename: String,
}

impl FirefoxMitmPolicy {
    /// Builds a Firefox MITM trust policy from `ca`'s public certificate.
    ///
    /// # Errors
    ///
    /// Returns [`TlsServerError::Ssl`] if the CA certificate cannot be PEM-encoded.
    pub fn from_ca(ca: &EphemeralCa) -> Result<Self, TlsServerError> {
        Ok(Self {
            ca_pem: ca.certificate_pem()?,
            cert_filename: DEFAULT_CA_FILENAME.to_owned(),
        })
    }

    /// Overrides the certificate file name written by [`Self::write_to_dir`].
    #[must_use]
    pub fn cert_filename(mut self, name: impl Into<String>) -> Self {
        self.cert_filename = name.into();
        self
    }

    /// The exported CA certificate in PEM format (`-----BEGIN CERTIFICATE-----`).
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Renders a Mozilla Enterprise `policies.json` document instructing Firefox to install
    /// `ca_cert_path` into its certificate store.
    #[must_use]
    pub fn policy_json(&self, ca_cert_path: &Path) -> String {
        let install_entry = ca_cert_path.to_string_lossy().into_owned();
        let doc = json!({
            "policies": {
                "Certificates": {
                    "Install": [install_entry]
                }
            }
        });
        serde_json::to_string_pretty(&doc).unwrap_or_else(|_| {
            r#"{"policies":{"Certificates":{"Install":[]}}}"#.to_owned()
        })
    }

    /// Writes the CA PEM certificate and `policies.json` into `dir`, creating `dir` if needed.
    ///
    /// `policies.json` references the exact written CA certificate path (canonicalized when
    /// available so relative `dir` inputs still resolve cleanly from Firefox's process).
    ///
    /// # Errors
    ///
    /// Returns any filesystem [`io::Error`] encountered while creating `dir` or writing the files.
    pub fn write_to_dir(&self, dir: &Path) -> Result<FirefoxMitmFiles, io::Error> {
        fs::create_dir_all(dir)?;
        let ca_cert_path = dir.join(&self.cert_filename);
        fs::write(&ca_cert_path, &self.ca_pem)?;
        let resolved_cert = fs::canonicalize(&ca_cert_path).unwrap_or_else(|_| ca_cert_path.clone());
        let policies_path = dir.join(POLICIES_FILENAME);
        let json = self.policy_json(&resolved_cert);
        fs::write(&policies_path, format!("{json}\n"))?;
        Ok(FirefoxMitmFiles {
            ca_cert_path: resolved_cert,
            policies_path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use btls::x509::X509;
    use serde_json::Value;

    #[test]
    fn ephemeral_ca_exports_valid_der_and_pem() {
        let ca = EphemeralCa::generate().expect("CA generates");
        let der = ca.certificate_der().expect("DER export");
        let pem = ca.certificate_pem().expect("PEM export");

        assert!(!der.is_empty());
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"));
        assert!(!pem.contains("PRIVATE KEY"));

        let parsed_der = X509::from_der(&der).expect("valid X509 DER");
        let parsed_pem = X509::from_pem(pem.as_bytes()).expect("valid X509 PEM");
        assert_eq!(
            parsed_der.to_der().expect("re-encode"),
            parsed_pem.to_der().expect("re-encode")
        );
    }

    #[test]
    fn firefox_mitm_policy_renders_valid_mozilla_enterprise_json() {
        let ca = EphemeralCa::generate().expect("CA generates");
        let policy = FirefoxMitmPolicy::from_ca(&ca).expect("policy builds");
        let path = Path::new("/tmp/test-ca/sbrs-ephemeral-ca.pem");
        let raw = policy.policy_json(path);
        let parsed: Value = serde_json::from_str(&raw).expect("valid JSON");

        assert_eq!(
            parsed["policies"]["Certificates"]["Install"],
            json!(["/tmp/test-ca/sbrs-ephemeral-ca.pem"])
        );
    }

    #[test]
    fn firefox_mitm_policy_writes_pem_and_policies_json_to_directory() {
        let ca = EphemeralCa::generate().expect("CA generates");
        let policy = FirefoxMitmPolicy::from_ca(&ca)
            .expect("policy builds")
            .cert_filename("custom-ca.pem");
        let temp = tempfile::tempdir().expect("tempdir");
        let files = policy.write_to_dir(temp.path()).expect("writes files");

        assert!(files.ca_cert_path.exists());
        assert!(files.policies_path.exists());
        assert_eq!(
            files.ca_cert_path.file_name().and_then(|n| n.to_str()),
            Some("custom-ca.pem")
        );

        let pem_on_disk = fs::read_to_string(&files.ca_cert_path).expect("reads pem");
        assert_eq!(pem_on_disk, policy.ca_pem());

        let policies_on_disk: Value = serde_json::from_str(
            &fs::read_to_string(&files.policies_path).expect("reads policies.json"),
        )
        .expect("valid policies JSON");
        let installed = policies_on_disk["policies"]["Certificates"]["Install"]
            .as_array()
            .expect("Install array");
        assert_eq!(installed.len(), 1);
        assert_eq!(
            installed[0].as_str(),
            Some(files.ca_cert_path.to_string_lossy().as_ref())
        );
    }
}
