//! Layer 1 (`identity`): pure browser persona & fingerprint data, synthesis,
//! Bayesian sampling, coherence auditing, recorded specimens, profile payloads,
//! and probe capture.
//!
//! Always enabled (`default-features = false`, pure Rust, zero JS/CDP
//! injection, zero BoringSSL).

pub mod capture;
pub mod fingerprint;
pub mod js;
pub mod profile_payloads;
pub mod ua;

pub use capture::{CapturedFingerprint, ProbeInfo};
pub use fingerprint::{
    AudioDynamicsCompressor, AudioMetadata, BatteryMetadata, BatteryOverride, BatteryProfile,
    BayesianSampler, BrandVersion, BrowserBrand, BrowserType, BrowserVersion, ClientHints,
    ClientHintsHighEntropy, CoherenceAudit, CoherenceReport, ColorGamut, ColorScheme,
    ConnectionOverride, ConnectionProfile, Contradiction, DeviceCategory, Dimension,
    DisplayMetadata, Fingerprint, FingerprintBuilder, FingerprintComparison, FingerprintConverter,
    FingerprintError, FingerprintGenerator, FingerprintOptions, FingerprintOptionsBuilder,
    GeneratedFingerprint, Geolocation, GpuMetadata, HdrMode, HeaderGenerator, Http3Policy,
    HumanizeConfig, MediaDeviceInfo, MediaDeviceMetadata, NetworkMetadata, OsType,
    ProfileFingerprint, ProxyConfig, ReducedMotion, RequestContext, SampleConstraints,
    ScreenConstraints, ScreenOrientation, ScreenOrientationType, ScreenSize, SettingDiff, Severity,
    Specimen, SpeechVoice, Spoof, StealthPolicy, WebGl, WebGlParameters, WebGpuLimits,
    WebGpuMetadata, WebRtcAddresses, WebRtcPolicy, audit_coherence,
};
pub use profile_payloads::ProfileParams;
pub use ua::UserAgentInfo;

/// Shorthand for a built-in [`Fingerprint`] preset (`windows`, `macos`, `linux`,
/// `android`, `ios`, `safari`, `safari_macos`, `edge`, `brave`, `opera`,
/// `vivaldi`, `firefox`, `firefox_android`).
#[macro_export]
macro_rules! fingerprint {
    (windows) => {
        $crate::identity::Fingerprint::windows_desktop()
    };
    (macos) => {
        $crate::identity::Fingerprint::macos_desktop()
    };
    (linux) => {
        $crate::identity::Fingerprint::linux_desktop()
    };
    (android) => {
        $crate::identity::Fingerprint::android_mobile()
    };
    (ios) => {
        $crate::identity::Fingerprint::ios_mobile_safari()
    };
    (safari) => {
        $crate::identity::Fingerprint::ios_mobile_safari()
    };
    (safari_macos) => {
        $crate::identity::Fingerprint::safari_macos()
    };
    (edge) => {
        $crate::identity::Fingerprint::edge_desktop()
    };
    (brave) => {
        $crate::identity::Fingerprint::brave_desktop()
    };
    (opera) => {
        $crate::identity::Fingerprint::opera_desktop()
    };
    (vivaldi) => {
        $crate::identity::Fingerprint::vivaldi_desktop()
    };
    (firefox) => {
        $crate::identity::Fingerprint::firefox_desktop()
    };
    (firefox_android) => {
        $crate::identity::Fingerprint::firefox_android()
    };
}
