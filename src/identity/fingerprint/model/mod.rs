mod build;
mod builder;
mod fields;
mod mimic_resolve;
mod presets;
#[cfg(test)]
mod schema;
mod state;
#[cfg(test)]
mod tests;
pub(in crate::identity::fingerprint) mod ua;
mod validate;
pub(super) mod version;

pub(super) use build::VersionPinState;
pub use builder::FingerprintBuilder;
pub(super) use fields::Fields;
pub use state::Fingerprint;
use state::Fingerprint as FingerprintImpl;
pub use ua::{BrowserVersion, UserAgentInfo};

impl FingerprintBuilder {
    /// Builds an unresolved [`Fingerprint`] retaining raw [`Spoof::Mimic`] states for tests.
    #[cfg(test)]
    pub(crate) fn build_unresolved(self) -> Fingerprint {
        FingerprintImpl::from_built_parts(self.into_unresolved_parts())
    }

    /// Builds the fingerprint.
    ///
    /// # Errors
    ///
    /// Returns a [`FingerprintError`](super::FingerprintError) naming the setting when an `Off` means
    /// nothing for it, when a `Random` has nothing to draw, when a [`Mimic`](super::Spoof::Mimic)
    /// specimen does not match the setting, or when nothing coherent with the
    /// other settings can be drawn.
    pub fn build(self) -> Result<Fingerprint, super::FingerprintError> {
        FingerprintImpl::try_from(self)
    }
}
