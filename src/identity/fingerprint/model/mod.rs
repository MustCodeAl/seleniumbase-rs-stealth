mod fields;
mod state;
#[cfg(test)]
mod tests;
mod validate;
pub(super) mod version;

pub(super) use fields::Fields;
pub use state::{Fingerprint, FingerprintBuilder};
pub use version::BrowserVersion;
