mod state;
#[cfg(test)]
mod tests;
mod validate;

pub(super) use state::Fields;
pub use state::{Fingerprint, FingerprintBuilder};
