mod fields;
mod state;
#[cfg(test)]
mod tests;
mod validate;

pub(super) use fields::Fields;
pub use state::{Fingerprint, FingerprintBuilder};
