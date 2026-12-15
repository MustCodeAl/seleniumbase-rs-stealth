//! Stealth JavaScript injection bundle.
//!
//! Generates the self-contained JavaScript bundle to be evaluated on every new document
//! (`Page.addScriptToEvaluateOnNewDocument` / WebDriver script injection) to protect
//! browser automation against anti-bot fingerprinting and detection vectors.

pub(crate) mod guards;
mod noise;
mod options;
mod params;
#[cfg(test)]
mod tests;

pub use options::StealthScriptOptions;
pub use params::StealthScriptBundle;
