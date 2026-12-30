//! Stealth JavaScript injection bundle.
//!
//! Generates the self-contained JavaScript bundle to be evaluated on every new document
//! (`Page.addScriptToEvaluateOnNewDocument` / WebDriver script injection) by delegating directly
//! to the single-source [`EvasionRegistry`](crate::client::providers::EvasionRegistry).

mod bundle;
mod options;
#[cfg(test)]
mod tests;

pub use bundle::StealthScriptBundle;
pub use options::StealthScriptOptions;
