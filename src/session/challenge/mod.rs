//! Challenge detection and the mitigation decision: whether a response is a bot check, and what to do next.

#![forbid(unsafe_code)]

pub use antibot_detector::challenge::markers;
pub mod detect;
pub mod mitigation;
