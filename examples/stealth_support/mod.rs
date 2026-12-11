//! Shared helpers for runnable examples.
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "network")]
#[allow(dead_code, reason = "only HTTP/hybrid session examples use the shop")]
pub mod shop;

#[cfg(feature = "network")]
use seleniumbase_rs_stealth::Browser;
#[cfg(feature = "network")]
use seleniumbase_rs_stealth::identity::fingerprint::OsType;
#[cfg(feature = "network")]
use seleniumbase_rs_stealth::network::spec::measurement::{self, WireMeasurementError};

/// Returned when the host OS does not have a measured Chrome wire profile.
#[cfg(feature = "network")]
#[derive(Debug, thiserror::Error)]
#[error(
    "{0}.\nThis example needs a measured system, and only Chrome 155 on macOS is \
     measured today. See \"Re-measuring when Chrome updates\" in \
     docs/tutorials/stealth_scraping.md of seleniumbase-rs."
)]
#[allow(
    dead_code,
    reason = "only Chrome-profile examples call measured_chrome"
)]
pub struct MeasuredChromeError(#[from] WireMeasurementError);

/// The operating system this machine runs, as the persona of a real browser on it.
#[cfg(feature = "network")]
#[allow(dead_code, reason = "only network examples query host_os")]
pub fn host_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Macos
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

/// The seconds since the Unix epoch.
#[allow(dead_code, reason = "only timestamped examples call unix_now")]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The system of this machine and the Chrome major version that was measured on it.
#[cfg(feature = "network")]
#[allow(
    dead_code,
    reason = "only Chrome-profile examples call measured_chrome"
)]
pub fn measured_chrome() -> Result<(OsType, u32), MeasuredChromeError> {
    let os = host_os();
    let entry = measurement::get(Browser::Chrome, os)?;
    Ok((os, entry.major))
}
