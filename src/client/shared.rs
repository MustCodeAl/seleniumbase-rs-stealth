//! Shared leaf constants and entropy helpers used by both `client::providers` and `client::script`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ENTROPY_STEP_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;
const ENTROPY_MIX_MULTIPLIER: u64 = 0xBF58_476D_1CE4_E5B9;

/// Blink-only `Navigator.prototype` APIs removed when emulating non-Chromium personas.
pub(crate) const BLINK_ONLY_NAVIGATOR_APIS: &[&str] = &[
    "bluetooth",
    "contacts",
    "hid",
    "usb",
    "xr",
    "keyboard",
    "ink",
    "scheduling",
    "windowControlsOverlay",
    "devicePosture",
    "presentation",
    "virtualKeyboard",
    "getInstalledRelatedApps",
    "managed",
    "cpuPerformance",
    "storageBuckets",
    "getBattery",
];

/// Blink-only `WorkerNavigator.prototype` APIs removed when emulating non-Chromium or iOS personas.
pub(crate) const BLINK_ONLY_WORKER_NAVIGATOR_APIS: &[&str] = &[
    "usb",
    "hid",
    "serial",
    "bluetooth",
    "deviceMemory",
    "userAgentData",
    "connection",
    "storageBuckets",
    "scheduling",
];

/// Blink-only `window` APIs removed when emulating non-Chromium personas.
pub(crate) const BLINK_ONLY_WINDOW_APIS: &[&str] =
    &["EyeDropper", "documentPictureInPicture", "BarcodeDetector"];

/// W3C Generic Sensor API constructors removed on non-Chromium personas and quantized on Chromium.
pub(crate) const GENERIC_SENSOR_CTORS: &[&str] = &[
    "Sensor",
    "Accelerometer",
    "LinearAccelerationSensor",
    "GravitySensor",
    "Gyroscope",
    "Magnetometer",
    "AbsoluteOrientationSensor",
    "RelativeOrientationSensor",
    "AmbientLightSensor",
];

/// Returns a non-repeating 64-bit seed mix for randomized canvas/audio/DOM noise passes.
pub(crate) fn fresh_entropy() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed
                .as_secs()
                .wrapping_mul(1_000_000_000)
                .wrapping_add(u64::from(elapsed.subsec_nanos()))
        });
    let step = COUNTER.fetch_add(1, Ordering::Relaxed);
    (nanos ^ step.wrapping_mul(ENTROPY_STEP_MULTIPLIER)).wrapping_mul(ENTROPY_MIX_MULTIPLIER)
}
