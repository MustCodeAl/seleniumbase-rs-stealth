//! Built-in [`EvasionProvider`] implementations.
//!
//! Each provider spoofs one browser dimension. They are registered, in
//! priority order, by [`all`]. Snippets are self-contained IIFEs, so they can
//! also be run one at a time.
//!
//! The snippets follow three rules, each checked against a real Chrome by
//! `tests/stealth_providers_chrome.rs`:
//!
//! - **Patch what the browser patches.** A replaced method goes on its
//!   prototype, and a replaced getter on the prototype that owns it, never on
//!   the instance, so `Object.getOwnPropertyNames(object)` is unchanged.
//! - **Look native.** Replacements are made with the `sb` helpers described in
//!   [`providers`](super), so their name, length, source and `prototype` are
//!   what the browser's own function would show.
//! - **Be the same on every read.** A getter returns one object, and noise is
//!   a function of the seed and the position, never of how many reads came
//!   before.

use super::EvasionProvider;

mod connectivity;
mod dom_guards;
mod graphics;
mod layout;
mod locale;
mod media_fonts;
mod navigator;
mod noise;
#[cfg(test)]
mod pointer_capabilities_tests;
mod runtime;
mod shared;
mod surfaces;
#[cfg(test)]
mod tests;

pub use connectivity::{
    BatteryProvider, BluetoothProvider, ConnectionProvider, MediaDevicesProvider, WebRtcProvider,
};
pub use dom_guards::{
    AttachShadowProvider, HairlineProvider, HeadlessProvider, IframeProvider,
    KeyboardLayoutProvider, PointerCapabilitiesProvider, PrepareStackTraceProvider,
    StorageQuotaProvider, TrackerBlockProvider,
};
pub use graphics::{WebGpuProvider, WebglProvider};
pub use layout::{DomRectProvider, WindowGeometryProvider};
pub use locale::{
    ClientHintsProvider, GeolocationProvider, LocalizationProvider, TimezoneProvider,
};
pub use media_fonts::{FontsProvider, MediaCodecsProvider, SpeechProvider};
pub use navigator::{
    ApiPresenceProvider, NavigatorPropsProvider, PermissionsProvider, PluginsProvider,
};
pub use noise::{AudioNoiseProvider, CanvasNoiseProvider};
pub use runtime::{
    CdpMarkerProvider, ChromeRuntimeProvider, NativeToStringProvider, WebdriverProvider,
};

/// Returns every built-in provider as trait objects.
pub fn all() -> Vec<Box<dyn EvasionProvider>> {
    vec![
        Box::new(NativeToStringProvider),
        Box::new(WebdriverProvider),
        Box::new(CdpMarkerProvider),
        Box::new(ChromeRuntimeProvider),
        Box::new(NavigatorPropsProvider),
        Box::new(PermissionsProvider),
        Box::new(PluginsProvider),
        Box::new(ApiPresenceProvider),
        Box::new(WindowGeometryProvider),
        Box::new(WebglProvider),
        Box::new(WebGpuProvider),
        Box::new(CanvasNoiseProvider),
        Box::new(DomRectProvider),
        Box::new(AudioNoiseProvider),
        Box::new(WebRtcProvider),
        Box::new(BatteryProvider),
        Box::new(ConnectionProvider),
        Box::new(MediaDevicesProvider),
        Box::new(FontsProvider),
        Box::new(SpeechProvider),
        Box::new(BluetoothProvider),
        Box::new(HeadlessProvider),
        Box::new(PrepareStackTraceProvider),
        Box::new(ClientHintsProvider),
        Box::new(MediaCodecsProvider),
        Box::new(TimezoneProvider),
        Box::new(LocalizationProvider),
        Box::new(GeolocationProvider),
        Box::new(KeyboardLayoutProvider),
        Box::new(StorageQuotaProvider),
        Box::new(HairlineProvider),
        Box::new(PointerCapabilitiesProvider),
        Box::new(IframeProvider),
        Box::new(AttachShadowProvider),
        Box::new(TrackerBlockProvider),
    ]
}
