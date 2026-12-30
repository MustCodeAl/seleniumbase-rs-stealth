mod browser;
mod fingerprint;
mod parse;
mod types;

#[cfg(test)]
use parse::{
    is_user_agent, is_zone_name, parse_font_list, parse_localization, parse_vendor_renderer,
};
pub use types::{
    CmdParam, CmdParams, GeolocationFingerprint, GraphicFingerprint, LocalizationFingerprint,
    MediaDevicesFingerprint, NavigatorFingerprint, Parameters, ProfileFingerprint, ProfileFlags,
    ProfileParams, ProfileProxy, ScreenFingerprint, StorageOptions, TimezoneFingerprint,
    WebrtcFingerprint,
};

#[cfg(test)]
mod tests;
