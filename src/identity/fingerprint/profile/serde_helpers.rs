use serde::{Deserialize, Deserializer};

use super::super::{AudioNoise, BrowserType, CanvasNoise, ColorGamut, OsType, WebRtcPolicy};

/// Helper to deserialize languages from either a JSON array of strings `["en-US", "en"]`
/// or a comma-separated string `"en-US,en"`.
pub(super) fn deserialize_languages<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum LangInput {
        List(Vec<String>),
        CommaSeparated(String),
    }

    match LangInput::deserialize(deserializer)? {
        LangInput::List(list) => Ok(list),
        LangInput::CommaSeparated(raw) => Ok(raw
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(ToString::to_string)
            .collect()),
    }
}

fn parse_canvas_noise_str(raw: &str) -> Option<CanvasNoise> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "natural" | "disabled" | "none" | "off" | "auto" => Some(CanvasNoise::Natural),
        "persistent" | "mask" | "deterministic" => Some(CanvasNoise::Persistent),
        "random" => Some(CanvasNoise::Random),
        "low" => Some(CanvasNoise::Low),
        _ => None,
    }
}

pub(super) fn deserialize_canvas_noise_opt<'de, D>(
    deserializer: D,
) -> Result<Option<CanvasNoise>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Typed(CanvasNoise),
        Text(String),
    }

    let opt = Option::<Helper>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(Helper::Typed(val)) => Ok(Some(val)),
        Some(Helper::Text(text)) => parse_canvas_noise_str(&text).map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown canvas_noise variant: {text}"))
        }),
    }
}

fn parse_audio_noise_str(raw: &str) -> Option<AudioNoise> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "natural" | "disabled" | "none" | "off" | "auto" => Some(AudioNoise::Natural),
        "persistent" | "mask" | "deterministic" => Some(AudioNoise::Persistent),
        "random" => Some(AudioNoise::Random),
        _ => None,
    }
}

pub(super) fn deserialize_audio_noise_opt<'de, D>(
    deserializer: D,
) -> Result<Option<AudioNoise>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Typed(AudioNoise),
        Text(String),
    }

    let opt = Option::<Helper>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(Helper::Typed(val)) => Ok(Some(val)),
        Some(Helper::Text(text)) => parse_audio_noise_str(&text).map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown audio_noise variant: {text}"))
        }),
    }
}

fn parse_webrtc_policy_str(raw: &str) -> Option<WebRtcPolicy> {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "disable_non_proxied_udp" | "disablenonproxiedudp" | "disabled" | "disable" => {
            Some(WebRtcPolicy::DisableNonProxiedUdp)
        }
        "public_and_private_interfaces" | "publicandprivateinterfaces" | "public_and_private" => {
            Some(WebRtcPolicy::PublicAndPrivateInterfaces)
        }
        "public_interface_only" | "publicinterfaceonly" | "public_only" => {
            Some(WebRtcPolicy::PublicInterfaceOnly)
        }
        _ => None,
    }
}

pub(super) fn deserialize_webrtc_policy_opt<'de, D>(
    deserializer: D,
) -> Result<Option<WebRtcPolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Typed(WebRtcPolicy),
        Text(String),
    }

    let opt = Option::<Helper>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(Helper::Typed(val)) => Ok(Some(val)),
        Some(Helper::Text(text)) => parse_webrtc_policy_str(&text).map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown webrtc_policy variant: {text}"))
        }),
    }
}

fn parse_os_type_str(raw: &str) -> Option<OsType> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" => Some(OsType::Windows),
        "macos" | "mac" | "darwin" | "osx" => Some(OsType::Macos),
        "linux" => Some(OsType::Linux),
        "android" => Some(OsType::Android),
        "ios" | "ipados" | "iphone" | "ipad" => Some(OsType::Ios),
        _ => None,
    }
}

pub(super) fn deserialize_os_type_opt<'de, D>(deserializer: D) -> Result<Option<OsType>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Typed(OsType),
        Text(String),
    }

    let opt = Option::<Helper>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(Helper::Typed(val)) => Ok(Some(val)),
        Some(Helper::Text(text)) => parse_os_type_str(&text)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown os variant: {text}"))),
    }
}

fn parse_browser_type_str(raw: &str) -> Option<BrowserType> {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "chromium" | "chrome" => Some(BrowserType::Chromium),
        "firefox" | "gecko" => Some(BrowserType::Firefox),
        "safari" | "webkit" => Some(BrowserType::Safari),
        "mobile_safari" | "mobilesafari" => Some(BrowserType::MobileSafari),
        _ => None,
    }
}

pub(super) fn deserialize_browser_type_opt<'de, D>(
    deserializer: D,
) -> Result<Option<BrowserType>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Typed(BrowserType),
        Text(String),
    }

    let opt = Option::<Helper>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(Helper::Typed(val)) => Ok(Some(val)),
        Some(Helper::Text(text)) => parse_browser_type_str(&text)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown browser variant: {text}"))),
    }
}

fn parse_color_gamut_str(raw: &str) -> Option<ColorGamut> {
    match raw.trim().to_ascii_lowercase().replace('-', "").as_str() {
        "srgb" => Some(ColorGamut::Srgb),
        "p3" | "displayp3" => Some(ColorGamut::P3),
        "rec2020" => Some(ColorGamut::Rec2020),
        _ => None,
    }
}

pub(super) fn deserialize_color_gamut_opt<'de, D>(
    deserializer: D,
) -> Result<Option<ColorGamut>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Helper {
        Typed(ColorGamut),
        Text(String),
    }

    let opt = Option::<Helper>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(Helper::Typed(val)) => Ok(Some(val)),
        Some(Helper::Text(text)) => parse_color_gamut_str(&text).map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown color_gamut variant: {text}"))
        }),
    }
}
