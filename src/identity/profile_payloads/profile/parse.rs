use crate::identity::fingerprint as evasion_fp;
use crate::identity::fingerprint::{
    AudioNoise, CanvasNoise, Http3Policy, MediaDeviceSpec, MediaDevices, OsType, Spoof,
    WebRtcAddresses,
};

/// What one payload word says about a key.
///
/// Every flag of a payload reads the same words, whichever key it is on, and
/// the words fall into four groups. A key adds literal values of its own (a
/// screen as `1920x1080x24`, a time zone, a user agent) and a few synonyms; see
/// the table in the documentation of [`ProfileParams::to_fingerprint`](super::ProfileParams::to_fingerprint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Word {
    /// The browser's own value, whatever values the payload holds: `natural`,
    /// `native`, `pass_through`, `whitelist`.
    Natural,
    /// The values the payload holds, and the browser's own for the rest:
    /// `auto`.
    Auto,
    /// The values the payload holds, and a drawn one for the rest: `mask`,
    /// `spoof`, `custom`, `generic`, `random`, `noise`.
    Random,
    /// The API turned off, for the keys where that means something: `off`,
    /// `disabled`, `block`, `empty`.
    Off,
}

/// How one flag reads: one of the words, or a literal value of the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reading<'a> {
    Word(Word),
    Literal(&'a str),
}

/// The word `text` is, if it is one.
pub(super) fn classify(text: &str, synonyms: &[(&str, Word)]) -> Option<Word> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some((_, word)) = synonyms.iter().find(|(name, _)| *name == lower) {
        return Some(*word);
    }
    match lower.as_str() {
        "" | "auto" => Some(Word::Auto),
        "natural" | "native" | "pass_through" | "whitelist" => Some(Word::Natural),
        "mask" | "spoof" | "custom" | "generic" | "random" | "noise" => Some(Word::Random),
        "off" | "disabled" | "block" | "empty" => Some(Word::Off),
        _ => None,
    }
}

/// Reads the flag `key`: a word, else a literal value of the key, else an
/// unknown keyword, which is logged and read as `natural` rather than
/// guessed at.
pub(super) fn read<'a>(
    key: &str,
    text: &'a str,
    synonyms: &[(&str, Word)],
    is_literal: impl Fn(&str) -> bool,
) -> Reading<'a> {
    if let Some(word) = classify(text, synonyms) {
        return Reading::Word(word);
    }
    if is_literal(text.trim()) {
        return Reading::Literal(text.trim());
    }
    tracing::warn!(
        key,
        keyword = text,
        "unknown keyword in a profile flag; reading it as natural"
    );
    Reading::Word(Word::Natural)
}

#[derive(Clone, Copy)]
pub(super) enum DrawPolicy {
    Fixed,
    Drawable,
}

#[derive(Clone, Copy)]
pub(super) enum OffPolicy {
    Reject,
    Allow,
}

/// The state of one setting, given the word of its flag and the value the
/// payload holds for it.
///
/// A word that asks for a state the setting cannot have is logged and read as natural.
pub(super) fn settle<T>(
    key: &str,
    word: Word,
    given: Option<T>,
    draw: DrawPolicy,
    off: OffPolicy,
) -> Spoof<T> {
    match word {
        Word::Natural => Spoof::Natural,
        Word::Auto => given.map_or(Spoof::Natural, Spoof::Value),
        Word::Random if matches!(draw, DrawPolicy::Drawable) => {
            given.map_or(Spoof::Random, Spoof::Value)
        }
        Word::Random => given.map_or_else(
            || {
                tracing::warn!(key, "this setting has no random value; leaving it natural");
                Spoof::Natural
            },
            Spoof::Value,
        ),
        Word::Off if matches!(off, OffPolicy::Allow) => Spoof::Off,
        Word::Off => {
            tracing::warn!(key, "this setting has no off state; leaving it natural");
            Spoof::Natural
        }
    }
}

/// A word, or a literal read as `mask` with the value the literal names.
pub(super) fn word_of(reading: Reading<'_>) -> Word {
    match reading {
        Reading::Word(word) => word,
        Reading::Literal(_) => Word::Random,
    }
}

pub(super) fn parse_canvas_noise(raw: &str) -> CanvasNoise {
    match raw.trim().to_ascii_lowercase().as_str() {
        "random" => CanvasNoise::Random,
        "low" => CanvasNoise::Low,
        "persistent" | "mask" | "spoof" | "custom" | "generic" | "noise" => CanvasNoise::Persistent,
        other => {
            if classify(other, &[]).is_none() {
                tracing::warn!(
                    key = "canvas_noise",
                    keyword = raw,
                    "unknown keyword in a profile flag; reading it as natural"
                );
            }
            CanvasNoise::Natural
        }
    }
}

pub(super) fn parse_audio_noise(raw: &str) -> AudioNoise {
    match raw.trim().to_ascii_lowercase().as_str() {
        "random" => AudioNoise::Random,
        "mask" | "spoof" | "custom" | "generic" | "noise" | "persistent" => AudioNoise::Persistent,
        other => {
            if classify(other, &[]).is_none() {
                tracing::warn!(
                    key = "audio_noise",
                    keyword = raw,
                    "unknown keyword in a profile flag; reading it as natural"
                );
            }
            AudioNoise::Natural
        }
    }
}

pub(super) fn parse_quic(raw: &str) -> Http3Policy {
    match raw.trim().to_ascii_lowercase().as_str() {
        "enabled" | "prefer" => Http3Policy::Prefer,
        "force" => Http3Policy::Force,
        "disabled" | "force_http2" | "forcehttp2" => Http3Policy::Disabled,
        other => {
            if classify(other, &[]).is_none() {
                tracing::warn!(
                    key = "quic_mode",
                    keyword = raw,
                    "unknown keyword in a profile flag; reading it as auto"
                );
            }
            Http3Policy::Auto
        }
    }
}

pub(super) fn parse_os(raw: &str) -> OsType {
    match raw.to_lowercase().as_str() {
        "macos" => OsType::Macos,
        "linux" => OsType::Linux,
        "android" => OsType::Android,
        "ios" | "ipados" => OsType::Ios,
        _ => OsType::Windows,
    }
}

pub(super) fn parse_dimensions(raw: &str) -> Option<(u32, u32, u32)> {
    const DEFAULT_COLOR_DEPTH_BITS: u32 = 24;
    let parts: Vec<&str> = raw.split('x').collect();
    if parts.len() >= 2 {
        let width = parts[0].parse().ok()?;
        let height = parts[1].parse().ok()?;
        let depth = parts
            .get(2)
            .and_then(|part| part.parse().ok())
            .unwrap_or(DEFAULT_COLOR_DEPTH_BITS);
        return Some((width, height, depth));
    }
    None
}

pub(super) fn parse_coordinates(raw: &str) -> Option<(f64, f64, f64)> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() >= 2
        && let (Ok(latitude), Ok(longitude)) = (parts[0].trim().parse(), parts[1].trim().parse())
    {
        let altitude = parts
            .get(2)
            .and_then(|part| part.trim().parse().ok())
            .unwrap_or(0.0);
        return Some((latitude, longitude, altitude));
    }
    None
}

/// The text of a payload value, or `None` when it is empty or blank: a payload
/// writes `""` for a value it does not give.
pub(super) fn given_text(raw: &str) -> Option<String> {
    let text = raw.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// A literal graphics flag: `vendor~renderer`, with both parts present.
pub(super) fn parse_vendor_renderer(raw: &str) -> Option<(String, String)> {
    let (vendor, renderer) = raw.split_once('~')?;
    let (vendor, renderer) = (vendor.trim(), renderer.split('~').next()?.trim());
    (!vendor.is_empty() && !renderer.is_empty()).then(|| (vendor.to_string(), renderer.to_string()))
}

/// A literal navigator flag: a user agent, which opens with `Mozilla/<digit>`
/// and has its platform token in parentheses.
pub(super) fn is_user_agent(raw: &str) -> bool {
    raw.strip_prefix("Mozilla/")
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        && raw.contains('(')
        && raw.contains(')')
}

/// A language tag: two or three letters, then the subtags that follow (`-US`,
/// `-Hant-TW`). `needs_region` asks for at least one subtag.
fn is_language_tag(raw: &str, needs_region: bool) -> bool {
    const MIN_PRIMARY_SUBTAG_LEN: usize = 2;
    const MAX_PRIMARY_SUBTAG_LEN: usize = 3;
    let mut parts = raw.split('-');
    let language = parts.next().unwrap_or("");
    if !(MIN_PRIMARY_SUBTAG_LEN..=MAX_PRIMARY_SUBTAG_LEN).contains(&language.len())
        || !language.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    let mut subtags = 0;
    for subtag in parts {
        if subtag.is_empty() || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        subtags += 1;
    }
    subtags > 0 || !needs_region
}

/// A literal localization flag: a locale such as `de-DE`, or an
/// `Accept-Language` list that opens with one (`en-US,en;q=0.9`). It gives the
/// locale (the first tag), the language list (the tags) and the header (the
/// text).
pub(super) fn parse_localization(raw: &str) -> Option<(String, String, String)> {
    let mut tags = Vec::new();
    for (index, item) in raw.split(',').enumerate() {
        let (tag, weight) = match item.split_once(';') {
            Some((tag, weight)) => (tag.trim(), Some(weight.trim())),
            None => (item.trim(), None),
        };
        // The locale needs its region; a later language may be bare (`en`).
        let tag_ok = is_language_tag(tag, index == 0);
        let weight_ok = weight.is_none_or(|w| {
            w.strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f32>().ok())
                .is_some_and(|q| (0.0..=1.0).contains(&q))
        });
        if !tag_ok || !weight_ok {
            return None;
        }
        tags.push(tag);
    }
    let locale = (*tags.first()?).to_owned();
    Some((locale, tags.join(","), raw.trim().to_owned()))
}

/// A literal time zone flag: an IANA name such as `Europe/Berlin` or
/// `America/Argentina/Buenos_Aires`.
pub(super) fn is_zone_name(raw: &str) -> bool {
    let mut segments = 0;
    for segment in raw.split('/') {
        let well_formed = !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'));
        if !well_formed {
            return false;
        }
        segments += 1;
    }
    segments >= 2 && raw.starts_with(|c: char| c.is_ascii_alphabetic())
}

/// A literal fonts flag: a comma-separated list. One font alone is not one,
/// because any word would be a font; a single font goes in the payload's
/// `fingerprint.fonts` section.
pub(super) fn parse_font_list(raw: &str) -> Option<Vec<String>> {
    if !raw.contains(',') {
        return None;
    }
    let fonts: Vec<String> = raw
        .split(',')
        .map(|font| font.trim().to_string())
        .filter(|font| !font.is_empty())
        .collect();
    (!fonts.is_empty()).then_some(fonts)
}

fn parse_media_device_specs(raw: &str) -> Vec<MediaDeviceSpec> {
    const MIN_DEVICE_SPEC_FIELDS: usize = 3;
    raw.split('|')
        .filter_map(|entry| {
            let parts: Vec<&str> = entry.split(':').collect();
            if parts.len() >= MIN_DEVICE_SPEC_FIELDS {
                Some(MediaDeviceSpec {
                    kind: parts[0].trim().to_string(),
                    device_id: parts[1].trim().to_string(),
                    group_id: "grp-0".to_string(),
                    label: parts[2].trim().to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// The devices a literal media flag names: `2_mic_1_cam`, or a `|`-separated
/// list of `kind:id:label`.
pub(super) fn parse_media_devices(raw: &str) -> Option<MediaDevices> {
    if raw.to_ascii_lowercase().starts_with("2_mic_1_cam") {
        return Some(MediaDevices::counts(2, 1, 1));
    }
    if raw.contains(':') && raw.contains('|') {
        let specs = parse_media_device_specs(raw);
        let count = |kind: &str| specs.iter().filter(|dev| dev.kind == kind).count() as u32;
        return Some(MediaDevices {
            audio_inputs: count("audioinput").max(1),
            audio_outputs: count("audiooutput").max(1),
            video_inputs: count("videoinput").max(1),
            labelled: specs,
        });
    }
    None
}

/// The ports a literal ports flag names: `block:80,81` or `80,81`.
pub(super) fn parse_ports(raw: &str) -> Option<Vec<u16>> {
    let lower = raw.trim().to_ascii_lowercase();
    let list = lower.strip_prefix("block:").unwrap_or(&lower);
    let ports: Vec<u16> = list
        .split(',')
        .filter_map(|part| part.trim().parse().ok())
        .collect();
    (!ports.is_empty()).then_some(ports)
}

pub(super) fn parse_proxy_url(raw: &str) -> Option<evasion_fp::ProxyConfig> {
    const DEFAULT_SOCKS5_PROXY_PORT: u16 = 1080;
    const DEFAULT_HTTP_PROXY_PORT: u16 = 8080;

    let parsed = url::Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "socks5" | "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_string();
    // Strip IPv6 brackets because `url::Url` keeps them while downstream proxy consumers expect bare addresses.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .map(String::from)
        .unwrap_or(host);
    let port = parsed.port().unwrap_or(match scheme {
        "socks5" => DEFAULT_SOCKS5_PROXY_PORT,
        _ => DEFAULT_HTTP_PROXY_PORT,
    });
    let username = Some(parsed.username().to_string()).filter(|user| !user.is_empty());
    let password = parsed.password().map(ToOwned::to_owned);
    Some(evasion_fp::ProxyConfig {
        r#type: scheme.to_string(),
        host,
        port,
        username,
        password,
        save_traffic: false,
    })
}

/// The addresses a literal WebRTC flag names: `public:1.2.3.4|local:10.0.0.2`.
pub(super) fn parse_webrtc_addresses(raw: &str) -> Option<WebRtcAddresses> {
    let mut addresses = WebRtcAddresses::default();
    for entry in raw.split('|') {
        let mut parts = entry.splitn(2, ':');
        let key = parts.next().unwrap_or("").trim().to_lowercase();
        let value = parts.next().unwrap_or("").trim();
        let value = value
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(value);
        match key.as_str() {
            "public" => addresses.public_ip = Some(value.to_string()),
            "local" => addresses.local_ip = Some(value.to_string()),
            _ => {}
        }
    }
    (addresses.public_ip.is_some() || addresses.local_ip.is_some()).then_some(addresses)
}

/// A seed that belongs to the profile, so what is drawn for it is the same on
/// every launch: the 64-bit FNV-1a hash of its folder and its name.
pub(super) fn profile_seed(folder_id: &str, name: &str) -> u64 {
    const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;
    folder_id
        .bytes()
        .chain(std::iter::once(0))
        .chain(name.bytes())
        .fold(FNV1A_OFFSET_BASIS, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(FNV1A_PRIME)
        })
}
