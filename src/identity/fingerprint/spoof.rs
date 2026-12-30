//! The five states of one fingerprint setting.
//!
//! A [`Fingerprint`](crate::identity::fingerprint::Fingerprint) setting is not
//! a value plus a flag that says whether to use it. It is one [`Spoof`], and the
//! state says everything: leave the browser's own value, draw a random one, use
//! this one, mimic a named specimen, or turn the API off.
//!
//! # Examples
//!
//! ```
//! use seleniumbase_rs_stealth::identity::fingerprint::spoof::Spoof;
//!
//! // A plain value is `Value`, so passing one is all the intent there is.
//! let zone: Spoof<String> = "Europe/Berlin".into();
//! assert_eq!(zone.as_str(), Some("Europe/Berlin"));
//!
//! // The other states are named.
//! assert!(Spoof::<String>::default().is_natural());
//! assert!(Spoof::<String>::Random.is_random());
//! assert!(Spoof::<String>::Off.is_off());
//! ```

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::ClientHints;
use super::mimic::Specimen;
use super::settings::{
    Geolocation, KeyboardLayout, MediaDeviceSpec, MediaDevices, ScreenSize, WebGl, WebRtcAddresses,
};

/// One fingerprint setting: what the browser should report for it.
///
/// `Random` is resolved when a fingerprint is built (see
/// [`FingerprintBuilder::build`](crate::identity::fingerprint::FingerprintBuilder::build)),
/// so a built fingerprint holds `Natural`, `Value` or `Off`.
///
/// In JSON a `Spoof` is `"natural"`, `"random"`, `"off"` or the value itself;
/// `null` reads as `Natural`. For a string setting, those three words are
/// reserved: a value spelled like one of them reads as the keyword.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Spoof<T> {
    /// The browser's own value, left alone. This is the default.
    Natural,
    /// A random valid value, coherent with the rest of the fingerprint (same
    /// operating system, region and locale), drawn from the builder's seed.
    Random,
    /// Exactly this value.
    Value(T),
    /// What the named real build, machine, place or rendering shows. `build()` reads the value
    /// from the catalogue; the fingerprint keeps the name (`Fingerprint::mimic_of`).
    Mimic(Specimen),
    /// The API is turned off: unavailable, or denied. Only some settings have
    /// an off state; building a fingerprint with `Off` on any other is an error
    /// that names the setting.
    Off,
}

/// The default is [`Natural`](Spoof::Natural), whatever `T` is.
impl<T> Default for Spoof<T> {
    fn default() -> Self {
        Self::Natural
    }
}

impl<T> Spoof<T> {
    /// Whether this is [`Natural`](Spoof::Natural): the browser's own value.
    #[must_use]
    pub const fn is_natural(&self) -> bool {
        matches!(self, Self::Natural)
    }

    /// Whether this is [`Random`](Spoof::Random).
    #[must_use]
    pub const fn is_random(&self) -> bool {
        matches!(self, Self::Random)
    }

    /// Whether this is [`Value`](Spoof::Value).
    #[must_use]
    pub const fn is_value(&self) -> bool {
        matches!(self, Self::Value(_))
    }

    /// Whether this is [`Mimic`](Spoof::Mimic).
    #[must_use]
    pub const fn is_mimic(&self) -> bool {
        matches!(self, Self::Mimic(_))
    }

    /// The specimen, if this is a [`Mimic`](Spoof::Mimic).
    #[must_use]
    pub const fn specimen(&self) -> Option<Specimen> {
        match self {
            Self::Mimic(specimen) => Some(*specimen),
            _ => None,
        }
    }

    /// The `Mimic` state of `specimen`: `Spoof::mimic(Machine::named("macbook-13-m1")?)`.
    #[must_use]
    pub fn mimic(specimen: impl Into<Specimen>) -> Self {
        Self::Mimic(specimen.into())
    }

    /// Whether this is [`Off`](Spoof::Off).
    #[must_use]
    pub const fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    /// Whether the setting changes anything: every state but `Natural`.
    #[must_use]
    pub const fn is_set(&self) -> bool {
        !self.is_natural()
    }

    /// The value, if this is a [`Value`](Spoof::Value).
    #[must_use]
    pub const fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            _ => None,
        }
    }

    /// The value by move, if this is a [`Value`](Spoof::Value).
    #[must_use]
    pub fn into_value(self) -> Option<T> {
        match self {
            Self::Value(value) => Some(value),
            _ => None,
        }
    }

    /// The same state, borrowing the value.
    #[must_use]
    pub const fn as_ref(&self) -> Spoof<&T> {
        match self {
            Self::Natural => Spoof::Natural,
            Self::Random => Spoof::Random,
            Self::Value(value) => Spoof::Value(value),
            Self::Mimic(specimen) => Spoof::Mimic(*specimen),
            Self::Off => Spoof::Off,
        }
    }

    /// The same state with the value mapped through `transform`.
    pub fn map<U>(self, transform: impl FnOnce(T) -> U) -> Spoof<U> {
        match self {
            Self::Natural => Spoof::Natural,
            Self::Random => Spoof::Random,
            Self::Value(value) => Spoof::Value(transform(value)),
            Self::Mimic(specimen) => Spoof::Mimic(specimen),
            Self::Off => Spoof::Off,
        }
    }

    /// The word for the state without a value, or `None` for a value.
    pub(crate) const fn word(&self) -> Option<&'static str> {
        match self {
            Self::Natural => Some("natural"),
            Self::Random => Some("random"),
            Self::Off => Some("off"),
            Self::Value(_) | Self::Mimic(_) => None,
        }
    }
}

impl Spoof<String> {
    /// The value as text, if this is a [`Value`](Spoof::Value).
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        self.value().map(String::as_str)
    }
}

/// A plain value is the intent to use it.
impl<T> From<T> for Spoof<T> {
    fn from(value: T) -> Self {
        Self::Value(value)
    }
}

impl From<&str> for Spoof<String> {
    fn from(value: &str) -> Self {
        Self::Value(value.to_owned())
    }
}

impl From<&String> for Spoof<String> {
    fn from(value: &String) -> Self {
        Self::Value(value.clone())
    }
}

impl From<Cow<'_, str>> for Spoof<String> {
    fn from(value: Cow<'_, str>) -> Self {
        Self::Value(value.into_owned())
    }
}

impl From<Option<String>> for Spoof<String> {
    fn from(value: Option<String>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<&str>> for Spoof<String> {
    fn from(value: Option<&str>) -> Self {
        value.map_or(Self::Natural, |text| Self::Value(text.to_owned()))
    }
}

impl From<Option<&String>> for Spoof<String> {
    fn from(value: Option<&String>) -> Self {
        value.map_or(Self::Natural, |text| Self::Value(text.clone()))
    }
}

impl From<Option<Cow<'_, str>>> for Spoof<String> {
    fn from(value: Option<Cow<'_, str>>) -> Self {
        value.map_or(Self::Natural, |text| Self::Value(text.into_owned()))
    }
}

impl From<Option<u32>> for Spoof<u32> {
    fn from(value: Option<u32>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<f64>> for Spoof<f64> {
    fn from(value: Option<f64>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<bool>> for Spoof<bool> {
    fn from(value: Option<bool>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<KeyboardLayout>> for Spoof<KeyboardLayout> {
    fn from(value: Option<KeyboardLayout>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<ClientHints>> for Spoof<ClientHints> {
    fn from(value: Option<ClientHints>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Vec<&str>> for Spoof<Vec<String>> {
    fn from(values: Vec<&str>) -> Self {
        Self::Value(values.into_iter().map(str::to_owned).collect())
    }
}

impl From<&[&str]> for Spoof<Vec<String>> {
    fn from(values: &[&str]) -> Self {
        Self::Value(values.iter().map(|value| (*value).to_owned()).collect())
    }
}

impl From<&[String]> for Spoof<Vec<String>> {
    fn from(values: &[String]) -> Self {
        Self::Value(values.to_vec())
    }
}

impl<const N: usize> From<[&str; N]> for Spoof<Vec<String>> {
    fn from(values: [&str; N]) -> Self {
        Self::Value(values.into_iter().map(str::to_owned).collect())
    }
}

impl<T: Serialize> Serialize for Spoof<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Mimic(specimen) => {
                use serde::ser::SerializeMap;
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("mimic", specimen.name())?;
                map.end()
            }
            other => serializer.serialize_str(other.word().unwrap_or("natural")),
        }
    }
}

/// The JSON Schema of a setting: a keyword, `null`, or the value. Only the library's
/// own tests write schemas (see `evasion::fingerprint::schema`).
#[cfg(test)]
impl<T: schemars::JsonSchema> schemars::JsonSchema for Spoof<T> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        format!("Spoof_{}", T::schema_name()).into()
    }

    fn schema_id() -> Cow<'static, str> {
        format!("{}::Spoof<{}>", module_path!(), T::schema_id()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "string", "enum": ["natural", "random", "off"] },
                { "type": "null" },
                {
                    "type": "object",
                    "properties": {
                        "mimic": { "type": "string" }
                    },
                    "required": ["mimic"],
                    "additionalProperties": false
                },
                generator.subschema_for::<T>()
            ]
        })
    }
}

/// A keyword of the JSON form.
enum Word {
    Natural,
    Random,
    Off,
}

impl<'de> Deserialize<'de> for Word {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        match text.to_ascii_lowercase().as_str() {
            "natural" => Ok(Self::Natural),
            "random" => Ok(Self::Random),
            "off" => Ok(Self::Off),
            _ => Err(serde::de::Error::custom("not a spoof keyword")),
        }
    }
}

struct MimicName {
    mimic: String,
}

impl<'de> Deserialize<'de> for MimicName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MimicVisitor;

        impl<'de> serde::de::Visitor<'de> for MimicVisitor {
            type Value = MimicName;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map with a single 'mimic' key")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut access: M,
            ) -> Result<MimicName, M::Error> {
                let mut mimic = None;
                while let Some((key, val)) = access.next_entry::<String, String>()? {
                    if key == "mimic" {
                        mimic = Some(val);
                    } else {
                        return Err(serde::de::Error::unknown_field(&key, &["mimic"]));
                    }
                }
                let mimic = mimic.ok_or_else(|| serde::de::Error::missing_field("mimic"))?;
                Ok(MimicName { mimic })
            }
        }

        deserializer.deserialize_map(MimicVisitor)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Spoof<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire<T> {
            Word(Word),
            Mimic(MimicName),
            Value(T),
        }
        Ok(match Option::<Wire<T>>::deserialize(deserializer)? {
            None | Some(Wire::Word(Word::Natural)) => Self::Natural,
            Some(Wire::Word(Word::Random)) => Self::Random,
            Some(Wire::Word(Word::Off)) => Self::Off,
            Some(Wire::Mimic(MimicName { mimic })) => {
                Self::Mimic(Specimen::named(&mimic).map_err(serde::de::Error::custom)?)
            }
            Some(Wire::Value(value)) => Self::Value(value),
        })
    }
}

impl From<(u32, u32)> for Spoof<ScreenSize> {
    fn from(size: (u32, u32)) -> Self {
        Self::Value(size.into())
    }
}

impl From<(f64, f64)> for Spoof<Geolocation> {
    fn from(position: (f64, f64)) -> Self {
        Self::Value(position.into())
    }
}

impl<V: Into<String>, R: Into<String>> From<(V, R)> for Spoof<WebGl> {
    fn from(strings: (V, R)) -> Self {
        Self::Value(strings.into())
    }
}

impl<P: Into<String>, L: Into<String>> From<(P, L)> for Spoof<WebRtcAddresses> {
    fn from(addresses: (P, L)) -> Self {
        Self::Value(addresses.into())
    }
}

impl From<(u32, u32, u32)> for Spoof<MediaDevices> {
    fn from(counts: (u32, u32, u32)) -> Self {
        Self::Value(counts.into())
    }
}

impl From<Vec<MediaDeviceSpec>> for Spoof<MediaDevices> {
    fn from(devices: Vec<MediaDeviceSpec>) -> Self {
        Self::Value(MediaDevices::labelled(devices))
    }
}

impl From<Option<ScreenSize>> for Spoof<ScreenSize> {
    fn from(value: Option<ScreenSize>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<Geolocation>> for Spoof<Geolocation> {
    fn from(value: Option<Geolocation>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<WebGl>> for Spoof<WebGl> {
    fn from(value: Option<WebGl>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<WebRtcAddresses>> for Spoof<WebRtcAddresses> {
    fn from(value: Option<WebRtcAddresses>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

impl From<Option<MediaDevices>> for Spoof<MediaDevices> {
    fn from(value: Option<MediaDevices>) -> Self {
        value.map_or(Self::Natural, Self::Value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_is_natural_until_it_is_told_otherwise() {
        let setting: Spoof<u32> = Spoof::default();

        assert!(setting.is_natural());
        assert!(!setting.is_set());
        assert_eq!(setting.value(), None);
    }

    #[test]
    fn a_plain_value_is_the_intent_to_use_it() {
        let cores: Spoof<u32> = 8.into();
        let zone: Spoof<String> = "Europe/Berlin".into();
        let owned: Spoof<String> = String::from("Asia/Tokyo").into();
        let fonts: Spoof<Vec<String>> = ["Arial", "Calibri"].into();

        assert_eq!(cores, Spoof::Value(8));
        assert_eq!(zone.as_str(), Some("Europe/Berlin"));
        assert_eq!(owned.as_str(), Some("Asia/Tokyo"));
        assert_eq!(fonts.value().map(Vec::len), Some(2));
        assert!(cores.is_set() && cores.is_value());
    }

    #[test]
    fn the_five_states_are_told_apart() {
        let specimen = Specimen::named("macbook-13-m1").expect("shipped specimen exists");
        let states: [Spoof<u32>; 5] = [
            Spoof::Natural,
            Spoof::Random,
            Spoof::Value(1),
            Spoof::Mimic(specimen),
            Spoof::Off,
        ];

        let kinds: Vec<_> = states
            .iter()
            .map(|s| {
                (
                    s.is_natural(),
                    s.is_random(),
                    s.is_value(),
                    s.is_mimic(),
                    s.is_off(),
                )
            })
            .collect();

        assert_eq!(
            kinds,
            vec![
                (true, false, false, false, false),
                (false, true, false, false, false),
                (false, false, true, false, false),
                (false, false, false, true, false),
                (false, false, false, false, true),
            ]
        );
        assert_eq!(
            states.iter().map(Spoof::is_set).collect::<Vec<_>>(),
            vec![false, true, true, true, true]
        );
        assert_eq!(states[3].specimen(), Some(specimen));
        assert_eq!(states[2].specimen(), None);
    }

    #[test]
    fn map_keeps_the_state_and_changes_the_value() {
        assert_eq!(Spoof::Value(2).map(|n| n * 2), Spoof::Value(4));
        assert_eq!(Spoof::<u32>::Off.map(|n| n * 2), Spoof::Off);
        assert_eq!(Spoof::Value(3).as_ref(), Spoof::Value(&3));
        assert_eq!(Spoof::Value(3).into_value(), Some(3));
        assert_eq!(Spoof::<u32>::Random.into_value(), None);
    }

    #[test]
    fn map_and_as_ref_keep_a_mimic() {
        let specimen = Specimen::named("macbook-13-m1").expect("shipped specimen exists");
        let mimic = Spoof::<u32>::mimic(specimen);
        assert_eq!(mimic.clone().map(|n| n * 2), Spoof::<u32>::mimic(specimen));
        assert_eq!(mimic.as_ref(), Spoof::<&u32>::mimic(specimen));
        assert_eq!(mimic.specimen(), Some(specimen));
        assert!(mimic.is_mimic());
        assert_eq!(mimic.into_value(), None);
    }

    #[test]
    fn json_writes_a_mimic_as_an_object_with_the_name() {
        let specimen = Specimen::named("macbook-13-m1").expect("shipped specimen exists");
        let mimic = Spoof::<String>::mimic(specimen);
        let json = serde_json::to_string(&mimic).expect("value serializes to JSON string");
        assert_eq!(json, r#"{"mimic":"macbook-13-m1"}"#);
    }

    #[test]
    fn json_reads_a_mimic_object_and_refuses_an_unknown_name_with_the_names() {
        let read: Spoof<String> = serde_json::from_str(r#"{"mimic":"macbook-13-m1"}"#)
            .expect("valid test JSON deserializes");
        assert_eq!(
            read,
            Spoof::mimic(Specimen::named("macbook-13-m1").expect("shipped specimen exists"))
        );

        let err = serde_json::from_str::<Spoof<String>>(r#"{"mimic":"unknown-specimen"}"#)
            .expect_err("invalid spoof JSON is rejected");
        assert!(err.to_string().contains(
            "there is no build, machine, place or rendering called \"unknown-specimen\""
        ));
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct DummySetting {
        mimic: String,
        other: Option<u32>,
    }

    #[test]
    fn a_mimic_object_is_never_read_as_a_value_of_an_object_setting() {
        let read: Spoof<DummySetting> = serde_json::from_str(r#"{"mimic":"macbook-13-m1"}"#)
            .expect("valid test JSON deserializes");
        assert!(read.is_mimic());
        assert_eq!(
            read.specimen(),
            Some(Specimen::named("macbook-13-m1").expect("shipped specimen exists"))
        );
    }

    #[test]
    fn json_writes_a_keyword_or_the_value() {
        let natural = serde_json::to_string(&Spoof::<String>::Natural)
            .expect("value serializes to JSON string");
        let random = serde_json::to_string(&Spoof::<String>::Random)
            .expect("value serializes to JSON string");
        let off =
            serde_json::to_string(&Spoof::<String>::Off).expect("value serializes to JSON string");
        let value = serde_json::to_string(&Spoof::Value("Europe/Berlin".to_owned()))
            .expect("value serializes to JSON string");
        let pair = serde_json::to_string(&Spoof::Value(vec![1, 2]))
            .expect("value serializes to JSON string");

        assert_eq!(natural, r#""natural""#);
        assert_eq!(random, r#""random""#);
        assert_eq!(off, r#""off""#);
        assert_eq!(value, r#""Europe/Berlin""#);
        assert_eq!(pair, "[1,2]");
    }

    #[test]
    fn json_reads_a_keyword_in_any_case_or_the_value_or_null() {
        let read = |text: &str| {
            serde_json::from_str::<Spoof<String>>(text).expect("valid test JSON deserializes")
        };

        assert_eq!(read(r#""natural""#), Spoof::Natural);
        assert_eq!(read(r#""Random""#), Spoof::Random);
        assert_eq!(read(r#""OFF""#), Spoof::Off);
        assert_eq!(read("null"), Spoof::Natural);
        assert_eq!(
            read(r#""Europe/Berlin""#),
            Spoof::Value("Europe/Berlin".into())
        );
    }

    #[test]
    fn json_reads_numbers_lists_and_objects_as_values() {
        let cores: Spoof<u32> = serde_json::from_str("8").expect("valid test JSON deserializes");
        let ratio: Spoof<f64> = serde_json::from_str("2.5").expect("valid test JSON deserializes");
        let fonts: Spoof<Vec<String>> =
            serde_json::from_str(r#"["Arial"]"#).expect("valid test JSON deserializes");
        let none: Spoof<Vec<String>> =
            serde_json::from_str(r#""off""#).expect("valid test JSON deserializes");

        assert_eq!(cores, Spoof::Value(8));
        assert_eq!(ratio, Spoof::Value(2.5));
        assert_eq!(fonts, Spoof::Value(vec!["Arial".to_owned()]));
        assert_eq!(none, Spoof::Off);
    }

    #[test]
    fn json_round_trips_every_state() {
        for state in [
            Spoof::Natural,
            Spoof::Random,
            Spoof::Value("x".to_owned()),
            Spoof::mimic(Specimen::named("macbook-13-m1").expect("shipped specimen exists")),
            Spoof::Off,
        ] {
            let text = serde_json::to_string(&state).expect("value serializes to JSON string");
            assert_eq!(
                serde_json::from_str::<Spoof<String>>(&text).expect("valid test JSON deserializes"),
                state
            );
        }
    }

    #[test]
    fn a_string_that_is_not_a_keyword_is_never_mistaken_for_one() {
        let read: Spoof<String> =
            serde_json::from_str(r#""offline""#).expect("valid test JSON deserializes");

        assert_eq!(read, Spoof::Value("offline".into()));
    }

    #[test]
    fn a_tuple_is_the_value_of_the_setting_it_names() {
        let screen: Spoof<ScreenSize> = (1920, 1080).into();
        let place: Spoof<Geolocation> = (52.52, 13.405).into();
        let gl: Spoof<WebGl> = ("Vendor", "Renderer").into();
        let rtc: Spoof<WebRtcAddresses> = ("203.0.113.9", "10.0.0.2").into();
        let devices: Spoof<MediaDevices> = (1, 2, 3).into();

        assert_eq!(screen, Spoof::Value(ScreenSize::new(1920, 1080)));
        assert_eq!(place.value().map(|p| p.latitude), Some(52.52));
        assert_eq!(
            gl.value().and_then(|g| g.renderer.as_deref()),
            Some("Renderer")
        );
        assert_eq!(
            rtc.value().and_then(|a| a.public_ip.as_deref()),
            Some("203.0.113.9")
        );
        assert_eq!(devices.value().map(|d| d.video_inputs), Some(3));
    }

    #[test]
    fn json_leaves_out_the_parts_that_are_absent() {
        let text = serde_json::to_string(&Spoof::Value(Geolocation::new(1.0, 2.0)))
            .expect("value serializes to JSON string");
        let gl = serde_json::to_string(&Spoof::Value(WebGl::renderer_only("R")))
            .expect("value serializes to JSON string");

        assert_eq!(text, r#"{"latitude":1.0,"longitude":2.0}"#);
        assert_eq!(gl, r#"{"renderer":"R"}"#);
    }

    #[test]
    fn json_reads_a_keyword_or_the_value_for_a_compound_setting() {
        let off: Spoof<Geolocation> =
            serde_json::from_str(r#""off""#).expect("valid test JSON deserializes");
        let place: Spoof<Geolocation> = serde_json::from_str(r#"{"latitude":1.0,"longitude":2.0}"#)
            .expect("valid test JSON deserializes");
        let size: Spoof<ScreenSize> = serde_json::from_str(r#"{"width":800,"height":600}"#)
            .expect("valid test JSON deserializes");

        assert_eq!(off, Spoof::Off);
        assert_eq!(place, Spoof::Value(Geolocation::new(1.0, 2.0)));
        assert_eq!(size, Spoof::Value(ScreenSize::new(800, 600)));
    }

    #[test]
    fn option_and_slice_values_convert_cleanly_into_spoof() {
        use crate::identity::fingerprint::{
            Fingerprint, OsType,
            randomize::{firefox_user_agent, gecko_build_id, gecko_oscpu},
        };

        let fp = Fingerprint::builder()
            .os_type(OsType::Windows)
            .user_agent(firefox_user_agent(OsType::Windows, 128))
            .oscpu(gecko_oscpu(OsType::Windows))
            .build_id(gecko_build_id())
            .build()
            .expect("valid fingerprint builds");
        assert_eq!(fp.oscpu().as_str(), Some("Windows NT 10.0; Win64; x64"));

        let ios_oscpu: Spoof<String> = gecko_oscpu(OsType::Ios).into();
        assert!(ios_oscpu.is_natural());

        let fonts: Spoof<Vec<String>> = ["Arial", "Helvetica"].as_slice().into();
        assert_eq!(
            fonts,
            Spoof::Value(vec!["Arial".to_owned(), "Helvetica".to_owned()])
        );
        let cores: Spoof<u32> = Some(8).into();
        assert_eq!(cores, Spoof::Value(8));
        let natural_cores: Spoof<u32> = None.into();
        assert!(natural_cores.is_natural());
    }
}
