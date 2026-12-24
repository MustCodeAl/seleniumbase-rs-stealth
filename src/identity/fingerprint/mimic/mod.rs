//! Browser, machine, place and rendering specimens a fingerprint setting may mimic.
//!
//! A [`Specimen`] names a real browser release, device model, locale or recorded
//! output bundle. Settings in a [`Fingerprint`](crate::identity::Fingerprint) can mimic a specimen
//! using [`Spoof::Mimic`](crate::identity::fingerprint::spoof::Spoof::Mimic).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

mod metadata;
mod recording;
mod specimens;

pub use self::metadata::{Provenance, UnknownSpecimen};
pub use self::recording::RecordedRendering;
#[cfg(feature = "test-util")]
pub use self::recording::recording_script;
pub use self::specimens::{Build, Machine, Place, Rendering};

/// What a `Spoof::Mimic` names: one real browser build, machine, place or rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Specimen {
    /// A browser release on one system family.
    Build(Build),
    /// A device model or graphics adapter.
    Machine(Machine),
    /// A locale with its city and time zone.
    Place(Place),
    /// One build on one machine, recorded.
    Rendering(Rendering),
}

fn unknown_specimen(name: &str) -> UnknownSpecimen {
    let mut lines = vec![
        format!("there is no build, machine, place or rendering called \"{name}\";"),
        format!(
            "builds: {}",
            Build::all()
                .map(|b| b.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!(
            "machines: {}",
            Machine::all()
                .map(|m| m.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!(
            "places: {}",
            Place::all()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ];
    let renderings: Vec<_> = Rendering::all().map(|r| r.name()).collect();
    if !renderings.is_empty() {
        lines.push(format!("renderings: {}", renderings.join(", ")));
    }
    UnknownSpecimen::untyped(name, lines.join("\n"))
}

impl Specimen {
    /// Looks up any specimen by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` matches no known build, machine, place or rendering.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        if let Ok(build) = Build::named(name) {
            return Ok(Self::Build(build));
        }
        if let Ok(machine) = Machine::named(name) {
            return Ok(Self::Machine(machine));
        }
        if let Ok(place) = Place::named(name) {
            return Ok(Self::Place(place));
        }
        if let Ok(rendering) = Rendering::named(name) {
            return Ok(Self::Rendering(rendering));
        }
        Err(unknown_specimen(name))
    }

    /// Every known specimen: builds, machines, places and renderings.
    pub fn all() -> impl Iterator<Item = Self> {
        Build::all()
            .map(Self::Build)
            .chain(Machine::all().map(Self::Machine))
            .chain(Place::all().map(Self::Place))
            .chain(Rendering::all().map(Self::Rendering))
    }

    /// The name of this specimen, in lower case with hyphens.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Build(build) => build.name(),
            Self::Machine(machine) => machine.name(),
            Self::Place(place) => place.name(),
            Self::Rendering(rendering) => rendering.name(),
        }
    }

    /// The kind of specimen: `"build"`, `"machine"`, `"place"` or `"rendering"`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Build(_) => "build",
            Self::Machine(_) => "machine",
            Self::Place(_) => "place",
            Self::Rendering(_) => "rendering",
        }
    }
}

impl From<Build> for Specimen {
    fn from(b: Build) -> Self {
        Self::Build(b)
    }
}

impl From<Machine> for Specimen {
    fn from(m: Machine) -> Self {
        Self::Machine(m)
    }
}

impl From<Place> for Specimen {
    fn from(p: Place) -> Self {
        Self::Place(p)
    }
}

impl From<Rendering> for Specimen {
    fn from(r: Rendering) -> Self {
        Self::Rendering(r)
    }
}

impl fmt::Display for Specimen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Specimen {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Serialize for Specimen {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Specimen {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::named(&text).map_err(serde::de::Error::custom)
    }
}

/// The settings a specimen of each kind records, in file order.
#[cfg(test)]
pub(crate) fn settings_of(specimen: Specimen) -> &'static [&'static str] {
    match specimen {
        Specimen::Build(_) => &[
            "user_agent",
            "platform",
            "vendor",
            "product_sub",
            "app_version",
            "connection",
            "client_hints",
        ],
        Specimen::Machine(_) => &[
            "platform",
            "hardware_concurrency",
            "device_memory",
            "max_touch_points",
            "screen",
            "avail_screen",
            "pixel_ratio",
            "color_depth",
            "webgl",
            "media_devices",
            "fonts",
            "battery",
            "speech_voices",
            "bluetooth",
        ],
        Specimen::Place(_) => &[
            "locale",
            "languages",
            "accept_languages",
            "timezone",
            "geolocation",
        ],
        Specimen::Rendering(_) => &[
            "user_agent",
            "platform",
            "hardware_concurrency",
            "device_memory",
            "max_touch_points",
            "vendor",
            "product_sub",
            "app_version",
            "screen",
            "avail_screen",
            "pixel_ratio",
            "color_depth",
            "webgl",
            "webgl_output",
            "media_devices",
            "fonts",
            "canvas",
            "audio",
            "battery",
            "connection",
            "speech_voices",
            "bluetooth",
            "client_hints",
        ],
    }
}

/// The kinds a setting can mimic; empty for proxy, webrtc, oscpu and build_id.
pub(crate) fn takes(setting: &str) -> &'static [&'static str] {
    match setting {
        "user_agent" | "app_version" | "vendor" | "product_sub" | "client_hints" | "connection" => {
            &["build", "rendering"]
        }
        "platform" => &["build", "machine", "rendering"],
        "hardware_concurrency"
        | "device_memory"
        | "max_touch_points"
        | "screen"
        | "avail_screen"
        | "pixel_ratio"
        | "color_depth"
        | "webgl"
        | "fonts"
        | "media_devices"
        | "speech_voices"
        | "battery"
        | "bluetooth" => &["machine", "rendering"],
        "locale" | "languages" | "accept_languages" | "timezone" | "geolocation" => &["place"],
        "webgl_output" | "canvas" | "audio" => &["rendering"],
        _ => &[],
    }
}
