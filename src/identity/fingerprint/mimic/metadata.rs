use serde::{Deserialize, Serialize};

/// Where a recorded rendering comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// The date the recording was taken, ISO 8601.
    pub recorded: String,
    /// The test or binary that recorded the output.
    pub tool: String,
    /// The browser and its full version.
    pub browser: String,
    /// Whether the browser ran headless.
    pub headless: bool,
    /// The host operating system and hardware model.
    pub host: String,
}

/// A specimen name this version does not know.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct UnknownSpecimen {
    name: String,
    kind: Option<&'static str>,
    message: String,
}

impl UnknownSpecimen {
    /// The unknown name that was looked up.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The kind of specimen that was asked for, or `None` if looked up through
    /// [`Specimen::named`](super::Specimen::named).
    #[must_use]
    pub fn kind(&self) -> Option<&'static str> {
        self.kind
    }

    pub(super) fn untyped(name: &str, message: String) -> Self {
        Self {
            name: name.to_owned(),
            kind: None,
            message,
        }
    }

    pub(crate) fn for_kind(
        name: &str,
        kind: &'static str,
        candidates: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        let list: Vec<&'static str> = candidates.into_iter().collect();
        let plural = match kind {
            "build" => "builds",
            "machine" => "machines",
            "place" => "places",
            "rendering" => "renderings",
            other => other,
        };
        let message = format!(
            "there is no {kind} called \"{name}\"; the {plural} are: {}",
            list.join(", ")
        );
        Self {
            name: name.to_owned(),
            kind: Some(kind),
            message,
        }
    }
}

impl From<UnknownSpecimen> for seleniumbase_rs::error::SeleniumBaseError {
    fn from(err: UnknownSpecimen) -> Self {
        Self::invalid_config(err.to_string())
    }
}
