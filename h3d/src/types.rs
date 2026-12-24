use std::fmt;
use std::net::{AddrParseError, IpAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The phantom profile used when none is named: the newest Chrome macOS capture `phantom-profile`
/// ships (Chrome 158). A Chrome 159 request resolves to it until a 159 capture is published.
pub(crate) const DEFAULT_PROFILE: &str = "chrome-158-macos";

/// Default RFC 9298 path template appended to bare `connect-udp://host:port` endpoints.
pub(crate) const DEFAULT_MASQUE_PATH: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";

/// Request header template category selected on the command line or per request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum RequestKind {
    #[default]
    Navigation,
    Subresource,
}

#[derive(Debug)]
pub(crate) enum H3dError {
    Profile {
        selector: String,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    Proxy {
        context: &'static str,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    Resolve {
        spec: String,
        source: AddrParseError,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    ClientBuild(Box<dyn std::error::Error + Send + Sync>),
    Message(String),
}

impl fmt::Display for H3dError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile { selector, source } => write!(f, "profile {selector}: {source}"),
            Self::Proxy { context, source } => write!(f, "{context}: {source}"),
            Self::Resolve { spec, source } => write!(f, "--resolve {spec}: {source}"),
            Self::Io { path, source } => write!(f, "cannot read {}: {source}", path.display()),
            Self::ClientBuild(source) => fmt::Display::fmt(source, f),
            Self::Message(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for H3dError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Profile { source, .. }
            | Self::Proxy { source, .. }
            | Self::ClientBuild(source) => Some(&**source),
            Self::Resolve { source, .. } => Some(source),
            Self::Io { source, .. } => Some(source),
            Self::Message(_) => None,
        }
    }
}

impl H3dError {
    pub(crate) fn profile(
        selector: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Profile {
            selector: selector.into(),
            source: Box::new(source),
        }
    }

    pub(crate) fn proxy(
        context: &'static str,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Proxy {
            context,
            source: Box::new(source),
        }
    }
}

impl RequestKind {
    pub(crate) fn parse(value: &str) -> Result<Self, H3dError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "navigation" => Ok(Self::Navigation),
            "subresource" => Ok(Self::Subresource),
            other => Err(H3dError::Message(format!(
                "--request-kind {other}: expected navigation or subresource"
            ))),
        }
    }
}

/// CLI action parsed from `std::env::args()`.
#[derive(Clone, Debug)]
pub(crate) enum CliAction {
    Run(Options),
    Version,
    ListProfiles,
}

/// The command line, parsed.
#[derive(Clone, Debug)]
pub(crate) struct Options {
    pub(crate) profile: String,
    pub(crate) request_kind: RequestKind,
    pub(crate) root_cert_der: Option<PathBuf>,
    pub(crate) resolve: Vec<(String, IpAddr)>,
    pub(crate) proxy: Option<String>,
}

/// One request line.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) id: u64,
    #[serde(default)]
    pub(crate) method: Option<String>,
    #[serde(default)]
    pub(crate) url: Option<String>,
    #[serde(default)]
    pub(crate) headers: Vec<(String, String)>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(crate) proxy: Option<String>,
    #[serde(default, rename = "request_kind")]
    pub(crate) kind: Option<String>,
    #[serde(default)]
    pub(crate) command: Option<String>,
}

/// One answer line.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum Answer {
    Response {
        id: u64,
        status: u16,
        protocol: String,
        headers: Vec<(String, String)>,
        body: String,
    },
    Failure {
        id: Option<u64>,
        error: Failure,
    },
}

/// Why a request got no response.
#[derive(Debug, Serialize)]
pub(crate) struct Failure {
    /// `request` (the line or route could not be used), `send` (phantom failed), `timeout` or `body`.
    pub(crate) kind: &'static str,
    pub(crate) message: String,
}

impl Answer {
    pub(crate) fn failure(id: Option<u64>, kind: &'static str, message: impl Into<String>) -> Self {
        Answer::Failure {
            id,
            error: Failure {
                kind,
                message: message.into(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserFamily {
    Chrome,
    Edge,
    Firefox,
    Brave,
    Opera,
    Safari,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlatformKind {
    Macos,
    Windows,
    Linux,
    Android,
    Ios,
}

impl PlatformKind {
    pub(crate) const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }
}

pub(crate) struct CatalogEntry {
    pub(crate) selector: &'static str,
    pub(crate) browser: BrowserFamily,
    pub(crate) major: u32,
    pub(crate) platform: PlatformKind,
    pub(crate) intel_mac: bool,
}
