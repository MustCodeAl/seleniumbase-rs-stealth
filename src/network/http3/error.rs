//! Error and environment constants for the `sbrs-h3d` HTTP/3 client layer.

use std::path::PathBuf;

/// The environment variable that names the helper program; without it, `sbrs-h3d` is looked up
/// on the `PATH`.
pub const HELPER_VAR: &str = "SBRS_H3D";

/// Why an HTTP/3 request got no response.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Http3Error {
    /// The helper program could not be started.
    #[error(
        "the HTTP/3 helper {} could not be started ({source}); install it with \
         `cargo install --path h3d` or name it in {HELPER_VAR}",
        program.display()
    )]
    HelperMissing {
        /// The program that was tried.
        program: PathBuf,
        /// What starting it said.
        source: std::io::Error,
    },
    /// The helper ended, so it can take no more requests.
    #[error("the HTTP/3 helper ended")]
    HelperEnded,
    /// Writing to or reading from the helper failed.
    #[error("talking to the HTTP/3 helper failed: {0}")]
    Io(#[from] std::io::Error),
    /// The helper answered something that is not an answer to this request.
    #[error("the HTTP/3 helper answered something unexpected: {0}")]
    Reply(String),
    /// Serializing a request or decoding a reply line as JSON failed.
    #[error("JSON codec failed for HTTP/3 helper: {0}")]
    Json(#[from] serde_json::Error),
    /// Decoding a base64 response body failed.
    #[error("the response body from the HTTP/3 helper is not base64: {0}")]
    Base64(#[from] base64::DecodeError),
    /// The helper could not send the request, or got no response.
    #[error("HTTP/3 request failed ({kind}): {message}")]
    Failed {
        /// `request`, `send`, `timeout` or `body`, as the helper names it.
        kind: String,
        /// The helper's message.
        message: String,
    },
}
