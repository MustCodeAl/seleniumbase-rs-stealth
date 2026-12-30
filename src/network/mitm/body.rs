//! A body cap that leaves the body's framing alone.
//!
//! `http_body_util::Limited` reports an exact size equal to its limit when the body it wraps
//! is larger, which contradicts a `Content-Length` the proxy forwards. [`Capped`] reports the
//! wrapped body's own size and only fails, mid-stream, once more data than the limit has passed.
//! A body whose announced length is over the limit is refused before it starts, so the cap only
//! ever cuts a body of unknown length or one that lied about its length.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TE, TRANSFER_ENCODING};
use http::{Extensions, HeaderMap, HeaderName, HeaderValue, Response, StatusCode, Version};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Empty};
use hyper::body::{Body, Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use super::{Counters, MitmError, Shared};
use crate::network::proxy::redact::RedactedUrl;

/// A body that fails once more than `limit` bytes of data have passed.
#[derive(Debug)]
pub(super) struct Capped<B> {
    /// The body being passed on.
    inner: B,
    /// The limit, for the error.
    limit: usize,
    /// How many more data bytes may pass.
    remaining: usize,
}

impl<B> Capped<B> {
    /// Caps `inner` at `limit` data bytes.
    pub(super) fn new(inner: B, limit: usize) -> Self {
        Self {
            inner,
            limit,
            remaining: limit,
        }
    }
}

impl<B> Body for Capped<B>
where
    B: Body + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = B::Data;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let polled = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        let Some(frame) = polled else {
            return Poll::Ready(None);
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(error) => return Poll::Ready(Some(Err(error.into()))),
        };
        if let Some(data) = frame.data_ref() {
            let length = data.remaining();
            if length > this.remaining {
                let error = MitmError::BodyTooLarge { limit: this.limit };
                return Poll::Ready(Some(Err(Box::new(error))));
            }
            this.remaining -= length;
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The error of a body in either direction.
pub(super) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Concrete `std::error::Error` wrapper around [`BoxError`] for APIs requiring a sized error type.
#[derive(Debug)]
pub(super) struct StreamBodyError(pub(super) BoxError);

impl std::fmt::Display for StreamBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for StreamBodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// The body of every answer to the browser.
pub(super) type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

/// Header fields that describe one hop, plus the proxy's own; never forwarded either way.
pub(super) const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The one `TE` value a request may carry upstream.
pub(super) const TE_TRAILERS: &str = "trailers";

/// The `Connection` value that ends a connection after an answer.
pub(super) const CLOSE: &str = "close";

/// An answer with `status` and no body.
pub(super) fn empty(status: StatusCode) -> Response<ProxyBody> {
    let body = Empty::<Bytes>::new()
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

/// The browser's answer to what the upstream did: its answer when the announced body is within
/// the limit, an empty `502` otherwise or when it failed.
pub(super) fn answered(
    shared: &Shared,
    redacted: &RedactedUrl,
    sent: Result<Response<ProxyBody>, &'static str>,
) -> Response<ProxyBody> {
    let limit = shared.options.max_body_bytes;
    match sent {
        Ok(response) if exceeds(response.headers(), limit) => {
            Counters::bump(&shared.counters.upstream_errors);
            let error = MitmError::BodyTooLarge { limit };
            tracing::debug!(%error, url = %redacted, "upstream answer refused");
            empty(StatusCode::BAD_GATEWAY)
        }
        Ok(response) => {
            Counters::bump(&shared.counters.forwarded);
            for_browser(response)
        }
        Err(kind) => {
            Counters::bump(&shared.counters.upstream_errors);
            let error = MitmError::UpstreamRequest {
                url: redacted.clone(),
                kind,
            };
            tracing::debug!(%error, "upstream request failed");
            empty(StatusCode::BAD_GATEWAY)
        }
    }
}

/// The upstream answer as the browser gets it: HTTP/1.1, no hop-by-hop headers.
pub(super) fn for_browser(response: Response<ProxyBody>) -> Response<ProxyBody> {
    let (mut parts, body) = response.into_parts();
    parts.headers = forwarded_response_headers(&parts.headers);
    parts.version = Version::HTTP_11;
    parts.extensions = Extensions::new();
    Response::from_parts(parts, body)
}

/// Whether one request header goes upstream.
pub(super) fn keeps_request_header(
    name: &HeaderName,
    value: &HeaderValue,
    listed: &[String],
) -> bool {
    if *name == HOST || listed.iter().any(|token| token == name.as_str()) {
        return false;
    }
    if *name == TE {
        return value
            .as_bytes()
            .eq_ignore_ascii_case(TE_TRAILERS.as_bytes());
    }
    !HOP_BY_HOP.contains(&name.as_str())
}

/// The response headers that go to the browser: everything but the hop-by-hop and proxy
/// fields, the fields `Connection` names, and a `Content-Length` that came together with
/// `Transfer-Encoding`.
pub(super) fn forwarded_response_headers(headers: &HeaderMap) -> HeaderMap {
    let listed = dropped_fields(headers);
    let mut kept = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let hop = HOP_BY_HOP.contains(&name.as_str())
            || listed.iter().any(|token| token == name.as_str());
        if !hop {
            kept.append(name.clone(), value.clone());
        }
    }
    kept
}

/// The field names a message loses besides the fixed hop-by-hop list, lower case: those its
/// `Connection` header lists, and `content-length` when it also has `Transfer-Encoding`. The
/// new message is framed afresh, so a length that disagreed with the chunking (a smuggling
/// shape) must not travel with it.
pub(super) fn dropped_fields(headers: &HeaderMap) -> Vec<String> {
    let mut fields: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect();
    if headers.contains_key(TRANSFER_ENCODING) {
        fields.push(CONTENT_LENGTH.as_str().to_owned());
    }
    fields
}

/// Whether a message announces a body longer than `limit` bytes.
pub(super) fn exceeds(headers: &HeaderMap, limit: usize) -> bool {
    let limit = u64::try_from(limit).unwrap_or(u64::MAX);
    announced_length(headers).is_some_and(|length| length > limit)
}

/// The body length a message announces, when it announces one that parses.
pub(super) fn announced_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Resolves once the proxy is told to stop, or once nobody can tell it anything any more.
pub(super) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _seen = stop.wait_for(|stopped| *stopped).await;
}

/// Logs a refusal with its named error, counts it, and answers an empty closing `status`.
pub(super) fn refuse(
    shared: &Shared,
    status: StatusCode,
    error: &MitmError,
) -> Response<ProxyBody> {
    Counters::bump(&shared.counters.refused);
    tracing::debug!(%error, status = status.as_u16(), "request refused");
    let mut response = empty(status);
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static(CLOSE));
    response
}

/// A switched connection the relay copies bytes over.
pub(super) trait RelayIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> RelayIo for T {}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http_body_util::{BodyExt as _, Full, StreamBody};
    use hyper::body::{Body as _, Frame};

    use super::Capped;

    #[tokio::test]
    async fn a_body_within_the_limit_passes_whole_with_its_own_size() {
        let body = Capped::new(Full::new(Bytes::from_static(b"twelve bytes")), 12);
        assert_eq!(body.size_hint().exact(), Some(12));
        let collected = body.collect().await.expect("within the limit").to_bytes();
        assert_eq!(collected, Bytes::from_static(b"twelve bytes"));
    }

    #[tokio::test]
    async fn a_larger_body_keeps_its_own_size_hint_and_fails_past_the_limit() {
        let body = Capped::new(Full::new(Bytes::from(vec![0_u8; 64])), 16);
        assert_eq!(
            body.size_hint().exact(),
            Some(64),
            "the framing is untouched"
        );
        assert!(body.collect().await.is_err());
    }

    #[tokio::test]
    async fn a_stream_is_cut_at_the_first_chunk_past_the_limit() {
        let chunks = (0..4).map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![1_u8; 10]))));
        let mut body = Capped::new(StreamBody::new(futures_util::stream::iter(chunks)), 25);
        let mut passed = 0;
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => passed += frame.into_data().map_or(0, |data| data.len()),
                Err(error) => {
                    assert!(error.to_string().contains("25"), "{error}");
                    break;
                }
            }
        }
        assert_eq!(passed, 20);
    }
}
