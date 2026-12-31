//! Minimal HTTP/1.1 connection driver over `rama::http::server::HttpServer` for loopback tests.

use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rama::extensions::{Extensions, ExtensionsRef};
use rama::graceful::WeakScope;
use rama::http::server::HttpServer;
use rama::http::{Request, Response};
use rama::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wraps a Tokio stream with `rama` [`Extensions`] so [`HttpServer`] can serve it directly.
#[derive(Debug)]
struct ExtIo<S> {
    inner: S,
    extensions: Extensions,
}

impl<S> ExtIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            extensions: Extensions::default(),
        }
    }
}

impl<S> ExtensionsRef for ExtIo<S> {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ExtIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ExtIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Serves HTTP/1.1 requests on `stream` using `rama::http::server::HttpServer`.
pub fn serve_http1<IO, F, Fut>(
    stream: IO,
    handler: F,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<Response, Infallible>> + Send + 'static,
{
    Box::pin(async move {
        let _served = HttpServer::new_http1(WeakScope::detached())
            .serve(ExtIo::new(stream), service_fn(handler))
            .await;
    })
}
