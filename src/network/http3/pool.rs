//! Reusable pool over an in-process [`Http3Client`] with bounded concurrency.

use std::sync::Arc;

use tokio::sync::{Mutex, Semaphore};

use super::client::{Http3Client, Http3Options};
use super::error::Http3Error;
use super::request::{Http3Request, Http3Response};

const DEFAULT_POOL_MAX_IDLE: usize = 4;
const DEFAULT_POOL_MAX_CONCURRENT: usize = 64;

/// A reusable pool over a shared in-process [`Http3Client`].
///
/// Shares one persistent `phantom::Client` QUIC connection pool across concurrent callers while
/// bounding in-flight concurrency with a semaphore.
#[derive(Clone, Debug)]
pub struct Http3Pool {
    options: Http3Options,
    client: Arc<Mutex<Option<Http3Client>>>,
    permits: Arc<Semaphore>,
    max_idle: usize,
}

impl Http3Pool {
    /// Creates a new pool for the given `options`.
    #[must_use]
    pub fn new(options: Http3Options) -> Self {
        Self::with_max_idle(options, DEFAULT_POOL_MAX_IDLE)
    }

    /// Creates a new pool with the specified retained capacity metadata.
    #[must_use]
    pub fn with_max_idle(options: Http3Options, max_idle: usize) -> Self {
        Self {
            options,
            client: Arc::new(Mutex::new(None)),
            permits: Arc::new(Semaphore::new(DEFAULT_POOL_MAX_CONCURRENT)),
            max_idle,
        }
    }

    /// The options every client of this pool is configured with.
    #[must_use]
    pub fn options(&self) -> &Http3Options {
        &self.options
    }

    /// Configured idle capacity metadata.
    #[must_use]
    pub fn max_idle(&self) -> usize {
        self.max_idle
    }

    async fn get_or_start(&self) -> Result<Http3Client, Http3Error> {
        let mut guard = self.client.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let options = self.options.clone();
        let started = tokio::task::spawn_blocking(move || Http3Client::start(&options))
            .await
            .map_err(|error| Http3Error::ClientBuild(Box::new(error)))??;
        if self.max_idle > 0 {
            *guard = Some(started.clone());
        }
        Ok(started)
    }

    /// Acquires a shared in-process [`Http3Client`] from the pool, building it on first use.
    ///
    /// # Errors
    ///
    /// See [`Http3Client::start`].
    pub async fn acquire(&self) -> Result<Http3Client, Http3Error> {
        self.get_or_start().await
    }

    /// Retains `client` in the pool if `max_idle > 0` and no client is cached yet.
    pub async fn release(&self, client: Http3Client) {
        if self.max_idle == 0 {
            return;
        }
        let mut guard = self.client.lock().await;
        if guard.is_none() {
            *guard = Some(client);
        }
    }

    /// Verifies the pooled HTTP/3 client is ready without touching the network.
    ///
    /// # Errors
    ///
    /// See [`Http3Client::start`] and [`Http3Client::ping`].
    pub async fn ping(&self) -> Result<(), Http3Error> {
        let _permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_closed| {
                Http3Error::InvalidInput("HTTP/3 pool semaphore closed".to_owned())
            })?;
        let client = self.get_or_start().await?;
        client.ping().await
    }

    /// Sends a request over the shared in-process HTTP/3 client.
    ///
    /// # Errors
    ///
    /// See [`Http3Client::send`].
    pub async fn send(&self, request: Http3Request) -> Result<Http3Response, Http3Error> {
        let _permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_closed| {
                Http3Error::InvalidInput("HTTP/3 pool semaphore closed".to_owned())
            })?;
        let client = self.get_or_start().await?;
        client.send(request).await
    }

    /// Sends a `GET` request for `url` using the pooled client.
    ///
    /// # Errors
    ///
    /// See [`Self::send`].
    pub async fn get(&self, url: impl Into<String>) -> Result<Http3Response, Http3Error> {
        self.send(Http3Request::get(url)).await
    }

    /// Serializes `payload` as JSON and sends a `POST` request to `url` using the pooled client.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::Json`] on JSON serialization failure or any [`Self::send`] error.
    pub async fn post_json<T: serde::Serialize>(
        &self,
        url: impl Into<String>,
        payload: &T,
    ) -> Result<Http3Response, Http3Error> {
        let req = super::client::build_json_post(url, payload)?;
        self.send(req).await
    }
}
