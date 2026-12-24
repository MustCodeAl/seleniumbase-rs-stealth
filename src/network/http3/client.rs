//! `sbrs-h3d` process client, pool, options, and error types.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use seleniumbase_rs::browser::config::Browser;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

use crate::identity::fingerprint::{BrowserBrand, BrowserType, OsType};
use crate::network::spec::header_spec;

use super::error::{HELPER_VAR, Http3Error};
use super::request::{Answer, Http3Request, Http3RequestKind, Http3Response, Line};

const DEFAULT_POOL_MAX_IDLE: usize = 4;
const HELPER_ALT_VAR: &str = "SBRS_H3D_BIN";
#[cfg(windows)]
const HELPER_BIN_NAME: &str = "sbrs-h3d.exe";
#[cfg(not(windows))]
const HELPER_BIN_NAME: &str = "sbrs-h3d";

/// Discovers the `sbrs-h3d` helper executable using the standard precedence order:
/// `SBRS_H3D` -> `SBRS_H3D_BIN` -> sibling binary next to `current_exe()` ->
/// `$HOME/.cargo/bin/sbrs-h3d` -> `"sbrs-h3d"` on `PATH`.
pub(super) fn discover_helper_from<F>(
    env_var: F,
    current_exe: Option<&Path>,
    home_dir: Option<&Path>,
) -> PathBuf
where
    F: Fn(&str) -> Option<OsString>,
{
    for var in [HELPER_VAR, HELPER_ALT_VAR] {
        if let Some(value) = env_var(var).filter(|val| !val.is_empty()) {
            return PathBuf::from(value);
        }
    }
    if let Some(sibling) = current_exe
        .and_then(Path::parent)
        .map(|dir| dir.join(HELPER_BIN_NAME))
        .filter(|path| path.is_file())
    {
        return sibling;
    }
    if let Some(cargo_bin) = home_dir
        .map(|home| home.join(".cargo").join("bin").join(HELPER_BIN_NAME))
        .filter(|path| path.is_file())
    {
        return cargo_bin;
    }
    PathBuf::from(HELPER_BIN_NAME)
}

fn discover_helper() -> PathBuf {
    let exe = std::env::current_exe().ok();
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|val| !val.is_empty())
        .map(PathBuf::from);
    discover_helper_from(|key| std::env::var_os(key), exe.as_deref(), home.as_deref())
}

/// How to start the helper.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[must_use]
pub struct Http3Options {
    program: PathBuf,
    profile: Option<String>,
    request_kind: Option<Http3RequestKind>,
    root_cert_der: Option<PathBuf>,
    resolve: Vec<(String, IpAddr)>,
    proxy: Option<String>,
    default_headers: Vec<(String, String)>,
    default_timeout: Option<Duration>,
}

impl Default for Http3Options {
    fn default() -> Self {
        Self {
            program: discover_helper(),
            profile: None,
            request_kind: None,
            root_cert_der: None,
            resolve: Vec::new(),
            proxy: None,
            default_headers: Vec::new(),
            default_timeout: None,
        }
    }
}

impl Http3Options {
    /// Discovers the helper (`SBRS_H3D` -> `SBRS_H3D_BIN` -> sibling binary ->
    /// `$HOME/.cargo/bin/sbrs-h3d` -> `sbrs-h3d` on `PATH`) with its default profile.
    pub fn new() -> Self {
        Self::default()
    }

    /// The helper program to start.
    pub fn program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    /// The phantom profile the helper sends with, such as `chrome-158-macos` (its default).
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// Sets the profile to match the specified browser family, major version, and operating system.
    ///
    /// `sbrs-h3d` resolves the generated selector to the exact `phantom-profile` catalog entry when
    /// available or the closest matching browser family and OS entry.
    pub fn for_browser(mut self, browser: BrowserType, major: u32, os: OsType) -> Self {
        let family = match browser {
            BrowserType::Firefox => "firefox",
            BrowserType::Safari | BrowserType::MobileSafari => "safari",
            BrowserType::Chromium => "chrome",
        };
        let os_slug = os_slug_for(
            os,
            if browser.is_webkit() {
                EngineClass::WebKit
            } else {
                EngineClass::Other
            },
        );
        self.profile = Some(format!("{family}-{major}-{os_slug}"));
        self
    }

    /// Sets the profile to match a specific [`BrowserBrand`], major version, and operating system.
    ///
    /// Preserves brand-distinct selectors (`chrome`, `edge`, `brave`, `opera`, `vivaldi`,
    /// `firefox`, `safari`) for `sbrs-h3d` catalog resolution.
    pub fn for_browser_brand(mut self, brand: BrowserBrand, major: u32, os: OsType) -> Self {
        let family = match brand {
            BrowserBrand::Chrome => "chrome",
            BrowserBrand::Edge => "edge",
            BrowserBrand::Brave => "brave",
            BrowserBrand::Opera => "opera",
            BrowserBrand::Vivaldi => "vivaldi",
            BrowserBrand::Firefox => "firefox",
            BrowserBrand::Safari => "safari",
        };
        let os_slug = os_slug_for(
            os,
            if brand.is_webkit() {
                EngineClass::WebKit
            } else {
                EngineClass::Other
            },
        );
        self.profile = Some(format!("{family}-{major}-{os_slug}"));
        self
    }

    /// Sets the profile to match the specified Chromium major and operating system.
    ///
    /// Uses the requested Chromium major and OS. Callers that need a specific
    /// profile string should use [`Self::profile`].
    pub fn for_version(self, major: u32, os: OsType) -> Self {
        self.for_browser(BrowserType::Chromium, major, os)
    }

    /// Sets the profile to match a [`Fingerprint`](crate::identity::Fingerprint).
    ///
    /// Maps `Chrome`, `Chromium`, `Edge`, `Brave`, `Opera`, `Vivaldi`, `Firefox`, `Safari`, and
    /// `MobileSafari` accurately via [`Self::for_browser_brand`]. When the fingerprint carries no
    /// version, uses a current default major for the brand.
    pub fn for_fingerprint(self, fingerprint: &crate::identity::Fingerprint) -> Self {
        let brand = fingerprint.browser_brand();
        let os = fingerprint.os_type();
        let ua = fingerprint.user_agent().value().map_or("", String::as_str);
        let browser = match brand {
            BrowserBrand::Chrome => Browser::Chrome,
            BrowserBrand::Edge => Browser::Edge,
            BrowserBrand::Brave => Browser::Brave,
            BrowserBrand::Opera => Browser::Opera,
            BrowserBrand::Vivaldi => Browser::Vivaldi,
            BrowserBrand::Firefox => Browser::Firefox,
            BrowserBrand::Safari => Browser::Safari,
        };
        let major = header_spec::browser_major(ua, browser)
            .or_else(|| fingerprint.core_version())
            .unwrap_or_else(|| default_major_for_brand(brand));
        self.for_browser_brand(brand, major, os)
    }

    /// Sets the request header template category (`navigation` or `subresource`).
    pub fn request_kind(mut self, kind: Http3RequestKind) -> Self {
        self.request_kind = Some(kind);
        self
    }

    /// One more certificate to trust, as a DER file: for a local test server.
    pub fn root_cert_der(mut self, path: impl Into<PathBuf>) -> Self {
        self.root_cert_der = Some(path.into());
        self
    }

    /// A fixed address for `host`: for a local test server.
    pub fn resolve(mut self, host: impl Into<String>, ip: IpAddr) -> Self {
        self.resolve.push((host.into(), ip));
        self
    }

    /// A proxy to route requests through (SOCKS5 UDP relay or CONNECT-UDP / MASQUE).
    pub fn proxy(mut self, proxy: impl Into<String>) -> Self {
        self.proxy = Some(proxy.into());
        self
    }

    /// Routes QUIC datagrams through a SOCKS5 UDP relay (`socks5://` or `socks5h://`).
    ///
    /// Bare `host:port` values default to `socks5h://` so target hostnames resolve at the proxy.
    pub fn socks5(mut self, proxy: impl Into<String>) -> Self {
        let raw = proxy.into();
        let normalized = if raw.contains("://") {
            raw
        } else {
            format!("socks5h://{raw}")
        };
        self.proxy = Some(normalized);
        self
    }

    /// Routes QUIC datagrams through an RFC 9298 CONNECT-UDP (MASQUE) endpoint or URI template.
    ///
    /// Bare `host:port` values default to `connect-udp://host:port`.
    pub fn connect_udp(mut self, template: impl Into<String>) -> Self {
        let raw = template.into();
        let normalized = if raw.contains("://") {
            raw
        } else {
            format!("connect-udp://{raw}")
        };
        self.proxy = Some(normalized);
        self
    }

    /// Adds a default header merged into every request sent by clients created from these options.
    pub fn default_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.default_headers.push((name.into(), value.into()));
        self
    }

    /// Adds multiple default headers merged into every request.
    pub fn default_headers<I, K, V>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.default_headers
            .extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    /// Sets a default `user-agent` header for every request.
    pub fn user_agent(self, ua: impl Into<String>) -> Self {
        self.default_header("user-agent", ua)
    }

    /// Sets a default per-request timeout applied when a request does not specify its own.
    pub fn default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = Some(timeout);
        self
    }

    /// Builds a reusable [`Http3Pool`] retaining up to `max_idle` helper processes for these options.
    #[must_use]
    pub fn pool(self, max_idle: usize) -> Http3Pool {
        Http3Pool::with_max_idle(self, max_idle)
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        let mut arguments = Vec::new();
        if let Some(profile) = &self.profile {
            arguments.extend(["--profile".to_owned(), profile.clone()]);
        }
        if let Some(kind) = self.request_kind {
            arguments.extend(["--request-kind".to_owned(), kind.as_str().to_owned()]);
        }
        if let Some(path) = &self.root_cert_der {
            arguments.extend(["--root-cert-der".to_owned(), path.display().to_string()]);
        }
        for (host, ip) in &self.resolve {
            arguments.extend(["--resolve".to_owned(), format!("{host}={ip}")]);
        }
        if let Some(proxy) = &self.proxy {
            arguments.extend(["--proxy".to_owned(), proxy.clone()]);
        }
        arguments
    }
}

/// A running `sbrs-h3d`. Requests are sent one at a time; the helper ends when this is dropped.
#[derive(Debug)]
pub struct Http3Client {
    child: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
    next_id: u64,
    default_headers: Vec<(String, String)>,
    default_timeout: Option<Duration>,
}

impl Http3Client {
    /// Starts the helper.
    ///
    /// # Errors
    ///
    /// [`Http3Error::HelperMissing`] when the program cannot be started.
    pub fn start(options: &Http3Options) -> Result<Self, Http3Error> {
        let missing = |source| Http3Error::HelperMissing {
            program: options.program.clone(),
            source,
        };
        let mut child = tokio::process::Command::new(&options.program)
            .args(options.arguments())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(missing)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(missing(std::io::Error::other("no stdin or stdout")));
        };
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout).lines(),
            next_id: 1,
            default_headers: options.default_headers.clone(),
            default_timeout: options.default_timeout,
        })
    }

    /// Sends a `GET` request for `url` using this client's defaults.
    ///
    /// # Errors
    ///
    /// See [`Self::send`].
    pub async fn get(&mut self, url: impl Into<String>) -> Result<Http3Response, Http3Error> {
        self.send(Http3Request::get(url)).await
    }

    /// Serializes `payload` as JSON and sends a `POST` request to `url`.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::Json`] on JSON serialization failure or any [`Self::send`] error.
    pub async fn post_json<T: serde::Serialize>(
        &mut self,
        url: impl Into<String>,
        payload: &T,
    ) -> Result<Http3Response, Http3Error> {
        let req = build_json_post(url, payload)?;
        self.send(req).await
    }

    /// Whether the helper process is still running.
    ///
    /// A helper whose exit status cannot be read counts as ended.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    #[cfg(test)]
    pub(super) async fn wait_for_exit(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }

    /// Sends a lightweight `ping` health check to the running `sbrs-h3d` helper without touching
    /// the network.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::HelperEnded`], [`Http3Error::Io`], [`Http3Error::Reply`], or
    /// [`Http3Error::Failed`] if the helper is dead or rejects the command.
    pub async fn ping(&mut self) -> Result<(), Http3Error> {
        let id = self.next_id;
        self.next_id += 1;
        let line = Line {
            id,
            method: "GET",
            url: None,
            headers: &[],
            body: None,
            timeout_ms: self
                .default_timeout
                .map(|timeout| u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
            proxy: None,
            request_kind: None,
            command: Some("ping"),
        };
        let answer = self.exchange_line(id, &line).await?;
        match answer.status {
            Some(200) => Ok(()),
            other => Err(Http3Error::Reply(format!(
                "unexpected ping status: {other:?}"
            ))),
        }
    }

    /// Sends `request` over HTTP/3 and waits for its response.
    ///
    /// # Errors
    ///
    /// [`Http3Error::Failed`] when the helper could not send it or got no response,
    /// [`Http3Error::HelperEnded`] when the helper is gone, [`Http3Error::Reply`] for an answer
    /// that does not belong to this request.
    pub async fn send(&mut self, request: Http3Request) -> Result<Http3Response, Http3Error> {
        let id = self.next_id;
        self.next_id += 1;
        let mut merged_headers =
            Vec::with_capacity(self.default_headers.len() + request.headers.len());
        for (name, value) in &self.default_headers {
            if !request
                .headers
                .iter()
                .any(|(req_name, _)| req_name.eq_ignore_ascii_case(name))
            {
                merged_headers.push((name.clone(), value.clone()));
            }
        }
        merged_headers.extend(request.headers);
        let effective_timeout = request.timeout.or(self.default_timeout);
        let line = Line {
            id,
            method: &request.method,
            url: Some(&request.url),
            headers: &merged_headers,
            body: request.body.as_deref().map(|body| STANDARD.encode(body)),
            timeout_ms: effective_timeout
                .map(|timeout| u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
            proxy: request.proxy.as_deref(),
            request_kind: request.request_kind,
            command: None,
        };
        let answer = self.exchange_line(id, &line).await?;
        let (Some(status), Some(protocol), Some(body)) =
            (answer.status, answer.protocol, answer.body)
        else {
            return Err(Http3Error::Reply(
                "no status, protocol or body in helper response".to_owned(),
            ));
        };
        let body = STANDARD.decode(body)?;
        Ok(Http3Response {
            status,
            protocol,
            headers: answer.headers,
            body,
        })
    }

    async fn exchange_line(&mut self, id: u64, line: &Line<'_>) -> Result<Answer, Http3Error> {
        let mut text = serde_json::to_string(line)?;
        text.push('\n');
        if let Err(error) = self.write(text.as_bytes()).await {
            return Err(ended_or(error));
        }
        let Some(reply) = self.stdout.next_line().await.map_err(ended_or)? else {
            return Err(Http3Error::HelperEnded);
        };
        let answer: Answer = serde_json::from_str(&reply).inspect_err(|error| {
            tracing::debug!(%error, %reply, "unparseable HTTP/3 helper reply");
        })?;
        if answer.id != Some(id) {
            return Err(Http3Error::Reply(format!(
                "an answer for {:?}, not {id}",
                answer.id
            )));
        }
        if let Some(failure) = answer.error {
            return Err(Http3Error::Failed {
                kind: failure.kind,
                message: failure.message,
            });
        }
        Ok(answer)
    }

    async fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.stdin.write_all(bytes).await?;
        self.stdin.flush().await
    }
}

/// A pool of reusable [`Http3Client`] workers.
///
/// Keeps active `Http3Client` process instances to avoid the latency of repeated process spawns.
#[derive(Clone, Debug)]
pub struct Http3Pool {
    options: Http3Options,
    pub(super) clients: Arc<Mutex<Vec<Http3Client>>>,
    max_idle: usize,
}

impl Http3Pool {
    /// Creates a new pool for the given `options` with a default capacity of 4 idle clients.
    #[must_use]
    pub fn new(options: Http3Options) -> Self {
        Self::with_max_idle(options, DEFAULT_POOL_MAX_IDLE)
    }

    /// Creates a new pool with the specified idle client capacity.
    #[must_use]
    pub fn with_max_idle(options: Http3Options, max_idle: usize) -> Self {
        Self {
            options,
            clients: Arc::new(Mutex::new(Vec::new())),
            max_idle,
        }
    }

    /// The options every helper of this pool is started with.
    #[must_use]
    pub fn options(&self) -> &Http3Options {
        &self.options
    }

    /// How many idle helpers the pool keeps at most.
    #[must_use]
    pub fn max_idle(&self) -> usize {
        self.max_idle
    }

    /// Acquires an idle client from the pool or starts a new one.
    ///
    /// An idle helper that has exited since it was released is dropped, never returned.
    ///
    /// # Errors
    ///
    /// [`Http3Error::HelperMissing`] when a new helper cannot be started.
    pub async fn acquire(&self) -> Result<Http3Client, Http3Error> {
        let mut guard = self.clients.lock().await;
        while let Some(mut client) = guard.pop() {
            if client.is_alive() {
                return Ok(client);
            }
        }
        drop(guard);
        Http3Client::start(&self.options)
    }

    /// Releases a client back to the pool for reuse if it is alive and the pool is under
    /// `max_idle`.
    pub async fn release(&self, mut client: Http3Client) {
        if !client.is_alive() {
            return;
        }
        let mut guard = self.clients.lock().await;
        if guard.len() < self.max_idle {
            guard.push(client);
        }
    }

    /// Pings a pooled (or newly started) `sbrs-h3d` worker without touching the network.
    ///
    /// # Errors
    ///
    /// See [`Http3Client::ping`] and [`Self::acquire`].
    pub async fn ping(&self) -> Result<(), Http3Error> {
        let mut client = self.acquire().await?;
        let res = client.ping().await;
        if matches!(res, Ok(()) | Err(Http3Error::Failed { .. })) {
            self.release(client).await;
        }
        res
    }

    /// Sends a request using a pooled client, returning the client to the pool when its pipe
    /// remains synchronized.
    ///
    /// # Errors
    ///
    /// See [`Http3Client::send`]; upstream request failures ([`Http3Error::Failed`]) return the
    /// healthy helper to the pool, while transport or framing errors drop it.
    pub async fn send(&self, request: Http3Request) -> Result<Http3Response, Http3Error> {
        let mut client = self.acquire().await?;
        let res = client.send(request).await;
        if matches!(res, Ok(_) | Err(Http3Error::Failed { .. })) {
            self.release(client).await;
        }
        res
    }

    /// Sends a `GET` request for `url` using a pooled client.
    ///
    /// # Errors
    ///
    /// See [`Self::send`].
    pub async fn get(&self, url: impl Into<String>) -> Result<Http3Response, Http3Error> {
        self.send(Http3Request::get(url)).await
    }

    /// Serializes `payload` as JSON and sends a `POST` request to `url` using a pooled client.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::Json`] on JSON serialization failure or any [`Self::send`] error.
    pub async fn post_json<T: serde::Serialize>(
        &self,
        url: impl Into<String>,
        payload: &T,
    ) -> Result<Http3Response, Http3Error> {
        let req = build_json_post(url, payload)?;
        self.send(req).await
    }
}

fn build_json_post<T: serde::Serialize>(
    url: impl Into<String>,
    payload: &T,
) -> Result<Http3Request, Http3Error> {
    Ok(Http3Request::post(url).json(payload)?)
}

#[derive(Clone, Copy)]
enum EngineClass {
    WebKit,
    Other,
}

const fn os_slug_for(os: OsType, engine: EngineClass) -> &'static str {
    match os {
        OsType::Windows => "windows",
        OsType::Linux => "linux",
        OsType::Android => "android",
        OsType::Ios => match engine {
            EngineClass::WebKit => "ios",
            EngineClass::Other => "macos",
        },
        OsType::Macos => "macos",
    }
}

const fn default_major_for_brand(brand: BrowserBrand) -> u32 {
    const SAFARI_DEFAULT_MAJOR: u32 = 26;
    const OPERA_DEFAULT_MAJOR: u32 = 139;
    const FIREFOX_DEFAULT_MAJOR: u32 = 157;
    const EDGE_DEFAULT_MAJOR: u32 = 157;
    match brand {
        BrowserBrand::Safari => SAFARI_DEFAULT_MAJOR,
        BrowserBrand::Opera => OPERA_DEFAULT_MAJOR,
        BrowserBrand::Firefox => FIREFOX_DEFAULT_MAJOR,
        BrowserBrand::Edge => EDGE_DEFAULT_MAJOR,
        BrowserBrand::Chrome | BrowserBrand::Brave | BrowserBrand::Vivaldi => {
            crate::identity::fingerprint::randomize::CURRENT_STABLE_MAJOR
        }
    }
}

/// A broken pipe means the helper ended.
fn ended_or(error: std::io::Error) -> Http3Error {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        Http3Error::HelperEnded
    } else {
        Http3Error::Io(error)
    }
}
