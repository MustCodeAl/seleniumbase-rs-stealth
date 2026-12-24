//! `sbrs-h3d`: HTTP/3 requests for the wire crate, sent by phantom-http with a browser profile.
//!
//! phantom builds its own `BoringSSL`, which cannot be linked into one binary with the wire
//! crate's (`docs/design/http3.md`), so the wire crate starts this program and talks to it over
//! stdin and stdout, one JSON object per line:
//!
//! ```text
//! sbrs-h3d [--profile NAME] [--request-kind navigation|subresource]
//!          [--proxy URL] [--root-cert-der PATH] [--resolve HOST=IP]...
//! ```
//!
//! A request line is `{"id": 1, "method": "GET", "url": "https://...", "headers": [["name",
//! "value"]], "body": "<base64>", "timeout_ms": 30000, "proxy": "socks5h://..."}` (only `id` and
//! `url` are required). Its answer is `{"id": 1, "status": 200, "protocol": "h3", "headers":
//! [["name", "value"]], "body": "<base64>"}`, or `{"id": 1, "error": {"kind": "...", "message":
//! "..."}}`. Every request is sent over HTTP/3 only, never falling back to HTTP/2 or HTTP/1.1.
//! Requests are answered in order, and the program ends when its input ends.
//!
//! `--root-cert-der` and `--resolve` exist for local test servers: an extra trusted certificate
//! and a fixed address for a host name.

mod profiles;
mod route;
#[cfg(test)]
mod tests;
mod types;

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use phantom::{Client, HttpProtocol, RedirectPolicy, RequestHeader, RequestTimeouts, ResponseInfo};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use profiles::{CATALOG_ENTRIES, resolve_profile, select_profile_and_defaults};
use route::parse_route;
use types::{Answer, CliAction, DEFAULT_PROFILE, H3dError, Options, Request, RequestKind};

/// Maximum distinct per-request route/kind clients retained in one helper process.
const MAX_ROUTE_CLIENTS: usize = 16;

/// Maximum retained HTTP/3 origin pool entries per `phantom::Client`.
const RETAINED_H3_CONNECTIONS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(63);

/// The largest response body read, in bytes; a longer one is an error.
const BODY_LIMIT: usize = 16 << 20;

/// The time limit of a request that names none.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest a request may ask for.
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

fn parse_cli(mut args: impl Iterator<Item = String>) -> Result<CliAction, H3dError> {
    let mut options = Options {
        profile: DEFAULT_PROFILE.to_owned(),
        request_kind: RequestKind::Navigation,
        root_cert_der: None,
        resolve: Vec::new(),
        proxy: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => return Ok(CliAction::Version),
            "--list-profiles" => return Ok(CliAction::ListProfiles),
            "--profile" => {
                options.profile = args
                    .next()
                    .ok_or_else(|| H3dError::Message("--profile needs a name".to_owned()))?;
            }
            "--request-kind" => {
                let raw = args.next().ok_or_else(|| {
                    H3dError::Message("--request-kind needs navigation or subresource".to_owned())
                })?;
                options.request_kind = RequestKind::parse(&raw)?;
            }
            "--proxy" => {
                options.proxy = Some(args.next().ok_or_else(|| {
                    H3dError::Message("--proxy needs an address or URL".to_owned())
                })?);
            }
            "--root-cert-der" => {
                options.root_cert_der = Some(PathBuf::from(args.next().ok_or_else(|| {
                    H3dError::Message("--root-cert-der needs a path".to_owned())
                })?));
            }
            "--resolve" => {
                let spec = args
                    .next()
                    .ok_or_else(|| H3dError::Message("--resolve needs HOST=IP".to_owned()))?;
                let (host, ip) = spec
                    .split_once('=')
                    .ok_or_else(|| H3dError::Message(format!("--resolve {spec}: write HOST=IP")))?;
                let ip: IpAddr = ip.parse().map_err(|source| H3dError::Resolve {
                    spec: spec.clone(),
                    source,
                })?;
                options.resolve.push((host.to_owned(), ip));
            }
            other => return Err(H3dError::Message(format!("unknown argument {other}"))),
        }
    }
    Ok(CliAction::Run(options))
}

fn load_root_cert_der(options: &Options) -> Result<Option<Vec<u8>>, H3dError> {
    options
        .root_cert_der
        .as_ref()
        .map(|path| {
            std::fs::read(path).map_err(|source| H3dError::Io {
                path: path.clone(),
                source,
            })
        })
        .transpose()
}

fn build_client_with_cert(
    options: &Options,
    root_cert_der: Option<&[u8]>,
    request_kind: RequestKind,
    proxy_override: Option<&str>,
) -> Result<(Client, Vec<(String, String)>), H3dError> {
    let (profile, required_fallbacks) =
        select_profile_and_defaults(&options.profile, request_kind)?;
    let mut builder = Client::builder(profile)
        .request_timeouts(RequestTimeouts::new().total(MAX_TIMEOUT))
        .redirect_policy(RedirectPolicy::none())
        .max_http3_connections_per_origin(NonZeroUsize::MIN)
        .max_retained_http3_connections(RETAINED_H3_CONNECTIONS);
    if let Some(der) = root_cert_der {
        builder = builder
            .add_root_certificate_der(der.to_vec())
            .add_proxy_root_certificate_der(der.to_vec());
    }
    for (host, ip) in &options.resolve {
        builder = builder.resolve(host.as_str(), [*ip]);
    }
    let effective_proxy = proxy_override.or(options.proxy.as_deref());
    if let Some(spec) = effective_proxy {
        let route = parse_route(spec)?;
        builder = builder.route(route);
    }
    let built = builder
        .build()
        .map_err(|error| H3dError::ClientBuild(Box::new(error)))?;
    Ok((built, required_fallbacks))
}

type HeaderPair = (String, String);
type RouteClientEntry = (Client, Vec<HeaderPair>);

struct ClientPool {
    options: Options,
    effective_profile: &'static str,
    root_cert_der: Option<Vec<u8>>,
    default_client: Client,
    by_route: HashMap<(RequestKind, Option<String>), RouteClientEntry>,
    required_fallbacks: Vec<(String, String)>,
}

impl ClientPool {
    fn new(options: Options) -> Result<Self, H3dError> {
        let effective_profile = resolve_profile(&options.profile);
        let root_cert_der = load_root_cert_der(&options)?;
        let (default_client, required_fallbacks) = build_client_with_cert(
            &options,
            root_cert_der.as_deref(),
            options.request_kind,
            None,
        )?;
        Ok(Self {
            options,
            effective_profile,
            root_cert_der,
            default_client,
            by_route: HashMap::new(),
            required_fallbacks,
        })
    }

    fn client_for(
        &mut self,
        request_kind: RequestKind,
        request_proxy: Option<&str>,
    ) -> Result<(&Client, &[HeaderPair]), H3dError> {
        let effective_proxy =
            request_proxy.filter(|spec| Some(*spec) != self.options.proxy.as_deref());
        if request_kind == self.options.request_kind && effective_proxy.is_none() {
            return Ok((&self.default_client, &self.required_fallbacks));
        }
        let key = (request_kind, effective_proxy.map(str::to_owned));
        if !self.by_route.contains_key(&key) {
            let entry = build_client_with_cert(
                &self.options,
                self.root_cert_der.as_deref(),
                request_kind,
                effective_proxy,
            )?;
            if self.by_route.len() >= MAX_ROUTE_CLIENTS {
                self.by_route.clear();
            }
            self.by_route.insert(key.clone(), entry);
        }
        let (client, fallbacks) = self
            .by_route
            .get(&key)
            .ok_or_else(|| H3dError::Message("route client cache lookup failed".to_owned()))?;
        Ok((client, fallbacks.as_slice()))
    }
}

/// The error and its causes, one after the other.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// The protocol a response came over, as ALPN names it.
fn protocol_name(info: Option<&ResponseInfo>) -> String {
    match info.map(|info| format!("{:?}", info.protocol())) {
        Some(name) if name == "Http3" => "h3".to_owned(),
        Some(name) if name == "Http2" => "h2".to_owned(),
        Some(name) if name == "Http1" => "http/1.1".to_owned(),
        Some(name) => name.to_lowercase(),
        None => "unknown".to_owned(),
    }
}

fn answer_command(pool: &ClientPool, id: u64, command: &str) -> Answer {
    match command.trim().to_ascii_lowercase().as_str() {
        "ping" => Answer::Response {
            id,
            status: 200,
            protocol: "h3".to_owned(),
            headers: Vec::new(),
            body: String::new(),
        },
        "capabilities" => {
            let payload = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "profile": pool.effective_profile,
                "requested_profile": pool.options.profile,
                "protocols": ["h3"],
                "profile_count": CATALOG_ENTRIES.len(),
                "profiles": CATALOG_ENTRIES.iter().map(|entry| entry.selector).collect::<Vec<_>>(),
            });
            Answer::Response {
                id,
                status: 200,
                protocol: "h3".to_owned(),
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body: STANDARD.encode(payload.to_string().as_bytes()),
            }
        }
        other => Answer::failure(
            Some(id),
            "request",
            format!("unknown command {other:?}; expected ping or capabilities"),
        ),
    }
}

async fn answer(pool: &mut ClientPool, request: Request) -> Answer {
    let id = Some(request.id);
    if let Some(command) = request.command.as_deref() {
        return answer_command(pool, request.id, command);
    }
    let Some(url) = request.url else {
        return Answer::failure(id, "request", "url is required");
    };
    let request_kind = match request.kind.as_deref() {
        Some(raw) => match RequestKind::parse(raw) {
            Ok(kind) => kind,
            Err(error) => return Answer::failure(id, "request", error.to_string()),
        },
        None => pool.options.request_kind,
    };
    let method = request.method.as_deref().unwrap_or("GET");
    let Ok(method) = http::Method::from_bytes(method.as_bytes()) else {
        return Answer::failure(id, "request", format!("{method} is not an HTTP method"));
    };
    let body = match request
        .body
        .as_deref()
        .map(|body| STANDARD.decode(body))
        .transpose()
    {
        Ok(body) => body,
        Err(error) => {
            return Answer::failure(id, "request", format!("the body is not base64: {error}"));
        }
    };
    let (client, fallbacks) = match pool.client_for(request_kind, request.proxy.as_deref()) {
        Ok((client, fallbacks)) => (client, fallbacks.to_vec()),
        Err(error) => return Answer::failure(id, "request", error.to_string()),
    };
    let mut builder = match client.request_with_protocol(HttpProtocol::Http3, method, &url) {
        Ok(builder) => builder,
        Err(error) => return Answer::failure(id, "request", chain(&error)),
    };
    for (req_name, fallback_val) in &fallbacks {
        if !request
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(req_name))
        {
            builder = builder.header(RequestHeader::new(req_name.as_str(), fallback_val.as_str()));
        }
    }
    for (name, value) in request.headers {
        builder = builder.header(RequestHeader::new(name, value));
    }
    if let Some(body) = body {
        builder = builder.body(body);
    }
    let limit = request
        .timeout_ms
        .map_or(DEFAULT_TIMEOUT, Duration::from_millis)
        .min(MAX_TIMEOUT);
    let response = match tokio::time::timeout(limit, builder.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => return Answer::failure(id, "send", chain(&error)),
        Err(_elapsed) => {
            return Answer::failure(
                id,
                "timeout",
                format!("no response within {} ms", limit.as_millis()),
            );
        }
    };
    let status = response.status().as_u16();
    let protocol = protocol_name(response.extensions().get::<ResponseInfo>());
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    match response.into_body().collect_with_limit(BODY_LIMIT).await {
        Ok(body) => Answer::Response {
            id: request.id,
            status,
            protocol,
            headers,
            body: STANDARD.encode(&body),
        },
        Err(error) => Answer::failure(id, "body", chain(&error)),
    }
}

async fn serve(mut pool: ClientPool) -> std::io::Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Request>(&line) {
            Ok(request) => answer(&mut pool, request).await,
            Err(error) => Answer::failure(None, "request", format!("not a request: {error}")),
        };
        let mut text = serde_json::to_string(&answer).map_err(std::io::Error::other)?;
        text.push('\n');
        stdout.write_all(text.as_bytes()).await?;
        stdout.flush().await?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let options = match parse_cli(std::env::args().skip(1)) {
        Ok(CliAction::Run(options)) => options,
        Ok(CliAction::Version) => {
            println!("sbrs-h3d {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::ListProfiles) => {
            for entry in CATALOG_ENTRIES {
                println!("{}", entry.selector);
            }
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("sbrs-h3d: {error}");
            return ExitCode::from(2);
        }
    };
    let pool = match ClientPool::new(options) {
        Ok(pool) => pool,
        Err(error) => {
            eprintln!("sbrs-h3d: {error}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("sbrs-h3d: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(pool)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sbrs-h3d: {error}");
            ExitCode::FAILURE
        }
    }
}
