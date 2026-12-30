# HTTP/3 (experimental, off by default)

> [!IMPORTANT]
> This page is not on the docs site. Its user-facing copy is
> [HTTP/3](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/advanced/http3) on the core site
> (`docs/stealth/advanced/http3.md` in the seleniumbase-rs repository). When the measurements
> below change (a phantom upgrade), update both.

The `network` and `http3` layers share one unified BoringSSL stack built on
[phantom-http](https://crates.io/crates/phantom-http) `=0.8.1` and `phantom-btls`, running HTTP/1.1,
HTTP/2, and HTTP/3 natively in-process with zero subprocess IPC (the former standalone helper binary
was removed once the crate migrated off separate BoringSSL builds).

## Using it

```toml
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["http3"] }
```

```rust,ignore
use seleniumbase_rs_stealth::network::http3::{Http3Client, Http3Options, Http3Request};

let mut client = Http3Client::start(&Http3Options::new())?;
let response = client.send(Http3Request::get("https://example.com/")).await?;
assert_eq!(response.protocol(), "h3");
```

- Every `Http3Client` request goes over HTTP/3 only; nothing falls back to HTTP/2 inside
  `Http3Client`. To fall back automatically with negative cooldown, use `session::HttpSession` or
  `network::mitm::MitmProxy` with `Http3Mode::AltSvc` or `Http3Mode::PreferHttp3`.
- The client uses phantom's `chrome-159-macos` profile unless `Http3Options::profile` (or
  `for_browser` / `for_browser_brand` / `for_version` / `for_fingerprint`) names another. All 30
  catalog entries (Chrome, Edge, Brave, Opera, Firefox, Safari on desktop, Android, and iOS, plus
  the `vivaldi` alias) carry matching `default_user_agent` values, and `network::http3` supports
  RFC 7838 `alt_port` transport routing without mutating the request URL's `:authority` or TLS SNI.
- `HttpSessionOptions` defaults to `Http3Mode::Disabled`; configure `http3_mode(Http3Mode)`,
  `http3_alt_svc(bool)`, and `http3_cooldown(Duration)` (default 300s). `AltSvcCache` implements
  RFC 7838 (`clear`, `h3`, `h3-29`, same-host port overrides like `h3=":8443"`, `ma=`, `persist=1`,
  rejecting cross-host redirects), suppresses H3 retries during negative cooldown after UDP/QUIC
  failures, merges full browser persona headers (`WireFormat::headers_for(..., WireProtocol::Http3)`),
  respects `bypass` (`no_proxy`), and routes authenticated `socks5://` / `socks5h://` /
  `connect-udp://` proxies per request (skipping TCP-only `http://`/`https://` proxies in
  `AltSvc`/`PreferHttp3` or erroring explicitly in `StrictHttp3`).
- `MitmOptions` (behind `#[cfg(feature = "http3")]`) exposes `http3_mode`, `http3_alt_svc`, and
  `http3_cooldown`: the browser-to-MITM leg keeps `--disable-quic` while the MITM-to-origin upstream
  leg replays HTTPS requests over fingerprinted HTTP/3. `HybridSessionBuilder` forwards HTTP/3
  options to both legs and `HybridFetch::protocol()` exposes the negotiated `Option<WireProtocol>`.
- `network::http3` supports `socks5://` / `socks5h://` UDP relay and `connect-udp://` / MASQUE
  `https://` proxies (`Http3Options::socks5`, `Http3Options::connect_udp`, `Http3Request::proxy`), as
  well as per-request `Http3Request::request_kind(Http3RequestKind)` (`navigation` or `subresource`).
  TCP-only `http://` CONNECT proxies are rejected because QUIC requires UDP.
- `Http3Pool` caches in-process HTTP/3 clients (`Http3Options::pool(max_idle)`) and exposes
  `ping()`, `get(url)`, and `post_json(url, &payload)` shorthands alongside `send(Http3Request)`.
- `Http3Request` provides builders (`headers`, `bearer_auth`, `basic_auth`, `referer`,
  `origin`, `accept_language`, `cookie`, `query`, `form`, `text_body`, `json`) and `Http3Response`
  provides inspection helpers (`headers_all`, `cookies`, `content_type`, `is_success`,
  `is_redirect`, `is_client_error`, `is_server_error`, `text`, `text_lossy`, `json`).
- RFC 9001 / RFC 9369 Initial packet decryption and HTTP/3 frame / QPACK decoding live beside the
  client under `seleniumbase_rs_stealth::network::http3::capture`.

## What matches Chrome, and what does not

These are the results of the HTTP/3 spike (`docs/design/http3.md`). It compared phantom's
`chrome-156-macos` profile with headless Chrome 156.0.8078.76 on macOS, both against a local
server that logged what it received. Nothing else was compared.

**Measured the same as Chrome 156:**

- the TLS ClientHello inside QUIC: cipher suites, the extension set, groups, key-share group ids and
  key lengths, signature algorithms, ALPN `h3`, ALPS, the ECH header fields, and the length and
  first 32 bytes of extension `0xca34`;
- the QUIC transport parameters: the 11 fixed values, and the shape of the other two;
- the HTTP/3 SETTINGS: ids, values and order;
- the request header names and the pseudo-header order;
- QUIC version 1.

**Measured different from Chrome** (a server can see each of these in the first flight):

- the Initial packets: 1200 bytes, not 1250; a 20-byte destination connection id, not 8 bytes;
  packet number 0, not 1; no "chaos protection" layout;
- the control stream: no GREASE frame and no `PRIORITY_UPDATE`;
- the QPACK streams: not seen from phantom when the server's table is 0, and different use of the
  dynamic table on the first request;
- Huffman coding of short header values.

**Not measured, so not known to match:** acknowledgements and their timing, flow-control updates,
loss recovery and probe timers, congestion control, pacing, path MTU discovery, short-header packet
sizes, key updates, connection close, 0-RTT and session resumption, Retry and tokens, connection
migration, QUIC v2, the spin bit, later requests on a warm connection, long-lived connections,
any real network or site, and Chrome on Windows or Linux.

In short, the spike proved "Chrome 156 TLS, transport parameters, SETTINGS and headers over QUIC", not
"Chrome's QUIC". The in-process `network::http3` layer tracks `phantom-http = "=0.8.1"`
(`chrome-159-macos` default).

## Version pin

`Cargo.toml` pins `phantom-http = "=0.8.1"`, `phantom-net = "=0.8.1"`, and
`phantom-btls = "=0.5.6-phantom.19"` behind the opt-in `network` / `http3` features. phantom is
pre-1.0 and changes fast; an upgrade is a pull request that runs the capture again and updates the
lists above.

## Tests

Run the in-process HTTP/3 unit and integration tests with:

```bash
cargo test --features "http3 test-util test-fixtures" --lib network::http3
```
