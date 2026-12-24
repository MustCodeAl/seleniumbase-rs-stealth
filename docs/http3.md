# HTTP/3 (experimental, off by default)

> [!IMPORTANT]
> This page is not on the docs site. Its user-facing copy is
> [HTTP/3](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/advanced/http3) on the core site
> (`docs/stealth/advanced/http3.md` in the seleniumbase-rs repository). When the measurements
> below change (a phantom upgrade), update both.

The `network` layer sends HTTP/1.1 and HTTP/2 with measured browser TLS and HTTP/2 settings through wreq
and `BoringSSL`. HTTP/3 needs a QUIC stack. The one used here is
[phantom-http](https://crates.io/crates/phantom-http) `=0.7.1`, which brings its own `BoringSSL`.
The two `BoringSSL` builds cannot be linked into one binary: on macOS arm64 the linker crashes, and
they export 6,047 of the same symbol names (`docs/design/http3.md`). So HTTP/3 runs in a separate
program, `sbrs-h3d`, and `network::http3` talks to it over stdin and stdout.

## Using it

```bash
cargo install --path h3d                   # builds sbrs-h3d (phantom and its BoringSSL)
```

```toml
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["http3"] }
```

```rust,ignore
use seleniumbase_rs_stealth::network::http3::{Http3Client, Http3Options, Http3Request};

let mut client = Http3Client::start(&Http3Options::new())?; // sbrs-h3d on the PATH, or SBRS_H3D
let response = client.send(Http3Request::get("https://example.com/")).await?;
assert_eq!(response.protocol(), "h3");
```

- Every request goes over HTTP/3 only; nothing falls back to HTTP/2 inside `sbrs-h3d`. To
  fall back automatically with negative cooldown, use `session::HttpSession` or
  `network::mitm::MitmProxy` with `Http3Mode::AltSvc` or `Http3Mode::PreferHttp3`.
- Binary discovery (`Http3Options::new()`) checks `SBRS_H3D` (`HELPER_VAR`) -> `SBRS_H3D_BIN` ->
  a sibling `sbrs-h3d` next to `std::env::current_exe()` -> `$HOME/.cargo/bin/sbrs-h3d` ->
  `"sbrs-h3d"` on `PATH`. A missing helper is `Http3Error::HelperMissing`; a helper that ended is
  `Http3Error::HelperEnded`. Nothing panics.
- The helper uses phantom's `chrome-158-macos` profile unless `Http3Options::profile` (or
  `for_browser` / `for_browser_brand` / `for_version` / `for_fingerprint`) names another. All 29
  catalog entries (Chrome, Edge, Brave, Opera, Firefox, Safari on desktop, Android, and iOS, plus
  the `vivaldi` alias) carry matching `default_user_agent` values, and `sbrs-h3d` exposes
  `--version` and `--list-profiles` CLI flags alongside `ping` and `capabilities` JSON commands
  (`Http3Client::ping`, `Http3Pool::ping`).
- `HttpSessionOptions` defaults to `Http3Mode::Disabled`; configure `http3_mode(Http3Mode)`,
  `http3_alt_svc(bool)`, `http3_cooldown(Duration)` (default 300s), and `http3_helper(PathBuf)`.
  `AltSvcCache` implements RFC 7838 (`clear`, `h3`, `h3-29`, same-host port overrides like
  `h3=":8443"`, `ma=`, `persist=1`, rejecting cross-host redirects), suppresses H3 retries during
  negative cooldown after UDP/QUIC failures, merges full browser persona headers
  (`WireFormat::headers_for(..., WireProtocol::Http3)`), respects `bypass` (`no_proxy`), and
  forwards authenticated `socks5://` / `socks5h://` / `connect-udp://` routes per request over the
  stdin JSON pipe (skipping TCP-only `http://`/`https://` proxies in `AltSvc`/`PreferHttp3` or
  erroring explicitly in `StrictHttp3`).
- `MitmOptions` (behind `#[cfg(feature = "http3")]`) exposes `http3_mode`, `http3_alt_svc`,
  `http3_helper`, and `http3_cooldown`: the browser-to-MITM leg keeps `--disable-quic` while the
  MITM-to-origin upstream leg replays HTTPS requests over fingerprinted HTTP/3. `HybridSessionBuilder`
  forwards HTTP/3 options to both legs and `HybridFetch::protocol()` exposes the negotiated
  `Option<WireProtocol>`.
- `sbrs-h3d` supports `socks5://` / `socks5h://` UDP relay and `connect-udp://` / MASQUE `https://`
  proxies (`Http3Options::socks5`, `Http3Options::connect_udp`, `Http3Request::proxy`), as well as
  per-request `Http3Request::request_kind(Http3RequestKind)` (`navigation` or `subresource`) so a
  single pooled worker handles both without spawning duplicate processes. TCP-only `http://` CONNECT
  proxies are rejected because QUIC requires UDP.
- `Http3Pool` reuses live `sbrs-h3d` helper processes (`Http3Options::pool(max_idle)`) and exposes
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
"Chrome's QUIC". The `h3d/` helper now tracks `phantom-http` `=0.7.1` (`chrome-158-macos` default).

## Version pin

`h3d/` pins `phantom-http = "=0.7.1"` and commits its own `Cargo.lock`. phantom is pre-1.0 and
changes fast. An upgrade is a pull request that runs the capture again and updates the lists above.

## Tests

`h3d/tests/local_h3.rs` starts a local HTTP/3 server (quinn and h3 on 127.0.0.1, a fresh
self-signed certificate) and drives `sbrs-h3d` against it:

- a GET over `h3`, with the profile's Chrome `User-Agent`;
- a POST body and a caller header;
- a server that never answers, which gives an error within the time limit;
- a line that is not a request, which gets an answer while the next request still works.

The library's unit tests check the line format against a stand-in script. Run them with:

```bash
cd h3d && cargo test
cargo test --features http3 --lib network::http3
```

The root crate never builds `h3d/`, so the usual gate does not build phantom.
