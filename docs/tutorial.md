# Stealth Scraping: Wire Fingerprints, Identities and the Browser Scraper

> [!IMPORTANT]
> This page is not on the docs site. The user docs of the stealth crates live on the
> core site, under `docs/stealth` in the `seleniumbase-rs` repository: start at
> [Sessions overview](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/session/overview)
> and [Advanced stealth](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/advanced/overview).
> A change users should read goes to those pages.

> [!NOTE]
> Use the single layered `seleniumbase-rs-stealth` crate. It re-exports the core API
> (`sb_cdp`, `BrowserConfig`, plus `BaseCase` when `webdriver` is enabled) and a curated
> `prelude` alongside four layers: `identity`, `client`, `network`, and `session`
> (`default = ["session", "webdriver"]`, zero BoringSSL). Enable `features = ["network"]`
> for BoringSSL TLS/HTTP2 impersonation (`HttpSession`, `MitmProxy`, `HybridSession`), or
> `features = ["http3"]` for `sbrs-h3d` HTTP/3. Use `default-features = false, features = ["session"]`
> for Pure CDP `CdpSession` with zero `thirtyfour` and zero BoringSSL.

A site can tell a client apart before any page script runs: by the TLS
`ClientHello`, by the HTTP/2 connection start, and by the order and spelling of
the request headers. [Stealth](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/introduction)
covers what a page can read from inside the browser. This page covers the
other side, the wire, and the pieces that keep an identity, its cookies and its
exit address together while a scraper works through a site's defences.

Everything here is young, and it is not a stable API yet: types and paths may
change between releases. The parts that exist are tested against local captures
and a local Chrome, on one system. Read [Limits](#limits) before you rely on any
of it.

## Status

| Part | Layer / Feature | State |
|---|---|---|
| Wire parsers: `ClientHello`, JA3, JA4 and `JA4_r`, peetprint, Akamai HTTP/2 strings | `network::spec` (`network-spec`, default) | Available |
| Measured browser tables (14 profiles across Chrome, Edge, Brave, Opera, Firefox, Safari) and strict `NotMeasured` lookup | `network::spec` (`network-spec`, default) | Available |
| Capture tools `capture_tls` and `capture_hints` | `session` (default) | Available |
| Capture tool `capture_h2` | `network` / `session` (`features = ["network"]`) | Available |
| `WireFormat`, `WireFormatBuilder`, `WireFormat::client_builder` (wreq with BoringSSL) | `network` / `session` (`features = ["network"]`) | Available |
| RFC 6265 cookie jar | `session` (default) | Available |
| `Identity`, its identity file, `EscalationPolicy` | `session` (default) | Available |
| Challenge detection, mitigation policy, proxy pool, per-site state, events | `session` (default) | Available |
| `CdpSession` (multi-browser Chromium CDP, no TLS spoofing) | `session` (default) | Available |
| Ephemeral-CA TLS server | `network` / `session` (`features = ["network"]`) | Available |
| `HttpSession` (including multi-browser handoff & optional `Alt-Svc` H3) | `network` / `session` (`features = ["network"]`) | Available |
| `MitmProxy` (Chromium SPKI + `FirefoxMitmPolicy` & BiDi proxy auth) | `network` / `session` (`features = ["network"]`) | Available |
| `HybridSession` (Chromium CDP + Firefox WebDriver/`BiDi` leg behind `webdriver`) | `network` / `session` (`features = ["network"]`) | Available |

The last three are tested against loopback sites, a scripted browser and, in
tests marked `#[ignore]`, a local Chrome 155 on macOS, run headless. None of
them was checked against a live service. [Limits](#limits) lists what that
leaves open.

## What you will learn

- Which crate to depend on, and what each one costs to build.
- What is measured, what is refused, and why a Windows or Linux persona gets an
  error instead of a guess.
- How to re-measure when Chrome updates.
- How to read the wire formats: JA3, JA4, peetprint and Akamai strings.
- How to build an impersonating client from a measured profile, or from your own
  JA3, JA4, peetprint and Akamai inputs, and what is refused up front.
- How the cookie jar, the stealth identity and its file, and the session policy
  behave.
- How `CdpSession` fetches, detects a challenge, mitigates, and rotates the
  egress and the profile.
- How `HttpSession` continues a browser's session as plain requests that carry
  the same wire fingerprint.
- What the ephemeral-CA TLS server is for, and how `MitmProxy` uses it to put a
  real Chrome behind the same fingerprint.
- How `HybridSession` moves between the two as the policies decide.

## Which crate to depend on

For in-page stealth and scraping, without BoringSSL or cmake:

```toml
[dependencies]
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth" }
```

For TLS/HTTP2 impersonation, use this dependency instead (builds BoringSSL and
needs cmake and a C/C++ toolchain):

```toml
[dependencies]
seleniumbase-rs-stealth = { git = "https://github.com/MustCodeAl/seleniumbase-rs-stealth", features = ["network"] }
```

The default features enable `session` (`client` and `network-spec`) and `webdriver` (zero BoringSSL). Disable default features with `default-features = false, features = ["session"]` for Pure CDP `CdpSession` without `thirtyfour`. `network` adds BoringSSL/wreq wire transport, `HttpSession`, `MitmProxy`, and `HybridSession`.
Import every browser and fingerprint type through the same facade (or `use seleniumbase_rs_stealth::prelude::*;`); no separate
core or implementation-crate Git dependency is needed. With `network` enabled:

```rust
use seleniumbase_rs_stealth::{
    identity::{policy::CanvasNoise, Fingerprint, StealthPolicy},
    network::MitmProxy,
    session::{CdpSession, HybridSession},
};
```

Examples importing the `network` module require that feature; the codec, scraping
and in-page examples use the default configuration. The crate's feature
switches are `client`, `network-spec`, `session`, `webdriver`, `network`, and `http3`; optional core APIs retain their own
feature gates. TLS and HTTP/2 spec errors remain `TlsSpecError` and `H2SpecError`
in the codec re-exports.

## What is measured, and what is refused

Every wire value this crate imitates was measured from a real browser by a
capture tool and stored as JSON in `src/network/spec/measured`. Nothing is typed by
hand. The files are embedded with `include_str!`, parsed once, and looked up by
browser and operating system.

Today the embedded catalog holds **14 measured profiles** across six browsers and four operating systems:

- **Chrome**: `155` on macOS, Windows, and Linux; `154` on Android
- **Edge**: `157` on Windows; `153` on Android
- **Brave**: `158` on Windows (including `Sec-GPC: 1`); `153` on Android
- **Opera**: `139` on Windows; `102` on Android
- **Firefox**: `157` on Windows and `156` on Android (with RFC 8879 `ZSTD` certificate compression, `record_size_limit`, HTTP/2 `initial_stream_id = 3`, and zero `Sec-CH-UA*`)
- **Safari**: `26` on macOS and iOS (WebKit TLS + HTTP/2 and zero `Sec-CH-UA*`)

Each record holds the user agent, the TLS spec (and the one used for WebSocket), the HTTP/2 start, the header lists and their order, the client hints, and where it came from:

```rust
use seleniumbase_rs_stealth::identity::fingerprint::OsType;
use seleniumbase_rs_stealth::browser::config::Browser;
use seleniumbase_rs_stealth::network::spec::measurement::{self, WireMeasurementError};

# fn demo() -> Result<(), WireMeasurementError> {
let chrome = measurement::get(Browser::Chrome, OsType::Macos)?;
assert_eq!(chrome.major, 155);
println!("{} captured on {}", chrome.provenance.browser, chrome.provenance.captured_on);
// The JA4 of the measured hello. The capture recorded t13d1517h2_8daaf6152771_cb7bf5808d99
// for it, in the file's `capture` evidence.
println!("{}", chrome.tls.ja4());

// An unmeasured (Browser, OsType) pair is always an error, never a nearby guess.
let unmeasured = measurement::get(Browser::Safari, OsType::Windows);
assert!(matches!(unmeasured, Err(WireMeasurementError::NotMeasured { .. })));
# Ok(())
# }
```

`WireMeasurementError::NotMeasured { kind, os }` is the error the design plan calls
`SpecError::NotMeasured`; `codec::measurement::SpecError` is an alias for
`WireMeasurementError`. The TLS and HTTP/2 refusals live in two other enums with the
same name, `codec::tls_spec::TlsSpecError` and `codec::h2_spec::H2SpecError`.

Why an unmeasured pair is refused rather than approximated: a made-up persona
is worse than no persona. A TLS stack that claims to be Safari on Windows or Chrome on iOS with
values copied from another OS is a contradiction a detector can see, and
the crate has no way to know which of the two differ. Unmeasured `(Browser, OsType)` pairs stay refused until someone runs the capture tools on that system
and commits the result. The same rule shows up higher up:

- `WireFormat::for_system(Browser::Safari, OsType::Windows)` and
  `WireFormat::from_fingerprint` of an unmeasured `(BrowserBrand, OsType)` `Fingerprint` return
  `WireFormatError::Measurement(WireMeasurementError::NotMeasured { .. })`.
- `WireFormat::for_brand(brand, os)` maps a `BrowserBrand` directly to a measured wire profile
  (including `BrowserBrand::Firefox` and `BrowserBrand::Safari`).
- `WireFormat::from_fingerprint` of a fingerprint whose user agent
  claims another major than the measured one returns
  `WireFormatError::VersionMismatch`: Chrome 155's handshake under a Chrome 153
  user agent is a contradiction too.
- `WireFormat::random(seed)` only draws from measured entries, and
  the identity it builds claims the measured major
  (`Fingerprint::randomized_with_major` / `randomized_for_brand_with_major` / `randomized_opera`).

## Re-measuring when Chrome updates

The measured file describes the Chrome that was installed when it was captured.
When Chrome moves to a new major version, nothing updates the file for you: the
profile still describes Chrome 155, and a site sees the difference. To add the
new version:

1. Update Chrome. The tools start their own browser (the system Chrome, or the
   one `--chrome PATH` names), headed. Leave `--headless` off: a headless
   Chrome reports a different identity, so `capture_hints` refuses it
   (`CaptureError::Headless`) and the others do not measure its identity.
2. Run the three tools in this order, from the repository root. Each extends the
   same file, named `<browser>-<major>-<os>.json`, and `capture_h2` refuses a
   Chrome of another version than the file it extends.

   ```text
   cargo run -p seleniumbase-rs-stealth (`session`)      --example capture_tls
   cargo run -p seleniumbase-rs-stealth (`session`)      --example capture_hints
   cargo run --features network --example capture_h2
   ```

   - `capture_tls` points the browser at a loopback listener that records each
     `ClientHello` and hangs up. The JA3, JA4 and peetprint strings and the raw
     bytes all come from what the browser sent. It prints the known gaps and
     whether the result can be reproduced.
   - `capture_hints` serves a small page that asks the browser for its
     high-entropy hints and records the `Sec-CH-UA*` request headers of the same
     browser. If the two disagree, nothing is written. For a browser the tool
     cannot drive, `--snippet` prints a script to paste into its developer
     console.
   - `capture_h2` serves a small HTTPS site with an [ephemeral
     CA](#the-ephemeral-ca-tls-server), starts Chrome so that it trusts only
     that CA, and reads the first request on each of five connections (a
     navigation, a `fetch`, an image, a script, a stylesheet), once over HTTP/2
     and once over HTTP/1.1. `--h1` and `--h2` run one pass only.

   They share these options: `--out DIR` (default `src/network/spec/measured`),
   `--fixtures DIR` (default `tests/fixtures/measured`, for the raw bytes),
   `--chrome PATH`, `--lang TAG` (sets `Accept-Language`, default `en-US`),
   `--probes N`, `--timeout SECS`, `--headless`, `--no-sandbox`, `--snippet` and
   `--help`.
3. Add the new file to the `SOURCES` list in `src/network/spec/measurement.rs`. The test
   `tests/wire_measurement.rs` fails when a file in `src/network/spec/measured` is missing
   from that list.
4. Run the wire tests, including `tests/impersonate_wire.rs`. They compare what
   our client sends with the measured file and fail, by name, when a known gap
   closes or a new difference appears.

A new Windows or Linux entry comes the same way: run the tools on that system.
Safari has no tool yet beyond the `capture_hints` console snippet.

## Reading the wire formats

All of `seleniumbase_rs_codec` is pure: no sockets, no clock, no files, and
`#![forbid(unsafe_code)]`. Every parser bounds its input and returns an error
for hostile or truncated bytes instead of panicking.

| Format | Type | What it is |
|---|---|---|
| TLS `ClientHello` | `codec::client_hello::ClientHello` | `ClientHello::parse(records)` decodes the first handshake message, across TLS records. `ClientHello::needed_len(prefix)` says how many bytes a capture loop still needs. |
| JA3 | `codec::ja3::Ja3` | Five comma-separated fields with GREASE removed. `Ja3::parse`, `Ja3::of(&hello)`, `hash()` (MD5, as JA3 defines it). |
| JA4 | `codec::ja4::Ja4` | `a_b_c` of FoxIO's TLS-client definition. `Ja4::of`, `Ja4::of_original_order` (`JA4_o`), `Ja4::parse`, `diff`. |
| `JA4_r`, `JA4_ro` | `codec::ja4::Ja4Raw` | The unhashed, sorted or wire-order variants. `Ja4::raw(&hello)`, `Ja4Raw::parse`, `Ja4Raw::hashed()`. |
| peetprint | `codec::ja3::Peetprint` | A JA3-like format that also records signature algorithms. GREASE shows as `GREASE`. |
| Akamai HTTP/2 | `codec::akamai::Akamai` | `SETTINGS \| WINDOW_UPDATE \| PRIORITY \| pseudo-header order`. |

Only JA4 itself is implemented. JA4H, JA4S, JA4X and the other JA4+ methods carry
a different licence and are not part of this crate.

```rust
use seleniumbase_rs_stealth::network::spec::akamai::Akamai;
use seleniumbase_rs_stealth::network::spec::ja3::Ja3;
use seleniumbase_rs_stealth::network::spec::ja4::Ja4;

# fn demo() -> Result<(), Box<dyn std::error::Error>> {
// The Akamai string measured from Chrome 155 on macOS.
let akamai: Akamai = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p".parse()?;
assert_eq!(akamai.settings, vec![(1, 65536), (2, 0), (4, 6_291_456), (6, 262_144)]);
assert_eq!(akamai.window_update, 15_663_105);

// One JA4 and one JA3 measured from the same browser.
let ja4: Ja4 = "t13d1517h2_8daaf6152771_cb7bf5808d99".parse()?;
assert_eq!(ja4.a, "t13d1517h2");
let ja3: Ja3 = "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,\
                13-10-35-18-65281-27-45-65037-5-0-23-17613-51-51764-43-11-16,4588-29-23-24,0"
    .parse()?;
assert_eq!(ja3.version, 771);
# Ok(())
# }
```

Chrome shuffles its TLS extensions on every connection, so its JA3 changes from
one connection to the next by design. JA4 sorts them first and stays stable.
Compare JA4 when you compare a browser with a client.

The spec types sit on top of the parsers. A `TlsSpec`
(`TlsSpec::from_client_hello`) is the whole TLS profile as plain data, and an
`H2Spec` (alias `H2Spec`; `H2Spec::from_capture`, `H2Spec::from_akamai`) is
the HTTP/2 start. Each has `check_reproducible()`, which says whether the
BoringSSL and wreq stack can send it, and names what it cannot.

## An impersonating client

The `wire` crate turns a measured profile into a wreq client:

```rust
use seleniumbase_rs_stealth::network::client::{
    WireFormat, WireProtocol,
};
use seleniumbase_rs_stealth::browser::config::Browser;
use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let profile = WireFormat::measured(Browser::Chrome)?;
let client = profile.client_builder()?.build()?;

let request = client.get("https://example.com/");
let request = profile.apply(request, RequestShape::Document, None, WireProtocol::Http2)?;
let response = request.send().await?;
# drop(response);
# Ok(())
# }
```

- `client_builder` returns a `wreq::ClientBuilder` with the profile's
  `ClientHello`, HTTP/2 start and default headers. You add proxies, timeouts and
  a trust store, then build. Certificate verification stays on: trust a private
  root with `tls_cert_store`, never by turning verification off.
- `profile.apply` gives one request the headers of its shape
  (`RequestShape::Document` for a navigation, `RequestShape::Fetch` for a
  script-issued request) in the measured order and spelling. The identity
  headers (`User-Agent`, `Sec-CH-UA*`, `Accept-Language`, `Cookie`) are filled in
  per request, so rotating an identity needs no new connection setup. The
  cookie is passed in and never stored. On HTTP/2 the list ends with the
  `priority` header of the measured table for the request's `Sec-Fetch-Dest`;
  Chrome sends it on HTTP/2 only.
- The profile carries the measured TLS without its known gaps (see
  [Limits](#limits)) and keeps extension permutation on, as Chrome does.
- Cookies, redirects, body limits and the hand-over from a browser are not part
  of this client. That is what [`HttpSession`](#httpsession) is for.

Other ways to get a profile: `WireFormat::for_system(kind, os)`,
`WireFormat::from_fingerprint(&fp)` (a Chromium identity that claims
the measured major) and `WireFormat::random(seed)`. A profile from a fingerprint
sends that fingerprint's user agent, languages and client hints: its own hints when
it sets them, otherwise the ones its Chrome major sends, as seleniumbase-rs computes
them (`ClientHeaders::from_fingerprint`). A measured profile sends the hints the
measured browser sent. To change the `Accept-Language`, localize the fingerprint
(`locale.localize(&fp)?`) before building the profile.

## Custom inputs

Every part of a profile can be supplied by the caller. `WireFormatBuilder`
starts from the newest measured Chrome (or `base`/`base_on` another measured
entry) and layers your inputs over it. What an input does not carry comes from
the base: a JA3 has no signature algorithms, an Akamai string has no HEADERS
priority, a header list has no TLS.

```rust
use seleniumbase_rs_stealth::identity::fingerprint::{Fingerprint, OsType};
use seleniumbase_rs_stealth::network::client::WireFormat;

# fn demo() -> Result<(), Box<dyn std::error::Error>> {
// The identity is a core fingerprint's: here one with its own User-Agent and languages.
let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 7, 155)
    .to_builder()
    .user_agent("Mozilla/5.0 (custom)")
    .accept_languages("de-DE,de;q=0.9")
    .build()?;
let profile = WireFormat::builder()
    .akamai("1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p")?
    .fingerprint(&fingerprint)?
    .build()?;
assert_eq!(profile.client_headers().user_agent, "Mozilla/5.0 (custom)");
# Ok(())
# }
```

| Method | What it replaces |
|---|---|
| `base(kind)`, `base_on(kind, os)` | The measured entry that supplies everything the other inputs leave out. Call first: it discards the TLS and HTTP/2 inputs given before it. |
| `ja3(&str)` | Version, ciphers, extensions, groups and point formats. Turns extension permutation off, so the JA3 arrives exactly as given. |
| `ja4_r(&str)`, `ja4_ro(&str)` | Ciphers, extensions and signature algorithms, from a sorted or wire-order raw JA4. |
| `peetprint(&str)` | Ciphers, extensions, groups, versions, ALPN, signature algorithms, PSK modes and certificate compression. |
| `signature_algorithms(&[u16])` | The signature algorithms alone. |
| `grease(bool)`, `permute_extensions(bool)` | GREASE (RFC 8701) and Chrome-style extension shuffling. Call `grease` before `ja3`: a spec that lists padding needs GREASE off. |
| `akamai(&str)` | HTTP/2 SETTINGS and their order, the connection window, PRIORITY frames and the pseudo-header order. The HEADERS priority fields stay the base's. |
| `fingerprint(&Fingerprint)` | The identity headers (`User-Agent`, `Accept-Language`, client hints) of a core fingerprint: its own client hints, or the ones its Chrome major sends. |
| `client_headers(ClientHeaders)` | The identity headers as captured from a browser (`ClientHeaders::from_captured`) or written by hand. |
| `header`, `without_header`, `header_order`, `priority`, `headers` | Header names, values, order and the HTTP/2 `priority` value per `Sec-Fetch-Dest`, per request shape. |

The inputs that need the base to be judged (`ja3`, `ja4_r`, `ja4_ro`,
`peetprint`, `signature_algorithms`, `akamai`) return their error at once. The
identity and header inputs are checked in `build()`. Nothing is sent before a
client exists.

### What is refused

BoringSSL and wreq cannot emit everything a browser can. Anything they cannot
reproduce is refused with a named error before a client exists, and
`tests/impersonate_wire.rs` proves on the wire that an accepted input arrives as
given. The errors are variants of `WireFormatError`: `Tls(..)` wraps
`codec::tls_spec::TlsSpecError`, `Http2(..)` wraps `codec::h2_spec::H2SpecError`,
`Convert(..)` wraps the rules that belong to the client stack itself. A string that
is not well formed at all is `Ja3(..)`, `Ja4(..)`, `Peetprint(..)` or `Akamai(..)`.

| Input | Refused | Error |
|---|---|---|
| Handshake version | Anything other than TLS 1.2 (`771`), the only value BoringSSL writes | `LegacyVersion` |
| Cipher suites | DHE suites, the TLS 1.3 CCM suites, the signalling suites, anything BoringSSL does not write; a subset of the three TLS 1.3 suites | `UnsupportedCipher`, `Tls13Suites` |
| Extensions | `pre_shared_key`, `early_data`, `post_handshake_auth`, `trust_anchors` (`0xCA34`), GREASE ids listed as extensions, any id with no BoringSSL option; a repeated id | `UnsupportedExtension { id, reason }`, `DuplicateExtension` |
| Supported groups and key shares | x448, brainpool, secp256k1, the larger FFDHE groups; a key share for a group that is not offered | `UnsupportedGroup`, `KeyShareNotOffered` |
| Signature algorithms | ML-DSA (`0x0904` to `0x0906`) and any id outside the set BoringSSL writes | `UnsupportedSigalg { id, name }` |
| HTTP/2 SETTINGS | Ids other than 1 to 6, 8 and 9 (GREASE and experimental settings); a repeated id; a value outside RFC 9113's range; leaving out `SETTINGS_INITIAL_WINDOW_SIZE`, which wreq always sends | `UnsupportedSetting`, `DuplicateSetting`, `SettingValue`, `SettingAlwaysSent` |
| HTTP/2 window and priority | A window increment that passes 2^31-1; a PRIORITY frame for stream 0, or two for one stream (wreq drops both silently) | `WindowUpdate`, `Priority { stream, reason }` |
| ALPN | Anything wreq cannot announce besides `h2` and `http/1.1` | `Convert(..)` |

For example, a JA3 that adds `trust_anchors` and a signature algorithm BoringSSL
cannot write:

```rust
use seleniumbase_rs_stealth::network::client::{WireFormatError, WireFormat};
use seleniumbase_rs_stealth::network::spec::tls_spec::TlsSpecError;

# fn demo(ja3_with_trust_anchors: &str) {
let refused = WireFormat::builder().ja3(ja3_with_trust_anchors);
assert!(matches!(
    refused,
    Err(WireFormatError::Tls(SpecError::UnsupportedExtension { id: 0xCA34, .. }))
));

let refused = WireFormat::builder().signature_algorithms(&[0x0904]);
assert!(matches!(
    refused,
    Err(WireFormatError::Tls(SpecError::UnsupportedSigalg { id: 0x0904, .. }))
));
# }
```

A refusal is not a bug to work around. It means the pinned BoringSSL and wreq
cannot send what you asked for, and sending something close would be a different
fingerprint from the one you named.

## The cookie jar

`scrape::jar::store::CookieJar` is an RFC 6265 cookie store with the RFC 6265bis
rules Chrome ships. It does the storage model of section 5.3 and the header
building of section 5.4, checks domains against the Public Suffix List (`psl`),
and converts to and from CDP cookies. Every function that needs the time takes
`now` in seconds since the Unix epoch.

```rust
use seleniumbase_rs_stealth::session::jar::store::{CookieJar, SiteContext};
use url::Url;

# fn demo() -> Result<(), Box<dyn std::error::Error>> {
let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)?
    .as_secs();
let url = Url::parse("https://shop.example.com/cart")?;

let mut jar = CookieJar::new();
jar.receive(&url, "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax", now);
let header = jar.header_for(&url, SiteContext::SameSite { top_level: true }, now);
assert_eq!(header.as_deref(), Some("sid=abc"));
# Ok(())
# }
```

What the jar enforces: `Secure` cookies need a secure origin (https or wss, or a
loopback host), `__Secure-` and `__Host-` prefixes, `SameSite=None` needs
`Secure`, and a `Domain` on a public suffix or an IP address is refused. Lifetimes
are capped at 400 days. A cookie it refuses comes back as
`SetCookieOutcome::Ignored(IgnoreReason)` with the reason. The jar is bounded: 180
cookies and 256 KiB per site, 3000 cookies in all, and a path or domain over its
limit is refused. `Debug` prints counts only, and a jar read back from a file is
checked against the same rules, so an edited file cannot smuggle in a cookie the
jar would never store.

`CookieJar::from_cdp(&cookies, now)` and `to_cdp(now)` convert to and from the
cookies a CDP browser reports, which is how `CdpSession` moves an identity
between runs.

## Identity, session policy and the identity file

A `Identity` (`scrape::passport::identity`) is what a scrape session
presents to a site: the `Fingerprint`, a reference to the measured browser its
wire behaviour comes from (`WireMeasurementRef`), the cookies it earned, the client
hints each origin asked for, the clearances found in the jar, and the egress
those cookies were earned through.

```rust
use seleniumbase_rs_stealth::session::passport::identity::{WireMeasurementRef, Identity};
use seleniumbase_rs_stealth::session::runtime::identity_file;
use seleniumbase_rs_stealth::identity::fingerprint::{Fingerprint, OsType};
use seleniumbase_rs_stealth::browser::config::Browser;

# async fn demo(now: u64) -> Result<(), Box<dyn std::error::Error>> {
let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 7, 155);
let emulation = WireMeasurementRef { kind: Browser::Chrome, major: 155, os: OsType::Macos };
let identity = Identity::new(fingerprint, emulation, None, now)?;

identity_file::save("identity.json", &identity).await?;
let again = identity_file::load("identity.json").await?;
# drop(again);
# Ok(())
# }
```

Things to know:

- **A clearance belongs to the address that earned it.** A clearance cookie is
  bound to the exit address, so an identity is used again only through the same
  egress. `check_proxy` returns `IdentityError::ProxyMismatch` for any other.
  `check_wire_measurement` refuses an identity made for another Chrome major than the
  measured one.
- **It never holds a proxy.** A proxy can carry a password, so
  `Identity::new` builds the fingerprint again without it (a built
  `Fingerprint` is never edited, see
  [Moving a fingerprint to a locale](#moving-a-fingerprint-to-a-locale)),
  serialization leaves it out, and `verify` refuses an identity that has one. `Debug`
  prints the cookie count and the egress key only. A clearance records the cookie's name, never its value.
- **The identity file is private.** It holds cookies, which are credentials. It
  is written atomically (a synced temporary file renamed over the target) with
  mode `0600` on Unix, and an older file with wider permissions is replaced. It
  is read only if group and others have no access (`IdentityFileError::Permissions`
  names the fix: `chmod 600`, or delete it). The file is not corrected for you,
  because wider permissions mean the cookies may already have been read. The
  schema is read first, so a file from another version is reported as that
  (`IdentityError::Schema`); a parse error says where it failed (line and
  column) and in which way, never the value it met, which may be a cookie. The
  file is limited to 16 MiB. One process writes a file at a time; there is no
  lock between processes. On systems other than Unix there is no mode to check.

`EscalationPolicy` (`scrape::passport::policy`) decides when a session should move
between plain HTTP and the browser, as a pure function of the mode, the identity,
the site's state and the time:

```rust
use seleniumbase_rs_stealth::session::challenge::mitigation::FetchKind;
use seleniumbase_rs_stealth::session::passport::identity::Identity;
use seleniumbase_rs_stealth::session::passport::policy::{EscalationPolicy, Escalation};

# fn demo(identity: &Identity, now: u64) {
let policy = EscalationPolicy {
    require_clearance_for_http: true,
    ..EscalationPolicy::default()
};
// An HTTP session whose identity holds no clearance for the site goes to the browser.
let step = policy.before_fetch(FetchKind::Http, identity, "example.com", None, now);
assert!(matches!(step, Escalation::Escalate(_)));
# }
```

The defaults are a margin of 120 seconds before a clearance expires, demotion
back to HTTP after a solve, and a preference for HTTP. `after_fetch` turns an
`Mitigation::Escalate` seen in HTTP mode into an escalation and a solved challenge in
the browser into a demotion when the identity now holds a clearance. The tables
are in the module documentation. `CdpSession` stays in the browser and never
applies them. [`HttpSession`](#httpsession) offers `preflight` and `assess` for a
caller that runs its own loop, and [`HybridSession`](#hybridsession) applies
them for you.

## Challenge detection and mitigation

`scrape::challenge::detect::detect` reads a `ResponseView` (URL, status, headers,
body) and returns a `Detection`: a `ChallengeKind` and the `ChallengeEvidence` behind it.

- The kinds are `None`, `JsChallenge` (a script must run), `Interactive` (a widget
  must be completed), `Blocked` and `RateLimited { retry_after_secs }`.
- The vendors are Cloudflare, DataDome, PerimeterX, Akamai, Imperva, Kasada and
  AWS WAF, with the clearance cookie each one sets (`clearance_cookie(vendor)`;
  Kasada has none).
- A response is a challenge only when it carries an interstitial marker. A vendor
  header, a CAPTCHA widget on a normal page, or a bare 403 is evidence and
  nothing more. A 429 with no marker is `RateLimited`; the `Retry-After` header
  is read only as a number of seconds, not as a date.
- Only the first 256 KiB of a body is scanned.

`MitigationPolicy::decide(&detection, &AttemptContext)` turns a detection into one
`Mitigation`. It is a pure function; the caller passes the attempt number, the mode,
the streak of challenges the site has shown, whether another egress exists, and
`now`.

| Detection | Decision |
|---|---|
| `None` | `Proceed` |
| Anything else, once `attempt >= max_challenge_attempts` (default 3) | `GiveUp` |
| `RateLimited` | `Cooldown` for `Retry-After` (capped at one hour), or 60 s |
| `Blocked` | `RotateProxy`, or `Cooldown` (900 s by default) when there is nothing to rotate to |
| Script or interactive challenge, HTTP mode | `Escalate` to the browser when it can; otherwise retry, rotate, or give up |
| Script or interactive challenge, browser mode | `Solve`; a streak of 2 rotates the egress (when another exists) and a streak of 3 rotates the profile |

A solve is the browser waiting for the vendor's clearance cookie, after clicking
a widget if there is one (`cdp::solve_widget`, which uses the core's
`Page::solve_captcha_with`: it presses along a human path and again, up to three
times, when the page shows no result). A widget that never clears is a failed
attempt, which the policy judges like a script challenge that stands, not an
error. It is an attempt, not a
guarantee: sites change their pages, and no solver here promises to pass any
service.

## CdpSession

`session::cdp_session::CdpSession` drives a Chromium-family browser (`Chrome` by default, or `Edge`, `Brave`, `Opera`, `Vivaldi`, `Chromium`, `Comet`, `ChromeForTesting`, `ChromeHeadlessShell` via `CdpSessionBuilder::browser(Browser)`, inspected via `CdpSession::browser_kind()`) through
the pure CDP engine. It does no TLS spoofing: the browser's own handshake leaves the
machine, so the page sees a genuine browser while keeping the selected brand aligned across rotation (`persona_for_brand_and_version`, `rotate_fingerprint`). What it adds is the loop a
bot-protected site needs around it.

```rust
use seleniumbase_rs_stealth::network::proxy::geo::CountryCode;
use seleniumbase_rs_stealth::session::cdp_session::CdpSession;

# async fn demo() -> Result<(), seleniumbase_rs_stealth::session::error::SessionError> {
let mut scraper = CdpSession::builder()
    .geo_proxies([("http://user:pass@de.proxy.example:8080", CountryCode::try_new("DE")?)])?
    .max_challenge_attempts(4)
    .build()
    .await?;
let page = scraper.fetch("https://example.com/").await?;
println!("{} bytes, status {}", page.body.len(), page.status);
scraper.close().await?;
# Ok(())
# }
```

### The fetch loop

`fetch(url)` loads the URL, reads the answer and the rendered page, runs
`detect`, and asks the `MitigationPolicy` what to do:

- a real page ends the loop and comes back as a `CdpFetch` (URL after
  redirects, status, headers, the rendered body, the `Detection`, how many loads
  it took, the challenge solved on the way, and the egress);
- a challenge is solved in the browser (`solve_challenge`), then the page is
  loaded again with the clearance it earned;
- repeated challenges change the egress (`rotate_proxy`) and then the browser
  profile (`rotate_fingerprint`). With the default of three attempts, a fetch gives
  up before the profile ladder starts unless the site's stored streak was already
  high; raise `max_challenge_attempts` to let one fetch climb it;
- a rate limit or a block with no egress to change to starts a cooldown for the
  site, which the next fetch respects (`SessionError::CoolingDown`);
- when the attempts run out the fetch fails: `SessionError::Unsolved` if a
  challenge was still there, `SessionError::GaveUp` for another reason.

What each site did is kept in a `Ledger` (successes, challenges, blocks, the
streak, a cooldown, the egress it last answered through). The default is in
memory; `JsonLedger::open(path)` keeps one file, written atomically with
`0600` permissions, bounded to 10,000 sites, never reset when it cannot be read
(an unreadable file is an error and is left alone), and with one writer at a
time. Pass it with `ledger(Arc::new(store))`. `rate_limit(calls,
window)` limits fetches per site.

### Egress and the profile

Proxies are `(spec, country)` pairs. A spec is `scheme://[user:password@]host:port`
with `http`, `https`, `socks5` or `socks5h`; the credentials are taken out of the
string at once and never appear in `Debug`, `Display`, logs, events, errors or
serialized state, which carry the `ProxyKey` (scheme, host, port, country)
instead. The country decides the language and the time zone the browser presents
while it leaves through that proxy, from a built-in locale table (the
`StaticGeoResolver`; no IP lookup service ships).

`proxy_rotation` picks how the pool chooses, with core's `RotationStrategy`
(`seleniumbase_rs::config::proxy_list`): `RoundRobin` (the default),
`Random { seed: Option<u64> }`, `LeastFailures` or `StickyPerSite`. The pool is a
core `ProxyList` plus the exit country of each route, and the list does the
choosing and the counting; `ProxyPool::from_list` takes one you built, and
`quarantine(after_failures, rest)` sets its quarantine. An egress with three
failures in a row is out of rotation for ten minutes by default.

- `rotate_proxy()` opens a new browser context behind the new proxy and drops
  the old one with its cookies, because a clearance belongs to the address that
  earned it. When the new egress is in another country, the browser is also
  started again with the same profile in that country's language and time zone,
  because the fingerprint is written into every document before its scripts run.
  It returns `SessionError::NoProxyLeft` when the pool has nothing else.
- `rotate_fingerprint()` derives a new seed, draws a new fingerprint for the same
  operating system that claims the version of the Chrome that is running, and
  starts the browser again behind the same egress, with empty cookies. What is
  known of each site stays.
- The first profile claims the installed Chrome's major version. Unless you pass
  a `fingerprint(..)`, `build()` first starts a headless Chrome once to learn
  which version is installed, and closes it again. `seed(..)` makes a run
  repeatable.

### Moving a fingerprint to a locale

A built `Fingerprint` is read through accessors and never changed: every setting is
one `Spoof` (`Natural`, `Random`, `Value` or `Off`) of the core's fingerprint API,
and a change builds the next fingerprint. The locale helpers follow that.
`LocaleExt::localize` and `ProxyLocale::localize` return the fingerprint moved to
the locale (language list, `Accept-Language`, time zone and a position near the
city, a function of the fingerprint's seed) and leave the one they were given as it
was. `ProxyLocale::localize` takes the time zone its egress reported.

```rust
use seleniumbase_rs_stealth::identity::fingerprint::{Fingerprint, OsType};
use seleniumbase_rs_stealth::network::proxy::geo::{Locale, LocaleExt};

# fn demo() -> Result<(), Box<dyn std::error::Error>> {
let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 7, 155);
let german = Locale::by_tag("de-DE").ok_or("no such locale")?;

let moved = german.localize(&fingerprint)?;

assert_eq!(moved.locale().as_str(), Some("de-DE"));
assert_eq!(moved.timezone().as_str(), Some("Europe/Berlin"));
assert_eq!(moved.user_agent(), fingerprint.user_agent());
# Ok(())
# }
```

Every other setting is kept, and a fingerprint that denies geolocation
(`Spoof::Off`) keeps denying it instead of being handed a position. The move
fails with `SessionError::Fingerprint` (`FingerprintError` for `LocaleExt`) when the
core refuses to build the result; a fingerprint that was built before does not
cause that. To change anything else, start from `fingerprint.to_builder()`, change
it and call `build()?`.

### Identities and sessions

`export_identity()` takes the identity out of the scraper: the fingerprint, the
cookies the browser holds, the clearances among them, and the egress. Save it
with the [identity file](#identity-session-policy-and-the-identity-file).
`import_identity(&id)` puts one back: it refuses an identity for another egress
or another Chrome major, restarts the browser when the fingerprint differs, and
sets the cookies. `save_session(name)` and `load_session(name)` keep cookies and
local storage in a `SessionStore`, the way a browser pool lease does.

### Events and errors

The scraper reports what it does to an `EventSink`. A `SessionEvent` can hold a
URL only as a `RedactedUrl` (userinfo and sensitive query values removed) and a
proxy only as a `ProxyKey`, so a password or token cannot reach a sink by
construction. The default sink, `TracingEventSink`, writes each event to
`tracing` on the target `seleniumbase_rs_scrape`; `CollectingEventSink` keeps
the newest events for tests. Errors are `SessionError`, whose URLs are redacted
too, and which map to `SeleniumBaseError` (`ErrorKind::Stealth`) at the crate boundary.

### Lifetime

A launched browser lives until `close()`. There is no idle timeout and no
deadline in the scraper: it can sit unused for as long as the process lives and
be used again.

## HttpSession

`session::http::HttpSession` sends plain HTTP requests that look like
the browser a page came from. A browser spends a second or more on a page;
a request spends milliseconds. Once a page has earned its cookies (a login, a
passed check), an `HttpSession` carries them on: the measured TLS `ClientHello`
and HTTP/2 start (plus optional RFC 7838 `Alt-Svc` HTTP/3 upgrades via `HttpSessionOptions::http3_alt_svc(true)` with transparent fallback to HTTP/2), the header names, order and spelling of that browser on that
system, and the user agent, client hints and `Accept-Language` of the page or
identity. A browser or system that was not measured is refused, not
approximated.

```rust
use seleniumbase_rs_stealth::network::{HttpSessionOptions, HttpSession};
use seleniumbase_rs_stealth::sb_cdp::Page;

# async fn demo(page: Page) -> Result<(), Box<dyn std::error::Error>> {
let session = HttpSession::from_page(&page, None, HttpSessionOptions::new()).await?;
let reply = session.get("https://example.com/api/orders").await?;
let orders: serde_json::Value = reply.json()?;
println!("{orders}");
// Write the cookies that responses set back into the browser.
session.sync_cookies_back(&page).await?;
# Ok(())
# }
```

### Making one

- `HttpSession::from_page(&page, egress, options)` (async) copies the cookies of
  the page's browser profile into the jar, reads `navigator.userAgent` and
  `navigator.languages` from the page, and follows the route its traffic takes:
  the proxy of its browser context. `egress` is the exit the page leaves
  through; `None` takes the context's own proxy or goes direct. A browser-wide
  proxy, such as a MITM proxy the browser was launched with, is not visible to a
  page, so say so with `egress`.
- `HttpSession::from_identity(&identity, egress, options)` builds one from a
  [`Identity`](#identity-session-policy-and-the-identity-file): its
  fingerprint becomes the user agent, hints and languages, and its cookies fill
  the jar.

Both refuse, before any request, what would contradict the measured handshake:

- A browser of another major version than the measured one:
  `HttpError::VersionMismatch { browser, measured }`. For a page (`from_page` for CDP or
  `from_browser_session` for WebDriver/Firefox/Safari), both the user agent and browser version are checked.
- Brave pages are detected via `navigator.brave`; raw page handoffs refuse `HeadlessChrome` and
  `HeadlessEdg` announcements (`scrub_headless_user_agent` normalizes headless tokens) as well as
  unmeasured `(Browser, OsType)` pairs (`HttpError::WireFormat(..)`). A headless browser that was
  given no fingerprint announces itself, so give it one or run it headed.
- An identity of another egress than the one passed, or a page whose context
  proxy is another than `egress`: `HttpError::Identity(..)`.

### Requests

`session.get(url)` sends a `GET`. `session.request(method, url)` returns an
`HttpRequest`; nothing is sent until `.send().await`, and a mistake in a setter
is reported there.

```rust
use seleniumbase_rs_stealth::network::{HttpSession, Method};
use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;

# async fn demo(session: HttpSession) -> Result<(), Box<dyn std::error::Error>> {
let reply = session
    .request(Method::POST, "https://example.com/api/search")
    .shape(RequestShape::Fetch)
    .header("x-requested-with", "XMLHttpRequest")
    .json(&serde_json::json!({ "q": "shoes" }))
    .send()
    .await?;
println!("{}: {}", reply.status(), reply.text()?);
# Ok(())
# }
```

- `GET` and `HEAD` carry the headers of a navigation (`RequestShape::Document`),
  every other method those of a script's request (`RequestShape::Fetch`);
  `.shape(..)` chooses. `.header`, `.body`, `.json`, `.form` and `.timeout`
  complete the request. `Method` is `wreq::Method`, re-exported.
- The profile owns `User-Agent`, `Sec-CH-UA*`, `Accept-Language`,
  `Accept-Encoding`, `Cookie` and `priority`, and the connection owns `Host`,
  `Content-Length` and the like. Setting one is `HttpError::ReservedHeader`, not
  a silent overwrite. Any other header replaces the profile's value in place or is
  added. `CONNECT`, `TRACE` and `TRACK` are refused, and so is a URL with
  credentials in it or a scheme other than http and https.
- A status other than 2xx is a reply, not an error. `HttpResponse` has `status()`,
  `headers()` (`ResponseHeaders`), `bytes()`, `text()`, `json::<T>()`, `url()` after
  redirects (and `redacted_url()`), `redirects()`, `protocol()`, `elapsed()` and
  `detect()`.

### What the session does

- **Cookies.** The jar is the RFC 6265 [`CookieJar`](#the-cookie-jar). The
  session writes the `Cookie` header and reads `Set-Cookie` itself; wreq's own
  store is off. A cookie for a public suffix, for another host, or against the
  `Secure`, `__Host-` and `SameSite` rules is refused as a browser refuses it.
  `sync_cookies_back(&page)` writes only what this session changed into the
  browser and returns how many cookies it wrote or removed; if the browser
  refuses, the changes are kept for the next attempt.
- **Redirects** are followed by hand, up to 10 by default: the cookies of each
  hop are stored and sent per URL, `303` becomes a `GET`, and the headers you set
  are dropped when a hop leaves the origin (`Accept` and `Content-Type` stay). A
  redirect is followed where it points, a private address included, so a session
  that fetches URLs for someone else must filter them before it asks.
- **Limits** are `HttpSessionOptions`, with defaults that are safe on the open web:

  | Setting | Default | Largest accepted |
  |---|---|---|
  | `timeout`, the whole request, redirects included | 30 s | 1 hour |
  | `connect_timeout` | 10 s | |
  | `max_body_bytes`, the reply after decompression | 64 MiB | 1 GiB |
  | `max_request_bytes` | 64 MiB | |
  | `max_redirects`, `follow_redirects` | 10, on | 30 |
  | `rate_limit(calls, window)`, per site | off | |

  Also `event_sink`, `trust(CertStore)` for a private root (certificate
  verification is never turned off), `resolve(host, addr)`, `bypass(host)`,
  `installed_chrome_major(major)` and `clock(..)`. `HttpSessionOptions::validate`
  refuses a value out of range before a client exists.
- **Judging replies.** `reply.detect()` runs the [challenge
  detection](#challenge-detection-and-mitigation). `session.assess(&reply,
  &Attempt, &Rules, &identity)` adds what the `MitigationPolicy` and the
  `EscalationPolicy` make of it, as a `Verdict { detection, action, transition }`;
  `session.fetch(url, &attempt, &rules, &identity)` sends a `GET` and judges it
  in one call (`Fetched { reply, verdict }`); `session.preflight(url, &identity,
  state, &rules)` asks, before a request, whether the identity's clearance is
  about to end so that the browser should take the URL first. They are the
  pieces of your own loop; [`HybridSession`](#hybridsession) is that loop.

  ```rust
  use seleniumbase_rs_stealth::session::http::{HttpAttempt, HttpRules};
  use seleniumbase_rs_stealth::session::HttpSession;
  use seleniumbase_rs_stealth::session::Identity;

  # async fn demo(session: HttpSession, identity: Identity) -> Result<(), Box<dyn std::error::Error>> {
  let fetched = session
      .fetch("https://example.com/", &Attempt::default(), &Rules::default(), &identity)
      .await?;
  if fetched.verdict.is_clear() {
      println!("{}", fetched.reply.text()?);
  } else {
      println!("{:?}", fetched.verdict);
  }
  # Ok(())
  # }
  ```
- **Identity.** `export_identity(&base)` puts the session's cookies back into a
  `Identity` and refreshes its clearances. `egress()` is the exit without
  credentials, `cookie_count()` and `profile()` read the state. Cloning gives
  another handle to the same session.
- **Secrets.** Cookies, credentials and proxy passwords never reach `Debug`, logs,
  events or errors: URLs are redacted, a failure of the HTTP client is reduced to
  a word, and header values are not quoted.

### What to know

- **The first request to an origin is written for HTTP/2.** The `priority` header
  is a Chrome HTTP/2 header. The session cannot know the protocol before it
  connects, so when an origin turns out to speak HTTP/1.1 only, that first
  request carries an HTTP/2 `priority` header. The session then remembers the
  origin and writes the HTTP/1.1 headers from the second request on. The tests
  assert the second half (the second request has no `priority` header,
  `the_protocol_an_origin_settled_on_is_remembered` in
  `tests/impersonate_http/basics.rs`); the first request's header is what the
  module documentation states, and no test asserts it.
- It does not run JavaScript, solve a challenge, open a WebSocket, or pass
  canvas, WebGL or behavioural checks, and it does not make automation permitted
  by a site's terms. A matching handshake is one signal among many.
- **What was run against a real Chrome.** `tests/impersonate_http_chrome.rs`
  (`#[ignore]`d, headless Chrome 155 on macOS, against a loopback TLS site)
  shows that the real `navigator.userAgent`, `navigator.languages`,
  `Browser.getVersion` and `Network.getAllCookies` are what `from_page` reads,
  that a host-only cookie set by a response reaches Chrome as host-only, that a
  removal reaches it too, and that a page announcing itself as headless is
  refused. The rest of `HttpSession` is tested against loopback sites
  (`tests/impersonate_http.rs`) and a scripted browser, with no Chrome.

## The ephemeral-CA TLS server

`wire::tls_server` is the building block under `capture_h2` and under
[`MitmProxy`](#mitmproxy). `EphemeralCa::generate()` creates a P-256
certificate authority in memory for the life of one process. `leaf_for(host,
now)` issues a leaf for one DNS name or IP address (never a wildcard), cached in
a count-bounded LRU. `acceptor(&[ALPN_HTTP1])` builds the BoringSSL server
context (TLS 1.2 and 1.3, no session resumption), and `accept` runs one
handshake and refuses the connection when the client's SNI names another host.

```rust
use std::time::SystemTime;
use seleniumbase_rs_stealth::network::tls_server::{
    accept, acceptor, EphemeralCa, ALPN_HTTP1, DEFAULT_HANDSHAKE_TIMEOUT,
};

# async fn demo(tcp: tokio::net::TcpStream) -> Result<(), Box<dyn std::error::Error>> {
let ca = EphemeralCa::generate()?;
let chrome_flag = ca.spki_launch_arg(); // pass to Chrome together with --user-data-dir
let server = acceptor(&[ALPN_HTTP1])?;
let host = url::Host::parse("example.com")?;
let leaf = ca.leaf_for(&host, SystemTime::now())?;
let tls = accept(&server, &leaf, tcp, DEFAULT_HANDSHAKE_TIMEOUT).await?;
# drop((chrome_flag, tls));
# Ok(())
# }
```

Things to know before you use it:

- It is for a local browser talking to something on loopback. Nothing in the
  module binds a socket; the caller binds `127.0.0.1` only. The CA is never
  installed in a trust store, never written to disk, and `--ignore-certificate-errors`
  is never used.
- Chrome trusts the leaves through `--ignore-certificate-errors-spki-list` with
  the pin of the shared leaf key. **That switch trusts every certificate chain that
  contains the pinned public key, from any sender, and runs no other check.** A
  public key is not secret, so the pin is safe only while every connection of that
  Chrome profile ends at your server. The module keeps the trusted set as small
  as the switch allows (only the leaf key is pinned, and the server presents the
  leaf alone). That a chain carrying the pinned key is accepted is **measured on
  Chrome 155** (headless, macOS). In `tests/impersonate_mitm_chrome.rs`,
  `without_the_proxy_the_leaf_pin_alone_trusts_a_chain_carrying_the_leaf_key`
  starts Chrome with the pin and no proxy, and Chrome loads a page from a
  loopback server whose chain is its own self-signed certificate followed by the
  proxy's leaf. Behind the proxy the same server is never served to the page
  (`a_loopback_server_carrying_the_pinned_key_is_never_served_to_the_page`).
  Both tests are `#[ignore]`d because they start Chrome. They do not separate the
  individual checks the switch skips (signature, host name, validity,
  revocation); those stay as read in the Chromium source.
- The CA lives seven days by default (at most 90), a leaf one day. Private keys
  stay in BoringSSL memory and never appear in `Debug`, logs or errors. They are
  freed, not wiped, when the CA drops, because BoringSSL offers no zeroize hook.

## MitmProxy

`HttpSession` covers the requests you make yourself. `wire::mitm::MitmProxy`
covers the ones a real Chrome makes. It is a loopback forward proxy that ends
the browser's TLS with a leaf of the [ephemeral CA](#the-ephemeral-ca-tls-server)
and replays each request through the impersonating client, so the origin sees the
`ClientHello`, HTTP/2 start and header spelling of the profile (the measured
ones, minus the [known gaps](#limits)) instead of whatever the installed browser
would have sent. Both legs then look alike on the wire, and a clearance earned in
the browser is valid over `HttpSession`.

```rust
use std::sync::Arc;
use std::time::Duration;

use seleniumbase_rs_stealth::network::{WireFormat, MitmOptions, MitmProxy};
use seleniumbase_rs_stealth::sb_cdp::{Browser, LaunchOptions};
use seleniumbase_rs_stealth::session::NoopEventSink;
use seleniumbase_rs_stealth::browser::config::Browser as BrowserName;

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let profile = WireFormat::measured(BrowserName::Chrome)?;
let mitm =
    MitmProxy::start(profile, None, MitmOptions::default(), Arc::new(NoopEventSink)).await?;
let options = mitm.configure_launch(LaunchOptions::builder().build()?)?;
let browser = Browser::launch(options).await?;
let page = browser.new_page_at("https://example.com/").await?;
# drop(page);
browser.close().await?;
mitm.shutdown(Duration::from_secs(5)).await;
# Ok(())
# }
```

`MitmProxy::start(profile, egress, options, sink)` binds `127.0.0.1` on a port the
system picks. `egress` is the proxy the replayed requests leave through (or
`None`); `sink` receives redacted events. `configure_launch` points a Chromium
launch at the proxy and adds the switches it needs; for Firefox over WebDriver
`BiDi`, pair `firefox_mitm_policy()` (`FirefoxMitmPolicy`) and
`configure_firefox_browser_config(config)` with `register_firefox_bidi_auth_intercept` /
`handle_bidi_auth_event` (`network.continueWithAuth`).

### What the proxy does with each connection

1. It requires `Proxy-Authorization: Basic` with a random 128-bit token (user
   name `sb`), compared in constant time, and answers `407` otherwise. Chrome
   gets the token through `ProxyAuth` over `Fetch.authRequired`, so it is never
   on Chrome's command line.
2. It refuses a target it cannot intercept with an empty `502` and closes the
   connection. Nothing is ever tunnelled blind: a tunnel whose first bytes are
   neither a TLS handshake for the `CONNECT` host nor a plain-text WebSocket
   handshake (`ws://`, see [WebSocket](#websocket)) is closed.
3. It answers `200` and ends the browser's TLS with a leaf for exactly the
   `CONNECT` host. The browser leg offers ALPN `http/1.1` only, and the SNI must
   name the same host.
4. It reads each request, drops the hop-by-hop and proxy headers, keeps Chrome's
   header order, adds the HTTP/2-only `priority` header from the measured table,
   and sends the request upstream with certificate verification on. The reply
   streams back without being buffered whole. An upstream failure, an untrusted
   certificate included, is an empty `502`.

An absolute-form `http://` request is checked the same way and forwarded without
`CONNECT`. A WebSocket handshake inside a tunnel is relayed (see
[WebSocket](#websocket) below). The browser only ever sees an empty status (`407`,
`400`, `403`, `404`, `413`, `431` or `502`; the `404` only on the proxy's
[priming host](#the-priming-page)); the reason is a `MitmError` variant in the log
(`Unauthorized`, `BadTarget`, `ForbiddenDestination`, `NotIntercepted`,
`HostMismatch`, `MalformedUpgrade`, `BodyTooLarge`, `VersionMismatch`,
`UpstreamRequest`). `start` itself can fail with `Bind`, `Tls`, `InvalidOptions`,
`Random`, `Upstream` or `Egress`.

### What Chrome must be told

`mitm.configure_launch(options)` takes built `LaunchOptions`, returns them made
again (a `Result`) with the proxy set, makes the proxy's priming page
the start page (see [the priming page](#the-priming-page)) and adds
`mitm.launch_args()`: the `--ignore-certificate-errors-spki-list` switch with the
leaf pin only (never
the CA pin), `--proxy-bypass-list=<-loopback>` so loopback hosts go through the
proxy too, and `--disable-quic`. Because that switch trusts any chain that
carries the pinned key (see [the CA section](#the-ephemeral-ca-tls-server)), the
pin is safe only while every connection of the profile ends at the proxy.
Without the last two switches a loopback server or a QUIC connection would reach
Chrome directly. Chrome honours the pin only together with `--user-data-dir`, so
do not reuse that profile directory for a Chrome that runs without the proxy. The
proxy refuses a request whose `User-Agent` claims a Chrome major other than the
profile's.

### Bounds and options

`MitmOptions` sets the bounds; `MitmProxy::start` refuses a value outside them
with `MitmError::InvalidOptions`.

| Setting | Default | Range |
|---|---|---|
| `max_connections`, served at once (further clients wait in the listen queue) | 256 | 1 to 4096 |
| `max_header_bytes`, the request head (a larger one is answered `431`) | 64 KiB | 8 KiB to 1 MiB |
| `max_headers` | 128 | 1 to 1024 |
| `max_body_bytes`, each body in either direction (`413` when announced larger; cut when it grows past it) | 512 MiB | at least 1 |
| `idle_timeout`, a connection waiting for its next request | 60 s | not zero |
| `handshake_timeout`, the browser's TLS handshake | 10 s | not zero |
| `connect_timeout`, the upstream connection | 30 s | not zero |
| `read_timeout`, one upstream read | 60 s | not zero |
| `websocket_idle_timeout`, a relayed WebSocket carrying no byte either way | 300 s | not zero |
| `max_websocket_bytes`, each direction of a relayed WebSocket | 512 MiB | at least 1 |

`trust_upstream_root(der)` adds a root for upstream verification; once one is
added, only the added roots are trusted, not the built-in web roots, and
verification is never turned off. `resolve(host, addr)` pins a host name for the
upstream client, and `ca(Arc<EphemeralCa>)` shares a CA.

Bodies stream both ways; nothing is read whole into memory. `mitm.stats()` gives
counts (`connections`, `tunnels`, `unauthorized`, `refused`, `forwarded`,
`upstream_errors`, `websockets`, `primed`).

### WebSocket

A page's `wss://` WebSocket reaches the proxy as a `CONNECT` whose TLS the proxy
ends, followed by the opening handshake (`GET` with `Upgrade: websocket` and
`Connection: Upgrade`, RFC 6455). The proxy:

1. checks the handshake like any request (the token, the destination, `Host`,
   the Chrome major), and that it is a whole handshake: a bodiless HTTP/1.1 `GET`
   with both `Upgrade: websocket` and `Connection: upgrade`. Half of one
   (`Connection: upgrade` without `Upgrade`, or the other way round), another
   method, HTTP/1.0 or a body is an empty `400`; an upgrade to anything else
   (`h2c`, `TLS/1.2`, a list) is an empty `502`;
2. sends it upstream over HTTP/1.1 with the measured WebSocket `ClientHello`
   (`tls_websocket` in the measured file, minus the known gaps). Chrome offers
   only `http/1.1` on a WebSocket connection, so this hello's JA4 is not the
   ordinary one. The egress, the destination filter, the trusted roots and the
   timeouts are those of ordinary requests;
3. keeps the browser's header order without the hop-by-hop and proxy fields, and
   writes the `Connection: Upgrade` and `Upgrade: websocket` pair itself. Header
   names take the measured spelling, and the handshake fields the measured lists
   do not hold take Chrome's (`Sec-WebSocket-Key`, `Sec-WebSocket-Version`,
   `Sec-WebSocket-Extensions`, `Origin`, ...);
4. relays the upstream's `101 Switching Protocols` with its own headers.
   `Sec-WebSocket-Accept` is checked by the browser, as it would be without a
   proxy. A `101` that switches to another protocol is an empty `502`, and any
   other answer (a `403`, say) reaches the page as an ordinary answer;
5. then copies bytes both ways without reading frames, until a side closes, no
   byte has passed for `websocket_idle_timeout`, one direction has carried more
   than `max_websocket_bytes` (the read that crosses the limit is not passed on,
   so one frame larger than the limit ends the connection), or the proxy stops.
   Both sides are then shut down.

Chrome sends no keep-alive of its own on a WebSocket, so a site that pings less
often than `websocket_idle_timeout` loses its idle connections. A custom
profile's WebSocket connections send the measured WebSocket hello of its base
browser.

`ws://` takes the same road without TLS. Measured on Chrome 155: a page's
`ws://` WebSocket reaches an HTTP proxy as a `CONNECT` (to port 80 when the URL
names none) whose tunnel then carries the opening handshake in plain text, with
the fields of a `wss://` one in the same order. The proxy reads the tunnel's
first bytes. A TLS handshake is ended as above. `GET ` is read as HTTP/1.1, and
a WebSocket handshake in it takes steps 1 and 3 to 5 like a `wss://` one, with
`Host` checked against the `CONNECT` target; it goes upstream as `http://` over
a plain connection, so there is no `ClientHello` to impersonate. Any other
plain-text request gets an empty `502` (`400` for half an upgrade) and the
tunnel is closed, and bytes that start neither way close it unanswered: plain
text is relayed only after an upgrade the site accepted, as for `wss://`. A
handshake outside a tunnel (an absolute-form `http://` request, which Chrome does
not send for `ws://`) is an empty `502`. Through an egress, the plain handshake
leaves the way any `http://` request does, so an HTTP egress has to relay the
upgrade itself; that is not tested.

#### The priming page

Chrome gets the proxy's token from `ProxyAuth`, which answers `Fetch.authRequired`
for a tab's requests. A WebSocket's own `CONNECT` never gets there. Measured on
Chrome 155 (headless): a `wss://` WebSocket opened before any other request had
gone through the proxy got the `407` on its `CONNECT`, Chrome did not retry it
with the token, and the page saw an error; a `Fetch.enable` sent to the browser
target saw nothing of it either. Credentials Chrome was given are kept
in a cache that every tab of the browser context shares, and every later
`CONNECT` carries them, a WebSocket's included: one tab's navigation, then a
WebSocket as another tab's first request, goes through.

So the proxy owns one page, `mitm.prime_url()`: `https://sb-mitm.invalid/`
(`wire::mitm::PRIME_HOST`, under the reserved `.invalid` name) and a path
of 128 random bits. After the token check, a `GET` of exactly that is answered by
the proxy itself with an empty page that is never cached (`mitm.stats().primed`
counts it). Any other request for that host, Chrome's `favicon.ico` included,
gets an empty `404`. Nothing for that host goes upstream and the event sink hears
nothing of it. The path holds no token; it is random so that a page that was not
given it only ever sees the `404`. `configure_launch` makes the priming page the
start page, so `Browser::launch` loads it in the first tab before it returns, and
a WebSocket may then be a new tab's first request. A start page you set before
`configure_launch` is kept (an `http(s)://` one takes the credentials just as
well; an `about:` or `data:` one does not), and one set after it with
`LaunchOptions::with_url` replaces the
priming page.

A browser context keeps a cache of its own, and one created after the launch
does not share the default context's (measured). Before a WebSocket in a context
behind the proxy, load the priming page in its first tab:

```rust
use seleniumbase_rs_stealth::network::MitmProxy;
use seleniumbase_rs_stealth::sb_cdp::{Browser, ContextOptions};

# async fn demo(browser: Browser, mitm: MitmProxy) -> Result<(), Box<dyn std::error::Error>> {
let context = browser
    .new_context_with(ContextOptions::new().proxy(mitm.browser_proxy()))
    .await?;
let page = context.new_page_at(mitm.prime_url()).await?;
// WebSockets of this context now carry the proxy's credentials.
# drop(page);
# Ok(())
# }
```

### Changing the upstream, and stopping

`swap_proxy(egress)` and `swap_wire_format(profile)` build the new upstream
client first and then replace the old one. Requests under way finish on the old
one, and the listener, its port and the browser's open connections stay.
`shutdown(grace)` stops accepting, lets requests finish for up to `grace`, then
aborts what is left; dropping the last clone stops it too.

### What is not intercepted

- **Upgrades other than WebSocket are refused**, and so is plain text in a
  tunnel that is not a WebSocket handshake (see [WebSocket](#websocket)).
- QUIC is off in Chrome, so there is no HTTP/3.
- **The first request to an HTTP/1.1-only origin carries an HTTP/2 `priority`
  header.** The upstream protocol is settled by ALPN after the request was
  prepared, and the first request to an origin is prepared for HTTP/2. The proxy
  then remembers the origin and later requests do not carry it. On HTTP/1.1 the
  header names take the measured spelling; a name outside the measured lists
  keeps the lower case the browser leg delivers.

### What was run

`tests/impersonate_mitm.rs` runs the proxy against loopback sites, an egress
proxy and raw clients, with no browser: the token and the `407`, the priming
page (answered behind the token, a `404` for anything else on its host, nothing
upstream), targets it refuses, the SNI check, the bounds, the measured JA4 and Akamai string and
`priority` at the origin, header order, the refusals above, a 64 MiB body
streaming through, swapping the egress, and shutdown leaving no task. Its
`websocket` tests run a WebSocket echo site written in the test (raw tokio, no
WebSocket library on the site's side): the echo, a handshake completed by
`tokio-tungstenite` as an independent client, the measured WebSocket JA4 at the
site, the handshake's header order, a WebSocket through an egress proxy with its
credentials, and the hostile inputs (half upgrades, other
protocols, a body, an oversize frame, an idle peer, a name resolving to loopback
without `allow_private_destinations`, a handshake outside a tunnel, and a proxy
that stops under an open WebSocket). For `ws://` they run a plain-text echo site:
the handshake in a tunnel without TLS is relayed in the browser's order and
echoes, and a plain `GET`, a `POST`, an `h2c` upgrade, half an upgrade, a `Host`
other than the target and a loopback name without the switch are refused without
reaching the site.

`tests/impersonate_mitm_chrome.rs` drives the real Chrome 155 on macOS, headless,
and is `#[ignore]`d. A page loads through the proxy, and the loopback origin
sees the measured JA4 and Akamai string with the measured `priority` and a
Chrome user agent; the token reaches Chrome only through the `407`. A page
opens a `wss://` WebSocket through the proxy to a loopback echo site and gets its
echo back; the site sees the measured WebSocket JA4 and Chrome's handshake fields
in Chrome's order. A `ws://` WebSocket reaches a plain loopback echo site through
the proxy and gets its echo, without a TLS tunnel. A WebSocket that is a new
tab's first request gets its echo, because the launch loaded the
priming page; a context created after the launch fails its first WebSocket on the
`407` until one of its tabs has loaded the priming page, and then gets the echo.
Two more
tests are about the pin: a loopback server carrying the pinned key is never
served to the page behind the proxy, and the same server is served to a Chrome
that has the pin and no proxy. The origin in these tests is a server of the test,
not a live site. Only the first test compares the browser with the measured
persona, so only it skips on a system that is not measured. The others are about
the proxy's own rules and run on any Chrome or Chromium; one whose major is not
the measured one is started with the profile's user agent, because the proxy
refuses a request that claims another Chrome major. Run that way on linux/arm64
with Debian's Chromium 154 (`docker/Dockerfile.verify`, headless, no sandbox),
the seven ran and passed and the persona test skipped; before the split every
test of the file skipped there.

## HybridSession

`session::hybrid::HybridSession` joins the pieces across Chromium-family browsers (`Chrome`, `Edge`, `Brave`, `Opera`, `Vivaldi`, `Chromium`, `Comet`, `ChromeForTesting`, `ChromeHeadlessShell`) over CDP and **Firefox** over WebDriver/`BiDi` (behind the default `webdriver` feature). It presents one
`Identity` (the fingerprint, the measured browser it belongs to, the
cookies it earned and the egress they were earned through) in one of two modes
and moves between them by the policies:

- `FetchKind::Http`: an [`HttpSession`](#httpsession) sends the requests. It is fast
  and cheap, with the measured handshake and headers.
- `FetchKind::Browser`: a real browser (Chromium over CDP, or Firefox over WebDriver/`BiDi` via `browser_session()`) sends them, behind a
  [`MitmProxy`](#mitmproxy) that replays each request with the same measured
  handshake (using `FirefoxMitmPolicy` + BiDi `network.continueWithAuth` + origin-deferred cookie import for Firefox). A clearance earned here is valid in the other mode.

```rust
use seleniumbase_rs_stealth::session::HybridSession;
use seleniumbase_rs_stealth::network::CountryCode;

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let mut session = HybridSession::builder()
    .geo_proxies([("http://user:pass@de.proxy.example:8080", CountryCode::try_new("DE")?)])?
    .build()
    .await?;
let page = session.fetch("https://example.com/").await?;
println!("{} bytes, {:?} mode", page.body.len(), page.fetch_kind);
session.close().await?;
# Ok(())
# }
```

### The loop

A session starts in the mode its `EscalationPolicy` prefers (HTTP by default).
`fetch(url)` asks the policies three questions:

1. **Before the request**, `EscalationPolicy::before_fetch`: does the identity hold
   a clearance for the site that is about to end, must it hold one and does not,
   or does the site's history say plain requests fail? Then the session goes to
   the browser first.
2. **After the answer**, `MitigationPolicy::decide`: a real page ends the loop; a
   challenge met over HTTP sends the session to the browser (an escalation); in
   the browser the challenge is solved and the cookies move into the identity; a
   block or a rate limit starts a cooldown, rotates the egress or the profile, or
   stops the fetch.
3. **After a solve**, `EscalationPolicy::after_fetch`: a browser that earned a
   clearance hands the identity back to HTTP (a demotion), which carries it on.

Every change of mode emits `SessionEvent::FetchKindChanged` with its reason. The
browser is closed when the session goes back to HTTP and started again, with the
same identity and egress, when it is needed. **The MITM proxy is started the first
time a browser is needed** (at `build()` when the policy prefers the browser) and
lives until `close()`, so its port and its certificate stay the same across
browsers.

A site in cooldown is not requested at all. The state of the site (successes,
challenges, cooldown) is read before the first load and saved after the last,
whether the fetch worked or not. The attempts per fetch default to 4
(`DEFAULT_ATTEMPTS`, one more than a browser-only scraper): one load meets the
challenge over HTTP, one in the browser solves it, and one over HTTP uses the
clearance.

`fetch` returns a `HybridFetch`: `url` after redirects, `status`, `headers`, the
`body` (the response body over HTTP, the rendered page in the browser), the
`detection`, the `mode` it was got in, how many loads it took (`attempts`), the
challenge `solved` on the way, and the `egress`. A page that took a challenge to
reach is usually an HTTP page: the browser earned the clearance and the session
went back to HTTP to use it. A body that is not UTF-8 is read lossily.

### Building one

`HybridSession::builder()` has a default for everything: Chrome with the
platform's launch options, no proxy, state in memory, events written to `tracing`,
HTTP preferred, and a profile drawn from a random seed.

| Setting | What it does |
|---|---|
| `browser(Browser)` | Selects the browser family (`Chrome` by default, any Chromium-family browser, or `Firefox` behind `webdriver`). Inspect at runtime with `browser_kind()`. |
| `launch_options(options)`, `launcher(..)` | How a Chromium-family browser starts. `options` is a built `LaunchOptions`; the session makes a copy of it with its fingerprint (`LaunchOptions::with_fingerprint`). A setting made in the options wins over the fingerprint's, and the proxy is always the MITM proxy's. |
| `browser_config(config)`, `webdriver_launcher(..)` | How Firefox starts (`webdriver` feature). Inspect the active `BrowserSession` via `browser_session()`. |
| `geo_proxies([(spec, country)])`, `proxy_rotation(..)` | The egress pool and how it picks, as for `CdpSession`. Both legs leave through the same egress. |
| `max_challenge_attempts(n)`, `mitigation(policy)` | Loads per fetch (zero reads as one) and the whole mitigation policy. |
| `policy(EscalationPolicy)` | The mode it prefers, whether HTTP needs a clearance, the clearance margin, whether a solve sends it back to HTTP. |
| `ledger(..)`, `event_sink(..)`, `geo_resolver(..)`, `rate_limit(calls, window)` | As for `CdpSession`. The HTTP leg and the proxy report to the same sink. |
| `seed(..)`, `fingerprint(..)` | The first profile. A fingerprint must claim the measured Chrome. |
| `restore(identity)` | Starts from a saved identity: its fingerprint, cookies and clearances. It must belong to one of the proxies added, or to the direct connection when there is none. |
| `http_session_options(HttpSessionOptions)`, `mitm_options(MitmOptions)` | The limits of each leg. The session's clock and event sink replace the ones in the HTTP options. |
| `clock(..)` | The clock. How long a solve is waited for is the `verify_timeout` of the mitigation policy's `SolveOptions` (thirty seconds by default). |

`build()` fails with `HybridError::WireFormat` when this machine's system has no
measured Chrome or the profile claims another version, `HybridError::Scrape` for
an egress whose country has no locale, an identity that belongs to another egress
or no browser to start, `HybridError::Http` and `HybridError::Mitm` for the
legs.

### Moving by hand

| Call | What it does |
|---|---|
| `escalate()` | Goes to the browser now, with the identity as it stands. The cookies of the HTTP session move into the browser. |
| `demote()` | Goes back to HTTP now, with the cookies the browser holds, and closes the browser. A browser that cannot be read (it crashed) does not trap the session: the identity as of the last read is used. |
| `rotate_fingerprint()` | A new seed derived from the old one, a new fingerprint for the same operating system that claims the measured Chrome. Cookies and clearances are dropped; what is known of each site stays. In browser mode a new Chrome starts behind the same proxy, on the same port. |
| `rotate_proxy()` | Another egress of the pool, with the same fingerprint in the language and time zone of the new country. The proxy is pointed at it first, so its port stays. Cookies and clearances are dropped, because a clearance belongs to the address that earned it. `NoProxyLeft` when the pool has nothing else. |
| `export_identity()`, `import_identity(&id)` | Take the identity out of the session, or put one in. It must belong to the egress in use. |
| `mode()`, `identity()`, `egress()`, `seed()`, `http()`, `page()` | Read the state. `http()` is the `HttpSession` in HTTP mode, for requests of your own that carry the earned cookies; `page()` is the tab in browser mode. |
| `close()` | Closes the browser if one runs and stops the proxy. A dropped session leaves both to their own drop. |

On an error from a rotation, an import or a change of mode the session is as it
was.

### Errors

`HybridError` has one variant per layer: `Scrape` (the browser leg, the site
state, an identity or the mitigation policy; `Unsolved`, `GaveUp` and
`CoolingDown` come as this variant), `Http`, `Mitm` and `Impersonate`. Each
already keeps URLs redacted and credentials out of its text. At the crate
boundary it maps to `SeleniumBaseError`.

### What to know

- The measured Chrome and the installed Chrome must have the same major version.
  A browser that is another version is refused before it loads a page
  (`HybridError::WireFormat`).
- A launched browser lives until the session leaves the browser mode or is
  closed. There is no idle timeout and no deadline in the session.
- It runs the same fetch loop as `CdpSession`, with plain HTTP as the first
  move. A matching handshake is one signal among many, and a session does not
  make automation permitted by a site's terms. See [Limits](#limits).

### What was run

`tests/hybrid_session.rs` runs the real HTTP leg against a loopback TLS shop
that trusts only its own ephemeral authority, with a scripted browser
(`Browser::new_mocked`, feature `test-util`): every transition of the state
machine and its events, export and restore, rotating the profile and the egress,
and that secrets stay out of output. The MITM proxy is started and the browser
is launched behind it, but the traffic of a browser is not made.

`tests/hybrid_session_chrome.rs` runs the story with the real Chrome 155 on
macOS, headless (`#[ignore]`d): the session asks over HTTP and meets a script
challenge on a loopback TLS shop; it starts the proxy and a Chrome behind it with
the same fingerprint and egress; Chrome runs the challenge page's script, which
earns the clearance cookie; the cookies move into the identity, Chrome closes,
and the session asks again over HTTP with the clearance. The shop sees one
`ClientHello` shape and one user agent from both legs. A second test takes a
clearance near its end back to Chrome, and a third shows that a rotated profile
is what the page sees while the proxy stays. The shop is a stand-in written for
the test: no vendor's challenge was run.

## Runnable examples

Five small programs in `examples/` run the layers on your own machine. None of them
reaches the outside network or targets a third-party site, and none tries to pass a
real detection service: each one needs nothing, or starts its own site on
`127.0.0.1`. That site, the "shop" of `http_session` and `stealth_session`
(`examples/stealth_support/shop.rs`), is a stand-in written for the examples. It is
not any vendor's challenge, and getting past it says nothing about a real service.

| Example | Crate | Needs | What it shows |
|---|---|---|---|
| `examples/cookie_jar.rs` | `session` | Nothing | Made-up `Set-Cookie` headers into the [cookie jar](#the-cookie-jar): which are stored, which are refused and why, and the `Cookie` header for five requests. |
| `examples/custom_profile.rs` | `network` | `cmake`; a measured `(Browser, OsType)` profile | A measured profile, with an Akamai string and a JA3 laid over it with `WireFormatBuilder`, and four inputs the stack [refuses](#what-is-refused). |
| `examples/http_session.rs` | `network` | `cmake`; a measured `(Browser, OsType)` profile | An [`HttpSession`](#httpsession) fetching from a loopback TLS shop, its jar carrying the cookie the shop sets, and the JA4 the shop saw next to the measured one. |
| `examples/hybrid_session.rs` | `network` | `cmake`; a measured profile & matching browser | A [`HybridSession`](#hybridsession) that meets a challenge over HTTP, goes to a headless browser behind the proxy, comes back, and prints its changes of mode. |
| `examples/multi_browser_stealth.rs` | `network` | `cmake` | Multi-browser personas, `StealthScriptBundle`/`StealthPlan`, `WireFormat::for_brand`, and `FirefoxMitmPolicy` across Firefox, Edge, Brave, Opera, Vivaldi, and Safari. |
| `examples/cdp_session.rs` | `session` | A Chromium browser | A [`CdpSession`](#cdpsession) detecting and solving the same kind of challenge in a headless browser. |

```text
cargo run --example cookie_jar
cargo run --features network --example custom_profile
cargo run --features network --example http_session
cargo run --features network --example hybrid_session
cargo run --features network --example multi_browser_stealth
cargo run --example cdp_session
```

The examples that use a measured emulation stop at once with the `NotMeasured`
message for any unmeasured `(Browser, OsType)` pair: they do not borrow values from another system.
`hybrid_session` also needs the installed browser to match the measured major, or it is
refused before it loads a page. The examples that drive a browser should run one at a time,
and not beside another browser-driving program. The `network` ones start from the
[crate costs](#which-crate-to-depend-on); the first build compiles BoringSSL.

What was run: each example was run once on macOS with Chrome 155.0.8059.40, the two
that drive Chrome headless, and each exited with status 0. `cdp_session` solved
the challenge in about half a second and loaded the page twice; `hybrid_session`
escalated to Chrome, came back to HTTP, and in two runs the shop saw one JA4 and one
user agent on every request of both legs (six and seven requests, as Chrome's favicon
requests come and go);
`http_session` printed a JA4 that differs from the measured one by the known gaps
(see [Limits](#limits)). Nothing was run on another system, so the `NotMeasured` stop
of the three is read from the code and was not observed.

## Limits

State these plainly to yourself before you build on any of this.

- **Measured pairs only.** The embedded catalog covers 14 measured `(Browser, OsType)` profiles across Chrome, Edge, Brave, Opera, Firefox, and Safari. Every other `(Browser, OsType)` pair (such as Chrome on iOS or Safari on Windows) is refused with
  `NotMeasured`. When a browser updates, the profile does not follow until you
  re-measure.
- **Known gaps between Chrome's handshake and ours.** The pinned BoringSSL and
  wreq cannot send three things Chrome 155 sends:
  - `TrustAnchorsExtension`: the `trust_anchors` extension (`0xCA34`). It needs a
    newer `btls` and `wreq` than the exact pins. Our JA4 therefore differs from
    Chrome's in the extension count and the `c` hash.
  - `MlDsaSignatureAlgorithms`: the ML-DSA signature schemes (`0x0904` to
    `0x0906`) are missing from our signature algorithms, which changes the `c`
    hash too.
  - A **GREASE signature algorithm**: Chrome writes one first, and the vendored
    BoringSSL writes none. This one is not a `KnownGap` variant. JA3 and JA4 strip
    GREASE, so only the peetprint shows it. A test pins the difference and fails
    when a newer BoringSSL closes it.

  The first two are recorded in the measured file's `provenance.known_gaps`; the
  tests assert that the difference between Chrome and our client is exactly
  these, and fail when one disappears.

  `HttpSession` and `MitmProxy` send the handshake of this client, so the gaps
  apply to them. Behind the `MitmProxy` the origin sees our handshake, gaps
  included, and not Chrome's own, which `CdpSession` leaves with unchanged.
  That is the price of one wire identity in both modes of a `HybridSession`.
- **Optional HTTP/3 via `sbrs-h3d`.** `wreq` carries HTTP/1.1 and HTTP/2 only; HTTP/3 requires enabling `features = ["http3"]` and installing `sbrs-h3d` (`h3d/`), and `MitmProxy` disables QUIC (`--disable-quic`) for Chromium launches so traffic does not bypass the proxy. `HttpSessionOptions::http3_alt_svc(true)` enables opportunistic RFC 7838 `Alt-Svc` HTTP/3 upgrades with HTTP/2 fallback.
- **WebSocket passes the `MitmProxy` as `wss://` and `ws://`** (the latter in
  plain text, so with no hello to impersonate); every other upgrade is refused.
  It needs the proxy's credentials in Chrome first: `configure_launch` loads the
  priming page at the launch, but a browser context created later has to load
  `mitm.prime_url()` itself (see [the priming page](#the-priming-page)).
  `HttpSession` opens no WebSocket.
- **The first request to an HTTP/1.1-only origin carries an HTTP/2 `priority`
  header**, in `HttpSession` and in `MitmProxy`, because the protocol is known
  only after the connection opens. Later requests to that origin do not carry it.
- **Headless, one system.** The tests that drive Chrome through `MitmProxy`,
  `HttpSession::from_page` and `HybridSession` launch it headless on macOS with
  Chrome 155; none drives them headed. The measured tables were captured from a
  headed Chrome, and headless and headed Chrome differ.
- **`HttpSession` follows redirects where they point,** a private address
  included. Filter the URLs before the session sees them if they are not yours.
- **Tested against local captures and servers, not against live services.** The
  wire layer is tested against committed captures and, in tests marked
  `#[ignore]`, against a local Chrome. The `CdpSession` flows are tested with
  a scripted browser and with ignored tests that drive a local Chrome.
  `HttpSession`, `MitmProxy` and `HybridSession` are tested against loopback TLS
  sites and a challenge page written for the tests, with a scripted browser, and
  in ignored tests with the local Chrome. Nothing here was checked against a live
  bot-protection service. The identity file's permissions check is Unix only.
- **No guarantee against any detection service.** A matching handshake is one
  signal among many: the IP address, the behaviour, the account and the page's
  own checks all count. Nothing here promises to pass a given service, and
  services change.
- **Scrape within the rules.** Follow each site's terms of service and `robots`
  rules, respect rate limits, and obey the law where you and the site are. A
  matching fingerprint does not make automation permitted. The library does not
  decide that for you.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `NotMeasured { kind, os }` | The browser and system pair has no capture. | Run the capture tools on that system, or use the measured one. |
| `VersionMismatch { browser, measured }` | The identity's user agent claims another Chrome major than the measured profile. | Build the identity with `Fingerprint::randomized_with_major(os, seed, measured_major)`, or re-measure. |
| `UnsupportedExtension`, `UnsupportedSigalg`, `UnsupportedSetting` | The input asks for something BoringSSL or wreq cannot send. | Remove it. The error names the id. |
| The build fails while compiling BoringSSL | `cmake` or a C/C++ toolchain is missing. | Install them, or do not depend on the `wire` crate. |
| `IdentityFileError::Permissions` | Group or others can read the identity file. | `chmod 600` it, or delete it and make a new one. |
| `SessionError::CoolingDown` | The site answered with a block or rate limit and is being left alone. | Wait until the time in the error (seconds since the Unix epoch), or give the scraper another egress. |
| `SessionError::Unsolved` | A challenge was still there after the attempts allowed. | Raise `max_challenge_attempts`, add egresses, or accept that this page needs a person. |
| `SessionError::NoProxyLeft` | A rotation was asked for and the pool has nothing else in rotation. | Add proxies with `geo_proxies`. |
| `SessionError::Fingerprint` | The core refused to build the fingerprint a locale move or a rotation needed (`Off` where an API cannot be off, a proxy without a host, nothing coherent to draw). | Read the message: it names the setting. Build your own fingerprint with `to_builder()` and fix it. |
| `HttpError::VersionMismatch`, `HybridError::WireFormat` | The page, the identity or the installed Chrome is another major than the measured one. | Update or downgrade Chrome to the measured major, or run the capture tools again. |
| `HttpError::WireFormat` for a page | The page announces itself as `HeadlessChrome`, is not Chrome, or runs on a system that was not measured. | Give the browser a fingerprint or run it headed; use the measured system. |
| `HttpError::ReservedHeader` | A request set a header the profile owns (`User-Agent`, `Sec-CH-UA*`, `Accept-Language`, `Accept-Encoding`, `Cookie`, `priority`). | Remove it. Change the identity instead. |
| `HttpError::RedirectRefused`, `TooManyRedirects` | A hop led somewhere the session refuses, or past the limit. | Request the final URL, or raise `max_redirects`. |
| `HttpError::Identity(ProxyMismatch)` | The identity or the page belongs to another egress than the one passed. | Pass the egress the cookies were earned through. |
| Chrome behind `MitmProxy` shows a `502` page | The proxy refused the request or the upstream failed (an untrusted certificate, a non-WebSocket upgrade, a version mismatch). | Check `mitm.stats()` and the log; `trust_upstream_root` for a private site. |

---

Verified against commit `4184e74` and the re-exports added after it, by reading
`src/network/spec/**`, `src/session/**`, `src/network/**`, `examples/capture_*.rs`,
`src/network/spec/measured/chrome-155-macos.json` and the tests that pin the behaviour
described here. The code samples were checked against the signatures in those
files; they were not compiled or run for this check. The real-Chrome tests named
here are `#[ignore]`d and were not run for this check.
