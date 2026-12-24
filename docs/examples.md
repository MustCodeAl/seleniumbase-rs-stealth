# Examples

> [!IMPORTANT]
> This page is not on the docs site. Its user-facing copy is
> [Runnable examples](https://mustcodeal-seleniumbase-rs.docs7.io/stealth/advanced/session/examples)
> on the core site (`docs/stealth/advanced/session/examples.mdx` in the `seleniumbase-rs`
> repository); a change users should read goes there.

Every example is a file under `examples/`. Run them from the repository root with
`cargo run --example <name>` (or `--features network --example <name>` for BoringSSL wire
examples). None of them reaches the outside network: the sites they talk to are started on
`127.0.0.1` by the example itself.

The embedded wire tables cover 14 measured profiles across Chrome (macOS, Windows, Linux,
Android), Edge (Windows, Android), Brave (Windows, Android), Opera (Windows, Android), Firefox
(157 Windows, 156 Android), and Safari (26 macOS, iOS). An example that needs a measured
`(Browser, OsType)` pair stops at once with the `NotMeasured` error for any unmeasured pair; it
never borrows the values of another browser or system.

## Default feature (`session`, zero BoringSSL)

| Example | What it shows | Needs |
|---|---|---|
| `cookie_jar` | The RFC 6265 cookie jar: storing `Set-Cookie` headers, the ones it refuses and why, and the `Cookie` header it would send. | Nothing: no browser, no network, any system. |
| `cdp_session` | A `session::CdpSession` against a loopback page behind a script challenge: detection, solving and the reload. | A Chrome on this machine (run headless). Any system. |
| `capture_tls` | Measures the TLS `ClientHello` of the local Chrome and writes it to `src/network/spec/measured`, with the raw bytes in `tests/fixtures/measured`. | The local Chrome. Writes into the repository; `--help` lists the options (`--out`, `--fixtures`, ...). |
| `capture_hints` | Measures the client hints, `User-Agent` and `Accept-Language` of the local Chrome into the same file. `--snippet` prints a console script for a browser the tool cannot drive. | The local Chrome. Writes into the repository. |

```sh
cargo run --example cookie_jar
cargo run --example cdp_session
cargo run --example capture_tls -- --help
cargo run --example capture_hints -- --snippet
```

## Network feature (`--features network`, BoringSSL / wreq)

These build BoringSSL through `btls`, so they need `cmake` and a C/C++ toolchain, and about 1 GB
of target directory on the first build.

| Example | What it shows | Needs |
|---|---|---|
| `custom_profile` | A client from a measured emulation, one part overridden with `WireFormatBuilder`, and what the stack accepts and refuses. Opens no socket. | A measured `(Browser, OsType)` profile. |
| `http_session` | A `session::HttpSession` against a loopback TLS shop: plain HTTP with the measured handshake and headers, and the cookie jar following the shop. | A measured `(Browser, OsType)` profile. No browser. |
| `hybrid_session` | A `session::HybridSession` moving between plain HTTP and a real browser to pass a script challenge on a loopback shop. | A measured `(Browser, OsType)` profile and a matching installed browser major version. |
| `multi_browser_stealth` | Multi-browser personas, `StealthScriptBundle`/`StealthPlan`, `WireFormat::for_brand`, and `FirefoxMitmPolicy` across Firefox, Edge, Brave, Opera, Vivaldi, and Safari. | `--features network`. No browser launched. |
| `capture_h2` | Measures the HTTP/2 connection start and the request headers of the local browser and adds them to its measured file. Run `capture_tls` and `capture_hints` first. | A local Chromium browser (headed). Writes into the repository. |

```sh
cargo run --features network --example custom_profile
cargo run --features network --example http_session
cargo run --features network --example hybrid_session
cargo run --features network --example multi_browser_stealth
cargo run --features network --example capture_h2 -- --help
```

Only one Chrome-driving program should run on the machine at a time.

## Re-measuring when Chrome updates

Run `capture_tls`, then `capture_hints`, then `capture_h2` against the new Chrome. They rewrite
`src/network/spec/measured/<browser>-<major>-<os>.json` and the raw fixtures under
`tests/fixtures/measured/`; `cargo test --features "network-spec test-fixtures" --test wire_measurement`
and `cargo test --features "network test-fixtures" --test impersonate_capture_h2` then check the
files against each other. The full procedure is in [docs/tutorial.md](tutorial.md).

## Tests that start a real Chrome

They are the `*_chrome.rs` files under `tests/` and are `#[ignore]`d. Run them one binary at a
time, for example:

```sh
cargo test --test cdp_session_chrome -- --ignored --test-threads=1
cargo test --features network --test hybrid_session_chrome -- --ignored --test-threads=1
```
