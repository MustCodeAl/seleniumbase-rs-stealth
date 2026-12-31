# GEMINI.md

Primary repository instructions and module map for Antigravity working in `seleniumbase-rs-stealth` (Rust `1.101`, `edition = "2024"`, `MIT OR Apache-2.0`, not on crates.io). `README.md` is the overview for users.

## Architecture (4 Layers)

Single library crate (`seleniumbase-rs-stealth`) depending on `seleniumbase-rs` via its public API:

| Layer | Path | Feature | Role |
|---|---|---|---|
| **1. `identity`** | `src/identity/` | always on (`--no-default-features`) | Pure fingerprint & persona synthesis (`fingerprint/`), `Http3Policy`, `Spoof`, `StealthPolicy`, `mimic`, `profile_payloads`, `capture` probes, JSON Schema (`schemas/fingerprint.schema.json`). Zero BoringSSL. |
| **2. `client`** | `src/client/` | `client` (default) | Client-side masking: `StealthLayer` (`Default`/`balanced`/`strict`/`minimal`, `From<ProfileFingerprint\|GeneratedFingerprint\|StealthPreset>`), `StealthScriptBundle` / `EvasionRegistry`, `StealthPlan` CDP overrides, unified `with_stealth` / `apply_stealth` extension traits. Zero BoringSSL. |
| **3. `network`** | `src/network/` | `network-spec` (zero BoringSSL) / `network` | Pure wire `spec` (TLS/JA3/JA4/H2/H3/headers + `measured/*.json`) and `proxy` pools/geo/redaction; opt-in `rama 0.6` BoringSSL transport (`WireFormat`, `WireClient`), `MitmProxy` (HTTP/1.1, HTTP/2, WebSocket, optional QUIC/HTTP/3 MITM via `QuicMitmPolicy`), `EphemeralCa`, `NetworkAccess`, `StealthPreset`. Zero `rama::*` types in `pub` API. |
| **4. `session`** | `src/session/` | `session` (default) / `network` | Progressive-disclosure `StealthSession` (Tiers 1-3: `start()`, `fast()`/`balanced()`/`strict()`, component injection & per-request overrides), `CdpSession`, `HttpSession`, `HybridSession`, `EscalationMode`, `challenge`, `jar`, `ledger`, `passport`. |
| **`prelude` / `advanced`** | `src/prelude.rs`, `src/advanced.rs` | always on | Curated `prelude::*` for everyday use and `advanced` namespace for low-level wire/MITM/provider plumbing. |

## Docs

- User-facing stealth docs live in the core `seleniumbase-rs` repository under `docs/stealth/` and `docs/scraping/` (never mention `rama` in user-facing docs; explain the networking/MITM mechanics in terms of `seleniumbase-rs-stealth`'s own architecture).
- This repository's `docs/` holds design and contributor notes (`docs/design/`, `docs/contributing/`).

## Mise tasks & verification

Always check `mise tasks ls` / `mise.toml` and prefer `rtk mise run <task>` over raw script invocations. Always use `rtk cargo nextest run` instead of `cargo test` (reserve `cargo test --doc` strictly for doctests).

```bash
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 RUST_BACKTRACE=1
rtk cargo fmt --all -- --check
rtk cargo clippy --no-default-features --all-targets -- -D warnings
rtk cargo clippy --no-default-features --features client --all-targets -- -D warnings
rtk cargo clippy --no-default-features --features session --all-targets -- -D warnings
rtk cargo clippy --all-targets --all-features -- -D warnings
rtk cargo nextest run --no-default-features
rtk cargo nextest run --no-default-features --features client
rtk cargo nextest run --no-default-features --features session
rtk cargo nextest run --features "network test-fixtures"
rtk cargo test --doc --all-features
RUSTDOCFLAGS="-D warnings" rtk cargo doc --workspace --no-deps --all-features
rtk cargo deny --all-features check
rtk unsloppy check --changed --strict --format agent --verbose
```

- `--no-default-features`, `--features client`, and `--features session` build zero BoringSSL and zero `thirtyfour` (when default `webdriver` is off).
- `--features network` builds BoringSSL (`cmake`, C/C++ toolchain; see `docs/contributing/boringssl.md`).
- Hard invariants: `#![forbid(unsafe_code)]`, zero bare `.unwrap()` (even in tests; use `.expect("reason")` or `?`), zero `#[allow]` or shortcut `#[expect]`, zero `rama::*` types in `pub` signatures/re-exports.
- Chrome integration tests (`*_chrome.rs`) are `#[ignore]`d; run one binary at a time with `-- --ignored`.
- Single-concern conventional commits without AI trailers. Never stage `.unsloppy/` or force-push.
