//! RFC 7838 `Alt-Svc` parsing and per-origin HTTP/3 cache with negative cooldown.
//!
//! Shared between [`HttpSession`](crate::session::http::HttpSession) and
//! [`MitmProxy`](crate::network::mitm::MitmProxy) so both enforce identical `h3` / `h3-29`
//! upgrade rules, cross-host rejection, port overrides, and UDP-failure cooldowns.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use super::Http3Mode;
use crate::sync::locked;

/// Default `Alt-Svc` lifetime when `ma=` is omitted (RFC 7838 section 3.1: 24 hours).
pub(crate) const DEFAULT_ALT_SVC_MAX_AGE_SECS: u64 = 86_400;

/// Maximum origins retained in [`AltSvcCache`] before pruning/resetting.
const MAX_ALT_SVC_ORIGINS: usize = 1024;

/// Parsed HTTP/3 alternative from an `Alt-Svc` response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AltSvcOutcome {
    /// No valid same-host HTTP/3 alternative was advertised.
    None,
    /// `Alt-Svc: clear` or `ma=0` cleared HTTP/3 for this origin.
    Clear,
    /// An HTTP/3 alternative was advertised for the same host.
    Advertised {
        max_age_secs: u64,
        alt_port: Option<u16>,
        persist: bool,
    },
}

/// Cached `Alt-Svc` state and failure cooldown for a single HTTPS origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AltSvcEntry {
    pub(crate) expires_at: u64,
    pub(crate) alt_port: Option<u16>,
    pub(crate) persist: bool,
    pub(crate) cooldown_until: Option<u64>,
}

/// Per-origin `Alt-Svc` cache with negative cooldown after HTTP/3 transport failures.
#[derive(Debug, Default)]
pub(crate) struct AltSvcCache {
    entries: Mutex<HashMap<String, AltSvcEntry>>,
}

impl AltSvcCache {
    /// Records `Alt-Svc` header values observed on an `https://` response for `origin_key`.
    ///
    /// If `origin_key` is currently inside a negative cooldown window (`cooldown_until > now`),
    /// new `h3` advertisements do not re-enable HTTP/3 until the cooldown expires.
    pub(crate) fn record<'a>(
        &self,
        origin_key: &str,
        origin_host: &str,
        origin_port: u16,
        values: impl IntoIterator<Item = &'a str>,
        now: u64,
    ) {
        let mut table = locked(&self.entries);
        for value in values {
            match parse_alt_svc_for_origin(value, origin_host, origin_port) {
                AltSvcOutcome::Clear
                | AltSvcOutcome::Advertised {
                    max_age_secs: 0, ..
                } => {
                    clear_keeping_cooldown(&mut table, origin_key, now);
                }
                AltSvcOutcome::Advertised {
                    max_age_secs,
                    alt_port,
                    persist,
                } => {
                    if table
                        .get(origin_key)
                        .and_then(|entry| entry.cooldown_until)
                        .is_some_and(|until| until > now)
                    {
                        continue;
                    }
                    if table.len() >= MAX_ALT_SVC_ORIGINS && !table.contains_key(origin_key) {
                        prune_expired(&mut table, now);
                        if table.len() >= MAX_ALT_SVC_ORIGINS {
                            table.clear();
                        }
                    }
                    table.insert(
                        origin_key.to_owned(),
                        AltSvcEntry {
                            expires_at: now.saturating_add(max_age_secs),
                            alt_port,
                            persist,
                            cooldown_until: None,
                        },
                    );
                }
                AltSvcOutcome::None => {}
            }
        }
    }

    /// Marks `origin_key` as having failed HTTP/3, suppressing upgrades for `cooldown`.
    pub(crate) fn record_failure(&self, origin_key: &str, now: u64, cooldown: Duration) {
        let cooldown_secs = cooldown.as_secs();
        let until = (cooldown_secs > 0).then(|| now.saturating_add(cooldown_secs));
        let mut table = locked(&self.entries);
        let Some(cooldown_until) = until else {
            table.remove(origin_key);
            return;
        };
        if table.len() >= MAX_ALT_SVC_ORIGINS && !table.contains_key(origin_key) {
            prune_expired(&mut table, now);
            if table.len() >= MAX_ALT_SVC_ORIGINS {
                table.clear();
            }
        }
        table.insert(
            origin_key.to_owned(),
            AltSvcEntry {
                expires_at: 0,
                alt_port: None,
                persist: false,
                cooldown_until: Some(cooldown_until),
            },
        );
    }

    /// Returns [`Http3Target::Use`] if `mode` should send the request over HTTP/3 at `now`.
    ///
    /// Returns [`Http3Target::Skip`] when HTTP/3 is disabled, not advertised (for `AltSvc`),
    /// or in cooldown.
    pub(crate) fn target_port(&self, mode: Http3Mode, origin_key: &str, now: u64) -> Http3Target {
        match mode {
            Http3Mode::Disabled => Http3Target::Skip,
            Http3Mode::StrictHttp3 => {
                let table = locked(&self.entries);
                let alt_port = table
                    .get(origin_key)
                    .filter(|entry| entry.expires_at > now)
                    .and_then(|entry| entry.alt_port);
                Http3Target::Use { alt_port }
            }
            Http3Mode::PreferHttp3 => {
                let mut table = locked(&self.entries);
                if let Some(entry) = table.get(origin_key).copied() {
                    if entry.cooldown_until.is_some_and(|until| until > now) {
                        return Http3Target::Skip;
                    }
                    let alt_port = (entry.expires_at > now).then_some(entry.alt_port).flatten();
                    if entry.expires_at <= now && entry.cooldown_until.is_some_and(|u| u <= now) {
                        table.remove(origin_key);
                    }
                    return Http3Target::Use { alt_port };
                }
                Http3Target::Use { alt_port: None }
            }
            Http3Mode::AltSvc => {
                let mut table = locked(&self.entries);
                let Some(entry) = table.get(origin_key).copied() else {
                    return Http3Target::Skip;
                };
                if entry.cooldown_until.is_some_and(|until| until > now) {
                    return Http3Target::Skip;
                }
                if entry.expires_at > now {
                    return Http3Target::Use {
                        alt_port: entry.alt_port,
                    };
                }
                table.remove(origin_key);
                Http3Target::Skip
            }
        }
    }

    /// Returns `true` when `origin_key` is in an active negative cooldown window at `now`.
    #[cfg(test)]
    pub(crate) fn is_in_cooldown(&self, origin_key: &str, now: u64) -> bool {
        locked(&self.entries)
            .get(origin_key)
            .and_then(|entry| entry.cooldown_until)
            .is_some_and(|until| until > now)
    }
}

/// Decision returned by [`AltSvcCache::target_port`] for a single origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Http3Target {
    /// Do not attempt HTTP/3 for this request.
    Skip,
    /// Route over HTTP/3, optionally overriding the URL port with `alt_port`.
    Use { alt_port: Option<u16> },
}

fn clear_keeping_cooldown(table: &mut HashMap<String, AltSvcEntry>, origin_key: &str, now: u64) {
    if let Some(existing) = table.get_mut(origin_key)
        && existing.cooldown_until.is_some_and(|until| until > now)
    {
        existing.expires_at = 0;
        existing.alt_port = None;
        existing.persist = false;
    } else {
        table.remove(origin_key);
    }
}

fn prune_expired(table: &mut HashMap<String, AltSvcEntry>, now: u64) {
    table.retain(|_, entry| {
        entry.expires_at > now || entry.cooldown_until.is_some_and(|until| until > now)
    });
}

fn normalize_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// Parses an RFC 7838 `Alt-Svc` header value for `(origin_host, origin_port)`.
///
/// Recognizes `clear`, `h3`, and `h3-29` alternatives, `ma=<seconds>`, `persist=1`, and
/// same-host port overrides (`h3=":8443"`), rejecting cross-host redirects (`h3="other.test:443"`).
pub(crate) fn parse_alt_svc_for_origin(
    header_value: &str,
    origin_host: &str,
    origin_port: u16,
) -> AltSvcOutcome {
    let trimmed = header_value.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        return AltSvcOutcome::Clear;
    }

    let mut best: Option<(u8, u64, Option<u16>, bool)> = None;
    for entry in trimmed.split(',') {
        let mut parts = entry.split(';');
        let Some(proto_alt) = parts.next().map(str::trim) else {
            continue;
        };
        let Some((proto, raw_alt)) = proto_alt.split_once('=') else {
            continue;
        };
        let rank = match proto.trim().to_ascii_lowercase().as_str() {
            "h3" => 2_u8,
            "h3-29" => 1_u8,
            _ => continue,
        };
        let alt = raw_alt.trim().trim_matches('"');
        let Some((raw_host, raw_port)) = alt.rsplit_once(':') else {
            continue;
        };
        let port = match raw_port.trim().parse::<u16>() {
            Ok(port) if port != 0 => port,
            Ok(_) => continue,
            Err(error) => {
                tracing::debug!(
                    raw_port = raw_port.trim(),
                    %error,
                    "ignoring Alt-Svc entry with invalid port"
                );
                continue;
            }
        };
        let alt_host = normalize_host(raw_host);
        if !alt_host.is_empty() && !alt_host.eq_ignore_ascii_case(normalize_host(origin_host)) {
            continue;
        }

        let mut max_age_secs = DEFAULT_ALT_SVC_MAX_AGE_SECS;
        let mut persist = false;
        for param in parts {
            let Some((key, val)) = param.trim().split_once('=') else {
                continue;
            };
            let key_clean = key.trim();
            let val_clean = val.trim().trim_matches('"');
            if key_clean.eq_ignore_ascii_case("ma") {
                if let Ok(parsed) = val_clean.parse::<u64>() {
                    max_age_secs = parsed;
                }
            } else if key_clean.eq_ignore_ascii_case("persist") {
                persist = val_clean == "1";
            }
        }
        let alt_port = (port != origin_port).then_some(port);
        if best.is_none_or(|(best_rank, _, _, _)| rank > best_rank) {
            best = Some((rank, max_age_secs, alt_port, persist));
        }
    }

    match best {
        Some((_, 0, _, _)) => AltSvcOutcome::Clear,
        Some((_, max_age_secs, alt_port, persist)) => AltSvcOutcome::Advertised {
            max_age_secs,
            alt_port,
            persist,
        },
        None => AltSvcOutcome::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc_7838_alternatives_ports_persist_and_ignores_cross_host() {
        assert_eq!(
            parse_alt_svc_for_origin("clear", "example.test", 443),
            AltSvcOutcome::Clear
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3=":443""#, "example.test", 443),
            AltSvcOutcome::Advertised {
                max_age_secs: DEFAULT_ALT_SVC_MAX_AGE_SECS,
                alt_port: None,
                persist: false,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3=":8443"; ma=3600; persist=1"#, "example.test", 443),
            AltSvcOutcome::Advertised {
                max_age_secs: 3600,
                alt_port: Some(8443),
                persist: true,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(
                r#"h2=":443", h3-29=":443"; ma=3600, h3=":8443"; ma=7200"#,
                "example.test",
                443
            ),
            AltSvcOutcome::Advertised {
                max_age_secs: 7200,
                alt_port: Some(8443),
                persist: false,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3-29=":443"; ma=600"#, "example.test", 443),
            AltSvcOutcome::Advertised {
                max_age_secs: 600,
                alt_port: None,
                persist: false,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3="evil.test:443"; ma=600"#, "example.test", 443),
            AltSvcOutcome::None
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3="EXAMPLE.test:8443"; ma=60"#, "example.test", 443),
            AltSvcOutcome::Advertised {
                max_age_secs: 60,
                alt_port: Some(8443),
                persist: false,
            }
        );
        assert_eq!(
            parse_alt_svc_for_origin(r#"h3=":443"; ma=0"#, "example.test", 443),
            AltSvcOutcome::Clear
        );
    }

    #[test]
    fn negative_cooldown_blocks_re_enabling_until_expiry() {
        let cache = AltSvcCache::default();
        let origin = "https://example.test:443";
        cache.record(
            origin,
            "example.test",
            443,
            [r#"h3=":8443"; ma=3600; persist=1"#],
            100,
        );
        assert_eq!(
            cache.target_port(Http3Mode::AltSvc, origin, 100),
            Http3Target::Use {
                alt_port: Some(8443)
            }
        );

        cache.record_failure(origin, 110, Duration::from_secs(300));
        assert!(cache.is_in_cooldown(origin, 110));
        assert_eq!(
            cache.target_port(Http3Mode::AltSvc, origin, 110),
            Http3Target::Skip
        );
        assert_eq!(
            cache.target_port(Http3Mode::PreferHttp3, origin, 110),
            Http3Target::Skip
        );
        // StrictHttp3 ignores negative cooldown.
        assert_eq!(
            cache.target_port(Http3Mode::StrictHttp3, origin, 110),
            Http3Target::Use { alt_port: None }
        );

        // Server keeps advertising Alt-Svc while in cooldown: must not re-enable!
        cache.record(origin, "example.test", 443, [r#"h3=":443"; ma=3600"#], 200);
        assert_eq!(
            cache.target_port(Http3Mode::AltSvc, origin, 200),
            Http3Target::Skip
        );
        assert_eq!(
            cache.target_port(Http3Mode::PreferHttp3, origin, 200),
            Http3Target::Skip
        );

        // Once cooldown expires at 410, PreferHttp3 resumes and AltSvc can learn again.
        assert_eq!(
            cache.target_port(Http3Mode::PreferHttp3, origin, 410),
            Http3Target::Use { alt_port: None }
        );
        cache.record(origin, "example.test", 443, [r#"h3=":8443"; ma=120"#], 410);
        assert_eq!(
            cache.target_port(Http3Mode::AltSvc, origin, 410),
            Http3Target::Use {
                alt_port: Some(8443)
            }
        );
    }
}
