//! Unified H1/H2/H3 hop loop backed by [`WireClient`](crate::network::wire::WireClient).

use bytes::Bytes;
use http::header::{HeaderMap, SET_COOKIE};
use http::{Method, Version};
use tokio::time::Instant;
use url::Url;

use super::error::HttpError;
use super::options::MAX_TIMEOUT;
use super::redirect::{Hop, Prepared, RedirectFollowing, site_name, target_of};
use super::reply::{HttpResponse, ResponseHeaders};
use super::state::{Inner, MAX_REMEMBERED_ORIGINS};
use crate::network::proxy::redact::RedactedUrl;
use crate::network::spec::header_spec::RequestShape;
use crate::network::wire::{WireClientError, WireProtocol, WireRequest};
use crate::session::challenge::mitigation::FetchKind;
use crate::session::ledger::events::SessionEvent;

struct Answer {
    status: u16,
    headers: ResponseHeaders,
    protocol: WireProtocol,
    body: Bytes,
}

pub(super) async fn run(session: &Inner, prepared: Prepared) -> Result<HttpResponse, HttpError> {
    let limits = session.limits().clone();
    let started = Instant::now();
    let budget = prepared.timeout.unwrap_or(limits.timeout).min(MAX_TIMEOUT);
    let deadline = started + budget;
    let shape = prepared.shape;
    let mut hop = Hop::first(prepared);
    let mut chain: Vec<RedactedUrl> = Vec::new();

    loop {
        let answer = exchange(session, &hop, shape, deadline).await?;
        let following = if limits.follow_redirects {
            RedirectFollowing::Follow
        } else {
            RedirectFollowing::Stop
        };
        let target = target_of(
            answer.status,
            &answer.headers,
            &hop.url,
            following,
            &limits.network_access,
        )?;
        let Some(next) = target else {
            let reply = HttpResponse {
                status: answer.status,
                url: hop.url,
                headers: answer.headers,
                body: answer.body,
                protocol: answer.protocol,
                redirects: chain,
                elapsed: started.elapsed(),
            };
            announce(session, &reply);
            return Ok(reply);
        };
        if chain.len() >= limits.max_redirects {
            return Err(HttpError::TooManyRedirects(limits.max_redirects));
        }
        chain.push(RedactedUrl::new(next.as_str()));
        hop = hop.follow(answer.status, next);
    }
}

fn announce(session: &Inner, reply: &HttpResponse) {
    let elapsed_ms = u64::try_from(reply.elapsed.as_millis()).unwrap_or(u64::MAX);
    session.emit(&SessionEvent::Request {
        url: reply.redacted_url(),
        status: reply.status,
        fetch_kind: FetchKind::Http,
        elapsed_ms,
    });
}

async fn exchange(
    session: &Inner,
    hop: &Hop,
    shape: RequestShape,
    deadline: Instant,
) -> Result<Answer, HttpError> {
    if let Some(pacer) = &session.pacer {
        tokio::time::timeout_at(deadline, pacer.acquire(&site_name(&hop.url)))
            .await
            .map_err(|_elapsed| HttpError::Request {
                url: RedactedUrl::new(hop.url.as_str()),
                kind: "timed out",
            })?;
    }

    let cookie = if hop.send_cookies {
        let chain = if hop.crossed_site {
            super::cookies::RedirectSiteChain::CrossSite
        } else {
            super::cookies::RedirectSiteChain::SameSite
        };
        let context = super::cookies::context_for(shape, &hop.method, chain);
        session.jar.header_for(&hop.url, context, session.now())
    } else {
        None
    };

    let is_plain_http = hop.url.scheme().eq_ignore_ascii_case("http");
    let desired_proto = if is_plain_http {
        WireProtocol::Http1
    } else if let Some(explicit) = hop.protocol {
        explicit
    } else {
        let table = crate::sync::locked(&session.protocols);
        table
            .get(&origin_key(&hop.url))
            .copied()
            .unwrap_or(WireProtocol::Http2)
    };

    let mut headers = session
        .profile
        .headers_for(shape, cookie.as_deref(), desired_proto)?;
    merge_headers(&mut headers, &hop.headers);

    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| HttpError::Request {
            url: RedactedUrl::new(hop.url.as_str()),
            kind: "timed out",
        })?;
    let req = WireRequest {
        method: hop.method.clone(),
        url: hop.url.as_str().to_owned(),
        headers,
        body: if hop.method == Method::HEAD {
            None
        } else {
            hop.body.clone()
        },
        protocol: if is_plain_http {
            Some(WireProtocol::Http1)
        } else {
            hop.protocol
        },
    };

    let resp = session
        .client
        .send(req, session.limits.max_body_bytes, Some(remaining))
        .await
        .map_err(|err| map_client_error(&hop.url, &err))?;

    let protocol = match resp.version {
        Version::HTTP_3 => WireProtocol::Http3,
        Version::HTTP_2 => WireProtocol::Http2,
        _ => WireProtocol::Http1,
    };
    remember(session, &hop.url, protocol);

    let headers = headers_of(&resp.headers);
    if hop.send_cookies {
        store_cookies(session, &hop.url, &headers);
    }

    Ok(Answer {
        status: resp.status.as_u16(),
        headers,
        protocol,
        body: if hop.method == Method::HEAD {
            Bytes::new()
        } else {
            resp.body
        },
    })
}

fn map_client_error(url: &Url, err: &WireClientError) -> HttpError {
    match err {
        WireClientError::BodyTooLarge(limit) => HttpError::BodyTooLarge(*limit),
        WireClientError::Timeout(_) => HttpError::Request {
            url: RedactedUrl::new(url.as_str()),
            kind: "timed out",
        },
        WireClientError::InvalidRequest(_) | WireClientError::Convert(_) => HttpError::Client {
            kind: "invalid request",
        },
        WireClientError::Transport(_) => HttpError::Request {
            url: RedactedUrl::new(url.as_str()),
            kind: "transport error",
        },
    }
}

/// Applies caller-provided headers onto the rendered profile header list, replacing matching
/// names in place and inserting new headers immediately before `priority` (or at the end when no
/// `priority` header is present).
pub(super) fn merge_headers(list: &mut Vec<(String, String)>, extra: &[(String, String)]) {
    for (name, value) in extra {
        if let Some(slot) = list
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            slot.1.clone_from(value);
        } else if let Some(priority_idx) = list
            .iter()
            .position(|(known, _)| known.eq_ignore_ascii_case("priority"))
        {
            list.insert(priority_idx, (name.clone(), value.clone()));
        } else {
            list.push((name.clone(), value.clone()));
        }
    }
}

fn headers_of(map: &HeaderMap) -> ResponseHeaders {
    ResponseHeaders::new(
        map.iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
    )
}

fn store_cookies(session: &Inner, url: &Url, headers: &ResponseHeaders) {
    let lines: Vec<&str> = headers.get_all(SET_COOKIE.as_str()).collect();
    if lines.is_empty() {
        return;
    }
    let absorbed = session.jar.absorb(url, &lines, session.now());
    tracing::debug!(
        stored = absorbed.stored,
        deleted = absorbed.deleted,
        ignored = absorbed.ignored,
        "set-cookie headers read"
    );
}

fn remember(session: &Inner, url: &Url, wire: WireProtocol) {
    let mut table = crate::sync::locked(&session.protocols);
    if table.len() >= MAX_REMEMBERED_ORIGINS {
        table.clear();
    }
    table.insert(origin_key(url), wire);
}

fn origin_key(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(443);
    format!("{scheme}://{host}:{port}")
}
