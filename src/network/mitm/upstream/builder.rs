//! `phantom::Client` construction, egress route conversion, and error classification for MITM.

use phantom::{
    Client, ClientBuilder, DestinationPolicy, RedirectPolicy, RequestError, RequestErrorKind,
    RequestTimeouts, Route,
};

use super::super::destination::{self, PublicOnly};
use super::super::{MitmError, MitmOptions};
use crate::network::convert;
use crate::network::proxy::route::ProxyRoute;
use crate::network::wire::{WireFormat, WireFormatError};

/// The impersonating `phantom::Client` for a proxy.
pub(super) fn build_client(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<Client, MitmError> {
    let client_profile = profile.client_profile()?.without_request_template();
    finish(Client::builder(client_profile), egress, options)
}

/// Adds what a proxy needs to a started `phantom::ClientBuilder` and builds it: no redirects,
/// bounded phases, the egress or direct route, additional upstream roots, and destination filter.
fn finish(
    builder: ClientBuilder,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<Client, MitmError> {
    let timeouts = RequestTimeouts::new()
        .connect(options.connect_timeout)
        .response_head(options.read_timeout)
        .read_idle(options.read_timeout);
    let mut builder = builder
        .redirect_policy(RedirectPolicy::none())
        .request_timeouts(timeouts);
    builder = match egress {
        Some(egress) => builder.route(egress_proxy(egress)?),
        None => builder.route(Route::direct()),
    };
    let guarded = egress.is_none() && !options.allow_private_destinations;
    for der in &options.upstream_roots {
        builder = builder
            .add_root_certificate_der(der.clone())
            .add_proxy_root_certificate_der(der.clone());
    }
    if guarded {
        builder = builder
            .dns_resolver(PublicOnly::system(&options.resolve).into_address_resolver())
            .destination_policy(DestinationPolicy::from_fn(|addr| {
                !destination::is_internal(addr.ip())
            }));
    } else {
        for (host, addr) in &options.resolve {
            builder = builder.resolve(host.as_str(), [addr.ip()]);
        }
    }
    builder.build().map_err(|error| {
        if error.kind() == phantom::BuildErrorKind::TrustStore {
            MitmError::InvalidOptions("an upstream root is not a DER certificate")
        } else {
            MitmError::Upstream(WireFormatError::Build(
                "the client refused the proxy settings".to_owned(),
            ))
        }
    })
}

/// The egress as a [`phantom::Route`], credentials attached without leaking them into `Debug`.
pub(in crate::network::mitm) fn egress_proxy(egress: &ProxyRoute) -> Result<Route, MitmError> {
    let (scheme, host, port, credentials) = egress.client_proxy_parts();
    convert::phantom_route_from_parts(
        scheme,
        host,
        port,
        credentials,
        "the egress address is not a proxy URL",
        "the egress credentials were refused",
    )
    .map_err(MitmError::Egress)
}

/// What failed on a `phantom::RequestError`, in words.
pub(super) fn failure_kind(error: &RequestError) -> &'static str {
    if destination::is_internal_destination(error)
        || error.kind() == RequestErrorKind::DestinationDenied
    {
        "the destination is a local, private or reserved address"
    } else {
        match error.kind() {
            RequestErrorKind::Timeout => "the upstream timed out",
            RequestErrorKind::Proxy => "the egress proxy refused the tunnel",
            RequestErrorKind::Tls => {
                "TLS with the upstream failed (certificate verification included)"
            }
            RequestErrorKind::Resolve => "the upstream host does not resolve",
            RequestErrorKind::Connect => "the upstream connection failed",
            RequestErrorKind::RequestBody | RequestErrorKind::ResponseBodyLimit => {
                "a body failed or grew past the limit"
            }
            _ => "the upstream request failed",
        }
    }
}
