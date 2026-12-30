//! The `phantom` client of a session: the measured TLS and HTTP/2, redirects off, the egress as
//! the default route, and additional DER trust roots when configured.

use phantom::{Client, RedirectPolicy, RequestTimeouts, Route};

use super::error::HttpError;
use super::options::HttpSessionOptions;
use crate::network::convert;
use crate::network::proxy::route::ProxyRoute;
use crate::network::wire::WireFormat;

/// Builds a [`phantom::Route`] for an egress proxy, keeping credentials out of URIs and `Debug`.
///
/// # Errors
///
/// Returns [`HttpError::Client`] when `phantom` refuses the proxy. The reason never names the
/// proxy.
pub(super) fn phantom_route(egress: &ProxyRoute) -> Result<Route, HttpError> {
    let (scheme, host, port, credentials) = egress.client_proxy_parts();
    convert::phantom_route_from_parts(
        scheme,
        host,
        port,
        credentials,
        "the proxy address was refused",
        "the proxy credentials were refused",
    )
    .map_err(|kind| HttpError::Client { kind })
}

fn build_client_with_root_cert(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &HttpSessionOptions,
    extra_root_cert: Option<Vec<u8>>,
) -> Result<Client, HttpError> {
    let connect = options.connect_timeout.min(options.timeout);
    let mut builder = profile
        .client_builder()?
        .redirect_policy(RedirectPolicy::none())
        .request_timeouts(RequestTimeouts::new().connect(connect));
    builder = match egress {
        Some(egress) => builder.route(phantom_route(egress)?),
        None => builder.route(Route::direct()),
    };
    for der in &options.trust_roots {
        builder = builder
            .add_root_certificate_der(der.clone())
            .add_proxy_root_certificate_der(der.clone());
    }
    if let Some(der) = extra_root_cert {
        builder = builder
            .add_root_certificate_der(der.clone())
            .add_proxy_root_certificate_der(der);
    }
    for (host, addr) in &options.resolve {
        builder = builder.resolve(host.as_str(), [addr.ip()]);
    }
    builder.build().map_err(|_error| HttpError::Client {
        kind: "the client was refused",
    })
}

/// Builds the `phantom::Client` of a session synchronously.
///
/// Certificate verification stays on. Redirects are off, because the session follows them itself
/// to treat cookies and headers per hop. Environment proxy variables are never read.
///
/// # Errors
///
/// Returns [`HttpError::WireFormat`] when the profile cannot be sent, and [`HttpError::Client`]
/// when the proxy, trust roots, or client settings are refused.
pub(super) fn build_client(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &HttpSessionOptions,
) -> Result<Client, HttpError> {
    let extra_root_cert = options
        .root_cert_der
        .as_ref()
        .map(|path| {
            std::fs::read(path).map_err(|_err| HttpError::Client {
                kind: "the root certificate file could not be read",
            })
        })
        .transpose()?;
    build_client_with_root_cert(profile, egress, options, extra_root_cert)
}

/// Builds the `phantom::Client` of a session asynchronously without blocking the executor on
/// optional root certificate file reads.
///
/// # Errors
///
/// Returns [`HttpError::WireFormat`] when the profile cannot be sent, and [`HttpError::Client`]
/// when the proxy, trust roots, or client settings are refused.
pub(super) async fn build_client_async(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &HttpSessionOptions,
) -> Result<Client, HttpError> {
    let extra_root_cert = match &options.root_cert_der {
        Some(path) => Some(
            tokio::fs::read(path)
                .await
                .map_err(|_err| HttpError::Client {
                    kind: "the root certificate file could not be read",
                })?,
        ),
        None => None,
    };
    build_client_with_root_cert(profile, egress, options, extra_root_cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use seleniumbase_rs::browser::config::Browser;

    #[test]
    fn socks5_resolves_at_the_proxy() {
        assert_eq!(convert::proxy_scheme("socks5"), "socks5h");
        assert_eq!(convert::proxy_scheme("socks5h"), "socks5h");
        assert_eq!(convert::proxy_scheme("http"), "http");
        assert_eq!(convert::proxy_scheme("https"), "https");
    }

    #[test]
    fn every_scheme_an_egress_may_have_makes_a_proxy() {
        for spec in [
            "http://alice:s3cret@proxy.example:8080",
            "https://alice:s3cret@proxy.example:8443",
            "socks5://alice:s3cret@10.0.0.1:1080",
            "socks5h://alice:s3cret@10.0.0.1:1080",
            "http://[2001:db8::1]:3128",
        ] {
            let egress = ProxyRoute::parse(spec, None).expect("a spec");
            assert!(phantom_route(&egress).is_ok(), "{spec}");
        }
    }

    #[test]
    fn an_http_proxys_credentials_stay_out_of_its_debug_view() {
        for spec in [
            "http://alice:s3cret@proxy.example:8080",
            "https://alice:s3cret@proxy.example:8443",
            "socks5://alice:s3cret@10.0.0.1:1080",
        ] {
            let egress = ProxyRoute::parse(spec, None).expect("a spec");
            let route = phantom_route(&egress).expect(spec);
            let shown = format!("{route:?}");
            assert!(
                !shown.contains("s3cret") && !shown.contains("alice"),
                "{spec}: {shown}"
            );
        }
    }

    #[test]
    fn a_client_is_built_for_the_measured_profile_with_and_without_a_proxy() {
        let profile = WireFormat::measured(Browser::Chrome).expect("measured");
        let options = HttpSessionOptions::new();
        assert!(build_client(&profile, None, &options).is_ok());
        let egress =
            ProxyRoute::parse("http://alice:s3cret@proxy.example:8080", None).expect("spec");
        assert!(build_client(&profile, Some(&egress), &options).is_ok());
    }
}
