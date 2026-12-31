//! Builds the unified `rama`-backed [`WireClient`] for an [`HttpSession`](super::HttpSession).

use super::error::HttpError;
use super::options::HttpSessionOptions;
use crate::network::proxy::route::ProxyRoute;
use crate::network::wire::{WireClient, WireFormat};

fn build_client_with_root_cert(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &HttpSessionOptions,
    extra_root_cert: Option<Vec<u8>>,
) -> Result<WireClient, HttpError> {
    let connect = options.connect_timeout.min(options.timeout);
    let mut builder = profile
        .client_builder()?
        .connect_timeout(connect)
        .timeout(options.timeout)
        .http3(options.http3);

    if let Some(egress) = egress {
        builder = builder.proxy(egress).map_err(|_error| HttpError::Client {
            kind: "the proxy address was refused",
        })?;
    }
    if !options.bypass.is_empty() {
        builder = builder.bypass_hosts(options.bypass.clone());
    }
    for der in &options.trust_roots {
        builder = builder.add_root_cert_der(der.clone());
    }
    if let Some(der) = extra_root_cert {
        builder = builder.add_root_cert_der(der);
    }
    for (host, addr) in &options.resolve {
        builder = builder.resolve(host.clone(), *addr);
    }
    builder.build().map_err(|_error| HttpError::Client {
        kind: "the client was refused",
    })
}

pub(super) fn build_client(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &HttpSessionOptions,
) -> Result<WireClient, HttpError> {
    let extra_root_cert = options
        .root_cert_der
        .as_ref()
        .map(|path| {
            std::fs::read(path).map_err(|_error| HttpError::Client {
                kind: "the root certificate file could not be read",
            })
        })
        .transpose()?;
    build_client_with_root_cert(profile, egress, options, extra_root_cert)
}

pub(super) async fn build_client_async(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &HttpSessionOptions,
) -> Result<WireClient, HttpError> {
    let extra_root_cert = match &options.root_cert_der {
        Some(path) => Some(
            tokio::fs::read(path)
                .await
                .map_err(|_error| HttpError::Client {
                    kind: "the root certificate file could not be read",
                })?,
        ),
        None => None,
    };
    build_client_with_root_cert(profile, egress, options, extra_root_cert)
}
