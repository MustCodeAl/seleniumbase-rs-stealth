//! Optional loopback QUIC / HTTP/3 MITM listener backed by `rama::quic::proxy` and
//! `rama::http::proxy::h3::Http3MitmRelay`.

use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rama::Layer as _;
use rama::dns::client::DnsConnectorLayer;
use rama::error::{BoxError, BoxErrorExt as _};
use rama::extensions::ExtensionsRef as _;
use rama::graceful::{Scope, WeakScope};
use rama::http::proxy::h3::Http3MitmRelay;
use rama::http::proxy::mitm::DefaultErrorResponse;
use rama::layer::{ArcLayer, ConsumeErrLayer};
use rama::net::address::{Host, HostWithPort, SocketAddress};
use rama::net::client::ConnectorTarget;
use rama::net::stream::Socket as _;
use rama::net::tls::ApplicationProtocol;
use rama::quic::proto::VarInt;
use rama::quic::proxy::{
    AssociationLimits, InputWithQuicClientHello, PeekQuicClientHelloService, QuicAdmissionLayer,
    QuicAssociationAdmission, QuicMitmIngress, QuicMitmIngressConfig, QuicMitmRelay, QuicRelay,
};
use rama::quic::tls::BoringTlsProvider;
use rama::service::service_fn;
use rama::tls::alpn::AlpnRouter;
use rama::tls::client::TlsClientConfig;
use rama::udp::proxy::{DatagramToProxyBridge, UdpConnector};
use rama::udp::{
    DatagramDemux, DemuxBytes, DemuxConfig, DemuxedSocket, PrefixedDatagramSocket, UdpPacketSender,
    UdpPacketSocket,
};

use super::destination::{self, PublicOnly};
use super::origin::HTTPS_PORT;
use super::{Counters, MitmError, MitmOptions, PRIME_HOST};
use crate::network::policy::NetworkAccess;
use crate::network::tls_server::EphemeralCa;

type Association = PrefixedDatagramSocket<DemuxedSocket<UdpPacketSender>>;

const fn nonzero(n: usize) -> NonZeroUsize {
    NonZeroUsize::MIN.saturating_add(n.saturating_sub(1))
}

/// QUIC application error code closing both legs on interception failure.
const QUIC_RELAY_FAILURE: u32 = 0x0101;
const DEMUX_MAX_DATAGRAM: NonZeroUsize = nonzero(64 * 1024);
const DEMUX_MAX_TOTAL: NonZeroUsize = nonzero(16 * 1024 * 1024);
const DEMUX_QUEUE: NonZeroUsize = nonzero(64);
const INGRESS_MAX_PATHS: NonZeroUsize = nonzero(4);
const ADMISSION_SOURCES: NonZeroUsize = nonzero(1536);
const ADMISSION_TUPLES: NonZeroUsize = nonzero(2048);
const ADMISSION_STARTS: NonZeroUsize = nonzero(512);
const ADMISSION_STARTS_PER_SOURCE: NonZeroUsize = nonzero(64);
const ADMISSION_ACTIVE_PER_SOURCE: NonZeroUsize = nonzero(32);

struct QuicRouteCtx<B> {
    bridge: B,
    supervisor: QuicMitmIngress,
    network_access: NetworkAccess,
    resolve: Vec<(String, SocketAddr)>,
    counters: Arc<Counters>,
}

/// Binds a loopback UDP QUIC/HTTP/3 MITM listener and spawns its serving loop inside `weak_scope`.
pub(super) async fn spawn_quic_mitm(
    scope: &Scope,
    weak_scope: WeakScope,
    ca: &EphemeralCa,
    egress_tls: TlsClientConfig,
    options: &MitmOptions,
    counters: Arc<Counters>,
) -> Result<SocketAddr, MitmError> {
    let bind_addr = SocketAddress::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let listener = UdpPacketSocket::bind(bind_addr)
        .await
        .map_err(MitmError::bind)?;
    let local_addr: SocketAddr = listener.local_addr().map_err(MitmError::bind)?.into();

    let max_conns = NonZeroUsize::new(options.max_connections).unwrap_or(NonZeroUsize::MIN);
    let ingress = QuicMitmIngress::new(
        scope.clone_weak(),
        QuicMitmIngressConfig {
            max_registered_connections: max_conns,
            max_paths_per_connection: INGRESS_MAX_PATHS,
            path_validation_timeout: Duration::from_secs(5),
            capabilities: None,
        },
    );

    let h3 = Http3MitmRelay::new(scope.clone_weak()).with_http_middleware((
        ConsumeErrLayer::trace_as_debug().with_response(DefaultErrorResponse::new()),
        ArcLayer::new(),
    ));

    let issuer = ca.rama_mitm_cert_issuer();
    let terminate = QuicMitmRelay::new(
        issuer,
        scope.clone_weak(),
        egress_tls,
        VarInt::from_u32(QUIC_RELAY_FAILURE),
    )
    .with_migration_ingress(ingress.clone())
    .into_layer(
        AlpnRouter::new(ApplicationProtocol::HTTP_3, h3)
            .with_fallback(QuicRelay::new(VarInt::from_u32(QUIC_RELAY_FAILURE))),
    );

    let resolver = PublicOnly::system_with_access(options.network_access.clone(), &options.resolve);
    let udp_connector = DnsConnectorLayer::with_resolver(resolver).into_layer(UdpConnector::new());
    let bridge =
        DatagramToProxyBridge::extension_connector_target(terminate).with_connector(udp_connector);

    let route_ctx = Arc::new(QuicRouteCtx {
        bridge,
        supervisor: ingress.clone(),
        network_access: options.network_access.clone(),
        resolve: options.resolve.clone(),
        counters,
    });
    let route = service_fn(move |input: InputWithQuicClientHello<Association>| {
        let ctx = Arc::clone(&route_ctx);
        async move { route_quic_association(ctx, input).await }
    });

    let inspect =
        PeekQuicClientHelloService::new(BoringTlsProvider::new(), route).with_router(ingress);

    let admission = QuicAssociationAdmission::try_new(AssociationLimits {
        active: max_conns,
        active_per_source: ADMISSION_ACTIVE_PER_SOURCE.min(max_conns),
        sources: ADMISSION_SOURCES,
        tuples: ADMISSION_TUPLES,
        starts_per_window: ADMISSION_STARTS,
        starts_per_source_window: ADMISSION_STARTS_PER_SOURCE,
        window: Duration::from_secs(1),
        quarantine: Duration::from_secs(2),
    })
    .map_err(MitmError::bind)?;
    let association = QuicAdmissionLayer::new(admission).into_layer(inspect);

    let demux_bytes = DemuxBytes::new(DEMUX_MAX_DATAGRAM, DEMUX_MAX_DATAGRAM, DEMUX_MAX_TOTAL)
        .map_err(MitmError::bind)?;
    let demux = DatagramDemux::new(
        listener,
        DemuxConfig {
            associations: max_conns,
            queue: DEMUX_QUEUE,
            idle_timeout: options.idle_timeout,
            bytes: demux_bytes,
        },
    );

    scope.spawn_task(async move {
        if let Err(err) = demux.serve(weak_scope, association).await {
            tracing::debug!(%err, "QUIC MITM listener stopped");
        }
    });

    tracing::debug!(%local_addr, "QUIC/HTTP/3 MITM listener bound");
    Ok(local_addr)
}

async fn route_quic_association<B>(
    ctx: Arc<QuicRouteCtx<B>>,
    input: InputWithQuicClientHello<Association>,
) -> Result<(), BoxError>
where
    B: rama::Service<InputWithQuicClientHello<Association>, Output = (), Error = BoxError>,
{
    let Some(domain) = input.peeked.client_hello.ext_server_domain().cloned() else {
        ctx.counters.refused.fetch_add(1, Ordering::Relaxed);
        return Err(BoxError::from_static_str(
            "QUIC ClientHello missing SNI server_name",
        ));
    };
    let host = domain.as_str();
    if host.eq_ignore_ascii_case(PRIME_HOST)
        || (!ctx.network_access.is_explicitly_allowed(host)
            && destination::refused_host(host).is_some())
    {
        ctx.counters.refused.fetch_add(1, Ordering::Relaxed);
        return Err(BoxError::from_static_str(
            "QUIC destination blocked by MITM network access policy",
        ));
    }
    let target = ctx
        .resolve
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(host))
        .map_or_else(
            || ConnectorTarget::Authority(HostWithPort::new(Host::Name(domain), HTTPS_PORT)),
            |(_, addr)| ConnectorTarget::Socket(SocketAddress::from(*addr)),
        );
    input.input.extensions().insert(target);
    ctx.counters.tunnels.fetch_add(1, Ordering::Relaxed);
    let supervisor = ctx.supervisor.clone();
    supervisor
        .run_connection(async move { ctx.bridge.serve(input).await })
        .await
}
