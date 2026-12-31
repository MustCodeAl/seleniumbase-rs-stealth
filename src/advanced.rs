//! Surgical low-level building blocks across all 4 stealth layers.

#[doc(inline)]
pub use crate::identity::{
    BayesianSampler, BrowserBrand, BrowserType, CapturedFingerprint, CoherenceAudit,
    CoherenceReport, FingerprintConverter, FingerprintGenerator, FingerprintOptions,
    GeneratedFingerprint, HeaderGenerator, ProfileFingerprint, ProfileParams, Specimen,
};

#[cfg(feature = "client")]
#[doc(inline)]
pub use crate::client::{
    EvasionConfig, EvasionContext, EvasionProvider, EvasionRegistry, PageScriptTarget, StealthPlan,
    StealthScriptBundle, StealthScriptOptions, default_registry, session_registry,
};

#[cfg(feature = "network-spec")]
#[doc(inline)]
pub use crate::network::{
    Akamai, ClientHeaders, ClientHello, GeoResolver, H2Spec, H3Spec, HeaderSpec, Ja3, Ja4, Ja4Raw,
    KnownGap, Peetprint, RequestShape, StaticGeoResolver, TlsSpec, TransportParam, WireMeasurement,
};

#[cfg(feature = "network")]
#[doc(inline)]
pub use crate::network::{
    CaOptions, EphemeralCa, FirefoxMitmFiles, FirefoxMitmPolicy, MitmError, MitmOptions, MitmProxy,
    MitmStats, WireClient, WireClientBuilder, WireClientError, WireFormat, WireFormatBuilder,
    WireFormatError, WireProfileSource,
};

#[cfg(feature = "session")]
#[doc(inline)]
pub use crate::session::{
    AttemptContext, CaptchaPuzzleSolver, CdpFetch, CdpSessionBuilder, CollectingEventSink,
    CookieJar, Detection, Escalation, EscalationPolicy, EventSink, FetchKind, InMemoryLedger,
    JsonLedger, Ledger, Mitigation, MitigationPolicy, NoopEventSink, ProtectionVendor,
    PuzzleChallenge, PuzzleResolution, PuzzleTarget, ResponseView, SiteRecord, TracingEventSink,
};

#[cfg(feature = "network")]
#[doc(inline)]
pub use crate::session::{
    HttpAttempt, HttpFetch, HttpRequest, HttpRules, HttpSession, HttpSessionOptions, HttpVerdict,
    HybridFetch, HybridSession, HybridSessionBuilder, ResponseHeaders, StealthAdvancedConfig,
    StealthParts, StealthRequest,
};
