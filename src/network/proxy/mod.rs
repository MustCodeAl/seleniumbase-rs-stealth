//! Proxy routing, rotation pool, geo-aligned locale resolution, URL redaction,
//! and proxy-switching seam (zero BoringSSL).

pub mod geo;
pub mod pool;
pub mod redact;
pub mod route;
#[cfg(feature = "session")]
pub mod switch;

pub use crate::domain::proxy::{CountryCode, ProxyKey, ProxyRoute, RedactedUrl, Secret};
pub use geo::{GeoResolver, LocaleExt, StaticGeoResolver};
pub use pool::ProxyPool;
#[cfg(feature = "session")]
pub use switch::ProxySwitch;
