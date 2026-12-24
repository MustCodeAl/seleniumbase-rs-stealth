//! Rotating the profile and the egress of a session, and moving identities in and out.

use super::{HybridError, HybridSession};
use crate::identity::fingerprint::{BrowserBrand, Fingerprint, OsType};
use crate::network::proxy::route::{ProxyKey, ProxyRoute};
use crate::network::wire::WireFormat;
use crate::session::cdp::ProxyLocale;
use crate::session::cdp_session::wire_browser_for_brand;
use crate::session::challenge::mitigation::FetchKind;
use crate::session::error::SessionError;
use crate::session::ledger::events::SessionEvent;
use crate::session::passport::identity::{Identity, WireMeasurementRef};
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

/// A fresh persona for `brand`, `os`, and `seed` claiming `major` (and `chrome_major` for Opera),
/// in the locale of `placed` when there is one.
pub(super) fn persona_fingerprint_for_brand(
    brand: BrowserBrand,
    os: OsType,
    seed: u64,
    major: u32,
    chrome_major: Option<u32>,
    placed: Option<&ProxyLocale>,
) -> Result<Fingerprint, SessionError> {
    let fingerprint = match brand {
        BrowserBrand::Chrome => Fingerprint::randomized_with_major(os, seed, major),
        BrowserBrand::Opera => match chrome_major {
            Some(core) => Fingerprint::randomized_opera(os, seed, core, major),
            None => Fingerprint::randomized_for_brand_with_major(brand, os, seed, major),
        },
        other => Fingerprint::randomized_for_brand_with_major(other, os, seed, major),
    };
    match placed {
        Some(placed) => placed.localize(&fingerprint),
        None => Ok(fingerprint),
    }
}

/// A fresh Chrome persona for `os` and `seed` that claims `major`, in the locale of `placed`
/// when there is one.
#[cfg(test)]
pub(super) fn persona_fingerprint(
    os: OsType,
    seed: u64,
    major: u32,
    placed: Option<&ProxyLocale>,
) -> Result<Fingerprint, SessionError> {
    persona_fingerprint_for_brand(BrowserBrand::Chrome, os, seed, major, None, placed)
}

/// Checks that `identity` can be presented through `egress`: that it is valid, that it belongs to
/// that egress, and that it is for the measured Chrome its fingerprint claims.
pub(super) fn check_identity(
    identity: &Identity,
    egress: Option<&ProxyKey>,
) -> Result<(), HybridError> {
    identity.validate()?;
    identity.check_proxy(egress)?;
    let profile = WireFormat::from_fingerprint(&identity.fingerprint)?;
    identity.check_wire_measurement(&WireMeasurementRef {
        kind: profile.kind(),
        major: profile.major(),
        os: profile.os(),
    })?;
    Ok(())
}

impl HybridSession {
    /// Presents a new browser profile through the same egress.
    ///
    /// The seed is replaced by one derived from it, and a new fingerprint is drawn for the same
    /// operating system, claiming the measured Chrome, in the locale of the egress. The cookies
    /// and the clearances are dropped: they belong to the old profile. In browser mode the old
    /// Chrome is closed first, and then a new one is started behind the same MITM proxy, on the
    /// same port and through the same egress, so the old profile never sends through the new one.
    /// What is known of each site stays.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] when the locale of the egress is not known or no browser
    /// can be started, and the errors of [`escalate`](Self::escalate) in browser mode. On an error
    /// the session is as it was; in browser mode that means a new Chrome with the old profile and
    /// its cookies, or, if even that cannot be started, HTTP mode with the old identity.
    #[tracing::instrument(skip_all)]
    pub async fn rotate_fingerprint(&mut self) -> Result<(), HybridError> {
        let from_seed = self.persona.seed;
        let to_seed = Rng::new(from_seed).next_u64();
        let placed = self.placed().await?;
        let fingerprint = persona_fingerprint_for_brand(
            self.persona.brand,
            self.persona.os,
            to_seed,
            self.persona.major,
            self.persona.chrome_major,
            placed.as_ref(),
        )?;
        let identity = Identity::new(
            fingerprint,
            self.emulation(),
            self.egress_key().cloned(),
            self.now(),
        )?;
        let mode = self.fetch_kind();
        self.enter(mode, identity).await?;
        self.persona.seed = to_seed;
        self.emit(&SessionEvent::FingerprintRotated { from_seed, to_seed });
        Ok(())
    }

    /// Leaves through another egress of the pool, with the same fingerprint in the language and
    /// time zone of the new country.
    ///
    /// The cookies and the clearances are dropped: a clearance belongs to the address that earned
    /// it. The MITM proxy, when one runs, is pointed at the new egress, so its port stays. In
    /// browser mode the old Chrome is closed before that, so that nothing it holds is sent
    /// through the new address, and a new Chrome is started afterwards, because the fingerprint a
    /// tab carries is written into every document before its own scripts run.
    /// [`SessionEvent::ProxyRotated`] is emitted once.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] with [`SessionError::NoProxyLeft`] when the pool has
    /// no other egress that is in rotation, [`HybridError::Mitm`] when the proxy cannot use the
    /// new egress, and the errors of [`rotate_fingerprint`](Self::rotate_fingerprint). On an error the
    /// session is as it was; in browser mode that means a new Chrome through the old egress with
    /// the old cookies, or, if even that cannot be started, HTTP mode with the old identity.
    #[tracing::instrument(skip_all)]
    pub async fn rotate_proxy(&mut self) -> Result<(), HybridError> {
        let next = self.next_egress()?;
        let placed = ProxyLocale::resolve(&*self.wiring.geo, &next).await?;
        let fingerprint = placed.localize(&self.identity.fingerprint)?;
        let identity = Identity::new(
            fingerprint,
            self.emulation(),
            Some(next.key().clone()),
            self.now(),
        )?;
        let from = self.egress_key().cloned();
        let to = next.key().clone();
        if self.fetch_kind() == FetchKind::Browser {
            let routed = Box::pin(self.replace_browser(identity, Some(next))).await?;
            if !routed {
                self.emit(&SessionEvent::ProxyRotated { from, to: Some(to) });
            }
            return Ok(());
        }
        let previous = self.egress.current.replace(next.clone());
        let routed = match self.route_proxy(Some(next)) {
            Ok(routed) => routed,
            Err(error) => {
                self.egress.current = previous;
                return Err(error);
            }
        };
        let mode = self.fetch_kind();
        if let Err(error) = self.enter(mode, identity).await {
            self.egress.current.clone_from(&previous);
            self.undo_route(previous);
            return Err(error);
        }
        if !routed {
            self.emit(&SessionEvent::ProxyRotated { from, to: Some(to) });
        }
        Ok(())
    }

    /// Takes the identity out of the session: the fingerprint, the cookies the leg in use holds,
    /// the clearances among them, and the egress they were earned through.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] when the cookies cannot be read from the browser.
    #[tracing::instrument(skip_all)]
    pub async fn export_identity(&self) -> Result<Identity, HybridError> {
        self.snapshot().await
    }

    /// Puts an identity into the session: the leg in use is started again with its fingerprint
    /// and cookies.
    ///
    /// The identity must belong to the egress in use: a clearance cookie is bound to the address
    /// that earned it, so one carried to another address would be refused and could mark it.
    ///
    /// # Errors
    ///
    /// Returns [`HybridError::Scrape`] with [`SessionError::Identity`] when the identity is not
    /// valid, belongs to another egress, or was made for another Chrome version than the one
    /// measured, and the errors of [`escalate`](Self::escalate) in browser mode. On an error the
    /// session is as it was.
    #[tracing::instrument(skip_all)]
    pub async fn import_identity(&mut self, identity: &Identity) -> Result<(), HybridError> {
        check_identity(identity, self.egress_key())?;
        let mode = self.fetch_kind();
        self.enter(mode, identity.clone()).await?;
        let brand = identity.fingerprint.browser_brand();
        self.persona.seed = identity.fingerprint.seed();
        self.persona.brand = brand;
        self.persona.major = identity.wire_measurement.major;
        self.persona.chrome_major = if brand == BrowserBrand::Opera {
            identity.fingerprint.core_version()
        } else {
            None
        };
        self.persona.os = identity.fingerprint.os_type();
        self.persona.wire_os = identity.wire_measurement.os;
        Ok(())
    }

    /// The measured browser the session presents.
    fn emulation(&self) -> WireMeasurementRef {
        WireMeasurementRef {
            kind: wire_browser_for_brand(self.persona.brand),
            major: self.persona.major,
            os: self.persona.wire_os,
        }
    }

    /// The locale of the egress in use, when there is an egress.
    async fn placed(&self) -> Result<Option<ProxyLocale>, HybridError> {
        match &self.egress.current {
            Some(egress) => Ok(Some(ProxyLocale::resolve(&*self.wiring.geo, egress).await?)),
            None => Ok(None),
        }
    }

    /// The egress to move to: not the one in use, and in rotation.
    fn next_egress(&self) -> Result<ProxyRoute, HybridError> {
        let pool = self.egress.pool.as_ref().ok_or(SessionError::NoProxyLeft)?;
        let site = self.egress.site.as_deref();
        let picked = match self.egress_key() {
            Some(current) => pool.pick_other(current, site, self.now()),
            None => pool.pick(site, self.now()),
        };
        Ok(picked.ok_or(SessionError::NoProxyLeft)?)
    }
}

#[cfg(test)]
mod tests {
    use seleniumbase_rs::browser::config::Browser;

    use super::*;
    use crate::network::proxy::geo::{CountryCode, Locale, LocaleExt};
    use crate::network::spec::measurement;
    use crate::session::passport::identity::IdentityError;

    fn measured() -> u32 {
        measurement::get(Browser::Chrome, OsType::Macos)
            .expect("macOS is measured")
            .major
    }

    fn emulation_of(major: u32) -> WireMeasurementRef {
        WireMeasurementRef {
            kind: Browser::Chrome,
            major,
            os: OsType::Macos,
        }
    }

    fn identity_claiming(major: u32, emulated: u32) -> Identity {
        let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 3, major);
        Identity::new(fingerprint, emulation_of(emulated), None, 0).expect("an identity")
    }

    fn key(host: &str) -> ProxyKey {
        ProxyKey {
            scheme: "http".to_owned(),
            host: host.to_owned(),
            port: 8080,
            country: None,
        }
    }

    #[test]
    fn a_persona_claims_the_measured_chrome_and_backs_a_profile() {
        let major = measured();
        for seed in 0..32 {
            let fingerprint =
                persona_fingerprint(OsType::Macos, seed, major, None).expect("a persona");
            let profile = WireFormat::from_fingerprint(&fingerprint).expect("a profile");
            assert_eq!(profile.major(), major, "seed {seed}");
        }
    }

    #[test]
    fn a_persona_is_a_function_of_its_seed() {
        let major = measured();
        let draw = |seed| persona_fingerprint(OsType::Macos, seed, major, None).expect("a persona");
        assert_eq!(draw(5), draw(5));
        assert_ne!(draw(5), draw(6));
    }

    #[test]
    fn a_persona_takes_the_language_and_time_zone_of_its_egress() {
        let locale = Locale::for_country(CountryCode::try_new("DE").expect("a country"))
            .expect("Germany has a locale");
        let placed = ProxyLocale {
            locale,
            timezone: "Europe/Berlin".to_owned(),
        };

        let fingerprint = persona_fingerprint(OsType::Macos, 1, measured(), Some(&placed))
            .expect("a persona in the locale");

        assert_eq!(fingerprint.locale().as_str(), Some(locale.tag));
        assert_eq!(fingerprint.timezone().as_str(), Some("Europe/Berlin"));
        assert!(WireFormat::from_fingerprint(&fingerprint).is_ok());
    }

    #[test]
    fn an_identity_of_this_egress_and_the_measured_chrome_is_accepted() {
        let identity = identity_claiming(measured(), measured());
        assert!(check_identity(&identity, None).is_ok());
    }

    #[test]
    fn an_identity_of_another_egress_is_refused_in_both_directions() {
        let direct = identity_claiming(measured(), measured());
        let error = check_identity(&direct, Some(&key("proxy.example"))).expect_err("a proxy");
        assert!(matches!(
            error,
            HybridError::Scrape(SessionError::Identity(IdentityError::ProxyMismatch { .. }))
        ));
        let mut proxied = identity_claiming(measured(), measured());
        proxied.proxy = Some(key("proxy.example"));
        assert!(check_identity(&proxied, None).is_err());
        assert!(check_identity(&proxied, Some(&key("other.example"))).is_err());
        assert!(check_identity(&proxied, Some(&key("proxy.example"))).is_ok());
    }

    #[test]
    fn an_identity_for_another_chrome_than_the_measured_one_is_refused() {
        let major = measured();
        let claims_other = identity_claiming(major - 1, major - 1);
        assert!(
            matches!(
                check_identity(&claims_other, None),
                Err(HybridError::Scrape(SessionError::Identity(
                    IdentityError::WireMeasurementMismatch { .. }
                )))
            ),
            "an identity labelled with an unmeasured Chrome major is refused"
        );
        let mislabelled = identity_claiming(major, major - 1);
        assert!(
            matches!(
                check_identity(&mislabelled, None),
                Err(HybridError::Scrape(SessionError::Identity(
                    IdentityError::WireMeasurementMismatch { .. }
                )))
            ),
            "it is labelled as another version than it claims"
        );
    }

    #[test]
    fn an_identity_that_carries_a_proxy_is_refused() {
        let mut identity = identity_claiming(measured(), measured());
        identity.fingerprint = identity
            .fingerprint
            .to_builder()
            .proxy(crate::identity::fingerprint::ProxyConfig {
                host: "proxy.example".to_owned(),
                ..Default::default()
            })
            .build()
            .expect("a fingerprint with a proxy builds");
        assert!(check_identity(&identity, None).is_err());
    }

    #[test]
    fn non_chrome_brand_personas_align_to_measured_wire_profiles() {
        for (brand, os, expected_kind, expected_major, chrome_major) in [
            (BrowserBrand::Edge, OsType::Macos, Browser::Edge, 157, None),
            (
                BrowserBrand::Brave,
                OsType::Linux,
                Browser::Brave,
                158,
                None,
            ),
            (
                BrowserBrand::Opera,
                OsType::Windows,
                Browser::Opera,
                139,
                Some(155),
            ),
            (
                BrowserBrand::Vivaldi,
                OsType::Macos,
                Browser::Chrome,
                155,
                None,
            ),
            (
                BrowserBrand::Firefox,
                OsType::Macos,
                Browser::Firefox,
                157,
                None,
            ),
        ] {
            let fp =
                persona_fingerprint_for_brand(brand, os, 11, expected_major, chrome_major, None)
                    .expect("non-Chrome persona builds");
            assert_eq!(fp.browser_brand(), brand);
            let wire = WireFormat::from_fingerprint(&fp).expect("wire matches");
            assert_eq!(wire.kind(), expected_kind);
            assert_eq!(wire.major(), expected_major);
            let identity = Identity::new(
                fp,
                WireMeasurementRef {
                    kind: wire.kind(),
                    major: wire.major(),
                    os: wire.os(),
                },
                None,
                1_800_000_000,
            )
            .expect("identity builds");
            assert!(
                check_identity(&identity, None).is_ok(),
                "{brand:?} identity should pass wire verification"
            );
        }
    }
}
