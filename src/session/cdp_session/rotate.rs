//! Rotating the proxy and the profile of a browser scraper, and moving identities and sessions.

use super::launcher::{
    claimed_major, host_os, persona_for_brand_and_version, wire_browser_for_brand,
};
use super::{CdpSession, Current};
use crate::client::LaunchOptionsFingerprintExt;
use crate::identity::fingerprint::{BrowserBrand, Fingerprint};
use crate::network::proxy::route::ProxyRoute;
use crate::session::cdp::{self, ProxyLocale};
use crate::session::error::SessionError;
use crate::session::ledger::events::SessionEvent;
use crate::session::passport::identity::{Identity, WireMeasurementRef};
use seleniumbase_rs::sb_cdp::Browser;
use seleniumbase_rs::sb_cdp::human::humanize::Rng;

impl CdpSession {
    /// Leaves through another proxy of the pool.
    ///
    /// A new browser context is opened behind the new proxy (core's `Browser::new_context_with`,
    /// unless a [`ProxySwitch`](crate::network::proxy::switch::ProxySwitch) was given) and the one before is
    /// dropped with its cookies: a clearance belongs to the address that earned it. The profile, the
    /// seed and what is known of each site stay.
    ///
    /// When the new proxy is in another country, the browser is also started again, with the same
    /// profile in the language and time zone of that country. The fingerprint a tab carries is
    /// written into every document before its own scripts run, so a time zone set over the protocol
    /// afterwards would not show. The old browser is closed once the new one is up.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NoProxyLeft`] when the pool has no other proxy that is in
    /// rotation, [`SessionError::Geo`] when the new proxy's country has no locale,
    /// [`SessionError::Fingerprint`] when the profile cannot be moved to it, and
    /// [`SessionError::Browser`] when the browser refuses. On an error the scraper is as it was.
    #[tracing::instrument(skip_all)]
    pub async fn rotate_proxy(&mut self) -> Result<(), SessionError> {
        self.rotate_proxy_with_cause(super::RotationCause::Manual)
            .await
    }

    /// Rotate the active proxy and record `cause` in [`EgressReport`](super::EgressReport).
    pub(super) async fn rotate_proxy_with_cause(
        &mut self,
        cause: super::RotationCause,
    ) -> Result<(), SessionError> {
        let next = self.next_egress()?;
        let placed = ProxyLocale::resolve(&*self.wiring.geo, &next).await?;
        let from = self.current_key();
        let to = next.key().clone();
        let current = Current {
            key: to.clone(),
            proxy: next,
            placed,
        };
        if self.presents(&current.placed) {
            let page = self
                .wiring
                .switch
                .switch(&self.browser, Some(&current.proxy))
                .await?;
            self.page = page;
            self.last = None;
            self.proxy.current = Some(current);
        } else {
            let fingerprint = current.placed.localize(&self.persona.fingerprint)?;
            self.relaunch(fingerprint, Some(current)).await?;
        }
        self.proxy.last_rotation_cause = cause;
        self.emit(&SessionEvent::ProxyRotated { from, to: Some(to) });
        Ok(())
    }

    /// Presents a new browser profile.
    ///
    /// The seed is replaced by one derived from it, a new fingerprint is drawn for the same
    /// operating system, claiming the version of the Chrome that is running, in the locale of the
    /// proxy in use. The browser is started again with it and the old one is closed. The new browser
    /// leaves through the same proxy, in a context of its own, so its cookies and clearances start
    /// empty. What is known of each site stays.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Fingerprint`] when the new profile cannot be moved to the locale of
    /// the proxy, and [`SessionError::Browser`] when the new browser cannot be started. On an
    /// error the old browser is still the scraper's.
    #[tracing::instrument(skip_all)]
    pub async fn rotate_fingerprint(&mut self) -> Result<(), SessionError> {
        let from_seed = self.persona.seed;
        let to_seed = Rng::new(from_seed).next_u64();
        let os = self.persona.fingerprint.os_type();
        let brand = self.persona.fingerprint.browser_brand();
        let mut fingerprint =
            persona_for_brand_and_version(brand, os, to_seed, self.persona.version.as_ref());
        if let Some(current) = &self.proxy.current {
            fingerprint = current.placed.localize(&fingerprint)?;
        }
        self.relaunch(fingerprint, self.proxy.current.clone())
            .await?;
        self.persona.seed = to_seed;
        self.emit(&SessionEvent::FingerprintRotated { from_seed, to_seed });
        Ok(())
    }

    /// Takes the identity out of the scraper: the fingerprint, the cookies the browser holds, the
    /// clearances among them, and the proxy they were earned through.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Identity`] when the fingerprint is not coherent and
    /// [`SessionError::Browser`] when the cookies cannot be read.
    #[tracing::instrument(skip_all)]
    pub async fn export_identity(&self) -> Result<Identity, SessionError> {
        let now = self.now();
        let mut identity = Identity::new(
            self.persona.fingerprint.clone(),
            self.emulation(),
            self.current_key(),
            now,
        )?;
        identity.replace_cookies(&cdp::export_cookies(&self.page, now).await?, now);
        identity.refresh_clearances(now);
        self.emit(&SessionEvent::IdentityExported {
            cookies: identity.session.cookies().len(),
        });
        Ok(identity)
    }

    /// Puts an identity into the scraper: the browser is started again with its fingerprint when it
    /// differs from the one in use, and its cookies are set.
    ///
    /// The identity must belong to the proxy in use: a clearance cookie is bound to the address
    /// that earned it, so one carried to another address would be refused and could mark it.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Identity`] when the identity is not valid, belongs to another proxy,
    /// or was made for another version of Chrome than the one running; [`SessionError::Browser`]
    /// when the browser refuses.
    #[tracing::instrument(skip_all)]
    pub async fn import_identity(&mut self, identity: &Identity) -> Result<(), SessionError> {
        identity.validate()?;
        identity.check_proxy(self.proxy_route())?;
        if self.persona.major.is_some() {
            identity.check_wire_measurement(&self.emulation())?;
        }
        if identity.fingerprint != self.persona.fingerprint {
            self.relaunch(identity.fingerprint.clone(), self.proxy.current.clone())
                .await?;
            self.persona.seed = identity.fingerprint.seed();
        }
        let now = self.now();
        cdp::import_cookies(&self.page, &identity.cookie_jar(now), now).await?;
        self.emit(&SessionEvent::IdentityRestored {
            cookies: identity.session.cookies().len(),
        });
        Ok(())
    }

    /// Saves the cookies of the browser context and the local storage of the page's origin in the
    /// scraper's [`SessionStore`](seleniumbase_rs::sb_cdp::SessionStore) as `name`, the way a pool lease saves
    /// its login.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when the browser cannot be read.
    #[tracing::instrument(skip_all)]
    pub async fn save_session(&self, name: impl Into<String>) -> Result<(), SessionError> {
        let session = cdp::capture_session(&self.page).await?;
        self.wiring.sessions.save(name, session);
        Ok(())
    }

    /// Loads the session saved as `name` into the browser context. Returns `false`, changing
    /// nothing, when there is no such session.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Browser`] when the browser refuses.
    #[tracing::instrument(skip_all)]
    pub async fn load_session(&self, name: &str) -> Result<bool, SessionError> {
        let Some(session) = self.wiring.sessions.load(name) else {
            return Ok(false);
        };
        cdp::restore_session(&self.page, session, seconds_f64(self.now())).await?;
        Ok(true)
    }

    /// The proxy to move to: not the one in use, and in rotation.
    fn next_egress(&self) -> Result<ProxyRoute, SessionError> {
        let pool = self.proxy.pool.as_ref().ok_or(SessionError::NoProxyLeft)?;
        let site = self.proxy.site.as_deref();
        let picked = match self.proxy_route() {
            Some(current) => pool.pick_other(current, site, self.now()),
            None => pool.pick(site, self.now()),
        };
        picked.ok_or(SessionError::NoProxyLeft)
    }

    /// Whether the profile already presents the language and the time zone of `placed`, so that a
    /// new context is enough to move there.
    fn presents(&self, placed: &ProxyLocale) -> bool {
        let fingerprint = &self.persona.fingerprint;
        fingerprint.locale().as_str() == Some(placed.locale.tag)
            && fingerprint.timezone().as_str() == Some(placed.timezone.as_str())
    }

    /// Starts a new browser with `fingerprint`, opens its first tab behind the proxy `current`, and
    /// closes the old browser. The old one is kept when anything before that fails.
    async fn relaunch(
        &mut self,
        fingerprint: Fingerprint,
        current: Option<Current>,
    ) -> Result<(), SessionError> {
        let options = self.wiring.launch.with_fingerprint(&fingerprint)?;
        let browser = self.wiring.launcher.launch(options).await?;
        let page = match self.wiring.open_page(&browser, current.as_ref()).await {
            Ok(page) => page,
            Err(error) => {
                close_quietly(&browser).await;
                return Err(error);
            }
        };
        let old = std::mem::replace(&mut self.browser, browser);
        self.page = page;
        self.persona.fingerprint = fingerprint;
        self.proxy.current = current;
        self.last = None;
        close_quietly(&old).await;
        Ok(())
    }

    /// The measured browser an identity is for: the configured browser brand on this machine's
    /// operating system.
    fn emulation(&self) -> WireMeasurementRef {
        let brand = self.persona.fingerprint.browser_brand();
        let kind = wire_browser_for_brand(brand);
        let major = if brand == BrowserBrand::Opera {
            claimed_major(&self.persona.fingerprint)
                .or(self.persona.major)
                .unwrap_or_default()
        } else {
            self.persona
                .major
                .or_else(|| claimed_major(&self.persona.fingerprint))
                .unwrap_or_default()
        };
        WireMeasurementRef {
            kind,
            major,
            os: host_os(),
        }
    }
}

/// Closes a browser that is no longer wanted. If it will not close, that is only logged.
async fn close_quietly(browser: &Browser) {
    if let Err(error) = browser.close().await {
        tracing::debug!(%error, "a browser did not close cleanly");
    }
}

/// Seconds since the Unix epoch as the floating-point number the session store takes.
#[expect(
    clippy::cast_precision_loss,
    reason = "seconds since the epoch are far below 2^53, which f64 holds exactly"
)]
fn seconds_f64(seconds: u64) -> f64 {
    seconds as f64
}
