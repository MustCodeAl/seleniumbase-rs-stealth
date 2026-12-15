//! Multi-browser stealth demonstration across Firefox, Edge/Brave/Opera/Vivaldi,
//! and Safari (Tier A wire profile + Tier B script bundle).
//!
//! Run with:
//! ```text
//! cargo run --example multi_browser_stealth --features network
//! ```

use seleniumbase_rs_stealth::client::{StealthPlan, StealthScriptBundle};
use seleniumbase_rs_stealth::identity::fingerprint::{BrowserBrand, Fingerprint, OsType};
use seleniumbase_rs_stealth::network::mitm::FirefoxMitmPolicy;
use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;
use seleniumbase_rs_stealth::network::tls_server::EphemeralCa;
use seleniumbase_rs_stealth::network::wire::{WireFormat, WireProtocol};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let firefox = Fingerprint::firefox_desktop();
    let ff_bundle = StealthScriptBundle::new(&firefox);
    let ff_wire = WireFormat::for_brand(BrowserBrand::Firefox, OsType::Windows)?;
    let ca = EphemeralCa::generate()?;
    let ff_policy = FirefoxMitmPolicy::from_ca(&ca)?;
    println!(
        "Firefox: source={}, script={} bytes, worker={} bytes, ca_pem={} bytes",
        ff_wire.source(),
        ff_bundle.script().len(),
        ff_bundle.worker_script().len(),
        ff_policy.ca_pem().len(),
    );

    for (label, fp, brand) in [
        ("Edge", Fingerprint::edge_desktop(), BrowserBrand::Edge),
        ("Brave", Fingerprint::brave_desktop(), BrowserBrand::Brave),
        ("Opera", Fingerprint::opera_desktop(), BrowserBrand::Opera),
        (
            "Vivaldi",
            Fingerprint::vivaldi_desktop(),
            BrowserBrand::Vivaldi,
        ),
    ] {
        let plan = StealthPlan::new(&fp);
        let wire = WireFormat::for_brand(brand, OsType::Windows)?;
        let headers = wire.headers_for(RequestShape::Document, None, WireProtocol::Http2)?;
        println!(
            "{label}: source={}, headers={}, worker={} bytes",
            wire.source(),
            headers.len(),
            plan.worker_script().len(),
        );
    }

    let safari = Fingerprint::safari_macos();
    let safari_bundle = StealthScriptBundle::new(&safari);
    let safari_wire = WireFormat::for_brand(BrowserBrand::Safari, OsType::Macos)?;
    println!(
        "Safari: source={}, script={} bytes, worker={} bytes",
        safari_wire.source(),
        safari_bundle.script().len(),
        safari_bundle.worker_script().len(),
    );

    Ok(())
}
