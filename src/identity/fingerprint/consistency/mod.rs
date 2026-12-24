//! Whether a browser agrees with itself: the rules behind
//! [`CapturedFingerprint::contradictions`](crate::identity::capture::CapturedFingerprint::contradictions).
//!
//! A detector does not need to know the real machine. It needs two surfaces
//! that disagree: a WebGL renderer that names an NVIDIA card next to a WebGPU
//! adapter that says `apple`, a worker that reports ten cores next to a window
//! that reports eight, a phone whose pointer is `fine`. Each rule here reads two
//! surfaces of one capture and says, when they disagree, which persona rule they
//! break. The persona is the one the capture's own user agent names, so no
//! expected fingerprint is needed.
//!
//! The rules reflect standard cross-surface browser consistency checks
//! (fpscanner, CreepJS, BotD, FingerprintJS, fp-collect, ThumbmarkJS); the
//! inventory with the sources is `docs/design/fingerprint_consistency.md`. A
//! rule whose readings the capture lacks says nothing: an older reading, or a
//! page whose policy blocked a worker, is not a contradiction.

mod common;
mod environment;
mod graphics;
mod identity;

#[cfg(test)]
mod tests;

use serde_json::{Map, Value};

#[cfg(any(feature = "client", test))]
pub(crate) use common::is_mobile_gpu;
pub use common::{Contradiction, Severity};
use common::{Findings, Persona};
#[cfg(feature = "client")]
pub(crate) use common::{gpu_architecture, gpu_maker};
#[cfg(any(feature = "client", test))]
pub(crate) use environment::api_expected;

/// Every contradiction of `captured`, loudest first, then in the order the
/// rules run.
pub(crate) fn check(fp: &super::Fingerprint, readings: &Map<String, Value>) -> Vec<Contradiction> {
    let persona = Persona::of(fp);
    let mut findings = Findings { list: Vec::new() };

    graphics::gpu(&persona, fp, readings, &mut findings);
    graphics::worker(fp, readings, &mut findings);
    graphics::frame(fp, readings, &mut findings);
    graphics::geometry(&persona, fp, readings, &mut findings);
    graphics::media_features(&persona, readings, &mut findings);
    graphics::codecs(&persona, readings, &mut findings);
    environment::fonts(&persona, readings, &mut findings);
    environment::apis(&persona, readings, &mut findings);
    environment::plugins(&persona, readings, &mut findings);
    environment::touch(&persona, fp, readings, &mut findings);
    environment::locale(fp, readings, &mut findings);
    environment::time_zone(fp, readings, &mut findings);
    identity::identity(&persona, fp, readings, &mut findings);
    environment::voices(&persona, fp, &mut findings);
    environment::keyboard(fp, readings, &mut findings);
    graphics::webgl_parameters(fp, readings, &mut findings);
    environment::storage(&persona, readings, &mut findings);
    environment::battery(fp, &mut findings);
    identity::engine(&persona, fp, readings, &mut findings);
    identity::webdriver(&persona, readings, &mut findings);

    findings.list.sort_by_key(|c| std::cmp::Reverse(c.severity));
    findings.list
}
