use super::super::{EvasionContext, SB_PREAMBLE};

const TEMPLATE_HEADROOM_BYTES: usize = 512;

/// Fills `@NAME@` markers in a JavaScript template, in one pass.
///
/// `@SB@` is the [`SB_PREAMBLE`]. A marker that is not in `values` stays as
/// written, and text that is substituted in is never searched for markers, so
/// a value cannot smuggle in another one.
pub(super) fn render(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + TEMPLATE_HEADROOM_BYTES);
    let mut rest = template;
    while let Some(start) = rest.find('@') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('@') else {
            out.push('@');
            out.push_str(after);
            return out;
        };
        let key = &after[..end];
        if key == "SB" {
            out.push_str(SB_PREAMBLE);
            rest = &after[end + 1..];
        } else if let Some((_, value)) = values.iter().find(|(name, _)| *name == key) {
            out.push_str(value);
            rest = &after[end + 1..];
        } else {
            out.push('@');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// A single-quoted JavaScript string literal for `text`.
pub(super) fn quoted(text: &str) -> String {
    format!("'{}'", EvasionContext::escape(text))
}

/// The hash both noise providers draw from: the same `(seed, index)` always
/// gives the same 32-bit value, with no state between calls.
pub(super) const NOISE_HASH: &str = r##"function hash(index) {
    let h = (seed ^ Math.imul(index + 1, 0x9E3779B1)) >>> 0;
    h = Math.imul(h ^ (h >>> 15), 0x85EBCA77) >>> 0;
    h = Math.imul(h ^ (h >>> 13), 0xC2B2AE3D) >>> 0;
    return (h ^ (h >>> 16)) >>> 0;
  }"##;
