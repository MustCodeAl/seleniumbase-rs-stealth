use super::super::{EvasionContext, EvasionProvider};
use super::shared::{quoted, render};
use crate::identity::fingerprint::{
    Dimension, Fingerprint, Geolocation, OsType, languages_for_locale,
};

const PRIORITY_CLIENT_HINTS: i32 = 90;
const PRIORITY_TIMEZONE: i32 = 92;
const PRIORITY_LOCALIZATION: i32 = 94;
const PRIORITY_GEOLOCATION: i32 = 96;
const DEFAULT_GEOLOCATION_ACCURACY_METERS: f64 = 100.0;

/// Overrides `navigator.userAgentData` (Client Hints).
///
/// Only in a secure context, which is the only place Chrome has the property:
/// on a plain `http:` page there is no `userAgentData` to read, so none is
/// added. `localhost` and `127.0.0.1` are secure contexts.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientHintsProvider;

impl EvasionProvider for ClientHintsProvider {
    fn name(&self) -> &str {
        "client_hints"
    }
    fn priority(&self) -> i32 {
        PRIORITY_CLIENT_HINTS
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.client_hints().is_off()
            || !fp.browser_type().is_chromium()
            || fp.os_type() == OsType::Ios
            || (fp.is_masked(Dimension::ClientHints) && !fp.policy().native_spoofing)
    }
    fn script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        render_client_hints(
            ctx,
            "window.isSecureContext",
            "Object.getPrototypeOf(navigator)",
        )
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        render_client_hints(
            ctx,
            "globalThis.isSecureContext",
            "typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator)",
        )
    }
}

fn render_client_hints(
    ctx: &EvasionContext<'_>,
    secure_context_expr: &str,
    proto_expr: &str,
) -> Option<String> {
    let fp = ctx.fingerprint;
    let disabled = !fp.browser_type().is_chromium()
        || fp.os_type() == OsType::Ios
        || fp.client_hints().is_off();
    let Some(ch) = (!disabled).then(|| fp.client_hints().value()).flatten() else {
        return Some(format!(
            "(function () {{\n  const proto = {proto_expr};\n  if (proto) {{ try {{ delete proto.userAgentData; }} catch (e) {{}} }}\n}})();"
        ));
    };
    let brand_json = |list: &[crate::identity::fingerprint::BrandVersion]| {
        list.iter()
            .map(|b| {
                format!(
                    "{{ brand: {}, version: {} }}",
                    quoted(&b.brand),
                    quoted(&b.version)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let form_factors = if ch.form_factors.is_empty() {
        if ch.mobile {
            quoted("Mobile")
        } else {
            quoted("Desktop")
        }
    } else {
        ch.form_factors
            .iter()
            .map(|f| quoted(f))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Some(render(
        r##"(function () {
  @SB@
  if (!@SECURE_CTX@) { return; }
  const brands = [@BRANDS@];
  const fullList = [@FULL@];
  const highEntropy = {
    architecture: @ARCH@, bitness: @BITNESS@, model: @MODEL@,
    platform: @PLATFORM@, platformVersion: @PLATFORM_VERSION@,
    uaFullVersion: @UA_FULL@, fullVersionList: fullList, brands: brands, mobile: @MOBILE@,
    wow64: @WOW64@, formFactors: [@FORM_FACTORS@],
  };
  const uaData = {
    brands: brands, mobile: @MOBILE@, platform: @PLATFORM@,
    getHighEntropyValues: sb.native(function getHighEntropyValues(hints) {
      const res = { brands: brands, mobile: @MOBILE@, platform: @PLATFORM@ };
      (hints || []).forEach(function (h) { if (h in highEntropy) res[h] = highEntropy[h]; });
      return Promise.resolve(res);
    }, 'getHighEntropyValues'),
    toJSON: sb.native(function toJSON() { return { brands: brands, mobile: @MOBILE@, platform: @PLATFORM@ }; }, 'toJSON'),
  };
  const proto = @PROTO@;
  if (proto) { try { sb.getter(proto, 'userAgentData', function () { return uaData; }); } catch (e) {} }
})();"##,
        &[
            ("SECURE_CTX", secure_context_expr),
            ("PROTO", proto_expr),
            ("BRANDS", &brand_json(&ch.brands)),
            ("FULL", &brand_json(&ch.full_version_list)),
            ("ARCH", &quoted(&ch.architecture)),
            ("BITNESS", &quoted(&ch.bitness)),
            ("MODEL", &quoted(&ch.model)),
            ("PLATFORM", &quoted(&ch.platform)),
            ("PLATFORM_VERSION", &quoted(&ch.platform_version)),
            ("UA_FULL", &quoted(&ch.ua_full_version)),
            ("MOBILE", if ch.mobile { "true" } else { "false" }),
            ("WOW64", if ch.wow64 { "true" } else { "false" }),
            ("FORM_FACTORS", &form_factors),
        ],
    ))
}

/// Spoofs the time zone seen by `Intl.DateTimeFormat` and by `Date`.
///
/// The two are made to agree. `Intl.DateTimeFormat` gets the zone as its
/// default, unless a caller names another one, and `new Date(...)`'s local-time
/// methods report that zone: `getTimezoneOffset`, `getHours` and the other
/// local getters, `toString`, `toDateString`, `toTimeString` and the
/// `toLocale*String` family, daylight saving time included.
///
/// Not covered: the `Date` setters and constructor forms that take local
/// components (`new Date(2024, 0, 15)`), `Date.parse` of a string without an
/// offset, and a bare `Date()` call, which still use the machine's zone. When
/// the fingerprint is applied over the DevTools protocol,
/// `Emulation.setTimezoneOverride` already changes all of them in the browser
/// itself and this provider is not needed (see
/// [`StealthPolicy::native_spoofing`](crate::identity::fingerprint::StealthPolicy::native_spoofing)).
#[derive(Clone, Copy, Debug, Default)]
pub struct TimezoneProvider;

impl EvasionProvider for TimezoneProvider {
    fn name(&self) -> &str {
        "timezone"
    }
    fn priority(&self) -> i32 {
        PRIORITY_TIMEZONE
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Timezone) && !fp.policy().native_spoofing
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        self.script(ctx)
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let zone = ctx.fingerprint.timezone().as_str()?;
        Some(render(
            r##"(function () {
  @SB@
  const zone = @ZONE@;
  const Original = Intl.DateTimeFormat;
  // An unknown zone name cannot be honoured; leave the browser's own.
  try { new Original('en-US', { timeZone: zone }); } catch (e) { return; }

  function withZone(args) {
    const options = args[1];
    if (options === undefined) {
      args[1] = { timeZone: zone };
    } else if (options !== null && typeof options === 'object' && options.timeZone === undefined) {
      args[1] = Object.assign({}, options, { timeZone: zone });
    }
    return args;
  }
  const Patched = new Proxy(Original, {
    apply: function (target, thisArg, args) { return Reflect.apply(target, thisArg, withZone(Array.from(args))); },
    construct: function (target, args, newTarget) { return Reflect.construct(target, withZone(Array.from(args)), newTarget); }
  });
  sb.ctor(Patched, 'DateTimeFormat');
  Object.defineProperty(Original.prototype, 'constructor', { value: Patched, writable: true, configurable: true });
  Intl.DateTimeFormat = Patched;

  // Date, in the same zone.
  const parts = new Original('en-US', { timeZone: zone, hourCycle: 'h23', year: 'numeric', month: 'numeric',
    day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' });
  const zoneNames = new Original('en-US', { timeZone: zone, timeZoneName: 'long' });
  const proto = Date.prototype;
  const time = proto.getTime;
  const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  // The local fields of a time, in the zone, and the zone's offset from UTC in minutes.
  function local(ms) {
    const p = {};
    parts.formatToParts(ms).forEach(function (x) { p[x.type] = x.value; });
    const f = { year: +p.year, month: +p.month - 1, day: +p.day, hour: +p.hour % 24, minute: +p.minute, second: +p.second };
    f.weekday = new Date(Date.UTC(f.year, f.month, f.day)).getUTCDay();
    f.offset = (Date.UTC(f.year, f.month, f.day, f.hour, f.minute, f.second) - Math.floor(ms / 1000) * 1000) / 60000;
    return f;
  }
  function pad(n, width) {
    let s = String(Math.abs(n));
    while (s.length < width) { s = '0' + s; }
    return s;
  }
  function gmt(offset) {
    const a = Math.abs(offset);
    return 'GMT' + (offset < 0 ? '-' : '+') + pad(Math.floor(a / 60), 2) + pad(a % 60, 2);
  }
  function zoneName(ms) {
    const part = zoneNames.formatToParts(ms).find(function (x) { return x.type === 'timeZoneName'; });
    return part ? part.value : zone;
  }
  function datePart(f) { return DAYS[f.weekday] + ' ' + MONTHS[f.month] + ' ' + pad(f.day, 2) + ' ' + pad(f.year, 4); }
  function timePart(f, ms) {
    return pad(f.hour, 2) + ':' + pad(f.minute, 2) + ':' + pad(f.second, 2) + ' ' + gmt(f.offset) + ' (' + zoneName(ms) + ')';
  }

  function replace(name, build) {
    const original = proto[name];
    proto[name] = sb.native(function () {
      const ms = time.call(this);
      if (ms !== ms) { return original.apply(this, arguments); }
      return build(local(ms), ms, arguments);
    }, name, original);
  }
  replace('getTimezoneOffset', function (f) { return 0 - f.offset; });
  replace('getFullYear', function (f) { return f.year; });
  replace('getMonth', function (f) { return f.month; });
  replace('getDate', function (f) { return f.day; });
  replace('getDay', function (f) { return f.weekday; });
  replace('getHours', function (f) { return f.hour; });
  replace('getMinutes', function (f) { return f.minute; });
  replace('getSeconds', function (f) { return f.second; });
  replace('toString', function (f, ms) { return datePart(f) + ' ' + timePart(f, ms); });
  replace('toDateString', function (f) { return datePart(f); });
  replace('toTimeString', function (f, ms) { return timePart(f, ms); });

  ['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString'].forEach(function (name) {
    const original = proto[name];
    proto[name] = sb.native(function (locales, options) {
      return original.call(this, locales, withZone([locales, options])[1]);
    }, name, original);
  });
})();"##,
            &[("ZONE", &quoted(zone))],
        ))
    }
}

/// Spoofs localization-related values.
///
/// `navigator.languages` is one frozen array, returned on every read, as in
/// Chrome. Quality values in the fingerprint's list (`en;q=0.9`) are dropped.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalizationProvider;

impl EvasionProvider for LocalizationProvider {
    fn name(&self) -> &str {
        "localization"
    }
    fn priority(&self) -> i32 {
        PRIORITY_LOCALIZATION
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        fp.is_masked(Dimension::Localization) && !fp.policy().native_spoofing
    }
    fn worker_script(&self, ctx: &EvasionContext<'_>) -> Option<String> {
        render_localization(
            ctx,
            "typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator)",
        )
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        render_localization(ctx, "Object.getPrototypeOf(navigator)")
    }
}

fn render_localization(ctx: &EvasionContext<'_>, proto_expr: &str) -> Option<String> {
    let fp = ctx.fingerprint;
    let langs = fp
        .languages()
        .value()
        .or_else(|| fp.accept_languages().value())
        .cloned()
        .or_else(|| fp.locale().as_str().map(languages_for_locale))?;
    let mut list: Vec<&str> = langs
        .split(',')
        .map(|s| s.split(';').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        list.push("en-US");
    }
    let primary = list[0];
    let array = list
        .iter()
        .map(|s| quoted(s))
        .collect::<Vec<_>>()
        .join(", ");
    Some(render(
        r##"(function () {
  @SB@
  const languages = Object.freeze([@LANGUAGES@]);
  const proto = @PROTO@;
  if (proto) {
    try { sb.getter(proto, 'language', function () { return @PRIMARY@; }); } catch (e) {}
    try { sb.getter(proto, 'languages', function () { return languages; }); } catch (e) {}
  }
  // Intl follows `navigator.language`, as `Emulation.setLocaleOverride` makes it
  // natively: a caller that names no locale gets the first language.
  const first = @PRIMARY@;
  function withLocale(args, at) {
    if (args[at] === undefined) { args[at] = first; }
    return args;
  }
  ['Collator', 'NumberFormat', 'PluralRules', 'RelativeTimeFormat', 'ListFormat', 'DateTimeFormat',
   'DisplayNames', 'Segmenter'].forEach(function (name) {
    try {
      const Original = Intl[name];
      if (typeof Original !== 'function') { return; }
      const Patched = new Proxy(Original, {
        apply: function (target, thisArg, args) { return Reflect.apply(target, thisArg, withLocale(Array.from(args), 0)); },
        construct: function (target, args, newTarget) { return Reflect.construct(target, withLocale(Array.from(args), 0), newTarget); }
      });
      sb.ctor(Patched, name);
      Object.defineProperty(Original.prototype, 'constructor', { value: Patched, writable: true, configurable: true });
      Intl[name] = Patched;
    } catch (e) {}
  });
  [[Date.prototype, 'toLocaleString', 0], [Date.prototype, 'toLocaleDateString', 0],
   [Date.prototype, 'toLocaleTimeString', 0], [Number.prototype, 'toLocaleString', 0],
   [Array.prototype, 'toLocaleString', 0], [String.prototype, 'localeCompare', 1],
   [typeof BigInt === 'function' ? BigInt.prototype : null, 'toLocaleString', 0]].forEach(function (entry) {
    try {
      const owner = entry[0], name = entry[1], at = entry[2];
      if (!owner) { return; }
      const original = owner[name];
      owner[name] = sb.native(function () {
        return original.apply(this, withLocale(Array.from(arguments), at));
      }, name, original);
    } catch (e) {}
  });

})();"##,
        &[
            ("PROTO", proto_expr),
            ("LANGUAGES", &array),
            ("PRIMARY", &quoted(primary)),
        ],
    ))
}

/// Spoofs `navigator.geolocation.getCurrentPosition` / `watchPosition` (CDP
/// fallback).
///
/// The methods are replaced on `Geolocation.prototype`. When the fingerprint's
/// geolocation is a position they answer with it without asking; when it is
/// `Off` they answer as a user who denied the request (`PERMISSION_DENIED`).
/// When it is `Natural` they are the browser's own, and the provider does not
/// run.
#[derive(Clone, Copy, Debug, Default)]
pub struct GeolocationProvider;

impl EvasionProvider for GeolocationProvider {
    fn name(&self) -> &str {
        "geolocation"
    }
    fn priority(&self) -> i32 {
        PRIORITY_GEOLOCATION
    }
    fn applies(&self, fp: &Fingerprint) -> bool {
        // A position is delivered by the protocol under native spoofing. A
        // denial has no protocol command for one tab, so it is always scripted.
        let answers = fp.geolocation().is_value() && !fp.policy().native_spoofing;
        let denies = fp.geolocation().is_off();
        answers || denies
    }
    fn script(&self, ctx: &EvasionContext) -> Option<String> {
        let geolocation = ctx.fingerprint.geolocation();
        let place = geolocation
            .value()
            .copied()
            .unwrap_or(Geolocation::new(0.0, 0.0));
        let acc = EvasionContext::number(
            place
                .accuracy
                .unwrap_or(DEFAULT_GEOLOCATION_ACCURACY_METERS),
        );
        let allow = geolocation.is_value();
        let block = geolocation.is_off();
        Some(render(
            r##"(function () {
  @SB@
  if (typeof Geolocation === 'undefined') { return; }
  const coords = { latitude: @LAT@, longitude: @LON@, altitude: @ALT@, accuracy: @ACC@, altitudeAccuracy: @ACC@, heading: null, speed: null };
  const allow = @ALLOW@;
  const block = @BLOCK@;
  const originalGet = Geolocation.prototype.getCurrentPosition;
  const originalWatch = Geolocation.prototype.watchPosition;
  let nextWatch = 1;
  function answer(success) {
    setTimeout(function () { if (typeof success === 'function') { success({ coords: coords, timestamp: Date.now() }); } }, 0);
  }
  // The answer to a user who pressed "Block": PERMISSION_DENIED (code 1).
  function deny(error) {
    setTimeout(function () {
      if (typeof error === 'function') {
        error({ code: 1, message: 'User denied Geolocation', PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3 });
      }
    }, 0);
  }
  Geolocation.prototype.getCurrentPosition = sb.native(function getCurrentPosition(success, error, options) {
    if (block) { deny(error); return; }
    if (!allow) { return originalGet.apply(this, arguments); }
    answer(success);
  }, 'getCurrentPosition', originalGet);
  Geolocation.prototype.watchPosition = sb.native(function watchPosition(success, error, options) {
    if (block) { deny(error); return nextWatch++; }
    if (!allow) { return originalWatch.apply(this, arguments); }
    answer(success);
    return nextWatch++;
  }, 'watchPosition', originalWatch);
})();"##,
            &[
                ("LAT", &EvasionContext::number(place.latitude)),
                ("LON", &EvasionContext::number(place.longitude)),
                (
                    "ALT",
                    &EvasionContext::number(place.altitude.unwrap_or(0.0)),
                ),
                ("ACC", &acc),
                ("ALLOW", if allow { "true" } else { "false" }),
                ("BLOCK", if block { "true" } else { "false" }),
            ],
        ))
    }
}
