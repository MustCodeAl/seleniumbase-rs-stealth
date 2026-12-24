use serde_json::{Map, Value, json};

use super::common::{
    Findings, Persona, Severity, answered, at, differ, flag, gpu_maker, is_mobile_gpu, number,
    text, webgl_strings,
};
use crate::identity::fingerprint::{BrowserType, Fingerprint, OsType, renderer_family};

pub(super) fn gpu(
    persona: &Persona,
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    let Some((vendor, renderer)) = webgl_strings(fp) else {
        return;
    };
    let webgl_maker = gpu_maker(&renderer).or_else(|| gpu_maker(&vendor));
    if answered(readings, "webgpu") && flag(readings, "webgpu.adapter") == Some(true) {
        if let Some(webgpu_vendor) = text(readings, "webgpu.vendor").filter(|v| !v.is_empty()) {
            let webgpu_maker = gpu_maker(webgpu_vendor).unwrap_or(webgpu_vendor);
            if let Some(webgl_maker) = webgl_maker
                && webgl_maker != webgpu_maker
            {
                findings.push(
                    "webgpu_vs_webgl",
                    Severity::High,
                    ["webgl.renderer", "webgpu.vendor"],
                    [json!(renderer), json!(webgpu_vendor)],
                    "one machine has one GPU, and WebGL and WebGPU both name its maker",
                    format!(
                        "WebGL names a {webgl_maker} GPU while the WebGPU adapter is made by {webgpu_maker}"
                    ),
                );
            }
        }
        if let Some(architecture) =
            text(readings, "webgpu.architecture").filter(|a| a.starts_with("metal"))
            && !matches!(persona.os, OsType::Macos | OsType::Ios)
        {
            findings.push(
                "webgpu_vs_os",
                Severity::High,
                ["navigator.userAgent", "webgpu.architecture"],
                [json!(persona.user_agent), json!(architecture)],
                "Metal is Apple's API: only macOS and iOS report a metal-* WebGPU architecture",
                format!("{} does not run Metal", persona.os_name()),
            );
        }
    }
    if let Some((api, systems)) = renderer_family(&format!("{vendor} {renderer}"))
        && !systems.contains(&persona.os)
    {
        findings.push(
            "webgl_vs_os",
            Severity::High,
            ["navigator.userAgent", "webgl.renderer"],
            [json!(persona.user_agent), json!(renderer)],
            format!("{api} renderers are reported by {systems:?} only"),
            format!("{} does not report a {api} renderer", persona.os_name()),
        );
    }
}

pub(super) fn worker(fp: &Fingerprint, readings: &Map<String, Value>, findings: &mut Findings) {
    if !answered(readings, "worker") {
        return;
    }
    let window_values: [(&str, &str, Option<Value>, Severity); 5] = [
        (
            "navigator.userAgent",
            "worker.userAgent",
            fp.user_agent().as_str().map(Value::from),
            Severity::High,
        ),
        (
            "navigator.platform",
            "worker.platform",
            fp.platform().as_str().map(Value::from),
            Severity::High,
        ),
        (
            "navigator.hardwareConcurrency",
            "worker.hardwareConcurrency",
            fp.hardware_concurrency().value().map(|n| json!(n)),
            Severity::Medium,
        ),
        (
            "navigator.deviceMemory",
            "worker.deviceMemory",
            fp.device_memory().value().map(|n| json!(n)),
            Severity::Medium,
        ),
        (
            "Intl.DateTimeFormat().resolvedOptions().timeZone",
            "worker.timeZone",
            fp.timezone().as_str().map(Value::from),
            Severity::High,
        ),
    ];
    for (window_surface, worker_surface, window_value, severity) in window_values {
        let key = worker_surface.trim_start_matches("worker.");
        if let Some((window_val, worker_val)) = differ(
            window_value.as_ref(),
            at(readings, &format!("worker.{key}")),
        ) {
            findings.push(
                "worker_vs_window",
                severity,
                [window_surface, worker_surface],
                [window_val, worker_val],
                "a dedicated worker runs in the same browser and reports the same machine",
                "the window was changed and the worker was not",
            );
        }
    }
    if let Some((vendor, renderer)) = webgl_strings(fp) {
        for (half, value) in [("vendor", vendor), ("renderer", renderer)] {
            if let Some((window_val, worker_val)) = differ(
                Some(&json!(value)),
                at(readings, &format!("worker.webgl.{half}")),
            ) {
                findings.push(
                    "worker_vs_window",
                    Severity::High,
                    [&format!("webgl.{half}"), &format!("worker.webgl.{half}")],
                    [window_val, worker_val],
                    "an OffscreenCanvas in a worker draws on the same GPU as the page",
                    "the page's WebGL strings were replaced and the worker's were not",
                );
            }
        }
    }
    if let Some(hints) = fp.client_hints().value()
        && let Some((window_val, worker_val)) = differ(
            Some(&json!(hints.platform)),
            at(readings, "worker.uaPlatform"),
        )
    {
        findings.push(
            "worker_vs_window",
            Severity::High,
            ["navigator.userAgentData.platform", "worker.uaPlatform"],
            [window_val, worker_val],
            "Client Hints are the browser's, in every context",
            "the window's userAgentData was replaced and the worker's was not",
        );
    }
}

pub(super) fn frame(fp: &Fingerprint, readings: &Map<String, Value>, findings: &mut Findings) {
    if !answered(readings, "frame") {
        return;
    }
    let pairs: [(&str, &str, Option<Value>); 5] = [
        (
            "navigator.userAgent",
            "frame.userAgent",
            fp.user_agent().as_str().map(Value::from),
        ),
        (
            "navigator.platform",
            "frame.platform",
            fp.platform().as_str().map(Value::from),
        ),
        (
            "navigator.hardwareConcurrency",
            "frame.hardwareConcurrency",
            fp.hardware_concurrency().value().map(|n| json!(n)),
        ),
        (
            "navigator.deviceMemory",
            "frame.deviceMemory",
            fp.device_memory().value().map(|n| json!(n)),
        ),
        (
            "navigator.webdriver",
            "frame.webdriver",
            readings.get("webdriver").cloned(),
        ),
    ];
    for (window_surface, frame_surface, window_value) in pairs {
        let key = frame_surface.trim_start_matches("frame.");
        if let Some((window_val, frame_val)) =
            differ(window_value.as_ref(), at(readings, &format!("frame.{key}")))
        {
            findings.push(
                "frame_vs_window",
                Severity::High,
                [window_surface, frame_surface],
                [window_val, frame_val],
                "an about:blank frame is the same browser and reports the same values",
                "the window was changed and the frame was not",
            );
        }
    }
    if let Some((window_val, frame_val)) = differ(Some(&json!(true)), at(readings, "frame.chrome"))
        && fp.browser_type() == BrowserType::Chromium
        && flag(readings, "features.chrome") == Some(true)
    {
        findings.push(
            "frame_vs_window",
            Severity::High,
            ["window.chrome", "frame.chrome"],
            [window_val, frame_val],
            "window.chrome is in every frame of a Chromium browser",
            "the window has a chrome object and its frame has none",
        );
    }
}

pub(super) fn geometry(
    persona: &Persona,
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    const HEADLESS_CHROME_SCREEN_WIDTH: u32 = 800;
    const HEADLESS_CHROME_SCREEN_HEIGHT: u32 = 600;
    const VIEWPORT_DIMENSION_TOLERANCE_PX: f64 = 0.5;
    const MIN_MOBILE_PIXEL_RATIO: f64 = 1.5;

    let Some(screen) = fp.screen().value() else {
        return;
    };
    let (width, height) = (f64::from(screen.width), f64::from(screen.height));
    if screen.width == HEADLESS_CHROME_SCREEN_WIDTH
        && screen.height == HEADLESS_CHROME_SCREEN_HEIGHT
    {
        findings.push(
            "headless_screen",
            Severity::High,
            ["screen.width", "screen.height"],
            [
                json!(HEADLESS_CHROME_SCREEN_WIDTH),
                json!(HEADLESS_CHROME_SCREEN_HEIGHT),
            ],
            "800 by 600 is the screen of headless Chrome and of no device anyone uses",
            "set the screen of the persona, or run headed",
        );
    }
    let outer = (
        number(readings, "window.outerWidth"),
        number(readings, "window.outerHeight"),
    );
    let inner = (
        number(readings, "window.innerWidth"),
        number(readings, "window.innerHeight"),
    );
    if let (Some(outer_width), Some(outer_height)) = outer
        && (outer_width > width || outer_height > height)
    {
        findings.push(
            "window_vs_screen",
            Severity::High,
            ["window.outerWidth x outerHeight", "screen.width x height"],
            [
                json!(format!("{outer_width} x {outer_height}")),
                json!(format!("{width} x {height}")),
            ],
            "a window fits on the screen it is shown on",
            "the screen was made smaller than the real window, or the window larger than the screen",
        );
    }
    if let (Some(inner_width), Some(outer_width)) = (inner.0, outer.0)
        && !persona.mobile
        && inner_width > outer_width
    {
        findings.push(
            "window_vs_screen",
            Severity::High,
            ["window.innerWidth", "window.outerWidth"],
            [json!(inner_width), json!(outer_width)],
            "a desktop's viewport is inside its window (a phone's layout viewport may be wider)",
            "innerWidth is larger than outerWidth",
        );
    }
    if !persona.mobile
        && let Some(avail) = fp.avail_screen().value()
        && avail.width == screen.width
        && avail.height == screen.height
    {
        let severity = if persona.os == OsType::Linux {
            Severity::Low
        } else {
            Severity::Medium
        };
        findings.push(
            "no_taskbar",
            severity,
            ["screen.availHeight", "screen.height"],
            [json!(avail.height), json!(screen.height)],
            "a desktop keeps a taskbar or a menu bar out of the available screen",
            "availWidth and availHeight equal the screen, which a desktop shows only in a kiosk",
        );
    }
    if !persona.mobile
        && let (Some(inner_width), Some(inner_height)) = inner
        && (inner_width - width).abs() < VIEWPORT_DIMENSION_TOLERANCE_PX
        && (inner_height - height).abs() < VIEWPORT_DIMENSION_TOLERANCE_PX
    {
        findings.push(
            "viewport_is_screen",
            Severity::Medium,
            ["window.innerWidth x innerHeight", "screen.width x height"],
            [
                json!(format!("{inner_width} x {inner_height}")),
                json!(format!("{width} x {height}")),
            ],
            "a desktop browser keeps its own frame around the page",
            "the viewport is the whole screen, as in a headless shell or a kiosk",
        );
    }
    if persona.mobile
        && let Some(ratio) = fp.pixel_ratio().value()
        && *ratio < MIN_MOBILE_PIXEL_RATIO
    {
        findings.push(
            "pixel_ratio_vs_device",
            Severity::Medium,
            ["navigator.userAgent", "window.devicePixelRatio"],
            [json!(persona.user_agent), json!(ratio)],
            "every phone of the last decade has a pixel ratio of 2 or more",
            "a phone with a pixel ratio under 1.5",
        );
    }
}

pub(super) fn media_features(
    persona: &Persona,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    let Some(media) = at(readings, "media_features").and_then(Value::as_object) else {
        return;
    };
    let read = |feature: &str| media.get(feature).and_then(Value::as_str);
    let expected_pointer = if persona.mobile { "coarse" } else { "fine" };
    let expected_hover = if persona.mobile { "none" } else { "hover" };
    for (feature, expected) in [
        ("pointer", expected_pointer),
        ("any-pointer", expected_pointer),
        ("hover", expected_hover),
        ("any-hover", expected_hover),
    ] {
        let Some(found) = read(feature) else {
            continue;
        };
        if found == expected {
            continue;
        }
        let reason = if found == "none" && feature.ends_with("pointer") {
            "no pointing device at all is how a headless browser answers".to_owned()
        } else {
            format!("{} answers ({feature}: {expected})", persona.describe())
        };
        findings.push(
            "media_pointer_vs_device",
            Severity::High,
            ["navigator.userAgent", &format!("matchMedia (({feature}))")],
            [json!(persona.user_agent), json!(found)],
            "a phone has a coarse pointer and cannot hover; a desktop has a fine pointer and hovers",
            reason,
        );
    }
    if let Some(gamut) = read("color-gamut")
        && gamut != "srgb"
        && matches!(persona.os, OsType::Windows | OsType::Linux)
    {
        findings.push(
            "color_gamut_vs_os",
            Severity::Low,
            ["navigator.userAgent", "matchMedia ((color-gamut))"],
            [json!(persona.user_agent), json!(gamut)],
            "Chrome reports a wide gamut on Retina Macs and recent phones; a Windows or Linux desktop is sRGB",
            "a wide colour gamut on a persona whose displays are sRGB",
        );
    }
    if read("forced-colors") == Some("active") && persona.os != OsType::Windows {
        findings.push(
            "forced_colors_vs_os",
            Severity::Low,
            ["navigator.userAgent", "matchMedia ((forced-colors))"],
            [json!(persona.user_agent), json!("active")],
            "forced colours are Windows high contrast",
            "no other system turns forced-colors on",
        );
    }
    // Cross-check CSS @media against matchMedia because JS-only patches leave stylesheets unspoofed.
    if let Some(css) = at(readings, "css_media").and_then(Value::as_object) {
        for (feature, css_value) in css {
            if let (Some(css_value), Some(script_value)) = (css_value.as_str(), read(feature))
                && css_value != script_value
            {
                findings.push(
                    "media_query_lie",
                    Severity::High,
                    [
                        &format!("matchMedia (({feature}))"),
                        &format!("@media ({feature}) in a stylesheet"),
                    ],
                    [json!(script_value), json!(css_value)],
                    "matchMedia and @media read one media feature",
                    "the script answer was replaced and the stylesheet answer was not",
                );
            }
        }
    }
}

pub(super) fn codecs(persona: &Persona, readings: &Map<String, Value>, findings: &mut Findings) {
    let Some(codecs) = at(readings, "codecs").and_then(Value::as_object) else {
        return;
    };
    let can_play = |name: &str| {
        codecs
            .get("canPlayType")
            .and_then(|c| c.get(name))
            .and_then(Value::as_str)
    };
    let source = |name: &str| {
        codecs
            .get("isTypeSupported")
            .and_then(|c| c.get(name))
            .and_then(Value::as_bool)
    };
    let decodes = |name: &str| {
        codecs
            .get("decodingInfo")
            .and_then(|c| c.get(name))
            .and_then(|c| c.get("supported"))
            .and_then(Value::as_bool)
    };
    for name in ["h264", "vp9", "hevc", "aac"] {
        let played = can_play(name).map(|answer| !answer.is_empty());
        if let (Some(played), Some(supported)) = (played, source(name))
            && played != supported
        {
            findings.push(
                "codecs_disagree",
                Severity::High,
                [
                    &format!("canPlayType ({name})"),
                    &format!("MediaSource.isTypeSupported ({name})"),
                ],
                [json!(can_play(name).unwrap_or("")), json!(supported)],
                "one media engine answers canPlayType, isTypeSupported and decodingInfo",
                "canPlayType was changed and the other answers were not",
            );
        }
        if let (Some(played), Some(decoded)) = (played, decodes(name))
            && played != decoded
        {
            findings.push(
                "codecs_disagree",
                Severity::High,
                [
                    &format!("canPlayType ({name})"),
                    &format!("mediaCapabilities.decodingInfo ({name})"),
                ],
                [json!(can_play(name).unwrap_or("")), json!(decoded)],
                "one media engine answers canPlayType, isTypeSupported and decodingInfo",
                "canPlayType was changed and the other answers were not",
            );
        }
    }
    let chrome_brand = persona.browser == BrowserType::Chromium
        && (persona.user_agent.contains("Chrome/") && !persona.user_agent.contains("Chromium"));
    if chrome_brand && can_play("h264") == Some("") {
        findings.push(
            "codecs_vs_browser",
            Severity::Medium,
            ["navigator.userAgent", "canPlayType (h264)"],
            [json!(persona.user_agent), json!("")],
            "Google Chrome ships H.264 and AAC; a Chromium build without them says it cannot play MP4",
            "a browser that calls itself Chrome cannot play H.264",
        );
    }
    if persona.browser.is_webkit() {
        for (name, what) in [("vorbis", "Ogg Vorbis"), ("theora", "Ogg Theora")] {
            if can_play(name).is_some_and(|answer| !answer.is_empty()) {
                findings.push(
                    "codecs_vs_browser",
                    Severity::High,
                    ["navigator.userAgent", &format!("canPlayType ({name})")],
                    [
                        json!(persona.user_agent),
                        json!(can_play(name).unwrap_or("")),
                    ],
                    "Safari plays no Ogg",
                    format!("a browser that calls itself Safari plays {what}"),
                );
            }
        }
    }
}

pub(super) fn webgl_parameters(
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    let Some((_, renderer)) = webgl_strings(fp) else {
        return;
    };
    let mobile_gpu = is_mobile_gpu(&renderer);
    if !mobile_gpu {
        return;
    }
    if let Some(extensions) = at(readings, "webgl_extensions").and_then(Value::as_array)
        && extensions
            .iter()
            .any(|e| e.as_str() == Some("WEBGL_compressed_texture_s3tc"))
    {
        findings.push(
            "webgl_extensions_vs_renderer",
            Severity::Low,
            ["webgl.renderer", "getSupportedExtensions()"],
            [json!(renderer), json!("WEBGL_compressed_texture_s3tc")],
            "a mobile GPU compresses textures with ETC and ASTC, not S3TC",
            "the renderer string was replaced and the extension list was not",
        );
    }
}
