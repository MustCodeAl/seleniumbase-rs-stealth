use super::*;
use crate::identity::fingerprint::Dimension;
use serde_json::json;

#[test]
fn parse_profile_payload() {
    let raw = json!({
        "name": "Profile_name",
        "browser_type": "chromium",
        "folder_id": "4500dd84-d8c5-4450-b2df-1c64daed8bad",
        "core_version": 124,
        "auto_update_core": false,
        "os_type": "windows",
        "times": 1,
        "notes": "asd",
        "parameters": {
            "flags": {
                "webrtc_policy": "custom",
                "startup_behavior": "custom"
            },
            "storage": {
                "is_local": false,
                "save_service_worker": false
            },
            "fingerprint": {
                "navigator": {
                    "hardware_concurrency": 8,
                    "platform": "Win32",
                    "user_agent": "Mozilla/5.0",
                    "os_cpu": ""
                },
                "screen": { "width": 1920, "height": 1200, "pixel_ratio": 1 }
            },
            "proxy": {
                "type": "http",
                "host": "proxyhost.com",
                "port": 8081,
                "username": "user",
                "password": "pass",
                "save_traffic": false
            },
            "custom_start_urls": ["https://example.com"]
        }
    });
    let params: ProfileParams = serde_json::from_value(raw).unwrap();
    assert_eq!(params.name, "Profile_name");
    assert_eq!(params.browser_type, "chromium");
    assert_eq!(params.core_version, Some(124));
    assert!(!params.auto_update_core);
    assert_eq!(
        params.parameters.proxy.as_ref().unwrap().host,
        "proxyhost.com"
    );
    assert_eq!(params.user_agent().unwrap(), "Mozilla/5.0");
    assert_eq!(
        params.proxy_string().unwrap(),
        "http://user:pass@proxyhost.com:8081"
    );
}

#[test]
fn parse_profile_payload_canonical_names() {
    let raw = json!({
        "name": "CanonicalProfile",
        "browser_type": "chromium",
        "folder_id": "my-folder",
        "core_version": 130,
        "auto_update_core": false,
        "os_type": "macos",
        "parameters": {
            "flags": {
                "webrtc_policy": "block",
                "proxy": "direct",
                "audio_noise": "natural",
                "canvas_noise": "persistent",
                "ports": "block",
                "navigator": "auto",
                "localization": "en-US",
                "timezone": "America/New_York",
                "webgl": "natural",
                "media_devices": "auto",
                "screen": "1920x1080",
                "geolocation": "auto",
                "quic_mode": "auto",
                "startup_behavior": "custom",
                "storage_quota": "auto",
                "speech_voices": "natural",
                "client_hints": "auto",
                "disable_csp": true,
                "grant_permissions": true,
                "native_spoofing": true
            },
            "storage": {
                "is_local": true,
                "save_service_worker": true
            },
            "fingerprint": {
                "navigator": {
                    "hardware_concurrency": 16,
                    "device_memory": 32.0,
                    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
                    "platform": "MacIntel",
                    "os_cpu": "Intel"
                },
                "localization": {
                    "languages": "en-US,en",
                    "locale": "en-US",
                    "accept_languages": "en-US,en;q=0.9"
                },
                "timezone": {
                    "zone": "America/New_York"
                },
                "webgl": {
                    "renderer": "Apple M1",
                    "vendor": "Apple",
                    "vendor_id": "0x106b",
                    "renderer_id": "0x0001"
                },
                "webrtc": {
                    "public_ip": "1.2.3.4"
                },
                "media_devices": {
                    "audio_outputs": 2,
                    "audio_inputs": 1,
                    "video_inputs": 1
                },
                "screen": {
                    "width": 2560,
                    "height": 1440,
                    "pixel_ratio": 2.0
                },
                "avail_screen": {
                    "width": 2560,
                    "height": 1400,
                    "pixel_ratio": 2.0
                },
                "geolocation": {
                    "latitude": 40.7128,
                    "longitude": -74.0060,
                    "accuracy": 10.0
                },
                "max_touch_points": 0,
                "storage_quota": 1073741824,
                "cmd_params": {
                    "params": [
                        { "flag": "--enable-features=NetworkService", "value": "" }
                    ]
                }
            },
            "proxy": {
                "type": "socks5",
                "host": "127.0.0.1",
                "port": 1080,
                "username": "proxyuser",
                "password": "proxypass",
                "save_traffic": true
            },
            "custom_start_urls": ["https://example.com/start"]
        }
    });

    let params: ProfileParams = serde_json::from_value(raw).expect("valid canonical profile");
    assert_eq!(params.name, "CanonicalProfile");
    assert_eq!(params.browser_type, "chromium");
    assert_eq!(params.folder_id, "my-folder");
    assert_eq!(params.core_version, Some(130));
    assert_eq!(params.os_type, "macos");
    assert!(params.parameters.storage.is_local);
    assert!(params.parameters.storage.save_service_worker);

    let fp = params.to_fingerprint();
    assert!(fp.timezone().is_value());
    assert_eq!(
        fp.timezone().value().map(String::as_str),
        Some("America/New_York")
    );
    assert_eq!(fp.hardware_concurrency().value().copied(), Some(16));
    assert_eq!(fp.device_memory().value().copied(), Some(32.0));
    assert_eq!(
        params.parameters.custom_start_urls,
        vec!["https://example.com/start"]
    );

    let proxy = params.parameters.proxy.as_ref().expect("proxy parsed");
    assert_eq!(proxy.proxy_type, "socks5");
    assert_eq!(proxy.host, "127.0.0.1");
    assert_eq!(proxy.port, 1080);
    assert_eq!(proxy.username, "proxyuser");
    assert_eq!(proxy.password, "proxypass");
    assert!(proxy.save_traffic);
}

#[test]
fn defaults_are_applied() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Minimal",
        "parameters": {}
    }))
    .unwrap();
    assert_eq!(params.browser_type, "chromium");
    assert_eq!(params.os_type, "windows");
    assert_eq!(params.parameters.flags.webrtc_policy, "auto");
    assert!(params.parameters.storage.is_local);
    assert_eq!(params.times, 1);
}

#[test]
fn a_folder_id_cannot_leave_the_profile_directory() {
    for (id, expected) in [
        (
            "4500dd84-d8c5-4450-b2df-1c64daed8bad",
            "4500dd84-d8c5-4450-b2df-1c64daed8bad",
        ),
        ("../../etc", "______etc"),
        ("a/b\\c", "a_b_c"),
        ("..", "__"),
        ("", "default"),
    ] {
        let params: ProfileParams = serde_json::from_value(json!({
            "name": "P", "folder_id": id, "parameters": {}
        }))
        .unwrap();
        assert_eq!(
            params.user_data_dir().as_deref(),
            Some(format!("./profile-data/{expected}").as_str()),
            "folder id {id:?}"
        );
    }
}

#[test]
fn switches_that_run_programs_are_not_passed_to_chrome() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "P",
        "parameters": { "fingerprint": { "cmd_params": { "params": [
            { "flag": "renderer-cmd-prefix", "value": "/bin/sh -c evil" },
            { "flag": "load-extension", "value": "/tmp/ext" },
            { "flag": "lang", "value": "fr-FR" },
            { "flag": "disable-quic" }
        ] } } }
    }))
    .unwrap();
    assert_eq!(params.extra_args(), ["--disable-quic", "--lang=fr-FR"]);
    let config = params.to_browser_config("http://localhost:4444");
    assert!(
        !config
            .browser
            .chromium
            .args
            .iter()
            .any(|a| a.contains("cmd-prefix"))
    );
}

#[test]
fn only_web_pages_are_opened_at_start_up() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "P",
        "parameters": { "custom_start_urls": [
            "file:///etc/passwd", "https://a.example", "javascript:alert(1)",
            "http://b.example", "about:blank", "https://c.example",
            "https://d.example", "https://e.example"
        ] }
    }))
    .unwrap();
    assert_eq!(
        params.start_urls(),
        [
            "https://a.example",
            "http://b.example",
            "about:blank",
            "https://c.example",
            "https://d.example"
        ]
    );
    let config = params.to_browser_config("http://localhost:4444");
    assert_eq!(config.browser.url.as_deref(), Some("https://a.example"));
}

#[test]
fn debug_output_does_not_show_the_proxy_password() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "P",
        "parameters": { "proxy": {
            "type": "http", "host": "proxy.example", "port": 8081,
            "username": "user", "password": "hunter2"
        } }
    }))
    .unwrap();
    let shown = format!("{params:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("proxy.example"), "{shown}");
    // The fingerprint's own proxy type hides it too.
    let fp = evasion_fp::ProxyConfig {
        r#type: "http".into(),
        host: "h".into(),
        port: 1,
        username: Some("u".into()),
        password: Some("hunter2".into()),
        save_traffic: false,
    };
    assert!(!format!("{fp:?}").contains("hunter2"));
}

#[test]
fn legacy_browser_type_strings_are_accepted() {
    let chromium: ProfileParams = serde_json::from_value(json!({
        "name": "Legacy Chromium",
        "browser_type": "mimic",
        "parameters": {}
    }))
    .unwrap();
    assert_eq!(chromium.browser(), Browser::Chrome);

    let firefox: ProfileParams = serde_json::from_value(json!({
        "name": "Legacy Firefox",
        "browser_type": "stealthfox",
        "parameters": {}
    }))
    .unwrap();
    assert_eq!(firefox.browser(), Browser::Firefox);
}

#[test]
fn profile_automation_and_headless_map_to_browser_config() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "HeadlessPlaywright",
        "automation": "playwright",
        "is_headless": true,
        "parameters": {}
    }))
    .unwrap();
    let config = params.to_browser_config("http://localhost:4444");
    assert!(config.browser.headless);
    assert_eq!(config.session.mode, Some(DriverMode::Cdp));
}

#[test]
fn profile_navigator_extras_are_applied() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Extras",
        "os_type": "android",
        "parameters": {
            "fingerprint": {
                "navigator": {
                    "hardware_concurrency": 8,
                    "device_memory": 4.0,
                    "user_agent": "Mozilla/5.0 (Linux; Android 10)",
                    "platform": "Linux armv8l",
                    "os_cpu": "Linux armv8l"
                },
                "max_touch_points": 5
            }
        }
    }))
    .unwrap();
    let fp = params.to_fingerprint();
    assert_eq!(fp.hardware_concurrency().value(), Some(&8));
    assert_eq!(fp.device_memory().value(), Some(&4.0));
    assert_eq!(fp.oscpu().as_str(), Some("Linux armv8l"));
    assert_eq!(fp.max_touch_points().value(), Some(&5));
}

#[test]
fn profile_webgl_ids_are_applied() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "WebGLIds",
        "parameters": {
            "fingerprint": {
                "webgl": {
                    "vendor": "NVIDIA",
                    "renderer": "GeForce RTX",
                    "vendor_id": "0x10de",
                    "renderer_id": "0x1f91"
                }
            }
        }
    }))
    .unwrap();
    let fp = params.to_fingerprint();
    let gl = fp.webgl().value().expect("a webgl value");
    assert_eq!(gl.vendor.as_deref(), Some("NVIDIA"));
    assert_eq!(gl.renderer.as_deref(), Some("GeForce RTX"));
    assert_eq!(gl.vendor_id.as_deref(), Some("0x10de"));
    assert_eq!(gl.renderer_id.as_deref(), Some("0x1f91"));
}

#[test]
fn custom_start_urls_are_capped_at_five() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Urls",
        "parameters": {
            "custom_start_urls": [
                "https://a.example", "https://b.example", "https://c.example",
                "https://d.example", "https://e.example", "https://f.example"
            ]
        }
    }))
    .unwrap();
    assert_eq!(params.start_urls().len(), 5);
    let config = params.to_browser_config("http://localhost:4444");
    assert_eq!(config.browser.url, Some("https://a.example".to_string()));
}

/// The fingerprint of a payload with `flags` and nothing else.
fn fingerprint_of(flags: serde_json::Value) -> Fingerprint {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Flags",
        "parameters": { "flags": flags }
    }))
    .unwrap();
    params.to_fingerprint()
}

#[test]
fn concrete_screen_parses_dimensions() {
    let fp = fingerprint_of(json!({ "screen": "1920x1080x24" }));
    assert_eq!(fp.screen().value(), Some(&ScreenSize::new(1920, 1080)));
    assert_eq!(fp.color_depth().value(), Some(&24));
}

#[test]
fn concrete_geolocation_parses_coordinates() {
    let fp = fingerprint_of(json!({ "geolocation": "40.7128,-74.0060,10.5" }));
    let place = fp.geolocation().value().expect("a position");
    assert_eq!(place.latitude, 40.7128);
    assert_eq!(place.longitude, -74.0060);
    assert_eq!(place.altitude, Some(10.5));
}

#[test]
fn concrete_webgl_parses_vendor_renderer() {
    let fp = fingerprint_of(json!({ "webgl": "Intel Inc.~Intel(R) Iris(R) Xe Graphics" }));
    let gl = fp.webgl().value().expect("a webgl value");
    assert_eq!(gl.vendor.as_deref(), Some("Intel Inc."));
    assert_eq!(gl.renderer.as_deref(), Some("Intel(R) Iris(R) Xe Graphics"));
}

#[test]
fn concrete_navigator_parses_user_agent() {
    let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";
    let fp = fingerprint_of(json!({ "navigator": ua }));
    assert_eq!(fp.user_agent().as_str(), Some(ua));
}

#[test]
fn concrete_localization_and_timezone_parses_values() {
    let fp = fingerprint_of(json!({
        "localization": "en-US,en;q=0.9",
        "timezone": "America/New_York"
    }));
    // The locale is the first tag, the list is the tags, the header is the text.
    assert_eq!(fp.locale().as_str(), Some("en-US"));
    assert_eq!(fp.languages().as_str(), Some("en-US,en"));
    assert_eq!(fp.accept_languages().as_str(), Some("en-US,en;q=0.9"));
    assert_eq!(fp.timezone().as_str(), Some("America/New_York"));
    let tag = fingerprint_of(json!({ "localization": "zh-Hant-TW" }));
    assert_eq!(tag.locale().as_str(), Some("zh-Hant-TW"));
    assert_eq!(tag.languages().as_str(), Some("zh-Hant-TW"));
}

#[test]
fn a_literal_has_the_shape_of_its_key_or_it_is_no_literal() {
    // Each of these used to be taken for a literal because of one character.
    let fp = fingerprint_of(json!({
        "localization": "no-such thing",
        "timezone": "a/b c",
        "navigator": "Chrome/133 is nice",
        "webgl": "~",
        "fonts": "Arial"
    }));
    for (key, natural) in natural_states(&fp) {
        assert!(natural, "{key}");
    }
    for literal in [
        "en",
        "en-",
        "e1-US",
        "en-US;q=0.9,",
        "en-US,en;q=x",
        "en-US,,en",
    ] {
        assert!(parse_localization(literal).is_none(), "{literal}");
    }
    for zone in ["Europe", "/Berlin", "Europe/", "Europe/Ber lin", "1/2"] {
        assert!(!is_zone_name(zone), "{zone}");
    }
    assert!(is_zone_name("America/Argentina/Buenos_Aires"));
    assert!(is_zone_name("Etc/GMT+5"));
    assert!(!is_user_agent("Mozilla/") && !is_user_agent("Mozilla/x (a)"));
    assert!(parse_vendor_renderer("Intel~").is_none() && parse_vendor_renderer("~Iris").is_none());
    assert!(parse_font_list("Arial").is_none());
    assert_eq!(parse_font_list("Arial, Calibri").map(|f| f.len()), Some(2));
}

#[test]
fn concrete_fonts_parses_list() {
    let fp = fingerprint_of(json!({ "fonts": "Arial,Calibri,Consolas" }));
    assert_eq!(
        fp.fonts().value(),
        Some(&vec![
            "Arial".to_owned(),
            "Calibri".to_owned(),
            "Consolas".to_owned()
        ])
    );
}

#[test]
fn concrete_media_devices_parses_specs() {
    let fp = fingerprint_of(json!({
        "media_devices": "audioinput:default:Mic1|videoinput:default:Cam1"
    }));
    let devices = fp.media_devices().value().expect("devices");
    assert_eq!(devices.audio_inputs, 1);
    assert_eq!(devices.video_inputs, 1);
    assert_eq!(devices.labelled.len(), 2);
    assert_eq!(devices.labelled[0].label, "Mic1");
    assert_eq!(devices.labelled[1].kind, "videoinput");
}

#[test]
fn concrete_ports_parses_block_list() {
    let fp = fingerprint_of(json!({ "ports": "block:80,443,3000,8080,9222" }));
    assert_eq!(fp.policy().blocked_ports, vec![80, 443, 3000, 8080, 9222]);
    assert!(fp.is_masked(Dimension::Ports));
}

#[test]
fn concrete_proxy_parses_url() {
    let fp = fingerprint_of(json!({
        "proxy": "socks5://user123:pass456@192.168.1.50:1080"
    }));
    let proxy = fp.proxy().value().expect("a proxy");
    assert_eq!(proxy.r#type, "socks5");
    assert_eq!(proxy.host, "192.168.1.50");
    assert_eq!(proxy.port, 1080);
    assert_eq!(proxy.username, Some("user123".to_string()));
    assert_eq!(proxy.password, Some("pass456".to_string()));
}

#[test]
fn concrete_webrtc_policy_parses_ips() {
    let fp = fingerprint_of(json!({
        "webrtc_policy": "public:172.56.21.89|local:10.0.0.5"
    }));
    let addresses = fp.webrtc().value().expect("addresses");
    assert_eq!(addresses.public_ip.as_deref(), Some("172.56.21.89"));
    assert_eq!(addresses.local_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(
        fp.policy().webrtc_policy,
        Some(WebRtcPolicy::PublicAndPrivateInterfaces)
    );
}

#[test]
fn concrete_webrtc_policy_parses_ipv6_ips() {
    let fp = fingerprint_of(json!({
        "webrtc_policy": "public:[2001:db8::1]|local:[fe80::1]"
    }));
    let addresses = fp.webrtc().value().expect("addresses");
    assert_eq!(addresses.public_ip.as_deref(), Some("2001:db8::1"));
    assert_eq!(addresses.local_ip.as_deref(), Some("fe80::1"));
}

#[test]
fn concrete_proxy_parses_ipv6_url() {
    let fp = fingerprint_of(json!({ "proxy": "socks5://[2001:db8::1]:1080" }));
    let proxy = fp.proxy().value().expect("a proxy");
    assert_eq!(proxy.r#type, "socks5");
    assert_eq!(proxy.host, "2001:db8::1");
    assert_eq!(proxy.port, 1080);
}

#[test]
fn flag_keywords_map_to_the_policy() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Keywords",
        "parameters": {
            "flags": {
                "audio_noise": "noise",
                "canvas_noise": "random",
                "quic_mode": "force_http2",
                "ports": "block_all"
            },
            "fingerprint": { "ports": [9222] }
        }
    }))
    .unwrap();
    let fp = params.to_fingerprint();
    assert_eq!(fp.policy().audio_noise, AudioNoise::Persistent);
    assert_eq!(fp.policy().canvas_noise, CanvasNoise::Random);
    assert_eq!(fp.policy().quic, QuicMode::ForceHttp2);
    assert_eq!(fp.policy().blocked_ports, vec![9222]);
}

/// A payload with a value for every dimension a payload can carry, and
/// `flags` as its flags.
fn payload_with_values(flags: serde_json::Value) -> ProfileParams {
    serde_json::from_value(json!({
        "name": "Values",
        "parameters": {
            "flags": flags,
            "fingerprint": {
                "navigator": {
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
                    "platform": "Win32"
                },
                "localization": {
                    "languages": "de-DE,de", "locale": "de-DE", "accept_languages": "de-DE,de;q=0.9"
                },
                "timezone": { "zone": "Europe/Berlin" },
                "webgl": { "vendor": "Intel Inc.", "renderer": "Intel Iris" },
                "media_devices": { "audio_inputs": 1, "audio_outputs": 1, "video_inputs": 1 },
                "screen": { "width": 1440, "height": 900, "pixel_ratio": 2 },
                "geolocation": { "latitude": 52.52, "longitude": 13.4, "accuracy": 20 },
                "fonts": ["Arial"],
                "ports": [9222]
            },
            "proxy": { "type": "http", "host": "proxy.example", "port": 8080 }
        }
    }))
    .unwrap()
}

/// The dimensions that carry a value of a payload.
const VALUE_DIMENSIONS: [Dimension; 9] = [
    Dimension::Navigator,
    Dimension::Localization,
    Dimension::Timezone,
    Dimension::Graphics,
    Dimension::MediaDevices,
    Dimension::Screen,
    Dimension::Geolocation,
    Dimension::Fonts,
    Dimension::Proxy,
];

#[test]
fn the_defaults_leave_each_dimension_to_its_value() {
    let flags = ProfileFlags::default();
    for (name, word) in [
        ("webrtc_policy", &flags.webrtc_policy),
        ("proxy", &flags.proxy),
        ("geolocation_popup", &flags.geolocation_popup),
        ("audio_noise", &flags.audio_noise),
        ("navigator", &flags.navigator),
        ("localization", &flags.localization),
        ("timezone", &flags.timezone),
        ("webgl", &flags.webgl),
        ("fonts", &flags.fonts),
        ("media_devices", &flags.media_devices),
        ("screen", &flags.screen),
        ("geolocation", &flags.geolocation),
    ] {
        assert_eq!(word, "auto", "{name}");
    }
}

#[test]
fn a_value_in_the_payload_is_used_without_any_flag_for_it() {
    let fp = payload_with_values(json!({})).to_fingerprint();

    for dimension in VALUE_DIMENSIONS {
        assert!(fp.is_masked(dimension), "{dimension:?} is off");
    }
    assert!(
        fp.geolocation().is_value(),
        "a position answers the request"
    );
    assert_eq!(fp.timezone().as_str(), Some("Europe/Berlin"));
    assert_eq!(
        fp.proxy().value().map(|p| p.host.as_str()),
        Some("proxy.example")
    );
    assert_eq!(
        fp.policy().blocked_ports,
        vec![9222],
        "ports defaults to mask"
    );
}

#[test]
fn an_explicit_natural_flag_stays_off_whatever_values_the_payload_holds() {
    let fp = payload_with_values(json!({
        "navigator": "natural",
        "localization": "native",
        "timezone": "natural",
        "webgl": "pass_through",
        "media_devices": "natural",
        "screen": "natural",
        "geolocation": "natural",
        "fonts": "whitelist",
        "proxy": "natural"
    }))
    .to_fingerprint();

    for dimension in VALUE_DIMENSIONS {
        assert!(!fp.is_masked(dimension), "{dimension:?} is on");
    }
}

#[test]
fn an_off_word_turns_the_apis_that_can_be_off_off_and_leaves_the_others_natural() {
    for word in ["off", "disabled", "block", "empty"] {
        let fp = payload_with_values(json!({
            "geolocation": word,
            "webrtc_policy": word,
            "media_devices": word,
            "timezone": word,
            "screen": word,
            "proxy": word
        }))
        .to_fingerprint();

        assert!(fp.geolocation().is_off(), "{word}");
        assert!(fp.webrtc().is_off(), "{word}");
        assert!(fp.media_devices().is_off(), "{word}");
        // No off state for these: natural, whatever the payload holds.
        assert!(fp.timezone().is_natural(), "{word}");
        assert!(
            fp.screen().is_natural() && fp.pixel_ratio().is_natural(),
            "{word}"
        );
        assert!(fp.proxy().is_natural(), "{word}");
    }
}

#[test]
fn the_word_auto_leaves_a_dimension_to_its_value() {
    let fp = payload_with_values(json!({
        "geolocation": "auto",
        "localization": "auto",
        "timezone": "auto",
        "proxy": "auto",
        "geolocation_popup": "auto"
    }))
    .to_fingerprint();
    assert!(fp.timezone().is_value() && fp.proxy().is_value());
    assert!(fp.geolocation().is_value() && fp.locale().is_value());
    // And with no value, `auto` is the browser's own.
    let bare = fingerprint_of(json!({ "timezone": "auto" }));
    assert!(bare.timezone().is_natural());
}

#[test]
fn a_geolocation_popup_flag_denies_or_asks_whatever_position_the_payload_holds() {
    let popup =
        |word: &str| payload_with_values(json!({ "geolocation_popup": word })).to_fingerprint();
    assert!(popup("block").geolocation().is_off());
    assert!(popup("prompt").geolocation().is_natural());
    assert!(popup("allow").geolocation().is_value());
    assert!(popup("auto").geolocation().is_value());
}

#[test]
fn blocking_webrtc_still_passes_the_policy_that_stops_the_leak() {
    for word in ["disabled", "block"] {
        let fp = payload_with_values(json!({ "webrtc_policy": word })).to_fingerprint();
        assert_eq!(
            fp.policy().webrtc_policy,
            Some(WebRtcPolicy::DisableNonProxiedUdp),
            "{word}"
        );
        assert!(fp.is_masked(Dimension::WebRtc), "{word}");
        assert!(fp.webrtc().is_off(), "{word}");
    }
    let natural = payload_with_values(json!({ "webrtc_policy": "natural" })).to_fingerprint();
    assert!(!natural.is_masked(Dimension::WebRtc));
    assert_eq!(natural.policy().webrtc_policy, None);
    // A payload that says nothing about WebRTC still keeps the leak closed.
    let silent = payload_with_values(json!({})).to_fingerprint();
    assert_eq!(
        silent.policy().webrtc_policy,
        Some(WebRtcPolicy::DisableNonProxiedUdp)
    );
    assert!(silent.webrtc().is_natural());
}

#[test]
fn a_payload_without_a_canvas_flag_keeps_the_seeded_canvas_noise() {
    let fp = payload_with_values(json!({})).to_fingerprint();
    assert_eq!(fp.policy().canvas_noise, CanvasNoise::Persistent);
    assert!(fp.is_masked(Dimension::Canvas));
    let auto = payload_with_values(json!({ "canvas_noise": "auto" })).to_fingerprint();
    assert_eq!(auto.policy().canvas_noise, CanvasNoise::Natural);
    assert!(!auto.is_masked(Dimension::Canvas));
}

/// The settings of each persona key, as `(key, is the setting in the state)`.
type States = Vec<(&'static str, bool)>;

fn natural_states(fp: &Fingerprint) -> States {
    vec![
        (
            "navigator",
            fp.user_agent().is_natural() && fp.hardware_concurrency().is_natural(),
        ),
        (
            "localization",
            fp.locale().is_natural() && fp.languages().is_natural(),
        ),
        ("timezone", fp.timezone().is_natural()),
        (
            "screen",
            fp.screen().is_natural() && fp.color_depth().is_natural(),
        ),
        ("graphics", fp.webgl().is_natural()),
        ("fonts", fp.fonts().is_natural()),
        ("media_devices", fp.media_devices().is_natural()),
        ("geolocation", fp.geolocation().is_natural()),
        ("webrtc", fp.webrtc().is_natural()),
        ("proxy", fp.proxy().is_natural()),
    ]
}

/// A payload whose every persona key reads `word`, and nothing else.
fn every_key(word: &str) -> Fingerprint {
    fingerprint_of(json!({
        "navigator": word,
        "localization": word,
        "timezone": word,
        "screen": word,
        "webgl": word,
        "fonts": word,
        "media_devices": word,
        "geolocation": word,
        "webrtc_policy": word,
        "proxy": word
    }))
}

#[test]
fn the_natural_words_and_auto_leave_every_key_natural_when_the_payload_holds_no_value() {
    for word in [
        "natural",
        "native",
        "pass_through",
        "whitelist",
        "auto",
        "",
        "NATURAL",
    ] {
        let states = natural_states(&every_key(word));
        assert!(
            states.iter().all(|(_, natural)| *natural),
            "{word:?}: {states:?}"
        );
    }
}

#[test]
fn the_mask_words_draw_a_value_for_every_key_that_can_be_drawn() {
    for word in [
        "mask", "spoof", "custom", "generic", "random", "noise", "Mask",
    ] {
        let fp = every_key(word);
        let states = natural_states(&fp);
        for (key, natural) in &states {
            // A proxy cannot be drawn, so with none in the payload it stays natural.
            assert_eq!(*natural, *key == "proxy", "{word}: {key}");
        }
        // The draw is one coherent machine in one place.
        let report = fp.validate();
        assert!(report.errors.is_empty(), "{word}: {:?}", report.errors);
        assert!(report.warnings.is_empty(), "{word}: {:?}", report.warnings);
        assert_eq!(fp.locale().as_str().is_some(), fp.timezone().is_value());
    }
}

#[test]
fn the_mask_words_use_a_value_the_payload_holds_and_draw_the_rest() {
    let fp = payload_with_values(json!({
        "navigator": "mask",
        "screen": "random",
        "proxy": "custom"
    }))
    .to_fingerprint();

    // The values the payload holds are kept...
    assert_eq!(fp.platform().as_str(), Some("Win32"));
    assert!(user_agent_of(&fp).contains("Chrome/133"));
    assert_eq!(fp.screen().value(), Some(&ScreenSize::new(1440, 900)));
    assert_eq!(fp.pixel_ratio().value(), Some(&2.0));
    assert_eq!(
        fp.proxy().value().map(|p| p.host.as_str()),
        Some("proxy.example")
    );
    // ...and what it does not hold is drawn.
    assert!(fp.hardware_concurrency().is_value() && fp.vendor().is_value());
    assert!(fp.color_depth().is_value());
}

fn user_agent_of(fp: &Fingerprint) -> &str {
    fp.user_agent().as_str().unwrap_or_default()
}

#[test]
fn the_off_words_turn_off_geolocation_webrtc_and_media_devices_and_leave_the_rest_natural() {
    for word in ["off", "disabled", "block", "empty", "DISABLED"] {
        let fp = every_key(word);
        assert!(fp.geolocation().is_off(), "{word}");
        assert!(fp.webrtc().is_off(), "{word}");
        assert!(fp.media_devices().is_off(), "{word}");
        let natural: Vec<_> = natural_states(&fp)
            .into_iter()
            .filter(|(_, natural)| *natural)
            .map(|(key, _)| key)
            .collect();
        assert_eq!(
            natural,
            [
                "navigator",
                "localization",
                "timezone",
                "screen",
                "graphics",
                "fonts",
                "proxy"
            ],
            "{word}"
        );
    }
}

#[test]
fn a_keyword_nobody_knows_is_natural_and_never_a_guess() {
    // An unknown word used to fall back to masking the dimension, and for
    // five keys any text with one character in it was a literal.
    let fp = every_key("wibble");
    let states = natural_states(&fp);
    assert!(states.iter().all(|(_, natural)| *natural), "{states:?}");
    let fp = fingerprint_of(json!({
        "audio_noise": "wibble",
        "canvas_noise": "wibble",
        "quic_mode": "wibble"
    }));
    assert_eq!(fp.policy().audio_noise, AudioNoise::Natural);
    assert_eq!(fp.policy().canvas_noise, CanvasNoise::Natural);
    assert_eq!(fp.policy().quic, QuicMode::Natural);
}

#[test]
fn the_same_profile_draws_the_same_values_every_time() {
    let draw = |folder: &str| {
        let params: ProfileParams = serde_json::from_value(json!({
            "name": "Stable",
            "folder_id": folder,
            "parameters": { "flags": { "navigator": "mask", "timezone": "mask" } }
        }))
        .unwrap();
        params.to_fingerprint()
    };
    assert_eq!(draw("one"), draw("one"));
    assert_ne!(draw("one"), draw("two"));
    assert_eq!(draw("one").seed(), draw("one").seed());
}

#[test]
fn what_cannot_be_drawn_is_left_natural_and_the_rest_still_is() {
    // A zone the table of places lacks has no locale to agree with.
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Unknown zone",
        "parameters": {
            "flags": { "localization": "mask", "navigator": "mask" },
            "fingerprint": { "timezone": { "zone": "Pacific/Chatham" } }
        }
    }))
    .unwrap();
    let fp = params.to_fingerprint();
    assert_eq!(fp.timezone().as_str(), Some("Pacific/Chatham"));
    assert!(fp.locale().is_natural(), "no locale agrees with that zone");
    assert!(
        fp.user_agent().is_natural(),
        "the draw as a whole is left out"
    );
}

/// A payload whose sections hold only empty strings, with `flags` as flags.
fn blank_payload(flags: serde_json::Value) -> ProfileParams {
    serde_json::from_value(json!({
        "name": "Blank",
        "parameters": {
            "flags": flags,
            "fingerprint": {
                "navigator": { "user_agent": "", "platform": " ", "os_cpu": "" },
                "localization": { "languages": "", "locale": "", "accept_languages": "" },
                "timezone": { "zone": "" },
                "webgl": { "vendor": "", "renderer": "" },
                "fonts": ["", " "]
            }
        }
    }))
    .unwrap()
}

#[test]
fn an_empty_string_in_a_section_is_a_value_the_payload_does_not_give() {
    let params = blank_payload(json!({}));
    let fp = params.to_fingerprint();
    for (key, natural) in natural_states(&fp) {
        assert!(natural, "{key}");
    }
    assert!(fp.platform().is_natural() && fp.oscpu().is_natural());
    assert!(fp.accept_languages().is_natural());
    // Nothing empty reaches the launch arguments.
    let config = params.to_browser_config("http://localhost:4444");
    assert_eq!(
        (config.browser.user_agent, config.browser.lang),
        (None, None)
    );

    // A mask word draws what the payload does not give, never an empty value.
    let drawn = blank_payload(json!({
        "navigator": "mask",
        "localization": "mask",
        "timezone": "mask"
    }))
    .to_fingerprint();
    assert!(user_agent_of(&drawn).starts_with("Mozilla/"));
    assert!(drawn.locale().as_str().is_some_and(|l| !l.is_empty()));
    assert!(drawn.timezone().as_str().is_some_and(|z| z.contains('/')));
}

#[test]
fn a_navigator_section_without_a_core_count_does_not_invent_one() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Cores",
        "parameters": { "fingerprint": { "navigator": {
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0",
            "platform": "Win32"
        } } }
    }))
    .unwrap();
    assert!(params.to_fingerprint().hardware_concurrency().is_natural());
}

#[test]
fn the_browser_config_launches_with_what_the_fingerprint_holds() {
    let launch = |flags: serde_json::Value| {
        payload_with_values(flags).to_browser_config("http://localhost:4444")
    };
    let auto = launch(json!({}));
    assert!(
        auto.browser
            .user_agent
            .as_deref()
            .is_some_and(|ua| ua.contains("Chrome/133"))
    );
    assert_eq!(auto.browser.lang.as_deref(), Some("de-DE"));
    assert_eq!(
        auto.browser.proxy.server.as_deref(),
        Some("http://proxy.example:8080")
    );

    // A natural flag launches with none of it, whatever the payload holds.
    let natural = launch(json!({
        "navigator": "natural",
        "localization": "natural",
        "proxy": "natural"
    }));
    assert_eq!(
        (
            natural.browser.user_agent,
            natural.browser.lang,
            natural.browser.proxy.server,
        ),
        (None, None, None)
    );
    // So does the word for no proxy, and the off words, which a proxy lacks.
    for word in ["direct", "off", "disabled"] {
        assert_eq!(
            launch(json!({ "proxy": word })).browser.proxy.server,
            None,
            "{word}"
        );
    }
    // The getters answer the same.
    let params = payload_with_values(json!({ "proxy": "natural" }));
    assert_eq!(params.proxy_string(), None);
    assert!(payload_with_values(json!({})).proxy_string().is_some());
}

#[test]
fn the_core_version_of_a_payload_is_the_chromium_major_a_drawn_user_agent_claims() {
    let agent = |browser: &str, os: &str| {
        let params: ProfileParams = serde_json::from_value(json!({
            "name": "Core",
            "browser_type": browser,
            "os_type": os,
            "core_version": 124,
            "parameters": { "flags": { "navigator": "mask" } }
        }))
        .unwrap();
        user_agent_of(&params.to_fingerprint()).to_owned()
    };
    assert!(agent("chromium", "windows").contains("Chrome/124."));
    // The core of a Firefox or Safari payload is not a Chrome version.
    assert!(!agent("firefox", "linux").contains("Chrome/124."));
    assert!(!agent("mobile_safari", "ios").contains("Chrome/"));
}

/// A payload in the shape of unified fingerprint keys: every flag key present
/// with the words and values the reader takes, and every section.
#[test]
fn a_payload_in_unified_format_loads_with_every_key_read() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Unified format",
        "browser_type": "chromium",
        "folder_id": "4500dd84-d8c5-4450-b2df-1c64daed8bad",
        "os_type": "windows",
        "automation": "selenium",
        "parameters": {
            "flags": {
                "webrtc_policy": "public:203.0.113.9|local:10.0.0.2",
                "proxy": "http://user:pass@proxy.example:3128",
                "geolocation_popup": "allow",
                "audio_noise": "mask",
                "ports": "block:80,8080",
                "navigator": "desktop_chrome",
                "localization": "spoof",
                "timezone": "Europe/Paris",
                "webgl": "NVIDIA~GeForce RTX 3060",
                "fonts": "system_only",
                "media_devices": "2_mic_1_cam",
                "screen": "2560x1440x30",
                "geolocation": "48.8566,2.3522,35",
                "quic_mode": "disabled",
                "canvas_noise": "low",
                "startup_behavior": "custom",
                "disable_csp": true,
                "grant_permissions": true,
                "native_spoofing": true
            },
            "fingerprint": {
                "navigator": {
                    "hardware_concurrency": 12, "device_memory": 8.0,
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
                    "platform": "Win32", "os_cpu": ""
                },
                "max_touch_points": 0,
                "localization": { "languages": "fr-FR,fr", "locale": "fr-FR", "accept_languages": "fr-FR,fr;q=0.9" },
                "timezone": { "zone": "Europe/Paris" },
                "webgl": { "vendor": "Google Inc. (NVIDIA)", "renderer": "ANGLE (NVIDIA, GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
                "webrtc": { "public_ip": "203.0.113.9" },
                "media_devices": { "audio_inputs": 2, "audio_outputs": 1, "video_inputs": 1 },
                "screen": { "width": 2560, "height": 1440, "pixel_ratio": 1.5 },
                "geolocation": { "latitude": 48.8566, "longitude": 2.3522, "accuracy": 25, "altitude": 35 },
                "ports": [9222],
                "fonts": ["Arial", "Calibri"],
                "cmd_params": { "params": [ { "flag": "disable-quic", "value": "" } ] }
            },
            "storage": { "is_local": false, "save_service_worker": false },
            "proxy": { "type": "socks5", "host": "payload-proxy.example", "port": 1080 },
            "custom_start_urls": ["https://example.com"]
        }
    }))
    .unwrap();

    let fp = params.to_fingerprint();

    // The navigator: the section's values, since they were given.
    assert_eq!(fp.hardware_concurrency().value(), Some(&12));
    assert!(user_agent_of(&fp).contains("Chrome/133"));
    assert_eq!(fp.platform().as_str(), Some("Win32"));
    // Localization and time zone.
    assert_eq!(fp.locale().as_str(), Some("fr-FR"));
    assert_eq!(fp.languages().as_str(), Some("fr-FR,fr"));
    assert_eq!(fp.timezone().as_str(), Some("Europe/Paris"));
    // Graphics, media devices, screen, geolocation, fonts.
    assert_eq!(
        fp.webgl().value().and_then(|gl| gl.vendor.as_deref()),
        Some("Google Inc. (NVIDIA)")
    );
    assert_eq!(fp.media_devices().value().map(|d| d.audio_inputs), Some(2));
    assert_eq!(fp.screen().value(), Some(&ScreenSize::new(2560, 1440)));
    assert_eq!(fp.pixel_ratio().value(), Some(&1.5));
    assert!(
        fp.color_depth().is_value(),
        "the literal 2560x1440x30 asks to mask"
    );
    let place = fp.geolocation().value().expect("a position");
    assert_eq!((place.latitude, place.accuracy), (48.8566, Some(25.0)));
    assert_eq!(fp.fonts().value().map(Vec::len), Some(2));
    // The proxy: the URL of the flag wins over the payload's proxy section.
    assert_eq!(
        fp.proxy().value().map(|p| p.host.as_str()),
        Some("proxy.example")
    );
    // WebRTC: the addresses of the flag, and the policy that goes with them.
    assert_eq!(
        fp.webrtc().value().and_then(|a| a.public_ip.as_deref()),
        Some("203.0.113.9")
    );
    assert_eq!(
        fp.policy().webrtc_policy,
        Some(WebRtcPolicy::PublicAndPrivateInterfaces)
    );
    // The policy keys.
    assert_eq!(fp.policy().audio_noise, AudioNoise::Persistent);
    assert_eq!(fp.policy().canvas_noise, CanvasNoise::Low);
    assert_eq!(fp.policy().quic, QuicMode::Disabled);
    assert_eq!(fp.policy().blocked_ports, vec![80, 8080]);
    assert!(fp.policy().disable_csp && fp.policy().grant_permissions);
    assert!(fp.policy().native_spoofing);
    // Storage and the rest.
    assert!(!fp.local_storage() && !fp.save_service_worker());
    assert_eq!(fp.custom_start_urls().len(), 1);
    assert_eq!(
        fp.cmd_params().get("disable-quic").map(String::as_str),
        Some("")
    );
    assert!(fp.validate().is_coherent(), "{:?}", fp.validate().errors);
}

#[test]
fn a_payload_using_fingerprint_api_names_loads_cleanly() {
    let params: ProfileParams = serde_json::from_value(json!({
        "name": "Fingerprint API Named Payload",
        "browser_type": "chromium",
        "os_type": "windows",
        "parameters": {
            "flags": {
                "webgl": "mask",
                "timezone": "Europe/Berlin",
                "ports": "block:80,443",
                "fonts": "Arial,Calibri",
                "battery": "random",
                "connection": "random",
                "storage_quota": "random",
                "speech_voices": "random",
                "bluetooth": "random",
                "client_hints": "random"
            },
            "fingerprint": {
                "webgl": {
                    "vendor": "Google Inc. (NVIDIA)",
                    "renderer": "ANGLE (NVIDIA, GeForce RTX 3070)"
                },
                "timezone": { "zone": "Europe/Berlin" },
                "screen": { "width": 1920, "height": 1080, "pixel_ratio": 1.0 },
                "avail_screen": { "width": 1920, "height": 1040, "pixel_ratio": 1.0 },
                "battery": { "charging": true, "level": 0.85 },
                "connection": { "downlink": 10.0, "rtt": 50, "effective_type": "4g", "save_data": false },
                "storage_quota": 1073741824,
                "bluetooth": true
            }
        }
    }))
    .unwrap();

    let fp = params.to_fingerprint();
    assert_eq!(fp.timezone().as_str(), Some("Europe/Berlin"));
    assert_eq!(
        fp.webgl().value().and_then(|gl| gl.vendor.as_deref()),
        Some("Google Inc. (NVIDIA)")
    );
    assert_eq!(fp.screen().value(), Some(&ScreenSize::new(1920, 1080)));
    assert_eq!(
        fp.avail_screen().value(),
        Some(&ScreenSize::new(1920, 1040))
    );
    assert!(fp.battery().is_value());
    assert_eq!(fp.battery().value().map(|b| b.level), Some(0.85));
    assert!(fp.connection().is_value());
    assert_eq!(fp.storage_quota().value(), Some(&1073741824));
    assert_eq!(fp.bluetooth().value(), Some(&true));
}

#[test]
fn profile_browser_maps_safari_and_chromium_forks_accurately() {
    let make = |browser_type: &str| -> ProfileParams {
        serde_json::from_value(json!({
            "name": "BrowserMappingTest",
            "browser_type": browser_type,
            "os_type": "macos",
            "parameters": {}
        }))
        .unwrap()
    };

    assert_eq!(make("chromium").browser(), Browser::Chrome);
    assert_eq!(make("chrome").browser(), Browser::Chrome);
    assert_eq!(make("firefox").browser(), Browser::Firefox);
    assert_eq!(make("stealthfox").browser(), Browser::Firefox);
    assert_eq!(make("safari").browser(), Browser::Safari);
    assert_eq!(make("mobile_safari").browser(), Browser::Safari);
    assert_eq!(make("edge").browser(), Browser::Edge);
    assert_eq!(make("brave").browser(), Browser::Brave);
    assert_eq!(make("opera").browser(), Browser::Opera);
}
