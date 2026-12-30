use super::ProfileParams;
use super::parse::{
    DrawPolicy, OffPolicy, Reading, Word, classify, given_text, is_user_agent, is_zone_name,
    parse_audio_noise, parse_canvas_noise, parse_coordinates, parse_dimensions, parse_font_list,
    parse_localization, parse_media_devices, parse_os, parse_ports, parse_proxy_url, parse_quic,
    parse_vendor_renderer, parse_webrtc_addresses, profile_seed, read, settle, word_of,
};
use crate::identity::fingerprint as evasion_fp;
use crate::identity::fingerprint::{
    Fingerprint, FingerprintBuilder, Geolocation, MediaDevices, OsType, ScreenSize, Spoof,
    StealthPolicy, WebGl, WebRtcAddresses, WebRtcPolicy,
};

impl ProfileParams {
    /// Converts the external profile payload into a [`Fingerprint`] that can
    /// be injected into a browser session.
    ///
    /// The payload keeps its own format. Each flag is a keyword or a literal
    /// value of its key, and the nested sections (`navigator`, `screen`, ...)
    /// hold values. Every key reads the same words, and each setting ends up
    /// in one of the four states of a [`Spoof`](evasion_fp::Spoof). The words,
    /// the literal format of each key and the keys that differ are in one table,
    /// in `docs/stealth/profiles.md`.
    ///
    /// An unknown keyword, and a literal that is not in the format of its key,
    /// is logged and read as Natural, never guessed at. A section value that is
    /// an empty string is a value the payload does not give.
    ///
    /// The profile's folder and name seed the draw, so a profile gets the same
    /// drawn values on every launch. The built-in policy is
    /// [`StealthPolicy::balanced`]; the flags `canvas_noise`, `audio_noise`,
    /// `quic_mode`, `ports`, `disable_csp`, `grant_permissions` and
    /// `native_spoofing` change it, and `webrtc_policy` sets the WebRTC
    /// IP-handling policy.
    ///
    /// A setting that is asked for at random but cannot be drawn (a random
    /// locale next to a time zone this crate has no table row for) is logged
    /// and left natural.
    pub fn to_fingerprint(&self) -> Fingerprint {
        let builder = self.fingerprint_builder();
        match builder.clone().build() {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "a profile asks for a value that cannot be drawn; leaving the drawn settings natural"
                );
                builder
                    .without_random()
                    .build()
                    .unwrap_or_else(|fallback_error| {
                        tracing::warn!(%fallback_error, "fallback fingerprint builder failed");
                        Fingerprint::default()
                    })
            }
        }
    }

    /// The builder of [`to_fingerprint`](Self::to_fingerprint).
    fn fingerprint_builder(&self) -> FingerprintBuilder {
        let flags = &self.parameters.flags;
        let section = &self.parameters.fingerprint;
        let canvas = parse_canvas_noise(&flags.canvas_noise);

        let mut cmd_params = std::collections::HashMap::new();
        for param in &section.cmd_params.params {
            cmd_params.insert(param.flag.clone(), param.value.clone());
        }

        let mut builder = Fingerprint::builder()
            .os_type(parse_os(&self.os_type))
            .seed(profile_seed(&self.folder_id, &self.name))
            .policy(StealthPolicy::balanced())
            .canvas_noise(canvas)
            .audio_noise(parse_audio_noise(&flags.audio_noise))
            .quic(parse_quic(&flags.quic_mode))
            .disable_csp(flags.disable_csp)
            .grant_permissions(flags.grant_permissions)
            .native_spoofing(flags.native_spoofing)
            .local_storage(self.parameters.storage.is_local)
            .save_service_worker(self.parameters.storage.save_service_worker)
            .custom_start_urls(self.parameters.custom_start_urls.clone())
            .cmd_params(cmd_params);

        // Ignore core_version for non-Chromium personas because their payload
        // major names Firefox or Safari rather than a Chrome release.
        if let Some(major) = self.core_version.filter(|_| self.claims_chromium()) {
            builder = builder.core_version(major);
        }
        builder = self.blocked_ports(builder);
        builder = self.navigator(builder);
        builder = self.localization(builder);
        builder = self.timezone(builder);
        builder = self.screen(builder);
        builder = self.graphics(builder);
        builder = self.fonts(builder);
        builder = self.media_devices(builder);
        builder = self.geolocation(builder);
        builder = self.proxy(builder);
        builder = self.webrtc(builder);
        builder = self.battery_setting(builder);
        builder = self.connection_setting(builder);
        builder = self.storage_quota_setting(builder);
        builder = self.speech_voices_setting(builder);
        builder = self.bluetooth_setting(builder);
        builder = self.client_hints_setting(builder);
        self.extra_hardware_setting(builder)
    }

    /// Whether the payload's browser and system claim a Chromium user agent.
    fn claims_chromium(&self) -> bool {
        !matches!(
            self.browser_type.as_str(),
            "firefox" | "stealthfox" | "safari" | "mobile_safari"
        ) && parse_os(&self.os_type) != OsType::Ios
    }

    /// `ports`: the natural words block nothing, every other word and a
    /// list block the ports.
    fn blocked_ports(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let text = &self.parameters.flags.ports;
        let listed = &self.parameters.fingerprint.ports;
        let ports = match read(
            "ports",
            text,
            // Map `block` to Random rather than Off because for ports it enables blocking.
            &[
                ("block", Word::Random),
                ("block_all", Word::Random),
                ("stealth", Word::Random),
            ],
            |s| parse_ports(s).is_some(),
        ) {
            Reading::Word(Word::Natural | Word::Off) => Vec::new(),
            Reading::Word(_) => listed.clone(),
            Reading::Literal(list) => parse_ports(list).unwrap_or_default(),
        };
        builder.blocked_ports(ports)
    }

    fn navigator(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "navigator";
        let reading = read(
            key,
            &self.parameters.flags.navigator,
            &[
                ("desktop_chrome", Word::Random),
                ("mobile_safari", Word::Random),
            ],
            is_user_agent,
        );
        let word = word_of(reading);
        let nav = self.parameters.fingerprint.navigator.as_ref();
        let literal_agent = match reading {
            Reading::Literal(agent) => given_text(agent),
            Reading::Word(_) => None,
        };
        let touch = self.parameters.fingerprint.max_touch_points;
        let state = |given| settle(key, word, given, DrawPolicy::Drawable, OffPolicy::Reject);
        let given_only = |given: Option<String>| match word {
            Word::Natural | Word::Off => Spoof::Natural,
            Word::Auto | Word::Random => given.map_or(Spoof::Natural, Spoof::Value),
        };
        builder
            .user_agent(state(
                nav.and_then(|n| given_text(&n.user_agent))
                    .or(literal_agent),
            ))
            .platform(state(nav.and_then(|n| given_text(&n.platform))))
            .hardware_concurrency(settle(
                key,
                word,
                nav.and_then(|n| n.hardware_concurrency),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .device_memory(settle(
                key,
                word,
                nav.and_then(|n| n.device_memory),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .max_touch_points(settle(
                key,
                word,
                touch,
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .vendor(state(None))
            .oscpu(given_only(nav.and_then(|n| given_text(&n.os_cpu))))
    }

    fn localization(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "localization";
        let reading = read(key, &self.parameters.flags.localization, &[], |s| {
            parse_localization(s).is_some()
        });
        let word = word_of(reading);
        let loc = self.parameters.fingerprint.localization.as_ref();
        let literal = match reading {
            Reading::Literal(text) => parse_localization(text),
            Reading::Word(_) => None,
        };
        let state = |given| settle(key, word, given, DrawPolicy::Drawable, OffPolicy::Reject);
        builder
            .locale(state(loc.and_then(|l| given_text(&l.locale)).or_else(
                || literal.as_ref().map(|(locale, ..)| locale.clone()),
            )))
            .languages(state(loc.and_then(|l| given_text(&l.languages)).or_else(
                || literal.as_ref().map(|(_, languages, _)| languages.clone()),
            )))
            .accept_languages(state(
                loc.and_then(|l| given_text(&l.accept_languages))
                    .or_else(|| literal.as_ref().map(|(.., header)| header.clone())),
            ))
    }

    fn timezone(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "timezone";
        let reading = read(key, &self.parameters.flags.timezone, &[], is_zone_name);
        let given = self
            .parameters
            .fingerprint
            .timezone
            .as_ref()
            .and_then(|t| given_text(&t.zone))
            .or_else(|| match reading {
                Reading::Literal(zone) => given_text(zone),
                Reading::Word(_) => None,
            });
        builder.timezone(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Reject,
        ))
    }

    fn screen(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "screen";
        let reading = read(key, &self.parameters.flags.screen, &[], |s| {
            parse_dimensions(s).is_some()
        });
        let word = word_of(reading);
        let section = self.parameters.fingerprint.screen.as_ref();
        let literal = match reading {
            Reading::Literal(text) => parse_dimensions(text),
            Reading::Word(_) => None,
        };
        let size = section
            .map(|s| ScreenSize::new(s.width, s.height))
            .or(literal.map(|(w, h, _)| ScreenSize::new(w, h)));
        builder
            .screen_spoof(settle(
                key,
                word,
                size,
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .pixel_ratio(settle(
                key,
                word,
                section.map(|s| s.pixel_ratio),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .color_depth(settle(
                key,
                word,
                literal.map(|(_, _, d)| d),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
    }

    fn graphics(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "webgl";
        let reading = read(key, &self.parameters.flags.webgl, &[], |s| {
            parse_vendor_renderer(s).is_some()
        });
        let from_section = self.parameters.fingerprint.webgl.as_ref().and_then(|gpu| {
            let webgl = match (given_text(&gpu.vendor), given_text(&gpu.renderer)) {
                (Some(vendor), Some(renderer)) => WebGl::new(vendor, renderer),
                (None, Some(renderer)) => WebGl::renderer_only(renderer),
                (Some(vendor), None) => WebGl::vendor_only(vendor),
                (None, None) => return None,
            };
            Some(
                match (given_text(&gpu.vendor_id), given_text(&gpu.renderer_id)) {
                    (None, None) => webgl,
                    (vendor_id, renderer_id) => webgl.ids(
                        vendor_id.unwrap_or_default(),
                        renderer_id.unwrap_or_default(),
                    ),
                },
            )
        });
        let given = from_section.or_else(|| match reading {
            Reading::Literal(text) => {
                parse_vendor_renderer(text).map(|(vendor, renderer)| WebGl::new(vendor, renderer))
            }
            Reading::Word(_) => None,
        });
        builder.webgl(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Reject,
        ))
    }

    fn fonts(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "fonts";
        let reading = read(
            key,
            &self.parameters.flags.fonts,
            &[("system_only", Word::Random), ("blacklist", Word::Random)],
            |s| parse_font_list(s).is_some(),
        );
        let listed: Vec<String> = self
            .parameters
            .fingerprint
            .fonts
            .iter()
            .filter_map(|font| given_text(font))
            .collect();
        let given = if listed.is_empty() {
            match reading {
                Reading::Literal(text) => parse_font_list(text),
                Reading::Word(_) => None,
            }
        } else {
            Some(listed)
        };
        builder.fonts(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Reject,
        ))
    }

    fn media_devices(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "media_devices";
        let reading = read(key, &self.parameters.flags.media_devices, &[], |s| {
            parse_media_devices(s).is_some()
        });
        let given = match self.parameters.fingerprint.media_devices.as_ref() {
            Some(media) => Some(MediaDevices::counts(
                media.audio_inputs,
                media.audio_outputs,
                media.video_inputs,
            )),
            None => match reading {
                Reading::Literal(text) => parse_media_devices(text),
                Reading::Word(_) => None,
            },
        };
        builder.media_devices(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    /// `geolocation` and `geolocation_popup`. The popup flag was how
    /// the old model said what a request is answered with; now the state of the
    /// setting says it: a position answers, `Off` denies, `Natural` asks. So
    /// `block` denies and `prompt` asks, whatever position the payload holds.
    fn geolocation(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        const DEFAULT_GEOLOCATION_ACCURACY_METERS: f64 = 20.0;
        let key = "geolocation";
        let reading = read(key, &self.parameters.flags.geolocation, &[], |s| {
            parse_coordinates(s).is_some()
        });
        let given = match self.parameters.fingerprint.geolocation.as_ref() {
            Some(geo) => {
                let place = Geolocation::new(geo.latitude, geo.longitude).altitude(geo.altitude);
                Some(if geo.accuracy > 0.0 {
                    place.accuracy(geo.accuracy)
                } else {
                    place
                })
            }
            None => match reading {
                Reading::Literal(text) => parse_coordinates(text).map(|(lat, lon, alt)| {
                    Geolocation::new(lat, lon)
                        .altitude(alt)
                        .accuracy(DEFAULT_GEOLOCATION_ACCURACY_METERS)
                }),
                Reading::Word(_) => None,
            },
        };
        let state = settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        );
        let popup = read(
            "geolocation_popup",
            &self.parameters.flags.geolocation_popup,
            &[("allow", Word::Auto), ("prompt", Word::Natural)],
            |_| false,
        );
        builder.geolocation(match popup {
            Reading::Word(Word::Off) => Spoof::Off,
            Reading::Word(Word::Natural) => Spoof::Natural,
            _ => state,
        })
    }

    /// `proxy`. A proxy cannot be drawn, so the words that draw for
    /// the other keys (`mask`, `custom`, `socks5`, ...) use the proxy the
    /// payload holds, as `auto` does. The words that turn a key off read as
    /// natural, and are logged: no proxy.
    fn proxy(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "proxy";
        let reading = read(
            key,
            &self.parameters.flags.proxy,
            &[
                ("socks5", Word::Random),
                ("http", Word::Random),
                ("https", Word::Random),
                // Map `direct` to Natural because bypassing a proxy uses the browser's own connection.
                ("direct", Word::Natural),
            ],
            |s| parse_proxy_url(s).is_some(),
        );
        let from_payload = self
            .parameters
            .proxy
            .as_ref()
            .map(|p| evasion_fp::ProxyConfig {
                r#type: p.proxy_type.clone(),
                host: p.host.clone(),
                port: p.port,
                username: Some(p.username.clone()).filter(|s| !s.is_empty()),
                password: Some(p.password.clone()).filter(|s| !s.is_empty()),
                save_traffic: p.save_traffic,
            });
        let given = match reading {
            Reading::Literal(url) => parse_proxy_url(url).or(from_payload),
            Reading::Word(_) => from_payload,
        }
        .filter(|proxy| !proxy.host.is_empty());
        builder.proxy(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Fixed,
            OffPolicy::Reject,
        ))
    }

    /// `webrtc_policy`: the setting and the IP-handling policy.
    ///
    /// The policy keeps WebRTC from leaking the real address, so every word
    /// but the natural ones passes `disable_non_proxied_udp`; a literal address
    /// passes `default_public_and_private_interfaces`, and `public_only` passes
    /// `default_public_interface_only`.
    fn webrtc(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "webrtc_policy";
        let reading = read(
            key,
            &self.parameters.flags.webrtc_policy,
            &[("public_only", Word::Auto)],
            |s| parse_webrtc_addresses(s).is_some(),
        );
        let word = word_of(reading);
        let text = self
            .parameters
            .flags
            .webrtc_policy
            .trim()
            .to_ascii_lowercase();
        let from_section = self
            .parameters
            .fingerprint
            .webrtc
            .as_ref()
            .filter(|w| !w.public_ip.is_empty())
            .map(|w| WebRtcAddresses {
                public_ip: Some(w.public_ip.clone()),
                local_ip: None,
            });
        let given = match reading {
            Reading::Literal(text) => parse_webrtc_addresses(text),
            Reading::Word(_) => None,
        }
        .or(from_section);
        let policy = match (word, &given) {
            (Word::Natural, _) => None,
            _ if text == "public_only" => Some(WebRtcPolicy::PublicInterfaceOnly),
            (_, Some(_)) => Some(WebRtcPolicy::PublicAndPrivateInterfaces),
            _ => Some(WebRtcPolicy::DisableNonProxiedUdp),
        };
        builder
            .webrtc(settle(
                key,
                word,
                given,
                DrawPolicy::Drawable,
                OffPolicy::Allow,
            ))
            .webrtc_policy(policy)
    }

    fn battery_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "battery";
        let from_section = self.parameters.fingerprint.battery.clone();
        let word = self
            .parameters
            .flags
            .battery
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.battery(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn connection_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "connection";
        let from_section = self.parameters.fingerprint.connection.clone();
        let word = self
            .parameters
            .flags
            .connection
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.connection(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn storage_quota_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "storage_quota";
        let from_section = self.parameters.fingerprint.storage_quota;
        let word = self
            .parameters
            .flags
            .storage_quota
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.storage_quota(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn speech_voices_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "speech_voices";
        let from_section = self.parameters.fingerprint.speech_voices.clone();
        let word = self
            .parameters
            .flags
            .speech_voices
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.speech_voices(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn bluetooth_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "bluetooth";
        let from_section = self.parameters.fingerprint.bluetooth;
        let word = self
            .parameters
            .flags
            .bluetooth
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.bluetooth(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn client_hints_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "client_hints";
        let from_section = self.parameters.fingerprint.client_hints.clone();
        let word = self
            .parameters
            .flags
            .client_hints
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.client_hints(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn extra_hardware_setting(&self, mut builder: FingerprintBuilder) -> FingerprintBuilder {
        let fp = &self.parameters.fingerprint;
        if let Some(layout) = fp.keyboard_layout {
            builder = builder.keyboard_layout(Spoof::Value(layout));
        }
        if let Some(media) = fp.media_features {
            builder = builder.media_features(Spoof::Value(media));
        }
        if let Some(avail) = &fp.avail_screen {
            builder = builder.avail_screen(ScreenSize::new(avail.width, avail.height));
        }
        builder
    }
}
