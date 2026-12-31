/// Selective injection toggles for [`StealthScriptBundle`](super::StealthScriptBundle).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthScriptOptions {
    /// Clean automation markers and spoof `navigator.webdriver = false`.
    pub webdriver: bool,
    /// Inject `window.chrome` (`app`, `csi`, `loadTimes`, `runtime`) for Chromium personas.
    pub chrome_runtime: bool,
    /// Align `Notification.permission` and `Permissions.prototype.query`.
    pub permissions: bool,
    /// Spoof `navigator.plugins` and `navigator.mimeTypes`.
    pub plugins_mime: bool,
    /// Spoof WebGL 1 & 2 parameters, extensions, and `readPixels` LSB jitter.
    pub webgl: bool,
    /// Spoof `navigator.gpu` WebGPU adapter info and limits.
    pub webgpu: bool,
    /// Inject deterministic canvas 2D noise.
    pub canvas_noise: bool,
    /// Inject deterministic `OffscreenCanvas` noise.
    pub offscreen_canvas: bool,
    /// Inject Web Audio context and signal noise.
    pub audio_noise: bool,
    /// Inject `Element.getBoundingClientRect` / `Range.getClientRects` jitter.
    pub dom_rect_noise: bool,
    /// Spoof `screen` and `window.devicePixelRatio` geometry.
    pub screen_geometry: bool,
    /// Spoof `navigator.userAgentData` high-entropy Client Hints.
    pub client_hints: bool,
    /// Spoof `navigator.mediaDevices.enumerateDevices`.
    pub media_devices: bool,
    /// Propagate `navigator.webdriver` spoofing into `HTMLIFrameElement.contentWindow`.
    pub iframe_content_window: bool,
    /// Scrub automation/CDP evaluation frames from `Error.prototype.stack`.
    pub error_stack_scrub: bool,
    /// Spoof `navigator.getBattery()`.
    pub battery: bool,
    /// Spoof `window.speechSynthesis.getVoices()`.
    pub speech_voices: bool,
    /// Spoof `navigator.doNotTrack`, `navigator.pdfViewerEnabled`, and `navigator.connection`.
    pub navigator_extras: bool,
    /// Spoof `window.matchMedia()` for `prefers-color-scheme`, `prefers-reduced-motion`, `color-gamut`, and `dynamic-range`.
    pub css_media_queries: bool,
    /// Inject deterministic sub-millisecond jitter into `performance.now()`.
    pub performance_jitter: bool,
    /// Propagate navigator and high-entropy Client Hints into `Worker` and `SharedWorker` scopes.
    pub worker_spoofing: bool,
    /// Spoof `document.fonts.check()` and `CanvasRenderingContext2D.measureText()` font metrics.
    pub fonts: bool,
    /// Align `Intl.DateTimeFormat`/`NumberFormat`/`Collator` `resolvedOptions()` with profile timezone and locale.
    pub intl_timezone: bool,
    /// Filter local ICE candidates (`typ host`) in `RTCPeerConnection` per `webrtc_policy`.
    pub webrtc_guard: bool,
    /// Inject deterministic sub-pixel jitter into `SVGTextContentElement` and `SVGGraphicsElement` metrics.
    pub svg_noise: bool,
    /// Keep `window.outerWidth`/`outerHeight` coherent with `innerWidth`/`innerHeight` (defeats headless 0x0 and fullscreen checks).
    pub window_geometry: bool,
    /// Mask incognito/headless `navigator.storage.estimate()` quota caps and `persisted()`.
    pub storage_quota: bool,
    /// Align `navigator.getGamepads()`, Generic Sensor APIs, and `DeviceOrientation`/`DeviceMotion`.
    pub hardware_apis: bool,
    /// Keep `document.visibilityState === 'visible'` and `document.hidden === false` in background tabs.
    pub visibility_guard: bool,
    /// Defuse `console.debug(new Error())` `Runtime.stack.access` CDP canary probes.
    pub console_debug_guard: bool,
    /// Offset `MouseEvent.prototype.screenX`/`screenY` by window origin + chrome height to prevent `Input.cordinatesLeak`.
    pub mouse_coord_guard: bool,
    /// Report realistic H.264/AAC/AV1/WebM support in `HTMLMediaElement.canPlayType` and `MediaSource.isTypeSupported`.
    pub codec_support: bool,
    /// Align `Date.prototype.getTimezoneOffset()` with the profile's IANA timezone (DST-aware).
    pub timezone_offset: bool,
    /// Propagate `webdriver` and `toString` patches into newly created `about:blank` / `srcdoc` iframe sandboxes.
    pub iframe_srcdoc_guard: bool,
    /// Keep `window.history.length` realistic (`>= 2`) on fresh browser sessions.
    pub history_length_guard: bool,
    /// Extend deterministic canvas noise to `HTMLCanvasElement.prototype.toBlob` and `OffscreenCanvas.convertToBlob`.
    pub canvas_toblob_guard: bool,
    /// Spoof `WebGLRenderingContext`/`WebGL2RenderingContext.getShaderPrecisionFormat` against `SwiftShader` tells.
    pub webgl_shader_precision: bool,
    /// Spoof `navigator.mediaCapabilities.decodingInfo()` hardware-accelerated video decoding support.
    pub media_capabilities: bool,
    /// Spoof `navigator.keyboard.getLayoutMap()` with a realistic QWERTY layout map.
    pub keyboard_layout: bool,
    /// Ensure `navigator.clipboard` exposes native-looking methods consistently.
    pub clipboard_guard: bool,
    /// Report `document.fullscreenEnabled = true` consistently (anti-headless check).
    pub fullscreen_guard: bool,
    /// Align `matchMedia('(pointer: fine)')` and `matchMedia('(hover: hover)')` with desktop vs mobile OS.
    pub pointer_capabilities: bool,
    /// Optionally neutralize `navigator.sendBeacon` telemetry beacons (off by default).
    pub beacon_guard: bool,
}

impl Default for StealthScriptOptions {
    /// Returns [`Self::balanced()`]: all core, worker, console, mouse, WebRTC,
    /// Intl, and media guards enabled while keeping pixel/audio/SVG noise opt-in.
    fn default() -> Self {
        Self::balanced()
    }
}

impl StealthScriptOptions {
    /// Creates options with all evasions enabled.
    #[must_use]
    pub const fn all() -> Self {
        Self::new()
    }

    /// Creates strict options with all evasions enabled (alias for [`Self::all`]).
    #[must_use]
    pub const fn strict() -> Self {
        Self::new()
    }

    /// Creates balanced options: all core, worker, console, mouse, WebRTC, Intl, and media guards
    /// enabled while disabling pixel/audio/SVG noise for visual fidelity.
    #[must_use]
    pub const fn balanced() -> Self {
        Self {
            canvas_noise: false,
            offscreen_canvas: false,
            canvas_toblob_guard: false,
            audio_noise: false,
            dom_rect_noise: false,
            svg_noise: false,
            performance_jitter: false,
            ..Self::new()
        }
    }

    /// Creates options with all evasions enabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            webdriver: true,
            chrome_runtime: true,
            permissions: true,
            plugins_mime: true,
            webgl: true,
            webgpu: true,
            canvas_noise: true,
            offscreen_canvas: true,
            audio_noise: true,
            dom_rect_noise: true,
            screen_geometry: true,
            client_hints: true,
            media_devices: true,
            iframe_content_window: true,
            error_stack_scrub: true,
            battery: true,
            speech_voices: true,
            navigator_extras: true,
            css_media_queries: true,
            performance_jitter: true,
            worker_spoofing: true,
            fonts: true,
            intl_timezone: true,
            webrtc_guard: true,
            svg_noise: true,
            window_geometry: true,
            storage_quota: true,
            hardware_apis: true,
            visibility_guard: true,
            console_debug_guard: true,
            mouse_coord_guard: true,
            codec_support: true,
            timezone_offset: true,
            iframe_srcdoc_guard: true,
            history_length_guard: true,
            canvas_toblob_guard: true,
            webgl_shader_precision: true,
            media_capabilities: true,
            keyboard_layout: true,
            clipboard_guard: true,
            fullscreen_guard: true,
            pointer_capabilities: true,
            beacon_guard: false,
        }
    }

    /// Creates minimal options enabling only `webdriver`, `chrome_runtime`, `permissions`, and `error_stack_scrub`.
    #[must_use]
    pub const fn minimal() -> Self {
        Self {
            webdriver: true,
            chrome_runtime: true,
            permissions: true,
            plugins_mime: false,
            webgl: false,
            webgpu: false,
            canvas_noise: false,
            offscreen_canvas: false,
            audio_noise: false,
            dom_rect_noise: false,
            screen_geometry: false,
            client_hints: false,
            media_devices: false,
            iframe_content_window: false,
            error_stack_scrub: true,
            battery: false,
            speech_voices: false,
            navigator_extras: false,
            css_media_queries: false,
            performance_jitter: false,
            worker_spoofing: false,
            fonts: false,
            intl_timezone: false,
            webrtc_guard: false,
            svg_noise: false,
            window_geometry: false,
            storage_quota: false,
            hardware_apis: false,
            visibility_guard: false,
            console_debug_guard: false,
            mouse_coord_guard: false,
            codec_support: false,
            timezone_offset: false,
            iframe_srcdoc_guard: false,
            history_length_guard: false,
            canvas_toblob_guard: false,
            webgl_shader_precision: false,
            media_capabilities: false,
            keyboard_layout: false,
            clipboard_guard: false,
            fullscreen_guard: false,
            pointer_capabilities: false,
            beacon_guard: false,
        }
    }

    /// Enables or disables `webdriver` and automation marker cleanup.
    #[must_use]
    pub const fn webdriver(mut self, enabled: bool) -> Self {
        self.webdriver = enabled;
        self
    }

    /// Enables or disables `window.chrome` runtime spoofing.
    #[must_use]
    pub const fn chrome_runtime(mut self, enabled: bool) -> Self {
        self.chrome_runtime = enabled;
        self
    }

    /// Enables or disables `Notification` / `Permissions` alignment.
    #[must_use]
    pub const fn permissions(mut self, enabled: bool) -> Self {
        self.permissions = enabled;
        self
    }

    /// Enables or disables `navigator.plugins` / `mimeTypes` spoofing.
    #[must_use]
    pub const fn plugins_mime(mut self, enabled: bool) -> Self {
        self.plugins_mime = enabled;
        self
    }

    /// Enables or disables WebGL parameter and `readPixels` spoofing.
    #[must_use]
    pub const fn webgl(mut self, enabled: bool) -> Self {
        self.webgl = enabled;
        self
    }

    /// Enables or disables `navigator.gpu` WebGPU spoofing.
    #[must_use]
    pub const fn webgpu(mut self, enabled: bool) -> Self {
        self.webgpu = enabled;
        self
    }

    /// Enables or disables 2D canvas noise.
    #[must_use]
    pub const fn canvas_noise(mut self, enabled: bool) -> Self {
        self.canvas_noise = enabled;
        self
    }

    /// Enables or disables `OffscreenCanvas` noise.
    #[must_use]
    pub const fn offscreen_canvas(mut self, enabled: bool) -> Self {
        self.offscreen_canvas = enabled;
        self
    }

    /// Enables or disables Web Audio noise.
    #[must_use]
    pub const fn audio_noise(mut self, enabled: bool) -> Self {
        self.audio_noise = enabled;
        self
    }

    /// Enables or disables `DOMRect` jitter.
    #[must_use]
    pub const fn dom_rect_noise(mut self, enabled: bool) -> Self {
        self.dom_rect_noise = enabled;
        self
    }

    /// Enables or disables `screen` geometry spoofing.
    #[must_use]
    pub const fn screen_geometry(mut self, enabled: bool) -> Self {
        self.screen_geometry = enabled;
        self
    }

    /// Enables or disables `navigator.userAgentData` Client Hints spoofing.
    #[must_use]
    pub const fn client_hints(mut self, enabled: bool) -> Self {
        self.client_hints = enabled;
        self
    }

    /// Enables or disables `navigator.mediaDevices.enumerateDevices` spoofing.
    #[must_use]
    pub const fn media_devices(mut self, enabled: bool) -> Self {
        self.media_devices = enabled;
        self
    }

    /// Enables or disables `HTMLIFrameElement.contentWindow` webdriver propagation.
    #[must_use]
    pub const fn iframe_content_window(mut self, enabled: bool) -> Self {
        self.iframe_content_window = enabled;
        self
    }

    /// Enables or disables `Error.prototype.stack` CDP frame scrubbing.
    #[must_use]
    pub const fn error_stack_scrub(mut self, enabled: bool) -> Self {
        self.error_stack_scrub = enabled;
        self
    }

    /// Enables or disables `navigator.getBattery()` spoofing.
    #[must_use]
    pub const fn battery(mut self, enabled: bool) -> Self {
        self.battery = enabled;
        self
    }

    /// Enables or disables `window.speechSynthesis.getVoices()` spoofing.
    #[must_use]
    pub const fn speech_voices(mut self, enabled: bool) -> Self {
        self.speech_voices = enabled;
        self
    }

    /// Enables or disables `navigator.doNotTrack`, `pdfViewerEnabled`, and `connection` spoofing.
    #[must_use]
    pub const fn navigator_extras(mut self, enabled: bool) -> Self {
        self.navigator_extras = enabled;
        self
    }

    /// Enables or disables `window.matchMedia()` CSS media query spoofing.
    #[must_use]
    pub const fn css_media_queries(mut self, enabled: bool) -> Self {
        self.css_media_queries = enabled;
        self
    }

    /// Enables or disables deterministic `performance.now()` timing jitter.
    #[must_use]
    pub const fn performance_jitter(mut self, enabled: bool) -> Self {
        self.performance_jitter = enabled;
        self
    }

    /// Enables or disables `Worker` / `SharedWorker` navigator consistency spoofing.
    #[must_use]
    pub const fn worker_spoofing(mut self, enabled: bool) -> Self {
        self.worker_spoofing = enabled;
        self
    }

    /// Enables or disables font enumeration and `measureText` spoofing.
    #[must_use]
    pub const fn fonts(mut self, enabled: bool) -> Self {
        self.fonts = enabled;
        self
    }

    /// Enables or disables `Intl` timezone and locale consistency.
    #[must_use]
    pub const fn intl_timezone(mut self, enabled: bool) -> Self {
        self.intl_timezone = enabled;
        self
    }

    /// Enables or disables `RTCPeerConnection` host ICE candidate filtering.
    #[must_use]
    pub const fn webrtc_guard(mut self, enabled: bool) -> Self {
        self.webrtc_guard = enabled;
        self
    }

    /// Enables or disables `SVGTextContentElement` and `SVGGraphicsElement` sub-pixel noise.
    #[must_use]
    pub const fn svg_noise(mut self, enabled: bool) -> Self {
        self.svg_noise = enabled;
        self
    }

    /// Enables or disables `window.outerWidth`/`outerHeight` geometry coherence.
    #[must_use]
    pub const fn window_geometry(mut self, enabled: bool) -> Self {
        self.window_geometry = enabled;
        self
    }

    /// Enables or disables `navigator.storage.estimate()` incognito/headless quota masking.
    #[must_use]
    pub const fn storage_quota(mut self, enabled: bool) -> Self {
        self.storage_quota = enabled;
        self
    }

    /// Enables or disables `navigator.getGamepads()` and hardware API alignment.
    #[must_use]
    pub const fn hardware_apis(mut self, enabled: bool) -> Self {
        self.hardware_apis = enabled;
        self
    }

    /// Enables or disables `document.visibilityState` / `document.hidden` foreground masking.
    #[must_use]
    pub const fn visibility_guard(mut self, enabled: bool) -> Self {
        self.visibility_guard = enabled;
        self
    }

    /// Enables or disables `console.debug` `Runtime.stack.access` canary guard.
    #[must_use]
    pub const fn console_debug_guard(mut self, enabled: bool) -> Self {
        self.console_debug_guard = enabled;
        self
    }

    /// Enables or disables `MouseEvent.prototype.screenX`/`screenY` coordinate alignment.
    #[must_use]
    pub const fn mouse_coord_guard(mut self, enabled: bool) -> Self {
        self.mouse_coord_guard = enabled;
        self
    }

    /// Enables or disables media codec (`canPlayType` / `MediaSource.isTypeSupported`) spoofing.
    #[must_use]
    pub const fn codec_support(mut self, enabled: bool) -> Self {
        self.codec_support = enabled;
        self
    }

    /// Enables or disables DST-aware `Date.prototype.getTimezoneOffset()` alignment.
    #[must_use]
    pub const fn timezone_offset(mut self, enabled: bool) -> Self {
        self.timezone_offset = enabled;
        self
    }

    /// Enables or disables `about:blank` / `srcdoc` iframe sandbox propagation.
    #[must_use]
    pub const fn iframe_srcdoc_guard(mut self, enabled: bool) -> Self {
        self.iframe_srcdoc_guard = enabled;
        self
    }

    /// Enables or disables `window.history.length` fresh-session masking.
    #[must_use]
    pub const fn history_length_guard(mut self, enabled: bool) -> Self {
        self.history_length_guard = enabled;
        self
    }

    /// Enables or disables `HTMLCanvasElement.toBlob` / `OffscreenCanvas.convertToBlob` noise.
    #[must_use]
    pub const fn canvas_toblob_guard(mut self, enabled: bool) -> Self {
        self.canvas_toblob_guard = enabled;
        self
    }

    /// Enables or disables `WebGL` shader precision format alignment.
    #[must_use]
    pub const fn webgl_shader_precision(mut self, enabled: bool) -> Self {
        self.webgl_shader_precision = enabled;
        self
    }

    /// Enables or disables `navigator.mediaCapabilities.decodingInfo()` spoofing.
    #[must_use]
    pub const fn media_capabilities(mut self, enabled: bool) -> Self {
        self.media_capabilities = enabled;
        self
    }

    /// Enables or disables `navigator.keyboard.getLayoutMap()` spoofing.
    #[must_use]
    pub const fn keyboard_layout(mut self, enabled: bool) -> Self {
        self.keyboard_layout = enabled;
        self
    }

    /// Enables or disables `navigator.clipboard` consistency guard.
    #[must_use]
    pub const fn clipboard_guard(mut self, enabled: bool) -> Self {
        self.clipboard_guard = enabled;
        self
    }

    /// Enables or disables `document.fullscreenEnabled` consistency guard.
    #[must_use]
    pub const fn fullscreen_guard(mut self, enabled: bool) -> Self {
        self.fullscreen_guard = enabled;
        self
    }

    /// Enables or disables `matchMedia` pointer/hover capability alignment.
    #[must_use]
    pub const fn pointer_capabilities(mut self, enabled: bool) -> Self {
        self.pointer_capabilities = enabled;
        self
    }

    /// Enables or disables `navigator.sendBeacon` telemetry neutralization.
    #[must_use]
    pub const fn beacon_guard(mut self, enabled: bool) -> Self {
        self.beacon_guard = enabled;
        self
    }
}
