//! An ordered collection of [`EvasionProvider`]s.

use std::fmt::Write as _;
use std::sync::LazyLock;

use super::EvasionProvider;
use super::builtin;
use super::context::EvasionContext;
use crate::identity::fingerprint::{Fingerprint, OsType};

const BOOTSTRAP_SCRIPT_CAPACITY_BYTES: usize = 32 * 1024;

/// An ordered collection of [`EvasionProvider`]s.
#[derive(Default)]
pub struct EvasionRegistry {
    providers: Vec<Box<dyn EvasionProvider>>,
}

impl std::fmt::Debug for EvasionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvasionRegistry")
            .field("providers", &self.provider_names())
            .finish()
    }
}

impl EvasionRegistry {
    /// Creates an empty registry.
    pub fn empty() -> Self {
        Self {
            providers: Vec::new(),
        }
    }

    /// Registers a provider in priority order (preserving insertion order for ties) and returns
    /// `&mut self` for chaining.
    pub fn register_provider(&mut self, provider: Box<dyn EvasionProvider>) -> &mut Self {
        let priority = provider.priority();
        let index = self
            .providers
            .partition_point(|existing| existing.priority() <= priority);
        self.providers.insert(index, provider);
        self
    }

    /// Returns all registered providers sorted by ascending priority (ties keep
    /// insertion order, since insertion is stable).
    pub fn ordered(&self) -> Vec<&dyn EvasionProvider> {
        self.providers
            .iter()
            .map(|provider| provider.as_ref())
            .collect()
    }

    /// Returns the names of every registered provider, ordered by priority.
    pub fn provider_names(&self) -> Vec<String> {
        self.ordered()
            .into_iter()
            .map(|p| p.name().to_owned())
            .collect()
    }

    /// Returns the names of providers that apply to the given fingerprint.
    pub fn applicable_names(&self, fingerprint: &Fingerprint) -> Vec<String> {
        self.ordered()
            .into_iter()
            .filter(|p| p.applies(fingerprint))
            .map(|p| p.name().to_owned())
            .collect()
    }

    /// Returns `(name, script)` pairs for every applicable provider that emits a
    /// snippet, in execution order.
    pub fn scripts(&self, ctx: &EvasionContext) -> Vec<(String, String)> {
        self.ordered()
            .into_iter()
            .filter(|p| p.applies(ctx.fingerprint))
            .filter_map(|p| p.script(ctx).map(|s| (p.name().to_owned(), s)))
            .collect()
    }

    /// Assembles a single IIFE bootstrap script from all applicable providers.
    ///
    /// The providers' snippets are copied in unchanged, one after another, in
    /// priority order. The script declares the `__sb` variable that
    /// [`SB_PREAMBLE`](super::SB_PREAMBLE) looks for in its own scope, so the assembly adds nothing
    /// to the page's global object.
    pub fn bootstrap(&self, ctx: &EvasionContext<'_>) -> String {
        self.bootstrap_filtered(ctx, |_| true)
    }

    /// Assembles a single IIFE bootstrap script from applicable providers whose
    /// [`EvasionProvider::name`] passes `allow`.
    pub fn bootstrap_filtered(
        &self,
        ctx: &EvasionContext<'_>,
        allow: impl Fn(&str) -> bool,
    ) -> String {
        self.assemble_iife(ctx, BOOTSTRAP_SCRIPT_CAPACITY_BYTES, allow, |provider| {
            provider.script(ctx)
        })
    }

    /// Assembles a `WorkerGlobalScope`-safe bootstrap script (no `window` or `document`
    /// references) from all applicable providers that supply a worker snippet.
    #[must_use]
    pub fn worker_bootstrap(&self, ctx: &EvasionContext<'_>) -> String {
        self.worker_bootstrap_filtered(ctx, |_| true)
    }

    /// Assembles a `WorkerGlobalScope`-safe bootstrap script from applicable providers whose
    /// [`EvasionProvider::name`] passes `allow`.
    #[must_use]
    pub fn worker_bootstrap_filtered(
        &self,
        ctx: &EvasionContext<'_>,
        allow: impl Fn(&str) -> bool,
    ) -> String {
        const WORKER_SCRIPT_CAPACITY_BYTES: usize = 8 * 1024;
        self.assemble_iife(ctx, WORKER_SCRIPT_CAPACITY_BYTES, allow, |provider| {
            provider.worker_script(ctx)
        })
    }

    fn assemble_iife(
        &self,
        ctx: &EvasionContext<'_>,
        capacity: usize,
        allow: impl Fn(&str) -> bool,
        render: impl Fn(&dyn EvasionProvider) -> Option<String>,
    ) -> String {
        let mut out = String::with_capacity(capacity);
        out.push_str("(() => {\n  'use strict';\n  let __sb;\n");
        for provider in &self.providers {
            if !allow(provider.name()) || !provider.applies(ctx.fingerprint) {
                continue;
            }
            let Some(script) = render(provider.as_ref()) else {
                continue;
            };
            if ctx.config.annotate {
                let _ = writeln!(out, "// provider: {}", provider.name());
            }
            if ctx.config.isolate_failures {
                out.push_str("try {\n");
                out.push_str(&script);
                out.push_str("\n} catch (e) {}\n");
            } else {
                out.push_str(&script);
                out.push('\n');
            }
        }
        out.push_str("})();");
        out
    }
}

/// Returns a registry populated with every built-in provider.
pub fn default_registry() -> EvasionRegistry {
    let mut registry = EvasionRegistry::empty();
    for provider in builtin::all() {
        registry.register_provider(provider);
    }
    registry
}

/// The built-in providers [`session_registry`] leaves out, by
/// [`name`](EvasionProvider::name).
///
/// Chrome already has `navigator.plugins`, `navigator.mimeTypes` and
/// `navigator.connection`, and answers for them itself, so a replaced getter
/// is one more thing a page can find and a real Chrome does not have.
pub const SESSION_OMITTED_PROVIDERS: [&str; 2] = ["plugins", "connection"];

/// Returns the registry for a browser session that drives a real Chrome.
///
/// It is [`default_registry`] without the providers named in
/// [`SESSION_OMITTED_PROVIDERS`]: the assembled script never mentions
/// `plugins`, `mimeTypes`, `pdfViewerEnabled` or `connection`, so the browser's
/// own lists, PDF viewer flag and network information are what a page reads.
/// [`default_registry`] is unchanged, for callers that want those spoofs, such
/// as a browser that really lacks them.
///
/// # Examples
///
/// ```rust
/// use seleniumbase_rs_stealth::identity::fingerprint::Fingerprint;
/// use seleniumbase_rs_stealth::client::providers::{session_registry, EvasionContext};
///
/// let fp = Fingerprint::windows_desktop();
/// let script = session_registry().bootstrap(&EvasionContext::new(&fp));
/// assert!(script.contains("webdriver"));
/// assert!(!script.contains("mimeTypes"));
/// ```
#[must_use]
pub fn session_registry() -> EvasionRegistry {
    let mut registry = EvasionRegistry::empty();
    for provider in builtin::all() {
        if !SESSION_OMITTED_PROVIDERS.contains(&provider.name()) {
            registry.register_provider(provider);
        }
    }
    registry
}

static DEFAULT_REGISTRY: LazyLock<EvasionRegistry> = LazyLock::new(default_registry);

/// Returns the cached, pre-sorted registry containing all built-in providers.
#[must_use]
pub(crate) fn cached_default_registry() -> &'static EvasionRegistry {
    &DEFAULT_REGISTRY
}

/// Returns `true` when `provider_name` should be omitted for a real-Chrome CDP session
/// emulating `fp`, letting Chrome supply its own native values.
///
/// Desktop Chromium personas omit `plugins` and omit `connection` unless explicitly
/// configured or disabled (`Spoof::Off`). Mobile Chromium personas keep `plugins`
/// active so they do not leak desktop PDF plugins, and non-Chromium or iOS personas
/// keep both active so Chrome's plugins and `navigator.connection` are masked.
#[must_use]
pub(crate) fn omit_for_session(fp: &Fingerprint, provider_name: &str) -> bool {
    let is_chromium = fp.browser_type().is_chromium();
    let os = fp.os_type();
    match provider_name {
        "plugins" => is_chromium && !os.is_mobile(),
        "connection" => {
            is_chromium
                && os != OsType::Ios
                && !fp.connection().is_off()
                && !fp.has_explicit_connection()
        }
        _ => false,
    }
}
