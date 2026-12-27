//! Synchronous, event-loop-free `rune-psychoscript` VM wrapper with strict step/memory budgets.

use std::collections::BTreeMap;

use rune_psychoscript::psychoscript::{Clock, Diagnostic, DiagnosticKind, Limits};
use rune_psychoscript::{Data, FnHandle, Session, Val, ValHandle};

use crate::PluginError;

/// Maximum VM steps permitted per synchronous `terminal-hover` evaluation (60+ fps budget).
pub const TERMINAL_HOVER_MAX_STEPS: u64 = 25_000;
/// Maximum thread-CPU slice (ms) permitted per synchronous `terminal-hover` evaluation.
pub const TERMINAL_HOVER_SLICE_MS: u64 = 5;

/// Execution sandbox limits applied to every synchronous plugin invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmLimits {
    pub max_steps: u64,
    pub slice_ms: u64,
    pub max_heap_bytes: usize,
    pub max_source_bytes: usize,
}

impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_steps: 100_000,
            slice_ms: 25,
            max_heap_bytes: 8 * 1024 * 1024,
            max_source_bytes: 512 * 1024,
        }
    }
}

impl VmLimits {
    /// Tight microsecond-scale budget applied to `terminal-hover` recognizers so mouse movement
    /// stays responsive at 60+ fps even under buggy third-party scripts.
    pub fn for_terminal_hover(self) -> Self {
        Self {
            max_steps: self.max_steps.min(TERMINAL_HOVER_MAX_STEPS),
            slice_ms: self.slice_ms.min(TERMINAL_HOVER_SLICE_MS),
            ..self
        }
    }

    fn to_psychoscript_limits(self) -> Limits {
        Limits {
            clock: Clock::ThreadCpu,
            max_steps: Some(self.max_steps.max(1)),
            slice_ms: Some(self.slice_ms.max(1)),
            max_heap_bytes: Some(self.max_heap_bytes.max(64 * 1024) as u64),
            max_source_bytes: Some(self.max_source_bytes.max(1024)),
            max_value_depth: Some(64),
            ..Default::default()
        }
    }
}

/// One isolated, synchronous, event-loop-free Psychoscript plugin VM.
///
/// Reusable across `danger-guard` (M4 #15) and downstream `log-highlighter` / `auto-expect` (#17).
pub struct SyncPluginVm {
    module_name: String,
    session: Session,
    exports: ValHandle,
    pinned_fns: BTreeMap<String, FnHandle>,
}

impl std::fmt::Debug for SyncPluginVm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncPluginVm")
            .field("module_name", &self.module_name)
            .field("fatal", &self.session.is_fatal())
            .field("exports", &self.pinned_fns.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SyncPluginVm {
    /// Compiles and evaluates a CommonJS Psychoscript plugin module (`module.exports = { ... }`)
    /// under strict step/CPU/heap limits and verifies that all `required_exports` are callable.
    pub fn load(
        module_name: impl Into<String>,
        source: &str,
        limits: VmLimits,
        required_exports: &[&str],
    ) -> Result<Self, PluginError> {
        Self::load_with_optional_exports(module_name, source, limits, required_exports, &[])
    }

    /// Compiles and evaluates a CommonJS Psychoscript plugin module (`module.exports = { ... }`)
    /// under strict step/CPU/heap limits, requiring all `required_exports` to be functions and
    /// additionally pinning any present callable `optional_exports` inside the same isolated VM.
    pub fn load_with_optional_exports(
        module_name: impl Into<String>,
        source: &str,
        limits: VmLimits,
        required_exports: &[&str],
        optional_exports: &[&str],
    ) -> Result<Self, PluginError> {
        let module_name = module_name.into();
        let mut session =
            Session::start(limits.to_psychoscript_limits()).map_err(map_diagnostic)?;

        // Wrap CommonJS plugin source into an immediately callable factory with no timers/event loop.
        let wrapped =
            format!("(function(module, exports) {{\n{source}\n;return module.exports;\n}})");

        let (exports, pinned_fns) = session
            .with_ctx(
                |ctx| -> Result<(ValHandle, BTreeMap<String, FnHandle>), PluginError> {
                    let factory = ctx
                        .eval_module(&wrapped, &module_name)
                        .map_err(|err| map_js_val_error(ctx.is_fatal(), ctx.format_val(err)))?;
                    if !ctx.is_fn(factory) {
                        return Err(PluginError::CompileError(format!(
                            "plugin `{module_name}` wrapper did not produce a factory function"
                        )));
                    }

                    let module_obj = ctx.new_object(1);
                    let exports_obj = ctx.new_object(4);
                    ctx.obj_set_str(module_obj, "exports", exports_obj);

                    let exported = ctx
                        .call_fn_val(factory, Val::UNDEFINED, &[module_obj, exports_obj])
                        .map_err(|err| map_js_val_error(ctx.is_fatal(), ctx.format_val(err)))?;
                    if !ctx.is_object(exported) {
                        return Err(PluginError::InvalidExports(format!(
                            "plugin `{module_name}` must export an object via module.exports"
                        )));
                    }

                    let mut pinned = BTreeMap::new();
                    for &fn_name in required_exports {
                        if pinned.contains_key(fn_name) {
                            continue;
                        }
                        let val = ctx.obj_get_str(exported, fn_name).ok_or_else(|| {
                            PluginError::InvalidExports(format!(
                                "plugin `{module_name}` missing required export `{fn_name}`"
                            ))
                        })?;
                        let handle = ctx.pin_fn(val).ok_or_else(|| {
                            PluginError::InvalidExports(format!(
                                "plugin `{module_name}` export `{fn_name}` must be a function"
                            ))
                        })?;
                        pinned.insert(fn_name.to_owned(), handle);
                    }

                    for &fn_name in optional_exports {
                        if pinned.contains_key(fn_name) {
                            continue;
                        }
                        let Some(val) = ctx.obj_get_str(exported, fn_name) else {
                            continue;
                        };
                        if val.is_undefined() || val.is_null() {
                            continue;
                        }
                        let handle = ctx.pin_fn(val).ok_or_else(|| {
                            PluginError::InvalidExports(format!(
                                "plugin `{module_name}` export `{fn_name}` must be a function"
                            ))
                        })?;
                        pinned.insert(fn_name.to_owned(), handle);
                    }

                    let exports_handle = ctx.pin_val(exported);
                    Ok((exports_handle, pinned))
                },
            )
            .map_err(map_diagnostic)??;

        Ok(Self {
            module_name,
            session,
            exports,
            pinned_fns,
        })
    }

    /// Returns `true` if `fn_name` was pinned as a callable export on this VM.
    pub fn has_export(&self, fn_name: &str) -> bool {
        self.pinned_fns.contains_key(fn_name)
    }

    /// Logical module name attached to this isolated VM for diagnostics.
    pub fn module_name(&self) -> &str {
        &self.module_name
    }

    /// Calls a pinned exported function synchronously with `arg`, bounded by this VM's `max_steps`
    /// and `slice_ms` limits, and returns its decoded [`Data`] value.
    pub fn call_export_data(&mut self, fn_name: &str, arg: &Data) -> Result<Data, PluginError> {
        if self.session.is_fatal() {
            return Err(PluginError::ExecutionBudgetExceeded(format!(
                "plugin `{}` VM was terminated by a previous execution budget violation",
                self.module_name
            )));
        }
        let fn_handle = *self.pinned_fns.get(fn_name).ok_or_else(|| {
            PluginError::InvalidExports(format!(
                "plugin `{}` has no pinned export `{fn_name}`",
                self.module_name
            ))
        })?;
        let exports = self.exports;

        self.session
            .with_ctx(|ctx| -> Result<Data, PluginError> {
                let func = ctx.get_fn(fn_handle);
                let this_val = ctx.get_val(exports);
                let js_arg = arg.to_val(ctx);
                let out = ctx
                    .call_fn_val(func, this_val, &[js_arg])
                    .map_err(|err| map_js_val_error(ctx.is_fatal(), ctx.format_val(err)))?;
                Ok(Data::from_val(ctx, out))
            })
            .map_err(map_diagnostic)?
    }

    pub fn is_fatal(&self) -> bool {
        self.session.is_fatal()
    }
}

fn map_js_val_error(is_fatal: bool, message: String) -> PluginError {
    if is_fatal
        || message.contains("StepExceeded")
        || message.contains("step") && message.contains("limit")
        || message.contains("SliceExceeded")
        || message.contains("MemoryLimitExceeded")
    {
        PluginError::ExecutionBudgetExceeded(message)
    } else {
        PluginError::RuntimeError(message)
    }
}

fn map_diagnostic(diag: Diagnostic) -> PluginError {
    let msg = diag.message_lossy();
    match diag.kind {
        DiagnosticKind::StepExceeded
        | DiagnosticKind::SliceExceeded
        | DiagnosticKind::TimeoutExceeded
        | DiagnosticKind::MemoryLimitExceeded
        | DiagnosticKind::ObjectLimitExceeded
        | DiagnosticKind::StringLimitExceeded
        | DiagnosticKind::ResultLimitExceeded => {
            PluginError::ExecutionBudgetExceeded(format!("{}: {msg}", diag.kind))
        }
        DiagnosticKind::ParseError | DiagnosticKind::UnsupportedSyntax => {
            PluginError::CompileError(format!("{}: {msg}", diag.kind))
        }
        _ => PluginError::RuntimeError(format!("{}: {msg}", diag.kind)),
    }
}
