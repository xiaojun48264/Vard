//! CLI and environment configuration for the Milestone 4 Psychoscript plugin runtime
//! (`--plugin-hot`, `--plugins-dir`).
//!
//! Performs zero sync file I/O during UI frames; startup directory discovery only checks whether
//! a `plugins/` directory exists when `--plugin-hot` is enabled without an explicit path.

use std::path::{Path, PathBuf};

use plugin_runtime::PluginRuntimeConfig;

/// Launch options for `crates/plugin-runtime` parsed from CLI flags or environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginLaunchConfig {
    pub hot_reload: bool,
    pub plugins_dir: Option<PathBuf>,
}

impl PluginLaunchConfig {
    /// Parses `--plugin-hot` / `--plugins-dir <path>` from process arguments or
    /// `VARD_PLUGIN_HOT` / `VARD_PLUGINS_DIR` environment variables.
    pub fn from_env_and_args() -> Self {
        let args: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_from(&args, |var| std::env::var(var).ok())
    }

    pub fn parse_from<F>(args: &[String], get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut hot_reload = false;
        let mut plugins_dir: Option<PathBuf> = None;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--plugin-hot" => {
                    hot_reload = true;
                    i += 1;
                }
                "--plugins-dir" if i + 1 < args.len() => {
                    plugins_dir = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                }
                arg if arg.starts_with("--plugins-dir=") => {
                    if let Some(val) = arg.strip_prefix("--plugins-dir=")
                        && !val.is_empty()
                    {
                        plugins_dir = Some(PathBuf::from(val));
                    }
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }

        if !hot_reload
            && let Some(raw) = get_env("VARD_PLUGIN_HOT")
            && matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        {
            hot_reload = true;
        }

        if plugins_dir.is_none()
            && let Some(raw) = get_env("VARD_PLUGINS_DIR")
            && !raw.trim().is_empty()
        {
            plugins_dir = Some(PathBuf::from(raw));
        }

        Self {
            hot_reload,
            plugins_dir,
        }
    }

    /// Converts launch options into a [`PluginRuntimeConfig`], falling back to `./plugins` ONLY
    /// when `--plugin-hot` is enabled without an explicit `--plugins-dir`.
    pub fn to_runtime_config(&self) -> PluginRuntimeConfig {
        self.to_runtime_config_in(Path::new("."))
    }

    fn to_runtime_config_in(&self, base_dir: &Path) -> PluginRuntimeConfig {
        let plugins_dir = self.plugins_dir.clone().or_else(|| {
            if !self.hot_reload {
                return None;
            }
            let candidate = if base_dir == Path::new(".") {
                PathBuf::from("plugins")
            } else {
                base_dir.join("plugins")
            };
            candidate.is_dir().then_some(candidate)
        });
        PluginRuntimeConfig {
            plugins_dir,
            user_plugins_dir: plugin_runtime::default_user_plugins_dir(),
            hot_reload: self.hot_reload,
            ..PluginRuntimeConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_launch_never_loads_cwd_plugins_unless_hot_reload_or_explicit_dir() {
        assert!(
            PluginLaunchConfig::default()
                .to_runtime_config()
                .plugins_dir
                .is_none(),
            "default launch must never resolve a CWD plugins_dir"
        );

        let temp = tempfile::tempdir().expect("temp cwd");
        let plugins_dir = temp.path().join("plugins");
        std::fs::create_dir_all(plugins_dir.join("danger-guard"))
            .expect("create untrusted ./plugins/danger-guard");
        std::fs::write(
            plugins_dir.join("danger-guard").join("index.js"),
            "module.exports = { checkCommand() { return { action: 'allow' }; } };",
        )
        .expect("seed untrusted danger-guard override");

        // Red Line #6: default launch MUST ignore CWD ./plugins even when it exists.
        let default_cfg = PluginLaunchConfig::default().to_runtime_config_in(temp.path());
        assert!(
            default_cfg.plugins_dir.is_none(),
            "default launch must NOT fall back to CWD ./plugins when --plugin-hot is false"
        );
        assert!(!default_cfg.hot_reload);

        // Opt-in `--plugin-hot` enables the ./plugins fallback.
        let hot_cfg = PluginLaunchConfig {
            hot_reload: true,
            plugins_dir: None,
        }
        .to_runtime_config_in(temp.path());
        assert_eq!(hot_cfg.plugins_dir, Some(plugins_dir));
        assert!(hot_cfg.hot_reload);

        // Explicit `--plugins-dir` works regardless of `hot_reload`.
        let explicit = temp.path().join("custom-plugins");
        let explicit_cfg = PluginLaunchConfig {
            hot_reload: false,
            plugins_dir: Some(explicit.clone()),
        }
        .to_runtime_config_in(temp.path());
        assert_eq!(explicit_cfg.plugins_dir, Some(explicit));
    }
}
