# Pluggable Plugin Manifest Schema and SHA-256 TOFU Trust Model

Vard's initial Psychoscript runtime hardcoded three built-in plugin slots (`danger-guard`, `log-highlighter`, `auto-expect`), which cannot scale safely to third-party scripts dropped on disk. Vard therefore discovers external plugins strictly off the UI thread from `~/.vard/plugins/<id>/plugin.json` (and opt-in `--plugins-dir` / `--plugin-hot` directories) using a validated versioned manifest (`api_version: 1`, safe relative `entry` inside the plugin directory, declared capabilities `danger-guard`, `log-highlighter`, `auto-expect`, `commands`, `terminal-hover`, `host-provider`, and ordering `priority`). Every external plugin is locked by a Trust-On-First-Use (TOFU) SHA-256 digest over `"vard-plugin-v1\0" || plugin.json || "\0" || entry_script` together with its approved capability set persisted in the encrypted **Vault**; newly discovered, modified, or capability-escalated plugins enter quarantine (`PendingTrust` or `ModifiedNeedsReapproval`) and are never compiled or executed until explicitly approved by the user. All external scripts run inside bounded `SyncPluginVm` sandboxes and can never disable or downgrade built-in **Danger Guard** floor protection, auto-execute **Pane** commands without human confirmation, or read **Vault** secrets.

## Considered Options

- **Auto-load all scripts found in `~/.vard/plugins/`**: Zero approval friction, but allows silent local privilege escalation or supply-chain tampering of terminal hooks on startup.
- **Mandatory asymmetric code signing with a central registry**: Provides strong provenance, but blocks local operator-authored rule packs and air-gapped enterprise workflows.

## Consequences

- All directory scanning, manifest validation, and SHA-256 hashing run on the background `vard-plugin-hot` thread over bounded channels so the Rune UI thread performs zero synchronous disk I/O.
- Any modification to an approved plugin's `plugin.json` or entry script, or any unapproved capability addition, immediately invalidates its trust lock and quarantines the plugin until the user reviews the new SHA-256 digest and re-approves.
- External plugins cannot shadow reserved built-in IDs in `~/.vard/plugins/`, built-in **Danger Guard** rules remain an unbypassable safety floor, and **Vault** credentials stay isolated outside every plugin context.
