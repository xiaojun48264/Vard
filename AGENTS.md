# Vard

Native, GPU-accelerated cross-platform SSH workstation (Rust Edition 2024 + `anomalyco/rune` + `libghostty-vt` + `russh`) focused on low-latency terminal rendering, multiplexed connection resilience, and production safety.

## Source of Truth

Read before designing, editing, or reviewing code in the matching area:

- **`docs/architecture.md`**: Module boundaries, concurrency domains, interface contracts, and the 4-phase tick loop. Read before changing crate boundaries, threading, or host traits.
- **`docs/ui-design-spec.md`**: Visual tokens, Style A brand identity, `1140×740` flush layout, modal/scrim rules, square blue switches, context menus, and Chinese copy standards. Read before changing views, icons, modals, or UI text.
- **`GLOSSARY.md`**: Canonical domain vocabulary (`Host`, `Environment`, `Vault`, `Jump Chain`, `Transport Session`, `Channel`, `Tunnel`, `Tab`, `Pane`, `Danger Guard`, `Snippet`). Use exact terms in code, issues, and tests.
- **`docs/adr/`**: Irreversible trade-offs (`0001` VT Worker exclusive `Terminal` + `RenderSnapshot`, `0002` Vault source of truth + managed `vard.conf`, `0003` flat Tier-2 crates + narrow `&mut dyn *Host` seams, `0004` hybrid `Danger Guard` + alternate-screen layering, `0005` OS keyring DEK + `Argon2id` fallback, `0006` pluggable plugin manifest + SHA-256 TOFU trust lock). Read before touching any affected subsystem; flag conflicts explicitly.
- **`CODING_STANDARDS.md`**: Review-time checklist for non-mechanical judgement calls (tick purity, async lifecycle, atomicity, secret zeroization, SessionPool scoping). Read during `code-review`.

## Architecture Red Lines & Enforcement

| Rule | Scope | Enforcement |
| :--- | :--- | :--- |
| **1. Flat Tier 2** (`ADR-0003`) | Zero horizontal Cargo deps across `features/*`; private per-feature UI state; cross-feature work via `app-kernel` + `AppCommand` | `architecture_boundaries_seams.rs`, `scripts/verify-v1.ps1` |
| **2. Dynamic Host Seams** (`ADR-0003`) | Call host capabilities from features only through `&mut dyn *Host` trait objects in `app-kernel` | `CODING_STANDARDS.md`, `code-review` |
| **3. Bounded Backpressure** | Transfer `russh` output over bounded channels (`64 × 16 KiB`); zero unbounded channels in production sources | `architecture_boundaries_seams.rs`, `ssh-core` `backpressure_seams` |
| **4. Non-Blocking UI & Safe VT Ownership** (`ADR-0001`) | Zero sync I/O, KDF, keyring IPC, `blocking_send`, or `block_on` on the Rune UI thread; `vt-core` has zero `russh` deps and exclusive `!Send` `Terminal` | `architecture_boundaries_seams.rs`, `Cargo.toml` lints, `CODING_STANDARDS.md` |
| **5. Lossless Terminal Input** | Pass all key and mouse events to the remote PTY while a terminal `Pane` has focus unless whitelisted in `Bind` with `takes_from_pane = true` | `app-kernel` bind tests, `headless_smoke` |
| **6. Human-Gated High-Risk Operations** (`ADR-0004`) | Route dangerous commands, pastes, multi-line IME, and `Snippet` broadcasts through `Danger Guard` confirmation; never auto-execute | `danger_guard_seams`, `v1_headless_regression_seams`, `CODING_STANDARDS.md` |
| **7. Host Key & Config Safety** (`ADR-0002`) | Verify `~/.ssh/known_hosts` (TOFU on unknown, hard-block on mismatch/revoked); treat `~/.ssh/config` read-only and export only to `~/.ssh/config.d/vard.conf` | `known_hosts_seams`, `vault-core` tests, `CODING_STANDARDS.md` |
| **8. Consolidated Test Binaries** | Exact 15 workspace crates (no `apps/web/`); add desktop and SSH integration tests under `tests/suites/`, never new top-level `tests/*.rs` binaries | `architecture_boundaries_seams.rs` |
| **9. UI Consistency & GUI Subsystem** | Use `app_kit::square_switch` for toggles, Simplified Chinese copy free of internal jargon (`ADR-000*`, `libghostty-vt`, `SessionPool`), and `windows_subsystem = "windows"` on desktop entry points | `architecture_boundaries_seams.rs`, `docs/ui-design-spec.md` |

## Development & Verification

- **Fast Inner Loop**: Use `.\scripts\dev.ps1` (`check`, `test`, `ssh-test`, `headless <scene>`, `run`, `setup-hooks`) for 1–6 s iteration via single-DLL linking (`vard-desktop-thin.exe` -> `vard_desktop.dll`) instead of full workspace rebuilds.
- **Pre-Commit Guardrail**: `.githooks/pre-commit` (activated via `.\scripts\dev.ps1 setup-hooks`) enforces staged `rustfmt`, consolidated test paths, `architecture_boundaries_seams`, and `cargo check --workspace --all-targets`.
- **Environment Gotchas (Windows)**:
  - Cargo caches live under `$env:CARGO_HOME` (not `$env:USERPROFILE\.cargo`); query `cargo metadata` or `$env:CARGO_HOME` when inspecting `rune` or `russh` sources.
  - `.cargo/config.toml` sets `target-dir = "H:/cargo-target/Vard"` and `linker = "rust-lld"`.
  - Both desktop executables use `windows_subsystem = "windows"`; pipe CLI or headless runs through `| Out-Host` in PowerShell 5.1 to wait for exit and capture stdout.
- **Seam-First Behavioral Tests**: Test observable behavior across high-level seams (`docs/architecture.md` §8): in-process `russh::server` for `ssh-core`/`sftp-core`, raw byte streams -> `RenderSnapshot` for `vt-core`, in-memory `SecretStore` + `TempDir` for `vault-core`, Fake `*Host` 4-phase tick tests for features, and Rune headless (`--snap` / `--tree` / `--script`) plus visual PNG inspection for UI changes.
- **Verification Gate** (must pass before completing any ticket):
  1. `cargo fmt --all -- --check`
  2. `cargo check --workspace --all-targets`
  3. `cargo clippy --workspace --all-targets -- -D warnings`
  4. `cargo test --workspace` (runs `architecture_boundaries_seams.rs` automatically)
  5. Run `.\scripts\verify-v1.ps1` for milestone sign-off or thin-launcher / headless regression changes.

## Issue Workflow (GitHub Issues)

Follow `docs/agents/issue-tracker.md` for `gh` CLI commands:

1. **Pick from the Frontier**: Query open `ready-for-agent` sub-issues under the active parent spec with `issue_dependencies_summary.blocked_by == 0` and no assignee.
2. **Load Context**: Read the ticket, its parent spec, and the relevant Source of Truth docs above.
3. **Claim**: Assign the ticket (`gh issue edit <n> --add-assignee @me`) before editing; keep changes scoped strictly to the ticket.
4. **Verify**: Pass the Verification Gate above and satisfy every checkbox in the ticket's acceptance criteria.
5. **Close**: Post a concise verification summary via `gh issue comment <n>`, then close via `gh issue close <n>`. Keep the parent spec open until all sub-issues complete.

## Agent skills

- **Project skills**: Discoverable under `.agents/skills/` (`rune-ui-patterns`, `vard-dev-verify`, `vard-parallel-spec`).
- **Issue tracker**: GitHub Issues (`xiaojun48264/Vard`) via `gh` CLI. See `docs/agents/issue-tracker.md`.
- **Triage labels**: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.
- **Domain docs**: Single-context repo (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.
