# Vard

Native, GPU-accelerated cross-platform SSH workstation (Rust Edition 2024 + `anomalyco/rune` + `libghostty-vt` + `russh`) focused on low-latency terminal rendering, multiplexed connection resilience, and production safety.

## Source of Truth

Read before designing, editing, or reviewing code in the relevant area:

- **`docs/architecture.md`**: Workspace layout, execution domains, interface contracts, 4-phase tick loop, and Milestone 1–4 roadmap. Read before changing module boundaries, concurrency, or milestone scope.
- **`GLOSSARY.md`**: Canonical domain vocabulary (`Host`, `Environment`, `Vault`, `Jump Chain`, `Transport Session`, `Channel`, `Tunnel`, `Tab`, `Pane`, `Danger Guard`, `Snippet`). Use exact terms in code, issues, and tests.
- **`docs/adr/`**: Irreversible trade-offs (`0001` VT Worker exclusive `Terminal` + `RenderSnapshot`, `0002` Vault source of truth + managed `vard.conf`, `0003` flat Tier-2 crates + narrow `&mut dyn *Host` seams, `0004` hybrid `Danger Guard` + alternate-screen layering, `0005` OS keyring DEK + `Argon2id` fallback). Read before touching any affected subsystem; flag conflicts explicitly instead of overriding silently.

## Architecture Red Lines

Enforce on every change (details in `docs/architecture.md` §2):

1. **Flat Tier 2**: Keep `features/*` horizontally independent with private per-feature UI state; coordinate cross-feature work via `app-kernel` projections and `AppCommand` (`ADR-0003`).
2. **Dynamic Host Seams**: Call host capabilities from features only through `&mut dyn *Host` trait objects in `app-kernel` (`ADR-0003`).
3. **Bounded Backpressure**: Transfer `russh` output to each `Pane`'s VT Worker exclusively over a bounded channel (`64 × 16 KB`) so SSH2 `WINDOW_ADJUST` applies end-to-end backpressure.
4. **Non-Blocking UI & Safe VT Ownership**: Keep the Rune GPU thread free of sync I/O, `blocking_send` (use `try_send`), and direct `Terminal` locks; confine `libghostty-vt::Terminal` exclusively to its VT Worker OS thread (`ADR-0001`) and keep `vt-core` free of `russh`.
5. **Lossless Terminal Input**: Pass all key/mouse events to the remote PTY while a terminal `Pane` has focus unless registered in `Bind` with `takes_from_pane = true`.
6. **Human-Gated High-Risk Commands**: Route dangerous commands, pastes, and `Snippet` broadcasts through `Danger Guard` confirmation (`ADR-0004`); never auto-execute generated or flagged commands.
7. **Host Key & Config Safety**: Verify `~/.ssh/known_hosts` (TOFU prompt on unknown, hard-block on mismatch) and treat `~/.ssh/config` as read-only, exporting only to `~/.ssh/config.d/vard.conf` (`ADR-0002`).

## Development & Testing

- **Progressive Workspace**: Add crates only in the milestone that introduces them (`docs/architecture.md` §7); defer `apps/web/` out of the initial workspace and link prebuilt `libghostty-vt` binaries via `vt-core/build.rs`.
- **Seam-First Behavioral Tests**: Test observable behavior across the high-level seams (`docs/architecture.md` §8) rather than internal implementation details:
  - `ssh-core` / `sftp-core`: in-process `russh::server` over loopback (auth, `known_hosts`, `ProxyJump`, backpressure, reconnect).
  - `vt-core`: raw byte streams + `VtControl` -> `RenderSnapshot` & `VtEffectEvent`.
  - `vault-core`: in-memory `SecretStore` adapter + temp directory (`ADR-0005`).
  - `app-kernel` / `tick` / features / `plugin-runtime`: Fake `*Host` deterministic 4-phase tick tests.
  - `apps/desktop`: Rune headless regression (`--snap` / `--tree` / `--script`) for UI layout and dialogs.
- **Verification Gate** (must pass before completing any ticket):
  1. `cargo check --workspace`
  2. `cargo clippy --workspace -- -D warnings`
  3. `cargo test --workspace`
  4. Verify Tier-2 zero horizontal Cargo deps and `vt-core` zero `russh` deps; run Rune headless checks when UI changes.

## Issue Workflow (GitHub Issues)

Follow `docs/agents/issue-tracker.md` for `gh` CLI commands:

1. **Pick from the Frontier**: Query open `ready-for-agent` sub-issues under the active parent spec (e.g. `#1`) whose open blocker count (`issue_dependencies_summary.blocked_by`) is `0` and have no assignee.
2. **Load Context**: Read the ticket, its parent spec, and every referenced section of `docs/architecture.md`, `GLOSSARY.md`, and `docs/adr/`.
3. **Claim**: Assign the ticket (`gh issue edit <n> --add-assignee @me`) before making edits; keep changes scoped strictly to the ticket.
4. **Verify**: Run the full Verification Gate above and satisfy every checkbox in the ticket's acceptance criteria.
5. **Close**: Post a concise verification summary (commands run, test results, artifacts) via `gh issue comment <n>`, then close via `gh issue close <n>`. Keep the parent spec issue open until all sub-issues complete.

## Agent skills

### Issue tracker

Issues and specs for this repo live in GitHub Issues (`xiaojun48264/Vard`) via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the five default triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context repo (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.
