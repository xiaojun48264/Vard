# Coding standards (review checklist)

Review-time checklist for judgement calls that deterministic lints and `apps/desktop/tests/architecture_boundaries_seams.rs` cannot check mechanically. Read this during `code-review`; keep mechanical rules in automated tests or `Cargo.toml` lints instead.

## 1. Unidirectional 4-phase tick purity

Every frame in `apps/desktop/src/tick.rs` runs strictly in `Ingest -> Derive -> React -> Persist`:

- **No pre-tick UI state mutation for async jobs**: Never set `in_flight` or `pending_op` flags before calling `dispatch_input(...)`. `phase_ingest` runs before `phase_react` and will observe `host.is_in_flight() == false`, prematurely treating the unstarted job as complete. Mutate `in_flight` inside `phase_react` (or after confirming the host accepted the job).
- **No `derive()` inside `React`**: Do not re-run feature `derive()` passes synchronously inside `phase_react` or `route_command`; let the next frame's `phase_derive` compute projections once.
- **No side effects inside `Derive`**: Do not spawn or abort Tokio tasks, emit network commands, or mutate runtime workers during `phase_derive`. Queue an `AppCommand` for `phase_react` instead.
- **Centralized modal input gating**: Gate terminal key, paste, IME, pointer, and wheel forwarding through `AppState::has_blocking_modal()`. When adding a new modal, add it to `has_blocking_modal()` and verify paste and IME cannot leak to a background `prod` **Pane**.

## 2. Non-blocking UI thread and async lifecycle soundness

- **Zero slow work on the Rune GPU thread**: Offload `Argon2id` KDF, OS keyring IPC, `~/.ssh/config` globbing/parsing, `fs::canonicalize`, and file writes to background workers, returning results to `phase_ingest` with a `waker()` call.
- **Never miss a wakeup**:
  - `DesktopHost::set_waker` must invoke `waker()` once on install so events buffered before Rune calls `setup()` (such as an immediate `AuthChallenge` or initial snapshot) are never stranded.
  - Non-visual VT Worker replies (such as `VtControl::CopySelection`) must invoke `wake()` even when `visual_change == false`.
- **Cancel child tasks on abort or timeout**: Wrap spawned helper tasks (such as PTY writers or accept loops) in abort-on-drop guards, and capture `abort_handle()` before `tokio::time::timeout` so cancelled or timed-out tasks never leak detached handles or remote `-R` port bindings.
- **Deadlock-free worker `Drop`**: Drop bounded job senders (`Option<Sender<_>>`) before calling `JoinHandle::join()` so a full queue cannot deadlock shutdown.
- **Do not unload `cdylib` with live background threads**: In `apps/desktop-thin`, once `vard_desktop_run_native` has been invoked, keep the DLL mapped until process exit (`std::mem::forget(handle)`) rather than calling `FreeLibrary` / `dlclose` while detached Tokio or reaper threads may still unwind.

## 3. State-transition atomicity and persistence safety

- **Disk commit before keyring mutation**: In `vault-core`, commit the atomic Vault file write before overwriting or deleting an OS keyring KEK so an I/O failure never destroys the only key able to unwrap the previous envelope.
- **Guard lock vs in-flight envelope switch races**: Locking the Vault or firing idle auto-lock while an off-thread `SwitchVaultToArgon2` / `SwitchVaultToKeyring` is running must either cancel/discard the stale completion or preserve the locked state; never leave the UI `Unlocked` with a zeroized DEK.
- **Flush dirty Vault before lock**: Snapshot and enqueue pending encrypted bytes before zeroizing the DEK on manual or idle lock so edits made inside the `500ms` debounce window are not silently dropped.
- **Atomic replacement on Windows**: Never call `fs::remove_file(target)` before `fs::rename(&tmp, target)` on Windows; `std::fs::rename` already performs replacement, and pre-removing risks wiping `~/.ssh/known_hosts` if rename fails.
- **Preserve special `known_hosts` markers**: Replacing a mismatched key must skip and preserve `@revoked` and `@cert-authority` lines, and verification must honor `@revoked`.
- **Safe SFTP defaults and crash cleanup**:
  - Fresh uploads and downloads must default to `resume: false`; reserve `resume: true` for explicit `resume_transfer` so overwriting existing files cannot silently skip or corrupt tails.
  - Crash-recovery temp roots must be stable across restarts (do not embed `std::process::id()` in the root directory name; put the PID on per-session subdirectories).

## 4. Security, secret hygiene, and Danger Guard

- **Zeroize and redact all secrets**: Passwords, passphrases, KEKs, private key PEM buffers, and TOTP seeds must use zeroizing types (`Zeroizing<T>`, `RedactedString` with `Zeroize` + `Drop`) and never expose plaintext in `Debug`.
- **Sanitize untrusted remote filenames**: Strip path separators (`/`, `\`, `..`) before joining remote SFTP names onto local download paths, and reject Windows shell metacharacters (`&`, `^`, `%`, `!`) before invoking OS launchers.
- **Human-gated trust**: `auto-expect` rules must never auto-answer OpenSSH unknown host-key TOFU prompts (`yes/no`).
- **Explicit plugin override only**: Load `./plugins` from the working directory only when `--plugin-hot` or `--plugins-dir` is explicitly provided; never let an untrusted CWD silently override bundled **Danger Guard** rules.
- **Complete Danger Guard coverage**: Route multi-line `TickInput::ImeCommit` containing `\r` or `\n` through `SendCommandBatch`; parse combined DECSET sequences (such as `\x1b[?1004;1049h`) when tracking Alternate Screen OSC 133 passthrough; never silently overwrite an already-open **Danger Guard** dialog from a background `auto-expect` trigger.

## 5. SessionPool identity and multi-Pane scoping

- **Content-addressed jump-hop identity**: Derive synthetic `HostId`s for inline `ProxyJump` hops from the full hop identity (`user@host:port`), never from positional index, so changing a bastion never reuses a stale **Transport Session** or bypasses cycle detection.
- **Per-Pane connection state**: Scope `SshEvent::ChannelClosed` and connection status per **Pane** rather than marking all sibling **Panes** sharing a `HostId` disconnected, and mark 2nd+ multiplexed **Panes** connected immediately when reusing an active **Transport Session**.
- **Accurate challenge attribution**: Display the `AuthChallenge`'s own `host_id` label in modal prompts, never the currently focused **Pane**'s label.

## 6. Vocabulary, UI copy, and code hygiene

- **Domain terms**: Use exact terms from [GLOSSARY.md](GLOSSARY.md). Flag synonym drift (`target`, `server`, `template`, `env`) in new code and UI.
- **UI copy**: Verify all user-facing labels and validation errors follow [docs/ui-design-spec.md](docs/ui-design-spec.md) (Simplified Chinese, concise, zero internal jargon).
- **Control duplication and data clumps**: Extract shared helpers instead of repeating multi-line modal guards, visibility diffs, or 8+ argument `#[allow(clippy::too_many_arguments)]` functions.
