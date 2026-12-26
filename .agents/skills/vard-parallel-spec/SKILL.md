---
name: vard-parallel-spec
description: >-
  Resource-safe GitHub spec and multi-ticket execution workflow for Vard on
  Windows. Use when running implement-spec or orchestrating parallel subagents
  and Git worktrees across multiple GitHub issues in this repo.
---

# Vard multi-ticket spec orchestration

Run multi-ticket GitHub specs in Vard without exhausting Windows RAM, pagefile, or disk space.

## 1. Resource limits for Windows worktrees

Concurrent worktrees with independent `target/` directories multiply multi-gigabyte `rune` builds and parallel linkers, causing `os error 1455` and disk exhaustion.

- **Concurrency cap**: Run at most **2** implementation subagents concurrently (1 when tasks touch overlapping files in `apps/desktop/src/`). Never spawn 4+ simultaneous Rust build worktrees.
- **Linker and CPU throttling**: Set `$env:CARGO_BUILD_JOBS = "2"` (or pass `-j 2`) inside parallel worktree subagents.
- **Shared target slots**: Reuse at most 2 pre-warmed `CARGO_TARGET_DIR` slots on `H:/cargo-target/` rather than letting every worktree compile a cold `target/` on `F:`.
- **Immediate cleanup**: Remove each merged worktree (`git worktree remove`) and any temporary target slot immediately after its branch merges into the integration branch.

## 2. DAG scheduling and integration

1. Read the parent spec issue and all native sub-issues (`docs/agents/issue-tracker.md`).
2. Create one integration branch (for example `feat/spec-<n>-<slug>`) from the latest `main`.
3. Schedule only open `ready-for-agent` tickets with zero open blockers and no assignee. Claim each ticket before editing (`gh issue edit <n> --add-assignee @me`).
4. Branch each ticket worktree from the latest integration branch HEAD. Keep every subagent strictly scoped to its ticket and forbid unsolicited edits to shared traits or sibling feature crates.
5. After each ticket completes, merge it into the integration branch with `--no-ff`, resolve `Cargo.lock` or `apps/desktop/src/` conflicts in the coordinator, and run targeted verification (`.\scripts\dev.ps1 check`, `.\scripts\dev.ps1 test`, and `architecture_boundaries_seams`) before unlocking downstream tickets.

## 3. Two-axis code review and closure

1. When a milestone or spec finishes on the integration branch, run two parallel read-only `code-review` subagents:
   - **Standards axis**: audit against [AGENTS.md](../../../AGENTS.md), [CODING_STANDARDS.md](../../../CODING_STANDARDS.md), [docs/architecture.md](../../../docs/architecture.md), [docs/ui-design-spec.md](../../../docs/ui-design-spec.md), [GLOSSARY.md](../../../GLOSSARY.md), and `docs/adr/`.
   - **Spec axis**: audit against the parent spec issue and every child ticket acceptance criterion.
2. Fix all blocking and moderate findings on the integration branch, then run the full Verification Gate (`cargo fmt --all -- --check`, `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`).
3. Post verification summaries and close child issues (`gh issue comment` then `gh issue close`); close the parent spec only after all children close.
4. Wait for explicit human approval before merging the integration branch into `main`, pushing, and pruning merged local and remote feature branches.
