# Offline Read-Only Host Inventory Providers for Official Cloud Packs

Issue #78 asks for official curated cloud **Host** discovery packs (AWS EC2, Alibaba Cloud ECS, Tailscale, Kubernetes Nodes). The shipped plugin platform (`ADR-0006`) evaluates external and official `host-provider` plugin scripts in a bounded `SyncPluginVm` with only non-sensitive metadata (`providerId`, `nowEpochSecs`, and optional config from `~/.vard/inventories/<provider-id>.{json,txt}`). It intentionally provides neither network egress nor a credential broker: plugin scripts cannot read **Vault** secrets, ambient cloud credentials, or invoke local cloud CLIs, and the UI thread never performs blocking I/O.

## Decision

The four official cloud packs are **offline read-only inventory providers**, not live cloud API clients. They parse a credential-free local inventory file supplied by the background host-provider worker and project validated read-only **Host** entries into the explorer. They never call cloud APIs, never read credentials, and never write `~/.ssh/config`.

To keep the capability description honest, the manifests, plugin metadata, capability badge (`只读主机清单`), approval explanation, diagnostics copy, and tests describe these packs as local inventory import/projection. Live cloud discovery remains out of scope until Vard has a separate credential-isolated, network-egress-controlled host discovery runtime.

## Consequences

- Official cloud packs stay compatible with `ADR-0006` SHA-256 TOFU trust locking, bounded VM budgets, and zero secret exposure.
- Operators supply inventories under `~/.vard/inventories/` (or `VARD_HOST_INVENTORY_DIR`), matching the existing background config loader.
- Adding live cloud API discovery later requires an explicit architecture decision defining outbound network policy, credential custody outside plugin VMs, rate limits, and audit logging rather than silently widening plugin capabilities.
