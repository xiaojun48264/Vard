# Vard

Vard is a native, GPU-accelerated cross-platform SSH workstation focused on low-latency terminal rendering, resilient multiplexed connections, and production safety.

## Language

### Connectivity & Assets

**Host**:
A configured remote machine entry (endpoint, user, **Jump Chain**, **Environment**, and authentication reference) managed in the **Vault** or imported read-only from `~/.ssh/config`.
_Avoid_: Asset, server, node, target

**Environment**:
The operational tier assigned to a **Host** (such as `prod`, `staging`, or `dev`) that governs visual isolation tokens and safety policies.
_Avoid_: Env, stage, cluster

**Vault**:
The locally encrypted store serving as the primary source of truth for **Host** configurations, credentials, TOTP secrets, **Snippets**, and **Tunnel** definitions.
_Avoid_: Keychain, config store, credential DB

**Jump Chain**:
An ordered list of intermediate bastion **Hosts** traversed to reach a destination **Host**.
_Avoid_: Bastion path, proxy list, hop list

**Transport Session**:
A single authenticated SSH2 connection keyed by effective endpoint and **Jump Chain**, multiplexed across multiple **Channels**.
_Avoid_: Connection, SSH handle, socket

**Channel**:
An independent logical stream multiplexed over a **Transport Session**—a PTY shell, an SFTP subsystem, a **Tunnel**, or a metrics command.
_Avoid_: Stream, sub-connection

**Tunnel**:
A configured port-forwarding rule (`-L`, `-R`, or `-D`) attached to a **Host** and carried over its **Transport Session**.
_Avoid_: Forward, proxy, port map

### Workspace & Safety

**Tab**:
A top-level workspace container in the tab strip holding a split layout of one or more **Panes**.
_Avoid_: Session tab, page

**Pane**:
A single terminal viewport inside a **Tab**, pairing one terminal emulation state with one PTY **Channel** and deriving visual safety cues from its **Host**'s **Environment**.
_Avoid_: Terminal tab, window, view

**Danger Guard**:
The pre-send safety gate that inspects outgoing commands and blocks transmission behind an explicit confirmation dialog when a high-risk pattern matches.
_Avoid_: Command filter, blocker

**Snippet**:
A reusable parameterized command containing `{{var}}` placeholders that can be filled and dispatched to one or more **Panes**.
_Avoid_: Macro, template, script
