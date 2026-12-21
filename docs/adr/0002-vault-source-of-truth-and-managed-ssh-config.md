# Encrypted Vault as Source of Truth with Managed SSH Config Export

`ssh2-config` is a read-only parser and cannot losslessly round-trip comments, `Include` directives, or `Match` blocks in `~/.ssh/config`, making atomic in-place overwrites a high risk for breaking users' existing OpenSSH setups. Vard therefore treats its local encrypted **Vault** as the sole source of truth for host configurations and secrets, imports `~/.ssh/config` read-only (with Vault overrides taking precedence on conflict), and only writes OpenSSH-compatible fields to a dedicated managed file (`~/.ssh/config.d/vard.conf`) linked via an opt-in `Include` line rather than rewriting `~/.ssh/config`.

## Considered Options

- **In-place format-preserving `~/.ssh/config` editor**: Offers direct bidirectional editing without an extra include file, but requires building and maintaining a custom AST printer with high blast radius on malformed user configs.

## Consequences

- Secrets (passwords, TOTP seeds, private key passphrases) and Vard-specific metadata (environment tags, groups, snippets, tunnels) never touch plaintext `~/.ssh/config`.
- External edits to `~/.ssh/config` are reflected on reload without clobbering Vard overrides stored in the Vault.
