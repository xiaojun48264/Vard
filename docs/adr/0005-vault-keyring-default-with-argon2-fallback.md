# OS Keyring Default Unlock with Argon2id Master-Password Fallback

Vard encrypts its local **Vault** with AES-256-GCM while targeting low-friction daily startup for operators managing many **Hosts**. By default, Vard generates a random 256-bit Data Encryption Key (DEK) and stores it in the OS keyring (`keyring`) so startup requires no repeated passphrase prompt; `Argon2id` (`argon2`) is used to derive a Key Encryption Key (KEK) whenever the user enables an optional master password (with auto-lock timeout), exports an encrypted backup, or runs in a headless environment without an OS keyring.

## Considered Options

- **Mandatory master password on every launch**: Eliminates OS keyring dependency, but adds friction on every desktop launch and duplicates OS session lock security.

## Consequences

- The **Vault** file header must support envelope key wrapping (DEK wrapped by either OS keyring secret or Argon2id-derived KEK) so users can switch modes without re-encrypting every record.
- `vault-core` isolates keyring access behind a `SecretStore` adapter so tests run deterministically with an in-memory store.
