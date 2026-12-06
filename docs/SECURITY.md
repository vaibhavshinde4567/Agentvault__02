# AgentVault Security & Encryption Architecture

AgentVault separates **Personal Vault storage**, **Deterministic Runtime Security Gateway**, **Step-Up Authentication**, and **Tamper-Evident Audit Logging** so AI agents can help you without ever seeing raw secrets or bypassing access limits.

---

## 1. Personal Vault Envelope Encryption (Honest Architecture)

Vault item secrets (`vault_items.encrypted_secret`) and optional file attachments (`vault_items.attachment_encrypted`) are protected using authenticated **AES-256-GCM envelope encryption** implemented with Node.js `crypto`:

- **Algorithm**: `aes-256-gcm` (Authenticated Encryption with Associated Data).
- **Per-Item Key Derivation**: For every stored item and key version, the server derives a unique 256-bit data encryption key (`DEK`) using **HKDF-SHA256** (`crypto.hkdfSync`) over the configured master vault secret, bound to:
  - Salt: `agentvault:vault:${owner_user_id}:${item_id}:v${key_version}`
  - Info: `agentvault-vault-aes256gcm-v1`
- **Unique 96-Bit Nonce Per Write**: Every encryption generates a fresh 12-byte random IV (`crypto.randomBytes(12)`). Rotating or editing an item increments `key_version` and generates a new nonce.
- **Additional Authenticated Data (AAD)**: Encryption and decryption bind `${item_id}:${owner_user_id}:v${key_version}` as AAD so ciphertext cannot be copied or replayed across items or users.
- **Master Key Handling (`AGENTVAULT_VAULT_KEY`)**:
  - In **production** (`NODE_ENV=production`), `AGENTVAULT_VAULT_KEY` (or `AGENTVAULT_VAULT_SECRET`) must be set to at least 32 characters. Any vault encrypt/decrypt operation throws `VAULT_KEY_MISSING_IN_PRODUCTION` rather than falling back to a default key.
  - In **local development** only, an ephemeral in-memory dev secret is derived from the runtime process when no explicit key is configured, and flagged in warnings.

### What Is Encrypted vs What Is Server-Held (No False Claims)

- **Encrypted at rest in SQLite / Postgres**:
  - All vault item secrets (`encrypted_secret`, `secret_nonce`, `secret_tag`)
  - All vault file attachments (`attachment_encrypted`, `attachment_nonce`, `attachment_tag`)
  - TOTP MFA secrets (`users.mfa_secret_enc`)
  - Local weak/reused password checks use keyed HMAC-SHA256 digests (`secret_hmac`) computed locally on your server and never transmitted externally.
- **Not end-to-end zero-knowledge from the server**:
  - AgentVault uses **server-side encryption at rest**, NOT client-side zero-knowledge encryption. This design is intentional so that:
    1. Authorized agents can execute **Vault Proxy Use (`vault_use_credential`)** server-side without ever sending raw passwords to an AI model or returning them in REST/MCP responses.
    2. **Security Checkup** can inspect locally for weak or reused passwords without calling third-party breach APIs.
  - Item titles, categories, and non-secret subtitles remain queryable metadata so search and expiry reminders work without decrypting secrets.

---

## 2. Vault Proxy Protection (`vault_use_credential`)

When an explicitly authorized AI agent invokes `vault_use_credential` through the **Runtime Security Gateway** (`REST /v1/gateway/invoke` or `MCP /mcp`):

1. Identity, active credential expiry, default-deny policy (`vault:use`), time-boxed rule expiry (`expires_at`), delegation ancestry, and SSRF domain rules (`169.254.169.254`, `127.0.0.1`, private IPs blocked) are evaluated **before** touching the vault.
2. Only if allowed does the server briefly decrypt the item in memory inside `executeVaultProxyUse`, check the target domain allowlist, clear the plaintext reference immediately, and return a redacted metadata confirmation (`secret_exposed: false`).
3. Every tool response, audit log, and error message is verified not to contain the plaintext secret.

---

## 3. Step-Up Re-Authentication & Cache Headers

- Revealing a vault secret (`POST /v1/vault/items/:itemId/reveal`) requires a **recent step-up verification** (`auth_sessions.reauth_at` within the last 5 minutes via `POST /v1/auth/reauthenticate`). Otherwise the server returns `403 STEP_UP_REQUIRED`.
- Sensitive endpoints (`reveal`, checkup fixes, PDF exports) set `Cache-Control: no-store`.
- Global Panic Button (`POST /v1/security/panic`) requires Owner/Admin role, AAL2 step-up when MFA is enabled, double UI confirmation, immediately revokes every agent and delegation, cancels pending approvals, marks all vault secrets as `rotate_recommended = 1`, and writes a SHA-256 hash-chained audit event.
