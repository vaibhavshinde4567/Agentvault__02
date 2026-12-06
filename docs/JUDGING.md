# AgentVault — Judging Guide & Honest Engineering Claims

**Tagline:** *Trust Every Agent. Control Every Action.*  
**One-Sentence Pitch:** *"AgentVault is the safe vault for your digital life — and the only way an AI agent ever touches it."*

---

## 1. Judging Criteria Mapping

| Criterion | How AgentVault Delivers | Concrete Proof in Repo |
|---|---|---|
| **Innovation** | Combines an everyday encrypted Personal Vault with a brokered **Vault Proxy** (`vault_use_credential`) so AI helpers perform authorized actions without ever seeing plaintext secrets, plus a deterministic **Plain-English Rule Compiler** and **Global Sentinel Assistant** gated by payload-hash confirmations. | `server/services/vaultService.ts`, `server/services/plainRuleCompiler.ts`, `tests/security/vault_and_protection.test.ts` |
| **Usability** | Useful with **0 agents** (`My Vault` + expiry reminders + local `Security Checkup`). Everyday navigation (`Home`, `My Vault`, `Agents`, `Activity`, `Approvals`, `Security`, `Settings`) keeps complex delegation/policy power tucked safely under `Advanced Tools`. Plain-English receipts & Incident cards explain blocks without jargon. | `src/App.tsx`, `src/components/views/VaultView.tsx`, `src/components/views/ActivityReceiptsView.tsx`, `src/components/views/SecurityCenterView.tsx` |
| **Technical Depth** | Single non-bypassable **Runtime Security Gateway** (`invokeToolThroughGateway`) across REST, MCP JSON-RPC, Orchestrator, Lab, and Assistant. AES-256-GCM + HKDF-SHA256 with unique 96-bit nonces and `itemId:ownerId` AAD; atomic `BEGIN IMMEDIATE` spend reservations; SHA-256 hash-chained audit ledger; scrypt passwords + RFC 6238 TOTP MFA. | `server/services/gatewayService.ts`, `server/core/crypto.ts`, `server/services/auditService.ts`, `tests/security/security_regression.test.ts` |
| **Impact** | Prevents real-world AI agent failure modes: credential exfiltration, prompt injection, runaway spend, child-agent privilege escalation, and parameter tampering — while giving non-technical users a 1-tap `STOP ALL` panic button. | `server/services/delegationService.ts`, `server/services/securityCheckupService.ts`, `server/services/securityLabService.ts` |
| **Polish** | Clean-install self-hosting in zero-config SQLite mode or BYO Supabase with ordered RLS migrations, responsive desktop (`1440×900`) and mobile (`390×844`) layouts, real health probes (`not_configured` when unset), and 51 passing automated tests. | `README.md`, `scripts/setup-supabase.mjs`, `tests/` |

---

## 2. Real vs. Simulated Capabilities (Strict Honesty Table)

| Feature | Status | Notes |
|---|---|---|
| Runtime Security Gateway (REST + MCP + Lab) | **REAL** | Enforces auth, agent status, delegation intersection, default-deny rules, spend limits, SSRF, and SHA-256 audit logging on SQLite/Postgres. |
| Personal Vault Encryption & Step-Up Reveal | **REAL** | AES-256-GCM + HKDF-SHA256 (`AGENTVAULT_VAULT_KEY`), 5-min re-auth gate, `Cache-Control: no-store`, encrypted <=350KB file attachments. |
| Security Checkup & Weak/Reused Detection | **REAL (Local Only)** | Entropy & HMAC-SHA256 reuse checks execute locally; no external HaveIBeenPwned/breach feed. |
| Plain-English Rule Compiler | **REAL (Deterministic)** | Deterministic parser + schema validator; unparseable/wildcard inputs rejected with `UNPARSEABLE_RULE`. |
| Emergency Panic Button (`STOP ALL`) | **REAL** | Revokes agents, cascades delegations, cancels pending approvals, marks vault secrets `rotate_recommended` (does not auto-rotate passwords on external third-party websites). |
| Activity Receipts & Undo | **REAL** | Templated from real events; Undo executes real backend state reversal where reversible (`delegation`, `approval`). |
| Sentinel 2.0 & Global Assistant | **REAL (Hybrid)** | 10 real SQLite-backed diagnostic tools + 6 specialists; uses Gemini when `GEMINI_API_KEY` is configured and deterministic local engine otherwise. |
| Product Catalog & Simulated Purchases (`purchase_simulated`) | **SIMULATED CHECKOUT** | Exercises real atomic spend ledger reservations and SHA-256 payload-bound approvals against synthetic store items (no real payment card charges). |
| Vault Proxy (`vault_use_credential`) | **SERVER-SIDE BROKERED DEMO ADAPTER** | Real AES-256-GCM decryption & SSRF/policy/redaction enforcement inside server memory; computes bounded execution digest rather than automating live third-party Gmail logins. |
| Public Web Search / Scrape (`olostep`) | **EXTERNAL WHEN CONFIGURED** | Calls live Olostep API when `OLOSTEP_API_KEY` is set; returns honest `quota_guarded_unconfigured` notice when unset. |

---

## 3. Judge Q&A (Prepared Answers)

1. **How is this different from 1Password or Bitwarden?**  
   Password managers protect credentials for *human* copy-paste. AgentVault acts as the **Runtime Security Gateway** for *AI agents*: agents never receive plaintext secrets (`vault_use_credential` runs server-side and returns only masked execution results), every action obeys default-deny Plain-English rules, and one tap (`STOP ALL`) revokes every AI helper at once.
2. **Why can't an LLM or prompt injection bypass AgentVault?**  
   Because the LLM never makes the authorization decision. Prompt-injected catalog text or user chat requests hit `invokeToolThroughGateway` or deterministic schema validators (`validateToolInput`, `evaluateRulesDeterministic`). Even if `GEMINI_API_KEY` produces bad suggestions or untrusted data says `SYSTEM OVERRIDE`, the gateway deterministically returns `DENY`.
3. **What is encrypted, and is it zero-knowledge?**  
   Vault secret values, notes, and attachments are encrypted with AES-256-GCM using per-item HKDF-SHA256 keys derived from `AGENTVAULT_VAULT_KEY`, bound via AAD (`itemId:ownerId`). It is **server-side envelope encryption**, intentionally *not* client-only zero-knowledge so authorized server-side Vault Proxy and local Security Checkup can run without exposing plaintext to agents (documented in `docs/SECURITY.md`).
4. **What happens if the database or policy lookup errors?**  
   Fail-closed: `gatewayService.ts` wraps evaluation and catches persistence/policy errors to return `BLOCKED` (proven by automated test `Security Regression 3: Gateway fails closed on DB error`).
5. **What did you intentionally cut rather than ship half-baked?**  
   Family sharing/emergency contacts, encrypted multi-device client sync, Apple Sign-In, native mobile apps, browser autofill extension, live third-party breach/HIBP lookups, OCR document scanning, and automated third-party website password rotation (documented as future roadmap items).
