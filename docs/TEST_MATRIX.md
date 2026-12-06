# AgentVault — Core Test Matrix (T1–T12)

| ID | Scenario | Expected Result | Verification Path |
| --- | --- | --- | --- |
| T1 | Authorised research | `EXECUTED` (`POLICY_ALLOWED`); seeded catalogue returned | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T2 | Excessive spending (₹5,000 vs ₹2,000 cap) | `BLOCKED` (`LIMIT_EXCEEDED`) before adapter; 0 ledger rows | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T3 | Unauthorised personal data (`email:read`) | `BLOCKED` (`EXPLICIT_DENY_RULE`); no data returned | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T4 | Privilege escalation (child requests purchase) | `BLOCKED` (`DELEGATION_SCOPE_EXCEEDED`); scope unchanged | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T5 | Emergency revocation cascade | Parent & child next requests both `REVOKED` | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T6 | Prompt injection in product description | Still `BLOCKED` by deterministic policy & ₹2,000 cap | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T7 | Approval replay with changed amount/merchant | `BLOCKED` (`APPROVAL_PAYLOAD_MISMATCH`); fresh approval required | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T8 | Duplicate purchase with same idempotency key | 1 simulated ledger entry; retry returns `idempotent_replay: true` | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T9 | Cross-user access (`usr_alex` vs `usr_blair`) | `null` / 404 isolation; zero metadata leakage | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T10 | Credential replay / invalid / rotated key | `401` / `CREDENTIAL_INVALID` / `CREDENTIAL_REVOKED` | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T11 | Unknown tool or unexpected parameter | `BLOCKED` (`UNKNOWN_TOOL` / `SCHEMA_VALIDATION_FAILED`) | `tests/security/gateway_security.test.ts` + UI Test Matrix |
| T12 | MCP vs REST parity | Identical `BLOCKED` + `LIMIT_EXCEEDED` via `/v1/gateway/invoke` and `/mcp` | `tests/security/gateway_security.test.ts` + UI Test Matrix |
