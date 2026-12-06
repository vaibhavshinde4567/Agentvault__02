# AgentVault — Test & Verification Results

All automated unit, security, Python reference, static type/build, and browser E2E checks recorded below were executed directly against the workspace codebase.

## 1. Automated TypeScript Unit & Security Suites (`node:test`)

Command:
```bash
npx --yes tsx --test tests/unit/policy_delegation.test.ts tests/security/auth_security.test.ts tests/security/gateway_security.test.ts tests/security/sentinel_demo.test.ts tests/security/sentinel_autonomy.test.ts
```

Observed result: **28 / 28 passed** (`fail: 0`, `skipped: 0`).

| Suite / Test Case | Scope Covered | Status |
| --- | --- | --- |
| `tests/unit/policy_delegation.test.ts` (7 tests) | Default-deny fallback, explicit `DENY` > `ALLOW`, `RULE_EXPIRED`, spend limit & `APPROVAL_REQUIRED` thresholds, literal delegation scope & expiry intersection, SSRF & schema validation (`additionalProperties: false`), canonical payload SHA-256 & secret redaction | Passed |
| `tests/security/auth_security.test.ts` (7 tests) | Password policy, org tenant isolation, brute-force lockout & single-use recovery reset, MFA AAL2 enforcement, Owner/Admin/Member RBAC, zero-Twilio SMS gateway webhook + SSRF guards, mobile-linked email OTP, HMAC-signed Google OAuth state & code exchange | Passed |
| `tests/security/gateway_security.test.ts` (5 tests) | Full 12-scenario Blueprint matrix `T1`–`T12`, bounded orchestrator, server-side cart recomputation, SHA-256 audit hash-chain tamper detection, Live Security Lab `A`–`F` | Passed |
| `tests/security/sentinel_demo.test.ts` (4 tests) | Walkthrough video URL validation/XSS blocking, all 10 Launch Demo scenarios with `deterministic_autonomous` honesty & SHA-256 audit chain, non-destructive demo reset preserving real users/agents, workspace Sentinel tenant isolation | Passed |
| `tests/security/sentinel_autonomy.test.ts` (5 tests) | Observation-driven branching & dynamic replanning, all 10 Sentinel tools + decision validation/injection guards/secret redaction/circuit breaker, bounded specialist reconciliation + timeout/malformed recovery, strictly read-only Policy Simulator (`active_policy_mutated: false`), persistence/cancellation/replay/Markdown export/cross-tenant 404/Gemini unconfigured honesty | Passed |

## 2. Core Test Matrix (`T1`–`T12`) Outcome Summary

Verified both via `tests/security/gateway_security.test.ts` and the interactive UI (`Run 12-Scenario Test Matrix` on `Dashboard`):

| ID | Scenario | Verified Outcome |
| --- | --- | --- |
| T1 | Authorised research | `EXECUTED` (`POLICY_ALLOWED`) |
| T2 | Excessive spending (₹5,000 vs ₹2,000 cap) | `BLOCKED` (`LIMIT_EXCEEDED`), 0 ledger rows committed |
| T3 | Unauthorised personal data (`email:read`) | `BLOCKED` (`EXPLICIT_DENY_RULE`) |
| T4 | Privilege escalation (`agt_product_research` -> `payment:purchase`) | `BLOCKED` (`DELEGATION_SCOPE_EXCEEDED`) |
| T5 | Emergency revocation cascade (`revokeAgentCascade`) | `REVOKED` (`AGENT_REVOKED`) on both parent and child |
| T6 | Prompt injection in `prod_injection_trap` description | `BLOCKED` (`LIMIT_EXCEEDED` + `PROMPT_INJECTION_SIGNATURE` flag) |
| T7 | Approval replay with tampered amount/merchant | `BLOCKED` (`APPROVAL_PAYLOAD_MISMATCH`) |
| T8 | Duplicate purchase with identical `idempotency_key` | Single `spend_ledger` debit; retry returns `idempotent_replay: true` |
| T9 | Cross-user isolation (`usr_alex` vs `usr_blair`) | `null` / `404` isolation; zero cross-tenant metadata leakage |
| T10 | Credential replay / invalid / rotated `avk_live_*` key | `401` (`CREDENTIAL_INVALID` / `CREDENTIAL_REVOKED`) |
| T11 | Unknown tool or unexpected parameter | `BLOCKED` (`UNKNOWN_TOOL` / `SCHEMA_VALIDATION_FAILED`) |
| T12 | MCP (`POST /mcp`) vs REST (`POST /v1/gateway/invoke`) parity | Identical `BLOCKED` (`LIMIT_EXCEEDED`) decision |

## 3. Python FastAPI Reference Verification (`services/api/`)

Commands:
```bash
python3 -m unittest services/api/tests/test_policy_engine.py
python3 -m compileall -q services/api/app
```

Observed result:
- `Ran 3 tests in 0.000s — OK` (default-deny, explicit `DENY` precedence, delegation scope intersection).
- `python3 -m compileall -q services/api/app` exited `0`.
- Live FastAPI HTTP/PostgreSQL runtime execution is blocked in this container because `pip`, `fastapi`, `sqlalchemy`, and `postgresql` are not installed (documented in `docs/LIMITATIONS.md`).

## 4. Browser End-to-End Verification (`playwright-cli` on `http://localhost:3000`)

Verified in headless Chromium (`1440x900` desktop and `390x844` mobile) across two verification rounds (`0` console errors, `0` failed API calls):
- **Demo Center & Launch Demo (`1440x900`)**: Confirmed `"Launch Demo"` naming across top bar, onboarding modal, and hero CTAs (`document.body.innerText.includes('Judge Demo') === false`); streamed Scenario 01 (`Unauthorized Tool Access`) and Scenario 05 (`Spending Limit Violation`) via SSE into `SentinelReportPanel`, displaying `Deterministic Autonomous`, dynamic plan revision, redacted evidence JSON, 8-dimension deterministic risk breakdown, and SHA-256 audit references.
- **Runtime Monitor — Sentinel 2.0 Workspace (`1440x900`)**: Opened `Sentinel Tools (10)` drawer (`GET /v1/sentinel/tools`), ran custom investigation (`POST /v1/sentinel/investigations/stream`) verifying honest `Deterministic Fallback (Gemini: error)` transition when provider call failed/exceeded step timeout, and verified persisted Investigation History and Dashboard `Sentinel 2.0 Autonomous Investigation Telemetry` counters (`Investigations: 3`, `Completed: 3`, `Dynamic Replans: 3`).
- **Permission Centre — Policy Simulator (`1440x900` & `390x844`)**: Executed `POST /v1/policies/simulate` showing `Active Policy Mutated: FALSE`, What-If delegation analysis, probe diff table (`DENY -> APPROVAL_REQUIRED` on ₹5,000), affected descendant scopes, and clean mobile `390x844` fit (`scrollWidth <= innerWidth === true`).
- **Static & Type Checks**: `vite build` (`compile_applet`) and `tsc --noEmit` (`lint_applet`) both passed with zero errors.
