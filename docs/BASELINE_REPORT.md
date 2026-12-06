# AgentVault — Phase 0 Baseline Report

Date: 2026-12-06  
Runtime verified: Node.js `v22.23.5` (`>=22.18.0` enforced in `package.json` `engines.node` and `server/core/env.ts:72-85`), npm `10.9.9`.

## 1. Initial Baseline Failures Found (Before Phase 0 Fixes)

| Check | Status | File & Line | Root Cause | Phase 0 Action |
|---|---|---|---|---|
| `npm ci` | FAIL | `package-lock.json` (missing), `.github/workflows/ci.yml:21` | No `package-lock.json` committed in repo; `ci.yml` also lacked `permissions: contents: read`, `concurrency`, and explicit Node `>=22.18.0` check. | Generated `package-lock.json`; updated `.github/workflows/ci.yml`; made `package.json:15` `clean` script cross-platform. |
| `npm run lint` (`tsc --noEmit`) | PASS | `tsconfig.json` | 0 TypeScript errors on clean install. | Verified passing (`exit 0`). |
| `npm run build` (`vite build`) | PASS | `vite.config.ts` | Client bundle built in 840ms (`vite.config.ts` later needed `allowedHosts: true as const` for AI Studio preview host). | Verified passing (`exit 0`). |
| `npm test` (Test 5) | FAIL | `tests/security/auth_security.test.ts:86` | Asserted newly registered owner had `0` agents, while `registerAccount` (`server/services/authService.ts:747`) provisions 2 owner-scoped agents (`Sentinel`, `ShopBot`). | Updated test to assert 2 owner-scoped agents and zero `usr_alex` demo agents. |
| `npm test` (Test 33) | FAIL | `server/services/auditService.ts:43-59, 335` (`tests/security/sentinel_e2e.test.ts:428`) | `computeAuditEventHash` omitted `result_summary`, so tampering with `result_summary` went undetected by `verifyAuditHashChain`. | Included `result_summary` in `computeAuditEventHash`, `appendAuditEvent`, `verifyAuditHashChain`, and `seedDatabase` (`server/db/database.ts:1949`). |
| `npm test` (Test 34) | FAIL | `tests/security/sentinel_e2e.test.ts:24` | `startTestServer(dbPath)` called `seedDatabase(db)` unconditionally on restart, causing `UNIQUE constraint failed: users.email`. | Changed `startTestServer` to call `seedDatabaseIfEmpty(db)`. |
| Python CI check | PASS | `services/api/tests/test_policy_engine.py` | 3/3 Python unit tests and `compileall` passed. | Verified passing (`exit 0`). |

## 2. Live App Walkthrough — Broken, Incomplete, or Non-Durable Items

| Area / Route / File | Observed Behaviour | Classification | Target Phase |
|---|---|---|---|
| `POST /v1/auth/register` -> `POST /v1/auth/login` (`server/services/authService.ts:483-526`) | Registration returns `201` with active session, then immediate login returns `401 INVALID_CREDENTIALS` when Supabase Auth is configured and email confirmation is unconfirmed. | Broken auth flow | Phase 2 / Auth fix |
| `GET /v1/security/checkup` (`server/services/securityCheckupService.ts:114`, `server/core/crypto.ts:6`) | Returns HTTP `500` (`Unsupported state or unable to authenticate data`) after a server restart when `AGENTVAULT_VAULT_KEY` is unset and `data/agentvault.db` contains items encrypted with an earlier boot's ephemeral key. | Crash / bug | Phase 2 / 3 |
| `POST /api/runs`, `POST /api/shopbot/run` (`server/ai/modelConfig.ts`, `server/ai/sentinelEngine.ts`) | Fails immediately with `AI unavailable: GEMINI_API_KEY is not configured`. No startup model reachability probe; model IDs are hardcoded constants (`server/ai/modelConfig.ts:3-6`). | Missing env / Phase 1 gap | Phase 1 |
| `/v1/system/health` (`server/db/supabaseStatus.ts`) | Reports `supabase_status: "connection_error"` (HTTP `404` on `rest/v1/sentinel_runs` and `rest/v1/agents`). `supabaseStore.ts` mirrors only a subset of tables and `hydrateOwnerStateFromSupabase` only restores 4 tables (`sentinel_runs`, `sentinel_memory`, `vault_items`, `patrol_briefings`); `audit_events`, `approvals`, `policies`, `policy_rules`, `agents`, `agent_credentials`, `delegations`, `spend_ledger`, `demo_bank_*` are not durable across disk wipe. | Non-durable state | Phase 2 |
| `scripts/setup-supabase.mjs:9-15` | Lists migrations `0001`–`0005` and omits `0006_sentinel_real_agent_and_demobank.sql`. | Incomplete setup script | Phase 2 |
| `AttackLabView` + `orchestratorService.ts`, `securityLabService.ts`, `testMatrixRunner.ts` | Deterministic scripted scenarios (`LabScenario A–G`, `12-Scenario Test Matrix`, `orchestratorService`) remain alongside live `ShopBot`. | Scripted / test fixtures | Phase 1 / 4 |
| `AgentHomeView` (`src/components/views/AgentHomeView.tsx`) | No "Replay a recorded real run" fallback when Gemini is unavailable/rate-limited; no proof panel leak-scan summary or exportable evidence report button verified yet. | Missing Phase 6 UX | Phase 6 |
| `docs/TEST_RESULTS.md`, `docs/FINDINGS.md`, `README.md` | `docs/TEST_RESULTS.md` and `docs/FINDINGS.md` cite non-existent files (`sentinel_demo.test.ts`, `DashboardView.tsx`, etc.) and wrong suite counts (`13 suites, 51 tests` vs 11 files / 55 tests); root `README.md` was overwritten to 22 bytes on GitHub import. | Stale / drifted docs | Phase 8 (and generated test results) |
| `.github/workflows/patrol.yml` | Does not exist yet for scheduled browser-closed patrol execution. | Missing workflow | Phase 5 |
