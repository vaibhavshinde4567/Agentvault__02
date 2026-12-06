# AgentVault — Reference Architecture

**Positioning**: *The Trust and Control Plane for Autonomous AI Agents.*  
**Central Rule**: No autonomous AI agent can execute a protected action without passing through AgentVault's mandatory security gateway.

## Trusted Execution Path (9-Stage Lifecycle)

```
[Owner Console / Live Security Lab] ──(Owner Bearer JWT)──┐
                                                          ▼
[Agent / MCP Client] ──(Agent Scoped JWT / API Key)──► [API Edge: Auth, Schema, Rate Limits]
                                                               │
                                                               ▼
                                                    [Bounded Orchestrator]
                                               (Task state, step/tool caps, cancel)
                                                               │
                                                               ▼
                                           [Runtime Security Gateway (Mandatory PEP)]
                                             ├── 1. Agent Context & Channel Normalization
                                             ├── 2. Identity Validation (active, expiry, token_version)
                                             ├── 3. Credential Validation (HMAC-SHA256 / JWT signature)
                                             ├── 4. Policy Evaluation (Default-Deny, Explicit DENY > ALLOW)
                                             ├── 5. Delegation Validation (ancestry, scope ∩, depth <= 3)
                                             ├── 6. Transaction Controls (server cart, atomic lock, approval)
                                             ├── 7. Decision & Risk Analysis (burst, SSRF, prompt injection)
                                             ├── 8. Allow-Listed Sandbox Execution (strict schema + timeout)
                                             └── 9. Append-Only Audit Ledger (SHA-256 hash chain + alerts)
```

## Runtime Architecture & Database Parity
- **Live Preview & Node.js Runtime (`server.ts` + `src/` + `server/`)**: Runs on Express + Vite + TypeScript + `node:sqlite` (`data/agentvault.db` in WAL mode) on port 3000 so the full-stack gateway, MCP server, Live Security Lab, cryptographic audit verifier, and 9-view midnight-ops console run deterministically out of the box.
- **Supabase PostgreSQL Migration & RLS (`supabase/migrations/0001_agentvault_schema_and_rls.sql`)**: Non-destructive PostgreSQL schema with `ENABLE ROW LEVEL SECURITY`, `auth.uid()::text = owner_user_id` isolation policies, and append-only `audit_events` trigger for any user-supplied Supabase project (`SUPABASE_URL`, verified by `server/db/supabaseStatus.ts` when configured; see `docs/DATABASE_SETUP.md`).
- **Python FastAPI Reference Backend (`services/api/`)**: Preserves the complete FastAPI + Pydantic + SQLAlchemy + Alembic + MCP Python SDK modular structure specified in Blueprint Section 12 for PostgreSQL/Supabase/Render deployment.

## Core Service Modules
1. `IdentityService` — Owner scrypt auth, agent registration, high-entropy key issuance, rotation, token exchange, live active/version verification.
2. `PolicyService` — Deterministic default-deny rule evaluator (`ALLOW`, `DENY`, `APPROVAL_REQUIRED`, explicit conflict precedence, reason codes).
3. `DelegationService` — Parent-child scope intersection firewall, depth/expiry caps, full ancestry checks, cascade revocation.
4. `TransactionService` — Authoritative server-side cart pricing, `BEGIN IMMEDIATE` atomic budget reservations, daily/monthly/per-tx caps, SHA-256 payload-bound approvals, idempotency.
5. `RiskService` — Deterministic rule-based anomaly detection (high amount, denied resource attempts, burst calls, prompt injection signatures).
6. `MonitoringService` — Real-time security alerts derived from gateway decisions and threshold violations.
7. `AuditService` — Append-only redacted event log with SHA-256 hash chaining (`computeAuditEventHash`, full recomputation via `verifyAuditHashChain`), plus `GET /v1/audit/verify`.
8. `SecurityLabService` — Executes interactive attack & compliance Scenarios `A`–`F` directly against the real backend gateway and produces the 9-stage `lifecycle_trace`.
9. `OrchestratorService` — Bounded multi-step task state machine (`max_steps`, `max_tool_calls`, timeout, cancellation, safe retry).

