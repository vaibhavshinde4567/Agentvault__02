# AgentVault — Database & Supabase Setup Guide

## 1. Current Runtime Persistence vs. Supabase Target

- **Active Local Runtime Database**: SQLite (`node:sqlite`, `data/agentvault.db`, `WAL` mode, `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` atomic spend locks). This powers the live port-3000 application immediately with zero external dependencies.
- **Optional Supabase Project**: Any PostgreSQL/Supabase project supplied via `SUPABASE_URL` (for example `https://<your-project-ref>.supabase.co`).
- **Honest Verification Status**: Reports `not_configured` when `SUPABASE_URL` is unset, and `awaiting_server_credentials` until `SUPABASE_SERVICE_ROLE_KEY` and `SUPABASE_DB_URL` are supplied in the server-side environment. `server/db/supabaseStatus.ts` probes the target URL only when credentials exist and reports exact missing variables via `GET /v1/system/health` and the **Settings -> Database Persistence & Supabase Integration Status** panel.

## 2. Required Server-Side Environment Variables

Never place service role keys or database connection strings in `VITE_*` client variables or browser storage. Configure these strictly server-side (`.env` or hosting secret manager):

```env
SUPABASE_URL="https://<your-project-ref>.supabase.co"
SUPABASE_SERVICE_ROLE_KEY="<your-supabase-service-role-key>"
SUPABASE_DB_URL="postgresql://postgres:<password>@db.<your-project-ref>.supabase.co:5432/postgres?sslmode=require"
AGENTVAULT_DATABASE_URL="postgresql://postgres:<password>@db.<your-project-ref>.supabase.co:5432/postgres?sslmode=require"
```

## 3. Non-Destructive Schema & Row-Level Security (RLS) Migration

The PostgreSQL/Supabase migrations are ready under `supabase/migrations/`.

They use `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, and `DROP TRIGGER/POLICY IF EXISTS` only for idempotent creation—no destructive table drops—and provision:
1. All core AgentVault tables (`owners`, `agents`, `agent_credentials`, `policies`, `policy_rules`, `delegations`, `action_requests`, `approvals`, `simulated_products`, `simulated_carts`, `simulated_cart_items`, `spend_ledger`, `audit_events`, `security_alerts`, `orchestrator_tasks`, `integration_quotas`, plus Personal Vault & receipts).
2. `ENABLE ROW LEVEL SECURITY` on every tenant-owned table with `auth.uid()::text = owner_user_id` isolation policies.
3. Append-only database protection via `prevent_audit_mutation()` trigger on `audit_events` blocking `UPDATE` and `DELETE`.

### Applying to Supabase (via Setup Helper, SQL Editor, or `psql`)

```bash
node scripts/setup-supabase.mjs
# or directly with psql:
psql "$SUPABASE_DB_URL" -f supabase/migrations/0001_agentvault_schema_and_rls.sql
```

Or paste the migration SQL files into your Supabase project's SQL Editor and click **Run**.

### Connecting the Python Reference Backend (`services/api/`)

```bash
export AGENTVAULT_DATABASE_URL="$SUPABASE_DB_URL"
cd services/api
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```
