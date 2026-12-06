# AgentVault — Known Limitations & Scope Boundaries

1. **Prototype Boundary**: AgentVault is a hackathon/review prototype demonstrating application-layer controls (identity, default-deny policy, delegation subsets, atomic spend caps, approval binding, and audit trails). It is not a certified enterprise IAM/HSM security boundary.
2. **Simulated Tools & Synthetic Data**: All catalogue items, carts, simulated payments, and personal-data fixtures (`fake_personal_records`) are synthetic. No real bank accounts, cards, or customer emails are connected.
3. **Database & Supabase Connection Status**:
   - **Active Live Runtime Persistence**: The port-3000 application runs against persistent `node:sqlite` (`data/agentvault.db`, WAL mode, foreign keys, `BEGIN IMMEDIATE` atomic spend locks).
   - **Optional Supabase Instance (`SUPABASE_URL`)**: The full PostgreSQL schema, append-only `audit_events` trigger, and Row-Level Security (RLS) policies are defined in `supabase/migrations/*.sql` (documented in `docs/DATABASE_SETUP.md`). When `SUPABASE_URL` / `SUPABASE_SERVICE_ROLE_KEY` / `SUPABASE_DB_URL` are not configured, the app runs self-contained on local SQLite WAL and `/v1/system/health` reports `not_configured` / `awaiting_server_credentials`.
4. **Container Runtime vs. Reference Python Tree**: In standard Node.js runtime deployments, the live server executes Express + TypeScript (`server.ts`). The Python FastAPI + SQLAlchemy + Alembic + MCP SDK reference implementation is provided under `services/api/` and `infra/docker-compose.yml` for PostgreSQL/Supabase/Render deployment.
5. **External Providers**:
   - **Gemini API**: Optional server-side adapter (`@google/genai`); strictly non-authoritative and used with synthetic demo data only (`gemini-4-hydrogen` / deterministic fallback when `GEMINI_API_KEY` is unset).
   - **Olostep**: Optional read-only connector (`web:search`, `web:scrape`) disabled safely when `OLOSTEP_API_KEY` is unset or daily quota is reached.
   - **Crustdata & Bitsbee Ops**: Deferred per Blueprint Stage 14 (no credits consumed, no approval bypass).
6. **Audit Immutability**: Hash chaining (`previous_hash` -> `event_hash`) with full SHA-256 recomputation provides tamper evidence at the application database level (plus PostgreSQL `prevent_audit_mutation()` trigger in the Supabase migration), rather than cryptographic HSM immutability.

