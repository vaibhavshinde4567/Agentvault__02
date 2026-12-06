-- AgentVault — PostgreSQL / Supabase Production Schema & Row-Level Security Migration
-- Target project: Your Supabase project (configured via SUPABASE_URL / SUPABASE_DB_URL)
-- Safe, idempotent migration (non-destructive). Run with Supabase SQL Editor or scripts/setup-supabase.mjs.

CREATE TABLE IF NOT EXISTS users (
  auth_user_id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  parent_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  purpose TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING','ACTIVE','SUSPENDED','REVOKED')),
  depth INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 3),
  expires_at TIMESTAMPTZ NOT NULL,
  token_version INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS agent_credentials (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  key_prefix TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  subject_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  version INTEGER NOT NULL,
  default_effect TEXT NOT NULL DEFAULT 'DENY' CHECK (default_effect IN ('DENY')),
  active_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE','INACTIVE','ARCHIVED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policy_rules (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  resource TEXT NOT NULL,
  action TEXT NOT NULL,
  effect TEXT NOT NULL CHECK (effect IN ('ALLOW','DENY','APPROVAL_REQUIRED')),
  constraints_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  priority INTEGER NOT NULL DEFAULT 100,
  expires_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS delegations (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  parent_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  child_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  scope_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  purpose TEXT NOT NULL,
  depth INTEGER NOT NULL CHECK (depth >= 1 AND depth <= 3),
  expires_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PROPOSED','ACTIVE','EXPIRED','REVOKED')),
  source_policy_version INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS tool_definitions (
  name TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  schema_json JSONB NOT NULL,
  required_scope TEXT NOT NULL,
  risk_class TEXT NOT NULL CHECK (risk_class IN ('low','medium','high')),
  adapter_name TEXT NOT NULL,
  timeout_ms INTEGER NOT NULL DEFAULT 3000,
  enabled BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS action_requests (
  request_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  authenticated_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tool TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  redacted_args_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  args_hash TEXT NOT NULL,
  idempotency_key TEXT,
  channel TEXT NOT NULL,
  status TEXT NOT NULL,
  decision TEXT,
  reason_code TEXT,
  response_json JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (owner_user_id, authenticated_agent_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  action_request_id TEXT NOT NULL UNIQUE REFERENCES action_requests(request_id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  approver_user_id TEXT REFERENCES users(auth_user_id),
  tool TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  amount_inr NUMERIC(12, 2) NOT NULL DEFAULT 0,
  merchant TEXT,
  cart_id TEXT,
  payload_hash TEXT NOT NULL,
  policy_version INTEGER NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('PENDING','APPROVED','REJECTED','EXPIRED','EXECUTED')),
  decided_at TIMESTAMPTZ,
  executed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS spend_ledger (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL UNIQUE REFERENCES action_requests(request_id) ON DELETE CASCADE,
  cart_id TEXT,
  amount NUMERIC(12, 2) NOT NULL,
  currency TEXT NOT NULL DEFAULT 'INR',
  merchant TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('RESERVED','COMMITTED','RELEASED','BLOCKED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  seq BIGINT NOT NULL UNIQUE,
  request_id TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  parent_chain_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  tool TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  execution_status TEXT NOT NULL,
  policy_version INTEGER,
  channel TEXT NOT NULL,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  result_summary TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_alerts (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
  request_id TEXT,
  severity TEXT NOT NULL CHECK (severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
  alert_type TEXT NOT NULL,
  message TEXT NOT NULL,
  acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agents_owner ON agents (owner_user_id);
CREATE INDEX IF NOT EXISTS idx_policies_owner_agent ON policies (owner_user_id, subject_agent_id, status);
CREATE INDEX IF NOT EXISTS idx_delegations_owner ON delegations (owner_user_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_owner_seq ON audit_events (owner_user_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_spend_owner_agent ON spend_ledger (owner_user_id, agent_id, created_at DESC);

-- Append-only immutability enforcement for audit_events
CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_events table is append-only; UPDATE and DELETE are prohibited';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_append_only ON audit_events;
CREATE TRIGGER trg_audit_append_only
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

-- ── Row-Level Security (Owner Isolation) ───────────────────────────────────
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE spend_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE monitoring_alerts ENABLE ROW LEVEL SECURITY;

-- Owner policies: authenticated Supabase users see and mutate ONLY their own tenant records
DROP POLICY IF EXISTS users_self_isolation ON users;
CREATE POLICY users_self_isolation ON users
  FOR ALL USING (auth.uid()::text = auth_user_id)
  WITH CHECK (auth.uid()::text = auth_user_id);

DROP POLICY IF EXISTS agents_owner_isolation ON agents;
CREATE POLICY agents_owner_isolation ON agents
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS creds_owner_isolation ON agent_credentials;
CREATE POLICY creds_owner_isolation ON agent_credentials
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS policies_owner_isolation ON policies;
CREATE POLICY policies_owner_isolation ON policies
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS policy_rules_owner_isolation ON policy_rules;
CREATE POLICY policy_rules_owner_isolation ON policy_rules
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS delegations_owner_isolation ON delegations;
CREATE POLICY delegations_owner_isolation ON delegations
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS tools_read_authenticated ON tool_definitions;
CREATE POLICY tools_read_authenticated ON tool_definitions
  FOR SELECT USING (auth.role() = 'authenticated');

DROP POLICY IF EXISTS action_requests_owner_isolation ON action_requests;
CREATE POLICY action_requests_owner_isolation ON action_requests
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS approvals_owner_isolation ON approvals;
CREATE POLICY approvals_owner_isolation ON approvals
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS spend_ledger_owner_isolation ON spend_ledger;
CREATE POLICY spend_ledger_owner_isolation ON spend_ledger
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS audit_events_owner_read ON audit_events;
CREATE POLICY audit_events_owner_read ON audit_events
  FOR SELECT USING (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS alerts_owner_isolation ON monitoring_alerts;
CREATE POLICY alerts_owner_isolation ON monitoring_alerts
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);
