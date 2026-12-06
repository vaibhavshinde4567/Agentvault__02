-- AgentVault — Sentinel Real Agent, Demo Bank, Patrol, Vault History & OAuth Handshake Migration
-- Safe, idempotent migration (preserves 0001..0005). Enforces Supabase PostgreSQL persistence & strict server-only RLS.

-- Ensure auth_otp_challenges exists in PostgreSQL for cross-instance reset/OTP tokens
CREATE TABLE IF NOT EXISTS auth_otp_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  channel TEXT NOT NULL CHECK (channel IN ('email_otp','phone_otp','email_verify','password_reset')),
  target TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_auth_otp_target ON auth_otp_challenges (channel, target, created_at DESC);

CREATE TABLE IF NOT EXISTS oauth_handshakes (
  nonce TEXT PRIMARY KEY,
  poll_secret_hash TEXT NOT NULL,
  provider TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING','COMPLETED','ERROR')),
  result_json JSONB,
  error_message TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_oauth_handshakes_expires ON oauth_handshakes (expires_at);

CREATE TABLE IF NOT EXISTS sentinel_runs (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  goal TEXT NOT NULL,
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('user','patrol','gateway_block')),
  status TEXT NOT NULL CHECK (status IN ('queued','running','waiting_for_approval','done','failed','stopped','paused')),
  model_used TEXT,
  last_interaction_id TEXT,
  pending_approval_id TEXT,
  pending_tool_call_id TEXT,
  pending_tool_name TEXT,
  pending_tool_args_json JSONB,
  model_turns_used INTEGER NOT NULL DEFAULT 0,
  tool_calls_used INTEGER NOT NULL DEFAULT 0,
  final_report_json JSONB,
  error_message TEXT,
  stop_requested BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_sentinel_v2_runs_owner ON sentinel_runs (owner_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS sentinel_steps (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES sentinel_runs(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  step_index INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('plan','tool_call','tool_result','decision','approval_wait','report','error')),
  title TEXT NOT NULL,
  detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_sentinel_v2_steps_run ON sentinel_steps (run_id, step_index ASC);

CREATE TABLE IF NOT EXISTS sentinel_memory (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('user','sentinel_verified','patrol')),
  category TEXT NOT NULL,
  fact TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_sentinel_memory_owner ON sentinel_memory (owner_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS patrol_settings (
  owner_user_id TEXT PRIMARY KEY REFERENCES users(auth_user_id) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  email_delivery BOOLEAN NOT NULL DEFAULT FALSE,
  last_run_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS patrol_briefings (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  run_id TEXT REFERENCES sentinel_runs(id) ON DELETE SET NULL,
  summary TEXT NOT NULL,
  findings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  emailed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_patrol_briefings_owner ON patrol_briefings (owner_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS vault_item_history (
  id TEXT PRIMARY KEY,
  vault_item_id TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  previous_encrypted_secret TEXT,
  previous_secret_nonce TEXT,
  previous_secret_tag TEXT,
  previous_secret_hmac TEXT,
  previous_key_version INTEGER NOT NULL DEFAULT 1,
  changed_by TEXT NOT NULL,
  receipt_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_vault_history_item ON vault_item_history (vault_item_id, created_at DESC);

CREATE TABLE IF NOT EXISTS demo_bank_accounts (
  owner_user_id TEXT PRIMARY KEY REFERENCES users(auth_user_id) ON DELETE CASCADE,
  account_label TEXT NOT NULL,
  account_number_masked TEXT NOT NULL,
  balance_inr NUMERIC(12, 2) NOT NULL DEFAULT 142850.50,
  expected_username TEXT NOT NULL,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_bank_logs (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('SUCCESS','FAILED')),
  detail TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_demo_bank_logs_owner ON demo_bank_logs (owner_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS daily_model_budgets (
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  budget_date TEXT NOT NULL,
  calls_used INTEGER NOT NULL DEFAULT 0,
  daily_limit INTEGER NOT NULL DEFAULT 80,
  PRIMARY KEY (owner_user_id, budget_date)
);

CREATE TABLE IF NOT EXISTS system_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable Row Level Security across all tables
ALTER TABLE auth_otp_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth_handshakes ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel_memory ENABLE ROW LEVEL SECURITY;
ALTER TABLE patrol_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE patrol_briefings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_item_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE demo_bank_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE demo_bank_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE daily_model_budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE system_settings ENABLE ROW LEVEL SECURITY;

-- Enforce server-only access on sensitive tables (browser anon/authenticated tokens cannot directly read/write)
DROP POLICY IF EXISTS auth_otp_server_only ON auth_otp_challenges;
CREATE POLICY auth_otp_server_only ON auth_otp_challenges FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS oauth_handshakes_server_only ON oauth_handshakes;
CREATE POLICY oauth_handshakes_server_only ON oauth_handshakes FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS vault_items_server_only ON vault_items;
DROP POLICY IF EXISTS vault_items_owner_isolation ON vault_items;
CREATE POLICY vault_items_server_only ON vault_items FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS vault_history_server_only ON vault_item_history;
CREATE POLICY vault_history_server_only ON vault_item_history FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS policies_server_only ON policies;
DROP POLICY IF EXISTS policies_org_read ON policies;
DROP POLICY IF EXISTS policies_admin_mfa_write ON policies;
CREATE POLICY policies_server_only ON policies FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS policy_rules_server_only ON policy_rules;
DROP POLICY IF EXISTS policy_rules_owner_isolation ON policy_rules;
CREATE POLICY policy_rules_server_only ON policy_rules FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS approvals_server_only ON approvals;
DROP POLICY IF EXISTS approvals_org_read ON approvals;
DROP POLICY IF EXISTS approvals_admin_mfa_write ON approvals;
CREATE POLICY approvals_server_only ON approvals FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS audit_events_server_only ON audit_events;
DROP POLICY IF EXISTS audit_events_owner_read ON audit_events;
CREATE POLICY audit_events_server_only ON audit_events FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS demo_bank_accounts_server_only ON demo_bank_accounts;
CREATE POLICY demo_bank_accounts_server_only ON demo_bank_accounts FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS demo_bank_logs_server_only ON demo_bank_logs;
CREATE POLICY demo_bank_logs_server_only ON demo_bank_logs FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS daily_model_budgets_server_only ON daily_model_budgets;
CREATE POLICY daily_model_budgets_server_only ON daily_model_budgets FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS system_settings_server_only ON system_settings;
CREATE POLICY system_settings_server_only ON system_settings FOR ALL USING (FALSE) WITH CHECK (FALSE);

-- Owner-scoped read policies for non-secret telemetry tables (writes remain server service-role only)
DROP POLICY IF EXISTS sentinel_runs_v2_owner_read ON sentinel_runs;
CREATE POLICY sentinel_runs_v2_owner_read ON sentinel_runs
  FOR SELECT USING (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS sentinel_steps_v2_owner_read ON sentinel_steps;
CREATE POLICY sentinel_steps_v2_owner_read ON sentinel_steps
  FOR SELECT USING (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS sentinel_memory_owner_read ON sentinel_memory;
CREATE POLICY sentinel_memory_owner_read ON sentinel_memory
  FOR SELECT USING (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS patrol_settings_owner_read ON patrol_settings;
CREATE POLICY patrol_settings_owner_read ON patrol_settings
  FOR SELECT USING (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS patrol_briefings_owner_read ON patrol_briefings;
CREATE POLICY patrol_briefings_owner_read ON patrol_briefings
  FOR SELECT USING (auth.uid()::text = owner_user_id);
