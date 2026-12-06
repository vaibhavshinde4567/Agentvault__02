-- AgentVault — Personal Vault, Checkup, Receipts & Plain-English Rules (Additive & Idempotent)

ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS reauth_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS vault_items (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  category TEXT NOT NULL CHECK (category IN ('login', 'wifi', 'id', 'insurance', 'receipt', 'note')),
  title TEXT NOT NULL,
  subtitle TEXT NOT NULL DEFAULT '',
  username_or_ref TEXT,
  encrypted_secret TEXT,
  secret_nonce TEXT,
  secret_tag TEXT,
  secret_hmac TEXT,
  key_version INTEGER NOT NULL DEFAULT 1,
  notes TEXT NOT NULL DEFAULT '',
  attachment_name TEXT,
  attachment_mime TEXT,
  attachment_encrypted TEXT,
  attachment_nonce TEXT,
  attachment_tag TEXT,
  expires_at TIMESTAMPTZ,
  rotate_recommended BOOLEAN NOT NULL DEFAULT FALSE,
  last_revealed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vault_reminders (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  vault_item_id TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  due_at TIMESTAMPTZ NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'UPCOMING', 'URGENT', 'EXPIRED')),
  dismissed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_receipts (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  audit_event_id TEXT NOT NULL,
  agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
  agent_name TEXT NOT NULL,
  action_type TEXT NOT NULL,
  plain_sentence TEXT NOT NULL,
  reversible BOOLEAN NOT NULL DEFAULT FALSE,
  undo_target_type TEXT,
  undo_target_id TEXT,
  undone_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS plain_rules (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  subject_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  policy_id TEXT REFERENCES policies(id) ON DELETE SET NULL,
  original_sentence TEXT NOT NULL,
  compiled_rule_json JSONB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED', 'SUPERSEDED')),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_findings (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  category TEXT NOT NULL CHECK (category IN ('weak_password', 'reused_password', 'broad_grant', 'expired_credential', 'missing_mfa', 'rotation_needed')),
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  title TEXT NOT NULL,
  plain_explanation TEXT NOT NULL,
  fix_action TEXT NOT NULL,
  resolved BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vault_items_owner_created ON vault_items (owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_items_owner_expires ON vault_items (owner_user_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_vault_reminders_owner ON vault_reminders (owner_user_id, dismissed, due_at);
CREATE INDEX IF NOT EXISTS idx_agent_receipts_owner_created ON agent_receipts (owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_plain_rules_owner_created ON plain_rules (owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_findings_owner ON security_findings (owner_user_id, resolved, created_at DESC);

ALTER TABLE vault_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_reminders ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE plain_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_findings ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS vault_items_owner_isolation ON vault_items;
CREATE POLICY vault_items_owner_isolation ON vault_items
  USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin', 'member']))
  WITH CHECK (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin']));

DROP POLICY IF EXISTS vault_reminders_owner_isolation ON vault_reminders;
CREATE POLICY vault_reminders_owner_isolation ON vault_reminders
  USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin', 'member']))
  WITH CHECK (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin']));

DROP POLICY IF EXISTS agent_receipts_owner_isolation ON agent_receipts;
CREATE POLICY agent_receipts_owner_isolation ON agent_receipts
  USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin', 'member']))
  WITH CHECK (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin']));

DROP POLICY IF EXISTS plain_rules_owner_isolation ON plain_rules;
CREATE POLICY plain_rules_owner_isolation ON plain_rules
  USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin', 'member']))
  WITH CHECK (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin']));

DROP POLICY IF EXISTS security_findings_owner_isolation ON security_findings;
CREATE POLICY security_findings_owner_isolation ON security_findings
  USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin', 'member']))
  WITH CHECK (public.agentvault_has_org_role(owner_user_id, ARRAY['owner', 'admin']));
