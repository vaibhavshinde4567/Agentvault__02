-- AgentVault — Safe Non-Destructive Auth, RBAC, MFA & Organization RLS Migration
-- Target project: Your Supabase project (configured via SUPABASE_URL / SUPABASE_DB_URL)
-- Preserves all Stage 4 tables created in 0001_agentvault_schema_and_rls.sql.

-- 1. Extend users table safely without dropping or recreating
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enrolled_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS organization_id TEXT NOT NULL DEFAULT 'org_default';
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider TEXT NOT NULL DEFAULT 'password';
ALTER TABLE users ADD COLUMN IF NOT EXISTS supabase_user_id UUID UNIQUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Enforce canonical AgentVault roles (owner, admin, member)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'users_role_check'
  ) THEN
    ALTER TABLE users
      ADD CONSTRAINT users_role_check CHECK (role IN ('owner', 'admin', 'member'));
  END IF;
END $$;

-- 2. Organizations & Role Membership (strict isolation between real orgs and demo identities)
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  is_demo BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS organization_members (
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  invited_by TEXT REFERENCES users(auth_user_id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (organization_id, user_id)
);

-- 3. Server-side Session Tracking & Revocation Log
CREATE TABLE IF NOT EXISTS auth_sessions (
  session_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  auth_method TEXT NOT NULL,
  aal TEXT NOT NULL DEFAULT 'aal1' CHECK (aal IN ('aal1', 'aal2')),
  mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
  remember_me BOOLEAN NOT NULL DEFAULT FALSE,
  ip_address TEXT,
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS auth_security_events (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(auth_user_id) ON DELETE SET NULL,
  email_or_target TEXT NOT NULL,
  event_type TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'BLOCKED', 'LOCKED')),
  ip_address TEXT,
  detail TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions (user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_auth_events_user ON auth_security_events (user_id, created_at DESC);

-- 4. RLS Helper Functions (SECURITY DEFINER with fixed search_path)
CREATE OR REPLACE FUNCTION public.agentvault_has_org_role(
  target_owner_id TEXT,
  allowed_roles TEXT[]
) RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM users u
    LEFT JOIN organization_members om
      ON om.organization_id = u.organization_id
      AND om.user_id = auth.uid()::text
    WHERE u.auth_user_id = target_owner_id
      AND u.is_demo = FALSE
      AND (
        (u.auth_user_id = auth.uid()::text AND u.role = ANY(allowed_roles))
        OR (om.user_id = auth.uid()::text AND om.role = ANY(allowed_roles))
      )
  );
$$;

CREATE OR REPLACE FUNCTION public.agentvault_mfa_satisfied() RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT COALESCE(
    (
      SELECT CASE
        WHEN u.mfa_enabled = FALSE THEN TRUE
        ELSE (auth.jwt() ->> 'aal') = 'aal2'
      END
      FROM users u
      WHERE u.auth_user_id = auth.uid()::text
    ),
    FALSE
  );
$$;

-- 5. Enable Row-Level Security on new tables and strengthen existing RLS policies
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_security_events ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS organizations_member_read ON organizations;
CREATE POLICY organizations_member_read ON organizations
  FOR SELECT USING (
    is_demo = FALSE AND (
      owner_user_id = auth.uid()::text
      OR EXISTS (
        SELECT 1 FROM organization_members om
        WHERE om.organization_id = organizations.id AND om.user_id = auth.uid()::text
      )
    )
  );

DROP POLICY IF EXISTS organizations_owner_write ON organizations;
CREATE POLICY organizations_owner_write ON organizations
  FOR ALL USING (owner_user_id = auth.uid()::text AND is_demo = FALSE)
  WITH CHECK (owner_user_id = auth.uid()::text AND is_demo = FALSE);

DROP POLICY IF EXISTS org_members_isolation ON organization_members;
CREATE POLICY org_members_isolation ON organization_members
  FOR SELECT USING (
    user_id = auth.uid()::text
    OR EXISTS (
      SELECT 1 FROM organization_members self_m
      WHERE self_m.organization_id = organization_members.organization_id
        AND self_m.user_id = auth.uid()::text
        AND self_m.role IN ('owner', 'admin')
    )
  );

DROP POLICY IF EXISTS org_members_admin_manage ON organization_members;
CREATE POLICY org_members_admin_manage ON organization_members
  FOR ALL USING (
    public.agentvault_mfa_satisfied()
    AND EXISTS (
      SELECT 1 FROM organization_members self_m
      WHERE self_m.organization_id = organization_members.organization_id
        AND self_m.user_id = auth.uid()::text
        AND self_m.role = 'owner'
    )
  )
  WITH CHECK (
    public.agentvault_mfa_satisfied()
    AND EXISTS (
      SELECT 1 FROM organization_members self_m
      WHERE self_m.organization_id = organization_members.organization_id
        AND self_m.user_id = auth.uid()::text
        AND self_m.role = 'owner'
    )
  );

DROP POLICY IF EXISTS auth_sessions_self ON auth_sessions;
CREATE POLICY auth_sessions_self ON auth_sessions
  FOR ALL USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS auth_events_self_read ON auth_security_events;
CREATE POLICY auth_events_self_read ON auth_security_events
  FOR SELECT USING (user_id = auth.uid()::text);

-- Strengthen sensitive write policies with RBAC + MFA (AAL2 when MFA enabled)
DROP POLICY IF EXISTS policies_owner_isolation ON policies;
CREATE POLICY policies_org_read ON policies
  FOR SELECT USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin','member']));
CREATE POLICY policies_admin_mfa_write ON policies
  FOR ALL USING (
    public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin'])
    AND public.agentvault_mfa_satisfied()
  )
  WITH CHECK (
    public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin'])
    AND public.agentvault_mfa_satisfied()
  );

DROP POLICY IF EXISTS creds_owner_isolation ON agent_credentials;
CREATE POLICY creds_org_read ON agent_credentials
  FOR SELECT USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin','member']));
CREATE POLICY creds_admin_mfa_write ON agent_credentials
  FOR ALL USING (
    public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin'])
    AND public.agentvault_mfa_satisfied()
  )
  WITH CHECK (
    public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin'])
    AND public.agentvault_mfa_satisfied()
  );

DROP POLICY IF EXISTS approvals_owner_isolation ON approvals;
CREATE POLICY approvals_org_read ON approvals
  FOR SELECT USING (public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin','member']));
CREATE POLICY approvals_admin_mfa_write ON approvals
  FOR ALL USING (
    public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin'])
    AND public.agentvault_mfa_satisfied()
  )
  WITH CHECK (
    public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin'])
    AND public.agentvault_mfa_satisfied()
  );
