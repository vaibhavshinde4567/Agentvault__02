-- AgentVault Additive Migration 0004: Private Judge Environment Tracking & Strict Owner RLS
-- Preserves all existing tables, triggers, and security policies without weakening RLS or audit immutability.

CREATE TABLE IF NOT EXISTS public.private_judge_runs (
  run_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES public.users(auth_user_id) ON DELETE CASCADE,
  target_email TEXT NOT NULL,
  resolved_supabase_user_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('INITIALIZING', 'READY', 'RESET')),
  summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  initialized_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.private_judge_records (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES public.private_judge_runs(run_id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES public.users(auth_user_id) ON DELETE CASCADE,
  table_name TEXT NOT NULL,
  record_id TEXT NOT NULL,
  scenario_code TEXT NOT NULL,
  execution_mode TEXT NOT NULL CHECK (execution_mode IN ('EXECUTED', 'SEEDED_FIXTURE')),
  synthetic_tag TEXT NOT NULL DEFAULT 'SYNTHETIC DEMO DATA',
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (owner_user_id, table_name, record_id)
);

CREATE INDEX IF NOT EXISTS idx_pj_runs_owner ON public.private_judge_runs(owner_user_id, status);
CREATE INDEX IF NOT EXISTS idx_pj_records_owner_tbl ON public.private_judge_records(owner_user_id, table_name);
CREATE INDEX IF NOT EXISTS idx_pj_records_run ON public.private_judge_records(run_id);

-- Strict Row-Level Security: records are readable/manageable strictly by their non-demo owner/organization members
ALTER TABLE public.private_judge_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.private_judge_records ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pj_runs_owner_select ON public.private_judge_runs;
CREATE POLICY pj_runs_owner_select ON public.private_judge_runs
  FOR SELECT TO authenticated
  USING (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin','member'])
  );

DROP POLICY IF EXISTS pj_runs_owner_insert ON public.private_judge_runs;
CREATE POLICY pj_runs_owner_insert ON public.private_judge_runs
  FOR INSERT TO authenticated
  WITH CHECK (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner'])
  );

DROP POLICY IF EXISTS pj_runs_owner_update ON public.private_judge_runs;
CREATE POLICY pj_runs_owner_update ON public.private_judge_runs
  FOR UPDATE TO authenticated
  USING (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner'])
  )
  WITH CHECK (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner'])
  );

DROP POLICY IF EXISTS pj_runs_owner_delete ON public.private_judge_runs;
CREATE POLICY pj_runs_owner_delete ON public.private_judge_runs
  FOR DELETE TO authenticated
  USING (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner'])
  );

DROP POLICY IF EXISTS pj_records_owner_select ON public.private_judge_records;
CREATE POLICY pj_records_owner_select ON public.private_judge_records
  FOR SELECT TO authenticated
  USING (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner','admin','member'])
  );

DROP POLICY IF EXISTS pj_records_owner_insert ON public.private_judge_records;
CREATE POLICY pj_records_owner_insert ON public.private_judge_records
  FOR INSERT TO authenticated
  WITH CHECK (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner'])
  );

DROP POLICY IF EXISTS pj_records_owner_delete ON public.private_judge_records;
CREATE POLICY pj_records_owner_delete ON public.private_judge_records
  FOR DELETE TO authenticated
  USING (
    auth.uid()::text = owner_user_id
    AND public.agentvault_has_org_role(owner_user_id, ARRAY['owner'])
  );

REVOKE ALL ON TABLE public.private_judge_runs, public.private_judge_records FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.private_judge_runs, public.private_judge_records TO authenticated;

-- Note: trg_audit_append_only in 0001 preserves WORM immutability on public.audit_events in PostgreSQL.
-- Selective reset cleans up domain records tracked in private_judge_records; on SQLite local runtime,
-- selective audit reset also cleanly unlinks synthetic events and re-computes the global SHA-256 chain.
