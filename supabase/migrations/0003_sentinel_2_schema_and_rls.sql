-- Additive Sentinel 2.0 schema & strict tenant RLS migration (preserves 0001 and 0002)

CREATE TABLE IF NOT EXISTS public.sentinel_investigation_runs (
  investigation_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  is_demo BOOLEAN NOT NULL DEFAULT FALSE,
  scenario_id TEXT,
  target_agent_id TEXT NOT NULL,
  objective TEXT NOT NULL,
  workflow_state TEXT NOT NULL CHECK (workflow_state IN (
    'QUEUED','PLANNING','INVESTIGATING','AWAITING_APPROVAL','REPLANNING','COMPLETED','FAILED','CANCELLED'
  )),
  reasoning_mode TEXT NOT NULL,
  gemini_status TEXT NOT NULL,
  cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
  parent_investigation_id TEXT,
  current_step INTEGER NOT NULL DEFAULT 0,
  max_iterations INTEGER NOT NULL DEFAULT 8,
  max_tool_calls INTEGER NOT NULL DEFAULT 8,
  tool_calls_used INTEGER NOT NULL DEFAULT 0,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS public.sentinel_investigation_steps (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES public.sentinel_investigation_runs(investigation_id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL,
  step_number INTEGER NOT NULL,
  loop_phase TEXT NOT NULL,
  action_type TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  status TEXT NOT NULL,
  expected_result TEXT,
  actual_output_summary TEXT,
  rationale TEXT,
  next_step_criteria TEXT,
  evidence_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  redacted_input_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  redacted_output_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  contradiction_detected BOOLEAN NOT NULL DEFAULT FALSE,
  replanned BOOLEAN NOT NULL DEFAULT FALSE,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.sentinel_specialist_findings (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES public.sentinel_investigation_runs(investigation_id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL,
  specialist_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('COMPLETED','TIMED_OUT','FAILED','SKIPPED')),
  confidence INTEGER NOT NULL,
  findings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  contradictions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  missing_info_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pg_sentinel_runs_owner ON public.sentinel_investigation_runs(owner_user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_pg_sentinel_steps_inv ON public.sentinel_investigation_steps(investigation_id, step_number ASC);
CREATE INDEX IF NOT EXISTS idx_pg_sentinel_specialists_inv ON public.sentinel_specialist_findings(investigation_id);

ALTER TABLE public.sentinel_investigation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_investigation_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_specialist_findings ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS sentinel_runs_owner_isolation ON public.sentinel_investigation_runs;
CREATE POLICY sentinel_runs_owner_isolation ON public.sentinel_investigation_runs
  FOR ALL USING (auth.uid()::text = owner_user_id OR is_demo = TRUE)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS sentinel_steps_owner_isolation ON public.sentinel_investigation_steps;
CREATE POLICY sentinel_steps_owner_isolation ON public.sentinel_investigation_steps
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);

DROP POLICY IF EXISTS sentinel_specialists_owner_isolation ON public.sentinel_specialist_findings;
CREATE POLICY sentinel_specialists_owner_isolation ON public.sentinel_specialist_findings
  FOR ALL USING (auth.uid()::text = owner_user_id)
  WITH CHECK (auth.uid()::text = owner_user_id);
