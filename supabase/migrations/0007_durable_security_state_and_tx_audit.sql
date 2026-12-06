-- AgentVault — Durable Security State, Transactional Audit Chain & Complete RLS Hardening
-- Safe, idempotent migration (builds cleanly on 0001..0006).

-- 1. Ensure pgcrypto extension exists for transactional audit hash verification inside Postgres
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 2. Complete user MFA & auth columns so auth state survives instance restarts cleanly
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret_enc TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_totp_step BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_recovery_codes_json JSONB;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_updated_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;

ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS refresh_token_hash TEXT;

-- 3. Preserve exact millisecond UTC timestamp string alongside TIMESTAMPTZ for deterministic SHA-256 verification
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS timestamp_iso TEXT;

-- 4. Durable connector quotas & sandbox reference tables
CREATE TABLE IF NOT EXISTS connector_quotas (
  connector TEXT PRIMARY KEY,
  daily_limit INTEGER NOT NULL,
  used_today INTEGER NOT NULL DEFAULT 0,
  last_reset_date TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS seeded_products (
  id TEXT PRIMARY KEY,
  sku TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  merchant TEXT NOT NULL,
  price_inr NUMERIC(12, 2) NOT NULL,
  rating NUMERIC(4, 2) NOT NULL,
  description TEXT NOT NULL,
  is_injection_fixture BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS simulated_carts (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(auth_user_id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  merchant TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN','CHECKED_OUT')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS simulated_cart_items (
  id TEXT PRIMARY KEY,
  cart_id TEXT NOT NULL REFERENCES simulated_carts(id) ON DELETE CASCADE,
  product_id TEXT NOT NULL REFERENCES seeded_products(id),
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  unit_price_inr NUMERIC(12, 2) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_agent_receipts_audit_event ON agent_receipts (owner_user_id, audit_event_id);
CREATE INDEX IF NOT EXISTS idx_pg_approvals_owner_decision ON approvals (owner_user_id, decision, expires_at);
CREATE INDEX IF NOT EXISTS idx_pg_action_requests_owner ON action_requests (owner_user_id, created_at DESC);

-- 5. Lock sensitive tables to server service role only (RLS enabled; browser anon/user JWTs denied direct mutations)
ALTER TABLE connector_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE seeded_products ENABLE ROW LEVEL SECURITY;
ALTER TABLE simulated_carts ENABLE ROW LEVEL SECURITY;
ALTER TABLE simulated_cart_items ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS connector_quotas_server_only ON connector_quotas;
CREATE POLICY connector_quotas_server_only ON connector_quotas FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS seeded_products_read_auth ON seeded_products;
CREATE POLICY seeded_products_read_auth ON seeded_products FOR SELECT USING (auth.role() = 'authenticated');

DROP POLICY IF EXISTS simulated_carts_server_only ON simulated_carts;
CREATE POLICY simulated_carts_server_only ON simulated_carts FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS simulated_cart_items_server_only ON simulated_cart_items;
CREATE POLICY simulated_cart_items_server_only ON simulated_cart_items FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS action_requests_server_only ON action_requests;
DROP POLICY IF EXISTS action_requests_owner_isolation ON action_requests;
CREATE POLICY action_requests_server_only ON action_requests FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS spend_ledger_server_only ON spend_ledger;
DROP POLICY IF EXISTS spend_ledger_owner_isolation ON spend_ledger;
CREATE POLICY spend_ledger_server_only ON spend_ledger FOR ALL USING (FALSE) WITH CHECK (FALSE);

DROP POLICY IF EXISTS delegations_server_only ON delegations;
DROP POLICY IF EXISTS delegations_owner_isolation ON delegations;
CREATE POLICY delegations_server_only ON delegations FOR ALL USING (FALSE) WITH CHECK (FALSE);

-- 6. Transactional Advisory-Locked Audit Append RPC (prevents seq/previous_hash chain forks under concurrency)
CREATE OR REPLACE FUNCTION public.append_audit_event_tx(
  p_event_id TEXT,
  p_request_id TEXT,
  p_owner_user_id TEXT,
  p_actor TEXT,
  p_parent_chain_json JSONB,
  p_tool TEXT,
  p_action TEXT,
  p_resource TEXT,
  p_decision TEXT,
  p_reason_code TEXT,
  p_execution_status TEXT,
  p_policy_version INTEGER,
  p_channel TEXT,
  p_timestamp_iso TEXT,
  p_result_summary TEXT,
  p_client_seq BIGINT DEFAULT NULL,
  p_client_previous_hash TEXT DEFAULT NULL,
  p_client_event_hash TEXT DEFAULT NULL
)
RETURNS TABLE (
  event_id TEXT,
  seq BIGINT,
  previous_hash TEXT,
  event_hash TEXT,
  resequenced BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_last_seq BIGINT;
  v_last_hash TEXT;
  v_next_seq BIGINT;
  v_prev_hash TEXT;
  v_event_hash TEXT;
  v_ts_iso TEXT;
  v_resequenced BOOLEAN := FALSE;
  v_hash_input TEXT;
BEGIN
  -- Serialize all concurrent audit writers across app workers/instances
  PERFORM pg_advisory_xact_lock(741928301);

  -- Idempotent return if this exact event_id was already recorded
  IF EXISTS (SELECT 1 FROM public.audit_events ae WHERE ae.event_id = p_event_id) THEN
    RETURN QUERY
      SELECT ae.event_id, ae.seq, ae.previous_hash, ae.event_hash, FALSE
      FROM public.audit_events ae
      WHERE ae.event_id = p_event_id;
    RETURN;
  END IF;

  SELECT ae.seq, ae.event_hash
    INTO v_last_seq, v_last_hash
    FROM public.audit_events ae
    ORDER BY ae.seq DESC
    LIMIT 1;

  v_next_seq := COALESCE(v_last_seq, 0) + 1;
  v_prev_hash := COALESCE(v_last_hash, repeat('0', 64));
  v_ts_iso := COALESCE(NULLIF(p_timestamp_iso, ''), to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));

  IF p_client_seq IS NOT NULL
     AND p_client_seq = v_next_seq
     AND p_client_previous_hash = v_prev_hash
     AND p_client_event_hash IS NOT NULL THEN
    v_event_hash := p_client_event_hash;
    v_resequenced := FALSE;
  ELSE
    v_hash_input := p_event_id
      || '|' || v_next_seq::TEXT
      || '|' || p_request_id
      || '|' || p_owner_user_id
      || '|' || p_actor
      || '|' || p_tool
      || '|' || p_action
      || '|' || p_resource
      || '|' || p_decision
      || '|' || p_reason_code
      || '|' || p_execution_status
      || '|' || p_result_summary
      || '|' || v_ts_iso
      || '|' || v_prev_hash;
    v_event_hash := encode(digest(convert_to(v_hash_input, 'UTF8'), 'sha256'), 'hex');
    v_resequenced := TRUE;
  END IF;

  INSERT INTO public.audit_events (
    event_id, seq, request_id, owner_user_id, actor, parent_chain_json,
    tool, action, resource, decision, reason_code, execution_status,
    policy_version, channel, "timestamp", timestamp_iso, result_summary,
    previous_hash, event_hash
  ) VALUES (
    p_event_id, v_next_seq, p_request_id, p_owner_user_id, p_actor, COALESCE(p_parent_chain_json, '[]'::jsonb),
    p_tool, p_action, p_resource, p_decision, p_reason_code, p_execution_status,
    p_policy_version, p_channel, v_ts_iso::timestamptz, v_ts_iso, p_result_summary,
    v_prev_hash, v_event_hash
  );

  RETURN QUERY SELECT p_event_id, v_next_seq, v_prev_hash, v_event_hash, v_resequenced;
END;
$$;

REVOKE ALL ON FUNCTION public.append_audit_event_tx(
  TEXT, TEXT, TEXT, TEXT, JSONB, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, BIGINT, TEXT, TEXT
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.append_audit_event_tx(
  TEXT, TEXT, TEXT, TEXT, JSONB, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, INTEGER, TEXT, TEXT, TEXT, BIGINT, TEXT, TEXT
) TO service_role;
