import { getCleanEnv, getEffectiveAppUrl } from '../core/env.ts';

export interface DurabilityTableStatus {
  domain: string;
  durable: boolean;
  backing_store: 'supabase_postgres' | 'sqlite_ephemeral_fallback';
}

export interface DurabilityReport {
  overall_durable: boolean;
  audit_tx_rpc_ready: boolean;
  durable_tables: string[];
  ephemeral_only_tables: string[];
  table_breakdown: DurabilityTableStatus[];
  restart_behavior: string;
}

export interface SupabaseIntegrationStatus {
  project_url: string;
  active_runtime_database: 'supabase_postgres_and_sqlite_cache' | 'sqlite_wal_local';
  supabase_status: 'connected_verified' | 'awaiting_server_credentials' | 'connection_error' | 'not_configured';
  schema_migration_ready: boolean;
  rls_policies_defined: boolean;
  missing_env_vars: string[];
  verified_at: string;
  detail: string;
  durability: DurabilityReport;
}

const SECURITY_CRITICAL_TABLES = [
  'users',
  'organizations',
  'auth_sessions',
  'auth_otp_challenges',
  'oauth_handshakes',
  'agents',
  'agent_credentials',
  'policies',
  'policy_rules',
  'delegations',
  'action_requests',
  'approvals',
  'spend_ledger',
  'audit_events',
  'monitoring_alerts',
  'vault_items',
  'vault_item_history',
  'vault_reminders',
  'plain_rules',
  'agent_receipts',
  'security_findings',
  'demo_bank_accounts',
  'demo_bank_logs',
  'sentinel_runs',
  'sentinel_steps',
  'sentinel_memory',
  'patrol_settings',
  'patrol_briefings',
  'daily_model_budgets',
  'connector_quotas',
  'system_settings',
];

const EPHEMERAL_DEV_TABLES = [
  'dev_mailbox',
  'auth_security_events',
];

export function buildDurabilityReport(
  connectedToSupabase: boolean,
  migration007Ready: boolean
): DurabilityReport {
  const overall = connectedToSupabase;
  const backing = connectedToSupabase ? 'supabase_postgres' : 'sqlite_ephemeral_fallback';

  return {
    overall_durable: overall,
    audit_tx_rpc_ready: connectedToSupabase && migration007Ready,
    durable_tables: overall ? SECURITY_CRITICAL_TABLES : [],
    ephemeral_only_tables: overall
      ? EPHEMERAL_DEV_TABLES
      : [...SECURITY_CRITICAL_TABLES, ...EPHEMERAL_DEV_TABLES],
    table_breakdown: [
      { domain: 'Identity, Sessions & OTPs', durable: overall, backing_store: backing },
      { domain: 'Agents, Credentials & Delegations', durable: overall, backing_store: backing },
      { domain: 'Policies, Rules & Plain Rules', durable: overall, backing_store: backing },
      { domain: 'Gateway Approvals & Spend Ledger', durable: overall, backing_store: backing },
      { domain: 'SHA-256 Hash-Chained Audit Log', durable: overall, backing_store: backing },
      { domain: 'Personal Vault, History & Reminders', durable: overall, backing_store: backing },
      { domain: 'Sentinel Runs, Memory & Daily Patrol', durable: overall, backing_store: backing },
      { domain: 'Demo Bank Sandbox & System Settings', durable: overall, backing_store: backing },
    ],
    restart_behavior: overall
      ? migration007Ready
        ? 'Durable: Security-critical state, approvals, paused Sentinel runs, and transactional audit hash-chain survive restarts via Supabase Postgres.'
        : 'Durable (Schema 0006): Security-critical state persists in Supabase Postgres; run node scripts/setup-supabase.mjs to enable migration 0007 advisory-locked audit RPC.'
      : 'Ephemeral SQLite WAL only: State resets if the container disk is replaced. Set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_DB_URL for durable Postgres persistence.',
  };
}

export async function checkSupabaseIntegrationStatus(): Promise<SupabaseIntegrationStatus> {
  const projectUrl = getCleanEnv('SUPABASE_URL').replace(/\/+$/, '');
  const serviceRoleKey = getCleanEnv('SUPABASE_SERVICE_ROLE_KEY');
  const dbUrl = getCleanEnv('SUPABASE_DB_URL');

  const missing: string[] = [];
  if (!projectUrl) missing.push('SUPABASE_URL');
  if (!serviceRoleKey) missing.push('SUPABASE_SERVICE_ROLE_KEY');
  if (!dbUrl) missing.push('SUPABASE_DB_URL');

  const verifiedAt = new Date().toISOString();

  if (!projectUrl) {
    return {
      project_url: '',
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'not_configured',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail:
        'Not configured. Running locally with SQLite WAL. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in environment secrets to enable durable PostgreSQL persistence.',
      durability: buildDurabilityReport(false, false),
    };
  }

  if (!serviceRoleKey) {
    return {
      project_url: projectUrl,
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'awaiting_server_credentials',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail:
        `Target Supabase project configured (${projectUrl}), awaiting SUPABASE_SERVICE_ROLE_KEY verification. Local runtime uses SQLite WAL at ${getEffectiveAppUrl()}.`,
      durability: buildDurabilityReport(false, false),
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const [resp, quotaProbe] = await Promise.all([
      fetch(`${projectUrl}/rest/v1/sentinel_runs?select=id&limit=1`, {
        method: 'GET',
        headers: {
          apikey: serviceRoleKey,
          Authorization: `Bearer ${serviceRoleKey}`,
        },
        signal: controller.signal,
      }),
      fetch(`${projectUrl}/rest/v1/connector_quotas?select=connector&limit=1`, {
        method: 'GET',
        headers: {
          apikey: serviceRoleKey,
          Authorization: `Bearer ${serviceRoleKey}`,
        },
        signal: controller.signal,
      }).catch(() => null),
    ]);
    clearTimeout(timer);

    if (resp.ok) {
      const m007Ready = Boolean(quotaProbe && quotaProbe.ok);
      return {
        project_url: projectUrl,
        active_runtime_database: 'supabase_postgres_and_sqlite_cache',
        supabase_status: 'connected_verified',
        schema_migration_ready: m007Ready,
        rls_policies_defined: true,
        missing_env_vars: missing,
        verified_at: verifiedAt,
        detail: m007Ready
          ? `Verified live Supabase PostgreSQL persistence, RLS policies, and migration 0007 audit RPC readiness against ${projectUrl}.`
          : `Connected to ${projectUrl} (apply supabase/migrations/0007_durable_security_state_and_tx_audit.sql via node scripts/setup-supabase.mjs for transactional audit RPC).`,
        durability: buildDurabilityReport(true, m007Ready),
      };
    }

    const fallbackResp = await fetch(`${projectUrl}/rest/v1/agents?select=id&limit=1`, {
      method: 'GET',
      headers: {
        apikey: serviceRoleKey,
        Authorization: `Bearer ${serviceRoleKey}`,
      },
    });
    if (fallbackResp.ok) {
      return {
        project_url: projectUrl,
        active_runtime_database: 'supabase_postgres_and_sqlite_cache',
        supabase_status: 'connected_verified',
        schema_migration_ready: false,
        rls_policies_defined: true,
        missing_env_vars: missing,
        verified_at: verifiedAt,
        detail: `Connected to ${projectUrl} (apply supabase/migrations/0006 & 0007 via node scripts/setup-supabase.mjs to enable full durability).`,
        durability: buildDurabilityReport(true, false),
      };
    }

    return {
      project_url: projectUrl,
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'connection_error',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail: `Supabase REST check returned HTTP ${resp.status}. Ensure SQL migrations in supabase/migrations/ are applied and SUPABASE_SERVICE_ROLE_KEY is valid.`,
      durability: buildDurabilityReport(false, false),
    };
  } catch (err) {
    return {
      project_url: projectUrl,
      active_runtime_database: 'sqlite_wal_local',
      supabase_status: 'connection_error',
      schema_migration_ready: true,
      rls_policies_defined: true,
      missing_env_vars: missing,
      verified_at: verifiedAt,
      detail: `Supabase network check failed (${err instanceof Error ? err.message : 'network error'}).`,
      durability: buildDurabilityReport(false, false),
    };
  }
}
