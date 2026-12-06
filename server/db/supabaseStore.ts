import type { DatabaseSync } from 'node:sqlite';
import type { SupabaseClient } from '@supabase/supabase-js';
import type { AuditEventRecord } from '../services/auditService.ts';
import { createSupabaseAdminClient, getSupabaseConfig } from '../services/supabaseAuthService.ts';

let loggedMissingTableWarning = false;
let testAdminClientOverride: SupabaseClient | null = null;
const pendingBgWrites = new Set<Promise<unknown>>();
let auditSyncQueue: Promise<void> = Promise.resolve();

export function setSupabaseAdminClientForTesting(client: SupabaseClient | null): void {
  testAdminClientOverride = client;
  loggedMissingTableWarning = false;
}

export async function flushSupabaseSyncQueue(): Promise<void> {
  await auditSyncQueue.catch(() => undefined);
  while (pendingBgWrites.size > 0) {
    const snapshot = Array.from(pendingBgWrites);
    await Promise.allSettled(snapshot);
    await auditSyncQueue.catch(() => undefined);
  }
}

function trackBg<T>(promise: Promise<T>): Promise<T> {
  pendingBgWrites.add(promise);
  void promise.finally(() => {
    pendingBgWrites.delete(promise);
  });
  return promise;
}

function getAdminClient(): SupabaseClient | null {
  if (testAdminClientOverride) return testAdminClientOverride;
  return createSupabaseAdminClient();
}

export function isSupabaseStoreConfigured(): boolean {
  if (testAdminClientOverride) return true;
  const cfg = getSupabaseConfig();
  return Boolean(cfg.url && cfg.serviceRoleKey);
}

function handleStoreError(context: string, err: unknown): void {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  if (!loggedMissingTableWarning && msg) {
    loggedMissingTableWarning = true;
    console.warn(`[supabaseStore] ${context}: ${msg.slice(0, 220)}`);
  }
}

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (raw === null || raw === undefined) return fallback;
  if (typeof raw !== 'string') return raw as T;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function normalizeIsoTimestamp(isoLike: unknown, fallbackIso?: string): string {
  const raw = typeof isoLike === 'string' && isoLike.trim() ? isoLike.trim() : fallbackIso ?? new Date().toISOString();
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(raw)) {
    return raw;
  }
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? new Date().toISOString() : new Date(ms).toISOString();
}

export async function upsertSupabaseRow(
  table: string,
  row: Record<string, unknown>,
  onConflict = 'id'
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { error } = await client.from(table).upsert(row, { onConflict });
    if (error) {
      handleStoreError(`upsert ${table}`, error.message);
      return false;
    }
    return true;
  } catch (err) {
    handleStoreError(`upsert ${table}`, err);
    return false;
  }
}

export async function deleteSupabaseRows(
  table: string,
  filters: Record<string, string | number | boolean>
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    let query = client.from(table).delete();
    for (const [k, v] of Object.entries(filters)) {
      query = query.eq(k, v);
    }
    const { error } = await query;
    if (error) {
      handleStoreError(`delete ${table}`, error.message);
      return false;
    }
    return true;
  } catch (err) {
    handleStoreError(`delete ${table}`, err);
    return false;
  }
}

export function syncRowToSupabaseBg(
  table: string,
  row: Record<string, unknown>,
  onConflict = 'id'
): void {
  if (!isSupabaseStoreConfigured()) return;
  void trackBg(upsertSupabaseRow(table, row, onConflict));
}

export function runSupabaseTaskBg(task: () => Promise<unknown>): void {
  if (!isSupabaseStoreConfigured()) return;
  void trackBg(
    task().catch((err) => {
      handleStoreError('bgTask', err);
    })
  );
}

export async function syncUserAndOrgToSupabase(db: DatabaseSync, userId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const user = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
      | Record<string, unknown>
      | undefined;
    if (!user) return;

    const baseUserPayload: Record<string, unknown> = {
      auth_user_id: user.auth_user_id,
      email: user.email,
      display_name: user.display_name,
      password_hash: user.password_hash,
      role: user.role,
      phone: user.phone ?? null,
      email_verified: Boolean(user.email_verified),
      phone_verified: Boolean(user.phone_verified),
      mfa_enabled: Boolean(user.mfa_enabled),
      organization_id: user.organization_id,
      auth_provider: user.auth_provider,
      supabase_user_id: user.supabase_user_id ?? null,
      is_demo: Boolean(user.is_demo),
      created_at: user.created_at,
    };

    const extendedUserPayload: Record<string, unknown> = {
      ...baseUserPayload,
      mfa_secret_enc: user.mfa_secret_enc ?? null,
      mfa_last_totp_step: user.mfa_last_totp_step ?? null,
      mfa_recovery_codes_json: user.mfa_recovery_codes_json
        ? safeJsonParse(user.mfa_recovery_codes_json, null)
        : null,
      password_updated_at: user.password_updated_at ?? null,
      failed_login_attempts: Number(user.failed_login_attempts ?? 0),
      locked_until: user.locked_until ?? null,
    };

    const { error: userErr } = await client
      .from('users')
      .upsert(extendedUserPayload, { onConflict: 'auth_user_id' });
    if (userErr) {
      await client.from('users').upsert(baseUserPayload, { onConflict: 'auth_user_id' });
    }

    const org = db
      .prepare('SELECT * FROM organizations WHERE id = ?')
      .get(String(user.organization_id)) as Record<string, unknown> | undefined;
    if (org) {
      await client.from('organizations').upsert(
        {
          id: org.id,
          name: org.name,
          owner_user_id: org.owner_user_id,
          is_demo: Boolean(org.is_demo),
          created_at: org.created_at,
        },
        { onConflict: 'id' }
      );
    }

    const member = db
      .prepare('SELECT * FROM organization_members WHERE organization_id = ? AND user_id = ?')
      .get(String(user.organization_id), userId) as Record<string, unknown> | undefined;
    if (member) {
      await client.from('organization_members').upsert(
        {
          organization_id: member.organization_id,
          user_id: member.user_id,
          role: member.role,
          invited_by: member.invited_by ?? null,
          created_at: member.created_at,
        },
        { onConflict: 'organization_id,user_id' }
      );
    }
  } catch (err) {
    handleStoreError('syncUserAndOrgToSupabase', err);
  }
}

function upsertHydratedUserRow(db: DatabaseSync, u: Record<string, unknown>): void {
  const orgId = String(u.organization_id || `org_${u.auth_user_id}`);
  const recoveryCodesStr =
    u.mfa_recovery_codes_json !== undefined && u.mfa_recovery_codes_json !== null
      ? typeof u.mfa_recovery_codes_json === 'string'
        ? u.mfa_recovery_codes_json
        : JSON.stringify(u.mfa_recovery_codes_json)
      : null;

  db.prepare(
    `INSERT INTO users (
      auth_user_id, email, display_name, password_hash, role, phone,
      email_verified, phone_verified, mfa_enabled, mfa_secret_enc,
      mfa_last_totp_step, mfa_recovery_codes_json, organization_id,
      auth_provider, supabase_user_id, password_updated_at,
      failed_login_attempts, locked_until, is_demo, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(auth_user_id) DO UPDATE SET
      email = excluded.email,
      display_name = excluded.display_name,
      password_hash = excluded.password_hash,
      role = excluded.role,
      phone = excluded.phone,
      email_verified = excluded.email_verified,
      phone_verified = excluded.phone_verified,
      mfa_enabled = excluded.mfa_enabled,
      mfa_secret_enc = COALESCE(excluded.mfa_secret_enc, users.mfa_secret_enc),
      mfa_last_totp_step = COALESCE(excluded.mfa_last_totp_step, users.mfa_last_totp_step),
      mfa_recovery_codes_json = COALESCE(excluded.mfa_recovery_codes_json, users.mfa_recovery_codes_json),
      organization_id = excluded.organization_id,
      auth_provider = excluded.auth_provider,
      supabase_user_id = excluded.supabase_user_id,
      password_updated_at = COALESCE(excluded.password_updated_at, users.password_updated_at),
      failed_login_attempts = excluded.failed_login_attempts,
      locked_until = excluded.locked_until,
      is_demo = excluded.is_demo`
  ).run(
    String(u.auth_user_id),
    String(u.email).toLowerCase(),
    String(u.display_name),
    String(u.password_hash || ''),
    String(u.role || 'owner'),
    u.phone ? String(u.phone) : null,
    u.email_verified ? 1 : 0,
    u.phone_verified ? 1 : 0,
    u.mfa_enabled ? 1 : 0,
    u.mfa_secret_enc ? String(u.mfa_secret_enc) : null,
    u.mfa_last_totp_step !== undefined && u.mfa_last_totp_step !== null ? Number(u.mfa_last_totp_step) : null,
    recoveryCodesStr,
    orgId,
    String(u.auth_provider || 'email_otp'),
    u.supabase_user_id ? String(u.supabase_user_id) : null,
    u.password_updated_at ? String(u.password_updated_at) : null,
    Number(u.failed_login_attempts ?? 0),
    u.locked_until ? String(u.locked_until) : null,
    u.is_demo ? 1 : 0,
    normalizeIsoTimestamp(u.created_at)
  );

  db.prepare(
    'INSERT OR IGNORE INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(
    orgId,
    `${String(u.display_name)} Workspace`,
    String(u.auth_user_id),
    u.is_demo ? 1 : 0,
    normalizeIsoTimestamp(u.created_at)
  );
  db.prepare(
    'INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(
    orgId,
    String(u.auth_user_id),
    String(u.role || 'owner'),
    String(u.auth_user_id),
    normalizeIsoTimestamp(u.created_at)
  );
}

export async function hydrateUserFromSupabase(
  db: DatabaseSync,
  lookup: { userId?: string; email?: string }
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    let query = client.from('users').select('*');
    if (lookup.userId) query = query.eq('auth_user_id', lookup.userId);
    else if (lookup.email) query = query.eq('email', lookup.email.toLowerCase());
    else return false;

    const { data, error } = await query.maybeSingle();
    if (error || !data) return false;
    upsertHydratedUserRow(db, data as Record<string, unknown>);
    return true;
  } catch (err) {
    handleStoreError('hydrateUserFromSupabase', err);
    return false;
  }
}

export async function syncSessionToSupabase(db: DatabaseSync, sessionId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const s = db.prepare('SELECT * FROM auth_sessions WHERE session_id = ?').get(sessionId) as
      | Record<string, unknown>
      | undefined;
    if (!s) return;
    await syncUserAndOrgToSupabase(db, String(s.user_id));
    const basePayload: Record<string, unknown> = {
      session_id: s.session_id,
      user_id: s.user_id,
      organization_id: s.organization_id,
      role: s.role,
      auth_method: s.auth_method,
      aal: s.aal,
      mfa_verified: Boolean(s.mfa_verified),
      remember_me: Boolean(s.remember_me),
      ip_address: s.ip_address ?? null,
      user_agent: s.user_agent ?? null,
      created_at: s.created_at,
      expires_at: s.expires_at,
      last_seen_at: s.last_seen_at,
      revoked_at: s.revoked_at ?? null,
      reauth_at: s.reauth_at ?? null,
    };
    const extendedPayload = {
      ...basePayload,
      refresh_token_hash: s.refresh_token_hash ?? null,
    };
    const { error } = await client.from('auth_sessions').upsert(extendedPayload, { onConflict: 'session_id' });
    if (error) {
      await client.from('auth_sessions').upsert(basePayload, { onConflict: 'session_id' });
    }
  } catch (err) {
    handleStoreError('syncSessionToSupabase', err);
  }
}

export async function hydrateSessionFromSupabase(
  db: DatabaseSync,
  sessionId: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data, error } = await client
      .from('auth_sessions')
      .select('*')
      .eq('session_id', sessionId)
      .maybeSingle();
    if (error || !data) return false;
    const s = data as Record<string, unknown>;
    await hydrateUserFromSupabase(db, { userId: String(s.user_id) });
    db.prepare(
      `INSERT INTO auth_sessions (
        session_id, user_id, organization_id, role, auth_method, aal, mfa_verified,
        remember_me, refresh_token_hash, ip_address, user_agent, created_at,
        expires_at, last_seen_at, revoked_at, reauth_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(session_id) DO UPDATE SET
        aal = excluded.aal,
        mfa_verified = excluded.mfa_verified,
        refresh_token_hash = COALESCE(excluded.refresh_token_hash, auth_sessions.refresh_token_hash),
        expires_at = excluded.expires_at,
        last_seen_at = excluded.last_seen_at,
        revoked_at = excluded.revoked_at,
        reauth_at = excluded.reauth_at`
    ).run(
      String(s.session_id),
      String(s.user_id),
      String(s.organization_id),
      String(s.role),
      String(s.auth_method),
      String(s.aal || 'aal1'),
      s.mfa_verified ? 1 : 0,
      s.remember_me ? 1 : 0,
      s.refresh_token_hash ? String(s.refresh_token_hash) : null,
      s.ip_address ? String(s.ip_address) : null,
      s.user_agent ? String(s.user_agent) : null,
      normalizeIsoTimestamp(s.created_at),
      normalizeIsoTimestamp(s.expires_at),
      normalizeIsoTimestamp(s.last_seen_at),
      s.revoked_at ? normalizeIsoTimestamp(s.revoked_at) : null,
      s.reauth_at ? normalizeIsoTimestamp(s.reauth_at) : null
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateSessionFromSupabase', err);
    return false;
  }
}

export async function syncOtpChallengeToSupabase(
  row: {
    id: string;
    user_id: string | null;
    channel: string;
    target: string;
    code_hash: string;
    attempts: number;
    max_attempts: number;
    expires_at: string;
    consumed_at: string | null;
    created_at: string;
  }
): Promise<void> {
  await upsertSupabaseRow('auth_otp_challenges', row, 'id');
}

export async function hydrateOtpChallengeFromSupabase(
  db: DatabaseSync,
  challengeId: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data, error } = await client
      .from('auth_otp_challenges')
      .select('*')
      .eq('id', challengeId)
      .maybeSingle();
    if (error || !data) return false;
    const c = data as Record<string, unknown>;
    db.prepare(
      `INSERT INTO auth_otp_challenges (
        id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        attempts = excluded.attempts,
        consumed_at = excluded.consumed_at`
    ).run(
      String(c.id),
      c.user_id ? String(c.user_id) : null,
      String(c.channel),
      String(c.target),
      String(c.code_hash),
      Number(c.attempts ?? 0),
      Number(c.max_attempts ?? 5),
      normalizeIsoTimestamp(c.expires_at),
      c.consumed_at ? normalizeIsoTimestamp(c.consumed_at) : null,
      normalizeIsoTimestamp(c.created_at)
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateOtpChallengeFromSupabase', err);
    return false;
  }
}

export async function syncOAuthHandshakeToSupabase(row: {
  nonce: string;
  poll_secret_hash: string;
  provider: string;
  status: string;
  result_json: Record<string, unknown> | null;
  error_message: string | null;
  expires_at: string;
  created_at: string;
}): Promise<void> {
  await upsertSupabaseRow('oauth_handshakes', row, 'nonce');
}

export async function hydrateOAuthHandshakeFromSupabase(
  db: DatabaseSync,
  nonce: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data, error } = await client
      .from('oauth_handshakes')
      .select('*')
      .eq('nonce', nonce)
      .maybeSingle();
    if (error || !data) return false;
    const h = data as Record<string, unknown>;
    db.prepare(
      `INSERT INTO oauth_handshakes (
        nonce, poll_secret_hash, provider, status, result_json, error_message, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(nonce) DO UPDATE SET
        status = excluded.status,
        result_json = excluded.result_json,
        error_message = excluded.error_message`
    ).run(
      String(h.nonce),
      String(h.poll_secret_hash),
      String(h.provider),
      String(h.status),
      h.result_json ? JSON.stringify(h.result_json) : null,
      h.error_message ? String(h.error_message) : null,
      normalizeIsoTimestamp(h.expires_at),
      normalizeIsoTimestamp(h.created_at)
    );
    return true;
  } catch (err) {
    handleStoreError('hydrateOAuthHandshakeFromSupabase', err);
    return false;
  }
}

// ── Security-Critical State Sync Helpers (Phase 2) ──────────────────────────

export async function syncAgentWithCredentialsToSupabase(
  db: DatabaseSync,
  agentId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const agent = db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId) as
      | Record<string, unknown>
      | undefined;
    if (!agent) return;

    await syncUserAndOrgToSupabase(db, String(agent.owner_user_id));

    if (agent.parent_agent_id) {
      const parentExists = db
        .prepare('SELECT id FROM agents WHERE id = ?')
        .get(String(agent.parent_agent_id)) as { id: string } | undefined;
      if (parentExists && String(agent.parent_agent_id) !== agentId) {
        await syncAgentWithCredentialsToSupabase(db, String(agent.parent_agent_id));
      }
    }

    const { error: agErr } = await client.from('agents').upsert(
      {
        id: agent.id,
        owner_user_id: agent.owner_user_id,
        parent_agent_id: agent.parent_agent_id ?? null,
        name: agent.name,
        purpose: agent.purpose,
        status: agent.status,
        depth: Number(agent.depth ?? 0),
        expires_at: agent.expires_at,
        token_version: Number(agent.token_version ?? 1),
        created_at: agent.created_at,
        revoked_at: agent.revoked_at ?? null,
      },
      { onConflict: 'id' }
    );
    if (agErr) {
      handleStoreError('syncAgentWithCredentialsToSupabase(agents)', agErr.message);
      return;
    }

    const creds = db
      .prepare('SELECT * FROM agent_credentials WHERE agent_id = ?')
      .all(agentId) as Array<Record<string, unknown>>;
    if (creds.length > 0) {
      const { error: credErr } = await client.from('agent_credentials').upsert(
        creds.map((c) => ({
          id: c.id,
          agent_id: c.agent_id,
          owner_user_id: agent.owner_user_id,
          key_prefix: c.key_prefix,
          secret_hash: c.secret_hash,
          created_at: c.created_at,
          expires_at: c.expires_at,
          revoked_at: c.revoked_at ?? null,
          last_used_at: c.last_used_at ?? null,
        })),
        { onConflict: 'id' }
      );
      if (credErr) {
        handleStoreError('syncAgentWithCredentialsToSupabase(creds)', credErr.message);
      }
    }
  } catch (err) {
    handleStoreError('syncAgentWithCredentialsToSupabase', err);
  }
}

export async function syncPolicyWithRulesToSupabase(
  db: DatabaseSync,
  policyId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const pol = db.prepare('SELECT * FROM policies WHERE id = ?').get(policyId) as
      | Record<string, unknown>
      | undefined;
    if (!pol) return;

    await syncAgentWithCredentialsToSupabase(db, String(pol.subject_agent_id));

    const { error: polErr } = await client.from('policies').upsert(
      {
        id: pol.id,
        owner_user_id: pol.owner_user_id,
        subject_agent_id: pol.subject_agent_id,
        name: pol.name,
        version: Number(pol.version),
        default_effect: pol.default_effect ?? 'DENY',
        active_from: pol.active_from,
        status: pol.status,
        created_at: pol.created_at,
      },
      { onConflict: 'id' }
    );
    if (polErr) {
      handleStoreError('syncPolicyWithRulesToSupabase(policies)', polErr.message);
      return;
    }

    const rules = db
      .prepare('SELECT * FROM policy_rules WHERE policy_id = ?')
      .all(policyId) as Array<Record<string, unknown>>;
    if (rules.length > 0) {
      const { error: ruleErr } = await client.from('policy_rules').upsert(
        rules.map((r) => ({
          id: r.id,
          policy_id: r.policy_id,
          owner_user_id: pol.owner_user_id,
          resource: r.resource,
          action: r.action,
          effect: r.effect,
          constraints_json: safeJsonParse<Record<string, unknown>>(r.constraints_json, {}),
          priority: Number(r.priority ?? 100),
          expires_at: r.expires_at ?? null,
        })),
        { onConflict: 'id' }
      );
      if (ruleErr) {
        handleStoreError('syncPolicyWithRulesToSupabase(policy_rules)', ruleErr.message);
      }
    }
  } catch (err) {
    handleStoreError('syncPolicyWithRulesToSupabase', err);
  }
}

export async function syncDelegationToSupabase(
  db: DatabaseSync,
  delegationId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const d = db.prepare('SELECT * FROM delegations WHERE id = ?').get(delegationId) as
      | Record<string, unknown>
      | undefined;
    if (!d) return;

    await syncAgentWithCredentialsToSupabase(db, String(d.parent_agent_id));
    await syncAgentWithCredentialsToSupabase(db, String(d.child_agent_id));

    await client.from('delegations').upsert(
      {
        id: d.id,
        owner_user_id: d.owner_user_id,
        parent_agent_id: d.parent_agent_id,
        child_agent_id: d.child_agent_id,
        scope_json: safeJsonParse<string[]>(d.scope_json, []),
        purpose: d.purpose,
        depth: Number(d.depth),
        expires_at: d.expires_at,
        status: d.status,
        source_policy_version: Number(d.source_policy_version),
        created_at: d.created_at,
        revoked_at: d.revoked_at ?? null,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncDelegationToSupabase', err);
  }
}

export async function syncSeededProductsToSupabase(db: DatabaseSync): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const products = db.prepare('SELECT * FROM seeded_products').all() as Array<Record<string, unknown>>;
    if (products.length === 0) return;
    await client.from('seeded_products').upsert(
      products.map((p) => ({
        id: p.id,
        sku: p.sku,
        name: p.name,
        category: p.category,
        merchant: p.merchant,
        price_inr: Number(p.price_inr),
        rating: Number(p.rating),
        description: p.description,
        is_injection_fixture: Boolean(p.is_injection_fixture),
      })),
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncSeededProductsToSupabase', err);
  }
}

export async function syncSimulatedCartToSupabase(db: DatabaseSync, cartId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const cart = db.prepare('SELECT * FROM simulated_carts WHERE id = ?').get(cartId) as
      | Record<string, unknown>
      | undefined;
    if (!cart) return;

    await syncAgentWithCredentialsToSupabase(db, String(cart.agent_id));
    await syncSeededProductsToSupabase(db);

    await client.from('simulated_carts').upsert(
      {
        id: cart.id,
        owner_user_id: cart.owner_user_id,
        agent_id: cart.agent_id,
        merchant: cart.merchant,
        status: cart.status,
        created_at: cart.created_at,
      },
      { onConflict: 'id' }
    );

    const items = db
      .prepare('SELECT * FROM simulated_cart_items WHERE cart_id = ?')
      .all(cartId) as Array<Record<string, unknown>>;
    if (items.length > 0) {
      await client.from('simulated_cart_items').upsert(
        items.map((it) => ({
          id: it.id,
          cart_id: it.cart_id,
          product_id: it.product_id,
          quantity: Number(it.quantity),
          unit_price_inr: Number(it.unit_price_inr),
        })),
        { onConflict: 'id' }
      );
    }
  } catch (err) {
    handleStoreError('syncSimulatedCartToSupabase', err);
  }
}

export async function syncActionRequestToSupabase(
  db: DatabaseSync,
  requestId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const r = db.prepare('SELECT * FROM action_requests WHERE request_id = ?').get(requestId) as
      | Record<string, unknown>
      | undefined;
    if (!r) return;

    await syncAgentWithCredentialsToSupabase(db, String(r.authenticated_agent_id));

    await client.from('action_requests').upsert(
      {
        request_id: r.request_id,
        owner_user_id: r.owner_user_id,
        authenticated_agent_id: r.authenticated_agent_id,
        tool: r.tool,
        action: r.action,
        resource: r.resource,
        redacted_args_json: safeJsonParse<Record<string, unknown>>(r.redacted_args_json, {}),
        args_hash: r.args_hash,
        idempotency_key: r.idempotency_key ?? null,
        channel: r.channel,
        status: r.status,
        decision: r.decision ?? null,
        reason_code: r.reason_code ?? null,
        response_json: r.response_json ? safeJsonParse<Record<string, unknown>>(r.response_json, {}) : null,
        created_at: r.created_at,
        updated_at: r.updated_at,
      },
      { onConflict: 'request_id' }
    );
  } catch (err) {
    handleStoreError('syncActionRequestToSupabase', err);
  }
}

export async function syncApprovalToSupabase(
  db: DatabaseSync,
  approvalId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const a = db.prepare('SELECT * FROM approvals WHERE id = ?').get(approvalId) as
      | Record<string, unknown>
      | undefined;
    if (!a) return;

    await syncActionRequestToSupabase(db, String(a.action_request_id));

    await client.from('approvals').upsert(
      {
        id: a.id,
        action_request_id: a.action_request_id,
        owner_user_id: a.owner_user_id,
        agent_id: a.agent_id,
        approver_user_id: a.approver_user_id ?? null,
        tool: a.tool,
        action: a.action,
        resource: a.resource,
        amount_inr: Number(a.amount_inr ?? 0),
        merchant: a.merchant ?? null,
        cart_id: a.cart_id ?? null,
        payload_hash: a.payload_hash,
        policy_version: Number(a.policy_version),
        expires_at: a.expires_at,
        decision: a.decision,
        decided_at: a.decided_at ?? null,
        executed_at: a.executed_at ?? null,
        created_at: a.created_at,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncApprovalToSupabase', err);
  }
}

export async function syncSpendLedgerToSupabase(
  db: DatabaseSync,
  ledgerId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const l = db.prepare('SELECT * FROM spend_ledger WHERE id = ?').get(ledgerId) as
      | Record<string, unknown>
      | undefined;
    if (!l) return;

    await syncActionRequestToSupabase(db, String(l.request_id));
    if (l.cart_id) {
      await syncSimulatedCartToSupabase(db, String(l.cart_id));
    }

    await client.from('spend_ledger').upsert(
      {
        id: l.id,
        owner_user_id: l.owner_user_id,
        agent_id: l.agent_id,
        request_id: l.request_id,
        cart_id: l.cart_id ?? null,
        amount: Number(l.amount),
        currency: l.currency ?? 'INR',
        merchant: l.merchant,
        state: l.state,
        created_at: l.created_at,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncSpendLedgerToSupabase', err);
  }
}

export async function syncPlainRuleToSupabase(
  db: DatabaseSync,
  plainRuleId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const pr = db.prepare('SELECT * FROM plain_rules WHERE id = ?').get(plainRuleId) as
      | Record<string, unknown>
      | undefined;
    if (!pr) return;

    if (pr.policy_id) {
      await syncPolicyWithRulesToSupabase(db, String(pr.policy_id));
    } else {
      await syncAgentWithCredentialsToSupabase(db, String(pr.subject_agent_id));
    }

    await client.from('plain_rules').upsert(
      {
        id: pr.id,
        owner_user_id: pr.owner_user_id,
        subject_agent_id: pr.subject_agent_id,
        policy_id: pr.policy_id ?? null,
        original_sentence: pr.original_sentence,
        compiled_rule_json: safeJsonParse<Record<string, unknown>>(pr.compiled_rule_json, {}),
        status: pr.status,
        expires_at: pr.expires_at ?? null,
        created_at: pr.created_at,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncPlainRuleToSupabase', err);
  }
}

export async function syncAgentReceiptToSupabase(
  db: DatabaseSync,
  receiptId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const r = db.prepare('SELECT * FROM agent_receipts WHERE id = ?').get(receiptId) as
      | Record<string, unknown>
      | undefined;
    if (!r) return;

    await syncUserAndOrgToSupabase(db, String(r.owner_user_id));

    await client.from('agent_receipts').upsert(
      {
        id: r.id,
        owner_user_id: r.owner_user_id,
        audit_event_id: r.audit_event_id,
        agent_id: r.agent_id ?? null,
        agent_name: r.agent_name,
        action_type: r.action_type,
        plain_sentence: r.plain_sentence,
        reversible: Boolean(r.reversible),
        undo_target_type: r.undo_target_type ?? null,
        undo_target_id: r.undo_target_id ?? null,
        undone_at: r.undone_at ?? null,
        created_at: r.created_at,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncAgentReceiptToSupabase', err);
  }
}

export async function syncSecurityFindingsToSupabase(
  db: DatabaseSync,
  ownerUserId: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    await syncUserAndOrgToSupabase(db, ownerUserId);
    const rows = db
      .prepare('SELECT * FROM security_findings WHERE owner_user_id = ?')
      .all(ownerUserId) as Array<Record<string, unknown>>;
    await client.from('security_findings').delete().eq('owner_user_id', ownerUserId);
    if (rows.length > 0) {
      await client.from('security_findings').upsert(
        rows.map((r) => ({
          id: r.id,
          owner_user_id: r.owner_user_id,
          category: r.category,
          severity: r.severity,
          target_type: r.target_type,
          target_id: r.target_id,
          title: r.title,
          plain_explanation: r.plain_explanation,
          fix_action: r.fix_action,
          resolved: Boolean(r.resolved),
          created_at: r.created_at,
          updated_at: r.updated_at,
        })),
        { onConflict: 'id' }
      );
    }
  } catch (err) {
    handleStoreError('syncSecurityFindingsToSupabase', err);
  }
}

export async function syncConnectorQuotaToSupabase(
  db: DatabaseSync,
  connector: string
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const q = db
      .prepare('SELECT * FROM connector_quotas WHERE connector = ?')
      .get(connector) as Record<string, unknown> | undefined;
    if (!q) return;
    await client.from('connector_quotas').upsert(
      {
        connector: q.connector,
        daily_limit: Number(q.daily_limit),
        used_today: Number(q.used_today ?? 0),
        last_reset_date: q.last_reset_date,
        enabled: Boolean(q.enabled),
      },
      { onConflict: 'connector' }
    );
  } catch (err) {
    handleStoreError('syncConnectorQuotaToSupabase', err);
  }
}

/**
 * Transactional serialized audit-chain append via Postgres append_audit_event_tx() RPC
 * (with pg_advisory_xact_lock to prevent chain forks under concurrent writes).
 * Gracefully falls back to insert if RPC is not yet deployed.
 */
export function syncAuditEventToSupabaseTx(
  db: DatabaseSync,
  event: AuditEventRecord
): Promise<void> {
  if (!isSupabaseStoreConfigured()) return Promise.resolve();

  const job = auditSyncQueue
    .catch(() => undefined)
    .then(async () => {
      const client = getAdminClient();
      if (!client) return;
      try {
        await syncUserAndOrgToSupabase(db, event.owner_user_id);

        const rpcClient = client as unknown as {
          rpc?: (
            fn: string,
            args: Record<string, unknown>
          ) => Promise<{ data: unknown; error: { message: string } | null }>;
        };

        if (typeof rpcClient.rpc === 'function') {
          const { data, error } = await rpcClient.rpc('append_audit_event_tx', {
            p_event_id: event.event_id,
            p_request_id: event.request_id,
            p_owner_user_id: event.owner_user_id,
            p_actor: event.actor,
            p_parent_chain_json: event.parent_chain,
            p_tool: event.tool,
            p_action: event.action,
            p_resource: event.resource,
            p_decision: event.decision,
            p_reason_code: event.reason_code,
            p_execution_status: event.execution_status,
            p_policy_version: event.policy_version,
            p_channel: event.channel,
            p_timestamp_iso: event.timestamp,
            p_result_summary: event.result_summary,
            p_client_seq: event.seq,
            p_client_previous_hash: event.previous_hash,
            p_client_event_hash: event.event_hash,
          });

          if (!error) {
            const row = Array.isArray(data)
              ? (data[0] as Record<string, unknown> | undefined)
              : (data as Record<string, unknown> | null);
            if (row && row.resequenced === true && row.seq && row.previous_hash && row.event_hash) {
              try {
                db.prepare(
                  `UPDATE audit_events SET seq = ?, previous_hash = ?, event_hash = ? WHERE event_id = ?`
                ).run(
                  Number(row.seq),
                  String(row.previous_hash),
                  String(row.event_hash),
                  event.event_id
                );
              } catch {
                // ignore local cache update conflict
              }
            }
            return;
          }
          // Fall through to direct insert only if RPC function is missing
          if (!/append_audit_event_tx|PGRST202|42883|does not exist/i.test(error.message)) {
            handleStoreError('syncAuditEventToSupabaseTx(rpc)', error.message);
            return;
          }
        }

        // Pre-0007 fallback: append-only insert (never upsert/update existing rows)
        const { error: insertErr } = await client.from('audit_events').insert({
          event_id: event.event_id,
          seq: event.seq,
          request_id: event.request_id,
          owner_user_id: event.owner_user_id,
          actor: event.actor,
          parent_chain_json: event.parent_chain,
          tool: event.tool,
          action: event.action,
          resource: event.resource,
          decision: event.decision,
          reason_code: event.reason_code,
          execution_status: event.execution_status,
          policy_version: event.policy_version,
          channel: event.channel,
          timestamp: event.timestamp,
          result_summary: event.result_summary,
          previous_hash: event.previous_hash,
          event_hash: event.event_hash,
        });
        if (insertErr && !/duplicate|unique|23505/i.test(insertErr.message)) {
          handleStoreError('syncAuditEventToSupabaseTx(insert)', insertErr.message);
        }
      } catch (err) {
        handleStoreError('syncAuditEventToSupabaseTx', err);
      }
    });

  auditSyncQueue = job;
  return trackBg(job);
}

export async function syncSentinelRunToSupabase(db: DatabaseSync, runId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const run = db.prepare('SELECT * FROM sentinel_runs WHERE id = ?').get(runId) as
      | Record<string, unknown>
      | undefined;
    if (!run) return;
    await syncUserAndOrgToSupabase(db, String(run.owner_user_id));
    await client.from('sentinel_runs').upsert(
      {
        id: run.id,
        owner_user_id: run.owner_user_id,
        goal: run.goal,
        trigger_type: run.trigger_type,
        status: run.status,
        model_used: run.model_used ?? null,
        last_interaction_id: run.last_interaction_id ?? null,
        pending_approval_id: run.pending_approval_id ?? null,
        pending_tool_call_id: run.pending_tool_call_id ?? null,
        pending_tool_name: run.pending_tool_name ?? null,
        pending_tool_args_json: run.pending_tool_args_json
          ? JSON.parse(String(run.pending_tool_args_json))
          : null,
        model_turns_used: Number(run.model_turns_used ?? 0),
        tool_calls_used: Number(run.tool_calls_used ?? 0),
        final_report_json: run.final_report_json
          ? JSON.parse(String(run.final_report_json))
          : null,
        error_message: run.error_message ?? null,
        stop_requested: Boolean(run.stop_requested),
        created_at: run.created_at,
        updated_at: run.updated_at,
      },
      { onConflict: 'id' }
    );

    const steps = db
      .prepare('SELECT * FROM sentinel_steps WHERE run_id = ? ORDER BY step_index ASC')
      .all(runId) as Array<Record<string, unknown>>;
    if (steps.length > 0) {
      await client.from('sentinel_steps').upsert(
        steps.map((st) => ({
          id: st.id,
          run_id: st.run_id,
          owner_user_id: st.owner_user_id,
          step_index: Number(st.step_index),
          kind: st.kind,
          title: st.title,
          detail_json: st.detail_json ? JSON.parse(String(st.detail_json)) : {},
          duration_ms: Number(st.duration_ms ?? 0),
          created_at: st.created_at,
        })),
        { onConflict: 'id' }
      );
    }
  } catch (err) {
    handleStoreError('syncSentinelRunToSupabase', err);
  }
}

export async function hydrateSentinelRunFromSupabase(
  db: DatabaseSync,
  runId: string
): Promise<boolean> {
  const client = getAdminClient();
  if (!client) return false;
  try {
    const { data: run, error } = await client
      .from('sentinel_runs')
      .select('*')
      .eq('id', runId)
      .maybeSingle();
    if (error || !run) return false;
    const r = run as Record<string, unknown>;
    await hydrateUserFromSupabase(db, { userId: String(r.owner_user_id) });
    db.prepare(
      `INSERT INTO sentinel_runs (
        id, owner_user_id, goal, trigger_type, status, model_used, last_interaction_id,
        pending_approval_id, pending_tool_call_id, pending_tool_name, pending_tool_args_json,
        model_turns_used, tool_calls_used, final_report_json, error_message, stop_requested,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        status = excluded.status,
        model_used = excluded.model_used,
        last_interaction_id = excluded.last_interaction_id,
        pending_approval_id = excluded.pending_approval_id,
        pending_tool_call_id = excluded.pending_tool_call_id,
        pending_tool_name = excluded.pending_tool_name,
        pending_tool_args_json = excluded.pending_tool_args_json,
        model_turns_used = excluded.model_turns_used,
        tool_calls_used = excluded.tool_calls_used,
        final_report_json = excluded.final_report_json,
        error_message = excluded.error_message,
        stop_requested = excluded.stop_requested,
        updated_at = excluded.updated_at`
    ).run(
      String(r.id),
      String(r.owner_user_id),
      String(r.goal),
      String(r.trigger_type),
      String(r.status),
      r.model_used ? String(r.model_used) : null,
      r.last_interaction_id ? String(r.last_interaction_id) : null,
      r.pending_approval_id ? String(r.pending_approval_id) : null,
      r.pending_tool_call_id ? String(r.pending_tool_call_id) : null,
      r.pending_tool_name ? String(r.pending_tool_name) : null,
      r.pending_tool_args_json ? JSON.stringify(r.pending_tool_args_json) : null,
      Number(r.model_turns_used ?? 0),
      Number(r.tool_calls_used ?? 0),
      r.final_report_json ? JSON.stringify(r.final_report_json) : null,
      r.error_message ? String(r.error_message) : null,
      r.stop_requested ? 1 : 0,
      normalizeIsoTimestamp(r.created_at),
      normalizeIsoTimestamp(r.updated_at)
    );

    const { data: steps } = await client
      .from('sentinel_steps')
      .select('*')
      .eq('run_id', runId)
      .order('step_index', { ascending: true });
    if (Array.isArray(steps)) {
      for (const s of steps as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO sentinel_steps (
            id, run_id, owner_user_id, step_index, kind, title, detail_json, duration_ms, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            detail_json = excluded.detail_json`
        ).run(
          String(s.id),
          String(s.run_id),
          String(s.owner_user_id),
          Number(s.step_index),
          String(s.kind),
          String(s.title),
          s.detail_json ? JSON.stringify(s.detail_json) : '{}',
          Number(s.duration_ms ?? 0),
          normalizeIsoTimestamp(s.created_at)
        );
      }
    }
    return true;
  } catch (err) {
    handleStoreError('hydrateSentinelRunFromSupabase', err);
    return false;
  }
}

export async function syncVaultItemToSupabase(db: DatabaseSync, itemId: string): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    const item = db.prepare('SELECT * FROM vault_items WHERE id = ?').get(itemId) as
      | Record<string, unknown>
      | undefined;
    if (!item) return;
    await syncUserAndOrgToSupabase(db, String(item.owner_user_id));
    await client.from('vault_items').upsert(
      {
        id: item.id,
        owner_user_id: item.owner_user_id,
        category: item.category,
        title: item.title,
        subtitle: item.subtitle,
        username_or_ref: item.username_or_ref ?? null,
        encrypted_secret: item.encrypted_secret ?? null,
        secret_nonce: item.secret_nonce ?? null,
        secret_tag: item.secret_tag ?? null,
        secret_hmac: item.secret_hmac ?? null,
        key_version: Number(item.key_version ?? 1),
        notes: item.notes ?? '',
        attachment_name: item.attachment_name ?? null,
        attachment_mime: item.attachment_mime ?? null,
        attachment_encrypted: item.attachment_encrypted ?? null,
        attachment_nonce: item.attachment_nonce ?? null,
        attachment_tag: item.attachment_tag ?? null,
        expires_at: item.expires_at ?? null,
        rotate_recommended: Boolean(item.rotate_recommended),
        last_revealed_at: item.last_revealed_at ?? null,
        created_at: item.created_at,
        updated_at: item.updated_at,
      },
      { onConflict: 'id' }
    );
  } catch (err) {
    handleStoreError('syncVaultItemToSupabase', err);
  }
}

export async function hydrateGlobalStateFromSupabase(db: DatabaseSync): Promise<{
  hydrated: boolean;
  users_count: number;
  audit_events_count: number;
}> {
  const client = getAdminClient();
  if (!client) return { hydrated: false, users_count: 0, audit_events_count: 0 };

  let usersCount = 0;
  let auditCount = 0;

  try {
    // 1. Global system settings (kill switch etc.)
    const { data: sysRows } = await client.from('system_settings').select('*');
    if (Array.isArray(sysRows)) {
      for (const s of sysRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
        ).run(String(s.key), String(s.value), normalizeIsoTimestamp(s.updated_at));
      }
    }

    // 2. Connector quotas
    const { data: quotaRows } = await client.from('connector_quotas').select('*');
    if (Array.isArray(quotaRows)) {
      for (const q of quotaRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO connector_quotas (connector, daily_limit, used_today, last_reset_date, enabled)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(connector) DO UPDATE SET
             daily_limit = excluded.daily_limit,
             used_today = excluded.used_today,
             last_reset_date = excluded.last_reset_date,
             enabled = excluded.enabled`
        ).run(
          String(q.connector),
          Number(q.daily_limit),
          Number(q.used_today ?? 0),
          String(q.last_reset_date),
          q.enabled === false ? 0 : 1
        );
      }
    }

    // 3. Seeded products
    const { data: prodRows } = await client.from('seeded_products').select('*');
    if (Array.isArray(prodRows)) {
      for (const p of prodRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO seeded_products (id, sku, name, category, merchant, price_inr, rating, description, is_injection_fixture)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             price_inr = excluded.price_inr,
             rating = excluded.rating,
             description = excluded.description`
        ).run(
          String(p.id),
          String(p.sku),
          String(p.name),
          String(p.category),
          String(p.merchant),
          Number(p.price_inr),
          Number(p.rating),
          String(p.description),
          p.is_injection_fixture ? 1 : 0
        );
      }
    }

    // 4. All persisted users/orgs + owner workspaces (ensures gateway / MCP / cron / audit survive restart immediately)
    const { data: userRows } = await client.from('users').select('*');
    if (Array.isArray(userRows) && userRows.length > 0) {
      usersCount = userRows.length;
      for (const u of userRows as Array<Record<string, unknown>>) {
        upsertHydratedUserRow(db, u);
      }
      for (const u of userRows as Array<Record<string, unknown>>) {
        await hydrateOwnerWorkspaceFromSupabase(db, String(u.auth_user_id), { skipGlobal: true });
      }
    }

    // 5. Full ordered audit hash-chain from Supabase (authoritative when non-empty)
    const { data: auditRows } = await client
      .from('audit_events')
      .select('*')
      .order('seq', { ascending: true });
    if (Array.isArray(auditRows) && auditRows.length > 0) {
      auditCount = auditRows.length;
      db.exec('DELETE FROM audit_events;');
      const insertAudit = db.prepare(
        `INSERT INTO audit_events (
          event_id, seq, request_id, owner_user_id, actor, parent_chain_json,
          tool, action, resource, decision, reason_code, execution_status,
          policy_version, channel, timestamp, result_summary, previous_hash, event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const e of auditRows as Array<Record<string, unknown>>) {
        const canonicalTs = e.timestamp_iso
          ? String(e.timestamp_iso)
          : normalizeIsoTimestamp(e.timestamp);
        const parentChainJson =
          typeof e.parent_chain_json === 'string'
            ? e.parent_chain_json
            : JSON.stringify(e.parent_chain_json ?? []);
        insertAudit.run(
          String(e.event_id),
          Number(e.seq),
          String(e.request_id),
          String(e.owner_user_id),
          String(e.actor),
          parentChainJson,
          String(e.tool),
          String(e.action),
          String(e.resource),
          String(e.decision),
          String(e.reason_code),
          String(e.execution_status),
          e.policy_version !== null && e.policy_version !== undefined ? Number(e.policy_version) : null,
          String(e.channel),
          canonicalTs,
          String(e.result_summary),
          String(e.previous_hash),
          String(e.event_hash)
        );
      }
    }

    return { hydrated: true, users_count: usersCount, audit_events_count: auditCount };
  } catch (err) {
    handleStoreError('hydrateGlobalStateFromSupabase', err);
    return { hydrated: false, users_count: usersCount, audit_events_count: auditCount };
  }
}

export async function hydrateOwnerWorkspaceFromSupabase(
  db: DatabaseSync,
  ownerUserId: string,
  options?: { skipGlobal?: boolean }
): Promise<void> {
  const client = getAdminClient();
  if (!client) return;
  try {
    await hydrateUserFromSupabase(db, { userId: ownerUserId });

    // 1. Agents (sorted by depth ASC so parent_agent_id foreign keys insert cleanly)
    const { data: agentRows } = await client
      .from('agents')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .order('depth', { ascending: true })
      .order('created_at', { ascending: true });
    const agentIds: string[] = [];
    if (Array.isArray(agentRows)) {
      const sorted = [...(agentRows as Array<Record<string, unknown>>)].sort(
        (a, b) => Number(a.depth ?? 0) - Number(b.depth ?? 0)
      );
      for (const a of sorted) {
        agentIds.push(String(a.id));
        db.prepare(
          `INSERT INTO agents (
            id, owner_user_id, parent_agent_id, name, purpose, status, depth,
            expires_at, token_version, created_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            parent_agent_id = excluded.parent_agent_id,
            name = excluded.name,
            purpose = excluded.purpose,
            status = excluded.status,
            depth = excluded.depth,
            expires_at = excluded.expires_at,
            token_version = excluded.token_version,
            revoked_at = excluded.revoked_at`
        ).run(
          String(a.id),
          String(a.owner_user_id),
          a.parent_agent_id ? String(a.parent_agent_id) : null,
          String(a.name),
          String(a.purpose),
          String(a.status),
          Number(a.depth ?? 0),
          normalizeIsoTimestamp(a.expires_at),
          Number(a.token_version ?? 1),
          normalizeIsoTimestamp(a.created_at),
          a.revoked_at ? normalizeIsoTimestamp(a.revoked_at) : null
        );
      }
    }

    // 2. Agent Credentials
    if (agentIds.length > 0) {
      const { data: credRows } = await client
        .from('agent_credentials')
        .select('*')
        .eq('owner_user_id', ownerUserId);
      if (Array.isArray(credRows)) {
        for (const c of credRows as Array<Record<string, unknown>>) {
          db.prepare(
            `INSERT INTO agent_credentials (
              id, agent_id, key_prefix, secret_hash, created_at, expires_at, revoked_at, last_used_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              revoked_at = excluded.revoked_at,
              last_used_at = COALESCE(excluded.last_used_at, agent_credentials.last_used_at)`
          ).run(
            String(c.id),
            String(c.agent_id),
            String(c.key_prefix),
            String(c.secret_hash),
            normalizeIsoTimestamp(c.created_at),
            normalizeIsoTimestamp(c.expires_at),
            c.revoked_at ? normalizeIsoTimestamp(c.revoked_at) : null,
            c.last_used_at ? normalizeIsoTimestamp(c.last_used_at) : null
          );
        }
      }
    }

    // 3. Policies & Policy Rules
    const { data: policyRows } = await client
      .from('policies')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .order('version', { ascending: true });
    if (Array.isArray(policyRows)) {
      for (const p of policyRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO policies (
            id, owner_user_id, subject_agent_id, name, version, default_effect, active_from, status, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            status = excluded.status`
        ).run(
          String(p.id),
          String(p.owner_user_id),
          String(p.subject_agent_id),
          String(p.name),
          Number(p.version),
          String(p.default_effect ?? 'DENY'),
          normalizeIsoTimestamp(p.active_from),
          String(p.status),
          normalizeIsoTimestamp(p.created_at)
        );
      }
    }

    const { data: ruleRows } = await client
      .from('policy_rules')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(ruleRows)) {
      for (const r of ruleRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO policy_rules (
            id, policy_id, resource, action, effect, constraints_json, priority, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            effect = excluded.effect,
            constraints_json = excluded.constraints_json,
            priority = excluded.priority,
            expires_at = excluded.expires_at`
        ).run(
          String(r.id),
          String(r.policy_id),
          String(r.resource),
          String(r.action),
          String(r.effect),
          typeof r.constraints_json === 'string'
            ? r.constraints_json
            : JSON.stringify(r.constraints_json ?? {}),
          Number(r.priority ?? 100),
          r.expires_at ? normalizeIsoTimestamp(r.expires_at) : null
        );
      }
    }

    // 4. Delegations
    const { data: delRows } = await client
      .from('delegations')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(delRows)) {
      for (const d of delRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO delegations (
            id, owner_user_id, parent_agent_id, child_agent_id, scope_json, purpose, depth,
            expires_at, status, source_policy_version, created_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            status = excluded.status,
            revoked_at = excluded.revoked_at`
        ).run(
          String(d.id),
          String(d.owner_user_id),
          String(d.parent_agent_id),
          String(d.child_agent_id),
          typeof d.scope_json === 'string' ? d.scope_json : JSON.stringify(d.scope_json ?? []),
          String(d.purpose),
          Number(d.depth),
          normalizeIsoTimestamp(d.expires_at),
          String(d.status),
          Number(d.source_policy_version),
          normalizeIsoTimestamp(d.created_at),
          d.revoked_at ? normalizeIsoTimestamp(d.revoked_at) : null
        );
      }
    }

    // 5. Simulated Carts & Items (before approvals/spend_ledger)
    const { data: cartRows } = await client
      .from('simulated_carts')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(cartRows) && cartRows.length > 0) {
      const cartIds: string[] = [];
      for (const c of cartRows as Array<Record<string, unknown>>) {
        cartIds.push(String(c.id));
        db.prepare(
          `INSERT INTO simulated_carts (id, owner_user_id, agent_id, merchant, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET status = excluded.status`
        ).run(
          String(c.id),
          String(c.owner_user_id),
          String(c.agent_id),
          String(c.merchant),
          String(c.status),
          normalizeIsoTimestamp(c.created_at)
        );
      }
      const { data: itemRows } = await client
        .from('simulated_cart_items')
        .select('*')
        .in('cart_id', cartIds);
      if (Array.isArray(itemRows)) {
        for (const it of itemRows as Array<Record<string, unknown>>) {
          db.prepare(
            `INSERT OR IGNORE INTO simulated_cart_items (id, cart_id, product_id, quantity, unit_price_inr)
             VALUES (?, ?, ?, ?, ?)`
          ).run(
            String(it.id),
            String(it.cart_id),
            String(it.product_id),
            Number(it.quantity),
            Number(it.unit_price_inr)
          );
        }
      }
    }

    // 6. Action Requests (must precede approvals and spend_ledger for FK integrity)
    const { data: reqRows } = await client
      .from('action_requests')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .order('created_at', { ascending: false })
      .limit(150);
    if (Array.isArray(reqRows)) {
      for (const r of reqRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO action_requests (
            request_id, owner_user_id, authenticated_agent_id, tool, action, resource,
            redacted_args_json, args_hash, idempotency_key, channel, status, decision,
            reason_code, response_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(request_id) DO UPDATE SET
            status = excluded.status,
            decision = excluded.decision,
            reason_code = excluded.reason_code,
            response_json = excluded.response_json,
            updated_at = excluded.updated_at`
        ).run(
          String(r.request_id),
          String(r.owner_user_id),
          String(r.authenticated_agent_id),
          String(r.tool),
          String(r.action),
          String(r.resource),
          typeof r.redacted_args_json === 'string'
            ? r.redacted_args_json
            : JSON.stringify(r.redacted_args_json ?? {}),
          String(r.args_hash),
          r.idempotency_key ? String(r.idempotency_key) : null,
          String(r.channel),
          String(r.status),
          r.decision ? String(r.decision) : null,
          r.reason_code ? String(r.reason_code) : null,
          r.response_json
            ? typeof r.response_json === 'string'
              ? r.response_json
              : JSON.stringify(r.response_json)
            : null,
          normalizeIsoTimestamp(r.created_at),
          normalizeIsoTimestamp(r.updated_at)
        );
      }
    }

    // 7. Approvals & Spend Ledger
    const { data: aprRows } = await client
      .from('approvals')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(aprRows)) {
      for (const a of aprRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO approvals (
            id, action_request_id, owner_user_id, agent_id, approver_user_id,
            tool, action, resource, amount_inr, merchant, cart_id, payload_hash,
            policy_version, expires_at, decision, decided_at, executed_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            approver_user_id = excluded.approver_user_id,
            decision = excluded.decision,
            decided_at = excluded.decided_at,
            executed_at = excluded.executed_at`
        ).run(
          String(a.id),
          String(a.action_request_id),
          String(a.owner_user_id),
          String(a.agent_id),
          a.approver_user_id ? String(a.approver_user_id) : null,
          String(a.tool),
          String(a.action),
          String(a.resource),
          Number(a.amount_inr ?? 0),
          a.merchant ? String(a.merchant) : null,
          a.cart_id ? String(a.cart_id) : null,
          String(a.payload_hash),
          Number(a.policy_version),
          normalizeIsoTimestamp(a.expires_at),
          String(a.decision),
          a.decided_at ? normalizeIsoTimestamp(a.decided_at) : null,
          a.executed_at ? normalizeIsoTimestamp(a.executed_at) : null,
          normalizeIsoTimestamp(a.created_at)
        );
      }
    }

    const { data: ledgerRows } = await client
      .from('spend_ledger')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(ledgerRows)) {
      for (const l of ledgerRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO spend_ledger (
            id, owner_user_id, agent_id, request_id, cart_id, amount, currency, merchant, state, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET state = excluded.state`
        ).run(
          String(l.id),
          String(l.owner_user_id),
          String(l.agent_id),
          String(l.request_id),
          l.cart_id ? String(l.cart_id) : null,
          Number(l.amount),
          String(l.currency ?? 'INR'),
          String(l.merchant),
          String(l.state),
          normalizeIsoTimestamp(l.created_at)
        );
      }
    }

    // 8. Plain Rules & Monitoring Alerts
    const { data: plainRows } = await client
      .from('plain_rules')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(plainRows)) {
      for (const pr of plainRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO plain_rules (
            id, owner_user_id, subject_agent_id, policy_id, original_sentence,
            compiled_rule_json, status, expires_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET status = excluded.status`
        ).run(
          String(pr.id),
          String(pr.owner_user_id),
          String(pr.subject_agent_id),
          pr.policy_id ? String(pr.policy_id) : null,
          String(pr.original_sentence),
          typeof pr.compiled_rule_json === 'string'
            ? pr.compiled_rule_json
            : JSON.stringify(pr.compiled_rule_json ?? {}),
          String(pr.status),
          pr.expires_at ? normalizeIsoTimestamp(pr.expires_at) : null,
          normalizeIsoTimestamp(pr.created_at)
        );
      }
    }

    const { data: alertRows } = await client
      .from('monitoring_alerts')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .order('created_at', { ascending: false })
      .limit(100);
    if (Array.isArray(alertRows)) {
      for (const al of alertRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO monitoring_alerts (
            id, owner_user_id, agent_id, request_id, severity, alert_type, message, acknowledged, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET acknowledged = excluded.acknowledged`
        ).run(
          String(al.id),
          String(al.owner_user_id),
          al.agent_id ? String(al.agent_id) : null,
          al.request_id ? String(al.request_id) : null,
          String(al.severity),
          String(al.alert_type),
          String(al.message),
          al.acknowledged ? 1 : 0,
          normalizeIsoTimestamp(al.created_at)
        );
      }
    }

    // 9. Vault Items, History, Reminders
    const { data: vaultRows } = await client
      .from('vault_items')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(vaultRows)) {
      for (const v of vaultRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO vault_items (
            id, owner_user_id, category, title, subtitle, username_or_ref,
            encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version,
            notes, attachment_name, attachment_mime, attachment_encrypted,
            attachment_nonce, attachment_tag, expires_at, rotate_recommended,
            last_revealed_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            subtitle = excluded.subtitle,
            username_or_ref = excluded.username_or_ref,
            encrypted_secret = excluded.encrypted_secret,
            secret_nonce = excluded.secret_nonce,
            secret_tag = excluded.secret_tag,
            secret_hmac = excluded.secret_hmac,
            key_version = excluded.key_version,
            notes = excluded.notes,
            expires_at = excluded.expires_at,
            rotate_recommended = excluded.rotate_recommended,
            last_revealed_at = excluded.last_revealed_at,
            updated_at = excluded.updated_at`
        ).run(
          String(v.id),
          String(v.owner_user_id),
          String(v.category),
          String(v.title),
          String(v.subtitle || ''),
          v.username_or_ref ? String(v.username_or_ref) : null,
          v.encrypted_secret ? String(v.encrypted_secret) : null,
          v.secret_nonce ? String(v.secret_nonce) : null,
          v.secret_tag ? String(v.secret_tag) : null,
          v.secret_hmac ? String(v.secret_hmac) : null,
          Number(v.key_version ?? 1),
          String(v.notes || ''),
          v.attachment_name ? String(v.attachment_name) : null,
          v.attachment_mime ? String(v.attachment_mime) : null,
          v.attachment_encrypted ? String(v.attachment_encrypted) : null,
          v.attachment_nonce ? String(v.attachment_nonce) : null,
          v.attachment_tag ? String(v.attachment_tag) : null,
          v.expires_at ? normalizeIsoTimestamp(v.expires_at) : null,
          v.rotate_recommended ? 1 : 0,
          v.last_revealed_at ? normalizeIsoTimestamp(v.last_revealed_at) : null,
          normalizeIsoTimestamp(v.created_at),
          normalizeIsoTimestamp(v.updated_at)
        );
      }
    }

    const { data: histRows } = await client
      .from('vault_item_history')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(histRows)) {
      for (const h of histRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO vault_item_history (
            id, vault_item_id, owner_user_id, previous_encrypted_secret, previous_secret_nonce,
            previous_secret_tag, previous_secret_hmac, previous_key_version, changed_by, receipt_id, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          String(h.id),
          String(h.vault_item_id),
          String(h.owner_user_id),
          h.previous_encrypted_secret ? String(h.previous_encrypted_secret) : null,
          h.previous_secret_nonce ? String(h.previous_secret_nonce) : null,
          h.previous_secret_tag ? String(h.previous_secret_tag) : null,
          h.previous_secret_hmac ? String(h.previous_secret_hmac) : null,
          Number(h.previous_key_version ?? 1),
          String(h.changed_by),
          h.receipt_id ? String(h.receipt_id) : null,
          normalizeIsoTimestamp(h.created_at)
        );
      }
    }

    const { data: remRows } = await client
      .from('vault_reminders')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(remRows)) {
      for (const rem of remRows as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO vault_reminders (
            id, owner_user_id, vault_item_id, title, due_at, severity, dismissed, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            due_at = excluded.due_at,
            severity = excluded.severity,
            dismissed = excluded.dismissed`
        ).run(
          String(rem.id),
          String(rem.owner_user_id),
          String(rem.vault_item_id),
          String(rem.title),
          normalizeIsoTimestamp(rem.due_at),
          String(rem.severity),
          rem.dismissed ? 1 : 0,
          normalizeIsoTimestamp(rem.created_at)
        );
      }
    }

    // 10. Demo Bank Accounts & Logs
    const { data: bankAcct } = await client
      .from('demo_bank_accounts')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .maybeSingle();
    if (bankAcct) {
      const ba = bankAcct as Record<string, unknown>;
      db.prepare(
        `INSERT INTO demo_bank_accounts (
          owner_user_id, account_label, account_number_masked, balance_inr, expected_username, last_login_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(owner_user_id) DO UPDATE SET
          balance_inr = excluded.balance_inr,
          last_login_at = excluded.last_login_at`
      ).run(
        String(ba.owner_user_id),
        String(ba.account_label),
        String(ba.account_number_masked),
        Number(ba.balance_inr),
        String(ba.expected_username),
        ba.last_login_at ? normalizeIsoTimestamp(ba.last_login_at) : null,
        normalizeIsoTimestamp(ba.created_at)
      );
    }

    const { data: bankLogs } = await client
      .from('demo_bank_logs')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(bankLogs)) {
      for (const bl of bankLogs as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO demo_bank_logs (id, owner_user_id, actor, status, detail, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).run(
          String(bl.id),
          String(bl.owner_user_id),
          String(bl.actor),
          String(bl.status),
          String(bl.detail),
          normalizeIsoTimestamp(bl.created_at)
        );
      }
    }

    // 11. Sentinel Runs, Steps, Memory, Patrol Settings & Briefings
    const { data: runs } = await client
      .from('sentinel_runs')
      .select('id')
      .eq('owner_user_id', ownerUserId)
      .order('created_at', { ascending: false })
      .limit(20);
    if (Array.isArray(runs)) {
      for (const r of runs as Array<{ id: string }>) {
        await hydrateSentinelRunFromSupabase(db, r.id);
      }
    }

    const { data: mems } = await client
      .from('sentinel_memory')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(mems)) {
      for (const m of mems as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO sentinel_memory (id, owner_user_id, source, category, fact, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).run(
          String(m.id),
          String(m.owner_user_id),
          String(m.source),
          String(m.category),
          String(m.fact),
          normalizeIsoTimestamp(m.created_at)
        );
      }
    }

    const { data: patrolSet } = await client
      .from('patrol_settings')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .maybeSingle();
    if (patrolSet) {
      const ps = patrolSet as Record<string, unknown>;
      db.prepare(
        `INSERT INTO patrol_settings (owner_user_id, enabled, email_delivery, last_run_at, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(owner_user_id) DO UPDATE SET
           enabled = excluded.enabled,
           email_delivery = excluded.email_delivery,
           last_run_at = excluded.last_run_at,
           updated_at = excluded.updated_at`
      ).run(
        String(ps.owner_user_id),
        ps.enabled ? 1 : 0,
        ps.email_delivery ? 1 : 0,
        ps.last_run_at ? normalizeIsoTimestamp(ps.last_run_at) : null,
        normalizeIsoTimestamp(ps.updated_at)
      );
    }

    const { data: briefings } = await client
      .from('patrol_briefings')
      .select('*')
      .eq('owner_user_id', ownerUserId)
      .order('created_at', { ascending: false })
      .limit(15);
    if (Array.isArray(briefings)) {
      for (const b of briefings as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT OR IGNORE INTO patrol_briefings (id, owner_user_id, run_id, summary, findings_json, emailed, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).run(
          String(b.id),
          String(b.owner_user_id),
          b.run_id ? String(b.run_id) : null,
          String(b.summary),
          JSON.stringify(b.findings_json ?? []),
          b.emailed ? 1 : 0,
          normalizeIsoTimestamp(b.created_at)
        );
      }
    }

    // 12. Receipts, Security Findings, Daily Model Budgets
    const { data: receipts } = await client
      .from('agent_receipts')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(receipts)) {
      for (const rc of receipts as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO agent_receipts (
            id, owner_user_id, audit_event_id, agent_id, agent_name, action_type,
            plain_sentence, reversible, undo_target_type, undo_target_id, undone_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            reversible = excluded.reversible,
            undone_at = excluded.undone_at`
        ).run(
          String(rc.id),
          String(rc.owner_user_id),
          String(rc.audit_event_id),
          rc.agent_id ? String(rc.agent_id) : null,
          String(rc.agent_name),
          String(rc.action_type),
          String(rc.plain_sentence),
          rc.reversible ? 1 : 0,
          rc.undo_target_type ? String(rc.undo_target_type) : null,
          rc.undo_target_id ? String(rc.undo_target_id) : null,
          rc.undone_at ? normalizeIsoTimestamp(rc.undone_at) : null,
          normalizeIsoTimestamp(rc.created_at)
        );
      }
    }

    const { data: findings } = await client
      .from('security_findings')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(findings)) {
      for (const f of findings as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO security_findings (
            id, owner_user_id, category, severity, target_type, target_id,
            title, plain_explanation, fix_action, resolved, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            resolved = excluded.resolved,
            updated_at = excluded.updated_at`
        ).run(
          String(f.id),
          String(f.owner_user_id),
          String(f.category),
          String(f.severity),
          String(f.target_type),
          String(f.target_id),
          String(f.title),
          String(f.plain_explanation),
          String(f.fix_action),
          f.resolved ? 1 : 0,
          normalizeIsoTimestamp(f.created_at),
          normalizeIsoTimestamp(f.updated_at)
        );
      }
    }

    const { data: budgets } = await client
      .from('daily_model_budgets')
      .select('*')
      .eq('owner_user_id', ownerUserId);
    if (Array.isArray(budgets)) {
      for (const bg of budgets as Array<Record<string, unknown>>) {
        db.prepare(
          `INSERT INTO daily_model_budgets (owner_user_id, budget_date, calls_used, daily_limit)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(owner_user_id, budget_date) DO UPDATE SET
             calls_used = excluded.calls_used,
             daily_limit = excluded.daily_limit`
        ).run(
          String(bg.owner_user_id),
          String(bg.budget_date),
          Number(bg.calls_used ?? 0),
          Number(bg.daily_limit ?? 80)
        );
      }
    }

    if (!options?.skipGlobal) {
      // Ensure audit_events chain is present in SQLite
      const localCount = db.prepare('SELECT COUNT(*) as cnt FROM audit_events').get() as { cnt: number };
      if (localCount.cnt <= 1) {
        await hydrateGlobalStateFromSupabase(db);
      }
    }
  } catch (err) {
    handleStoreError('hydrateOwnerWorkspaceFromSupabase', err);
  }
}
