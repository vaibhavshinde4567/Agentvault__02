import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  generateAgentApiKey,
  generateId,
  hashOtpCode,
  hashPassword,
  signAgentToken,
  signOwnerToken,
  verifyAgentSecret,
  verifyJwt,
  verifyPassword,
} from '../core/crypto.ts';
import type {
  AgentStatus,
  AuthenticatedAgentClaims,
  AuthenticatedOwner,
  ReasonCode,
} from '../core/types.ts';
import {
  runSupabaseTaskBg,
  syncAgentWithCredentialsToSupabase,
  syncPolicyWithRulesToSupabase,
} from '../db/supabaseStore.ts';
import { appendAuditEvent } from './auditService.ts';

export interface AgentRecord {
  id: string;
  owner_user_id: string;
  parent_agent_id: string | null;
  name: string;
  purpose: string;
  status: AgentStatus;
  depth: number;
  expires_at: string;
  token_version: number;
  created_at: string;
  revoked_at: string | null;
  credentials?: Array<{
    id: string;
    key_prefix: string;
    created_at: string;
    expires_at: string;
    revoked_at: string | null;
    last_used_at: string | null;
  }>;
}

const VALID_AGENT_TRANSITIONS: Record<AgentStatus, AgentStatus[]> = {
  PENDING: ['ACTIVE', 'REVOKED'],
  ACTIVE: ['SUSPENDED', 'REVOKED'],
  SUSPENDED: ['ACTIVE', 'REVOKED'],
  REVOKED: [], // terminal
};

export function authenticateOwnerByPassword(
  db: DatabaseSync,
  email: string,
  password: string
): { owner: AuthenticatedOwner; access_token: string } | null {
  const row = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
    .get(email.trim()) as Record<string, unknown> | undefined;
  if (!row) return null;
  if (!verifyPassword(password, String(row.password_hash))) return null;
  const owner: AuthenticatedOwner = {
    auth_user_id: String(row.auth_user_id),
    email: String(row.email),
    display_name: String(row.display_name),
    role: String(row.role),
    organization_id: String(row.organization_id ?? 'org_default'),
    mfa_enabled: Number(row.mfa_enabled ?? 0) === 1,
    mfa_verified: false,
    aal: 'aal1',
    email_verified: Number(row.email_verified ?? 0) === 1,
    phone: row.phone ? String(row.phone) : null,
    phone_verified: Number(row.phone_verified ?? 0) === 1,
    is_demo: Number(row.is_demo ?? 0) === 1,
    auth_provider: String(row.auth_provider ?? 'password'),
  };
  return { owner, access_token: signOwnerToken(owner) };
}

export function issueDemoOwnerSession(
  db: DatabaseSync,
  userId: string
): { owner: AuthenticatedOwner; access_token: string; refresh_cookie_token: string; expires_in: number } | null {
  if (userId !== 'usr_alex' && userId !== 'usr_blair') return null;
  const row = db
    .prepare(
      'SELECT auth_user_id, email, display_name, role, organization_id, mfa_enabled, email_verified, phone, phone_verified, is_demo, auth_provider FROM users WHERE auth_user_id = ?'
    )
    .get(userId) as Record<string, unknown> | undefined;
  if (!row) return null;

  const sessionId = generateId('ses');
  const ttlSeconds = 12 * 3600;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  const orgId = String(row.organization_id ?? `org_demo_${userId}`);
  const role = String(row.role ?? 'owner');
  const rawRefresh = `avrt_${crypto.randomBytes(24).toString('base64url')}`;
  const refreshHash = hashOtpCode(rawRefresh);

  db.prepare(
    `INSERT INTO auth_sessions (
      session_id, user_id, organization_id, role, auth_method, aal, mfa_verified, remember_me, refresh_token_hash,
      created_at, expires_at, last_seen_at, revoked_at
    ) VALUES (?, ?, ?, ?, 'demo', 'aal1', 0, 1, ?, ?, ?, ?, NULL)`
  ).run(sessionId, userId, orgId, role, refreshHash, now.toISOString(), expiresAt, now.toISOString());

  const owner: AuthenticatedOwner = {
    auth_user_id: String(row.auth_user_id),
    email: String(row.email),
    display_name: String(row.display_name),
    role,
    organization_id: orgId,
    session_id: sessionId,
    aal: 'aal1',
    mfa_enabled: Number(row.mfa_enabled ?? 0) === 1,
    mfa_verified: false,
    email_verified: true,
    phone: row.phone ? String(row.phone) : null,
    phone_verified: false,
    is_demo: true,
    auth_provider: 'demo',
  };
  return {
    owner,
    access_token: signOwnerToken(owner, ttlSeconds),
    refresh_cookie_token: `${sessionId}.${rawRefresh}`,
    expires_in: ttlSeconds,
  };
}

export function registerOwnerUser(
  db: DatabaseSync,
  email: string,
  displayName: string,
  password: string
): { owner: AuthenticatedOwner; access_token: string } {
  const existing = db
    .prepare('SELECT auth_user_id FROM users WHERE LOWER(email) = LOWER(?)')
    .get(email.trim());
  if (existing) {
    throw new Error('EMAIL_ALREADY_REGISTERED');
  }
  const auth_user_id = generateId('usr');
  const orgId = generateId('org');
  const now = new Date().toISOString();
  const pwHash = hashPassword(password);
  db.prepare(
    `INSERT INTO users (
      auth_user_id, email, display_name, password_hash, role,
      email_verified, auth_provider, organization_id, password_updated_at, is_demo, created_at
    ) VALUES (?, ?, ?, ?, ?, 0, 'password', ?, ?, 0, ?)`
  ).run(auth_user_id, email.trim().toLowerCase(), displayName.trim(), pwHash, 'owner', orgId, now, now);

  db.prepare(
    'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
  ).run(orgId, `${displayName.trim()}'s Organization`, auth_user_id, now);
  db.prepare(
    'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(orgId, auth_user_id, 'owner', auth_user_id, now);

  const owner: AuthenticatedOwner = {
    auth_user_id,
    email: email.trim().toLowerCase(),
    display_name: displayName.trim(),
    role: 'owner',
    organization_id: orgId,
    aal: 'aal1',
    mfa_enabled: false,
    mfa_verified: false,
    email_verified: false,
    is_demo: false,
    auth_provider: 'password',
  };
  return { owner, access_token: signOwnerToken(owner) };
}

export function verifyOwnerBearer(token: string): AuthenticatedOwner | null {
  const verified = verifyJwt<Record<string, unknown>>(token, 'agentvault-auth', 'agentvault-dashboard');
  if (!verified.valid) return null;
  const p = verified.payload;
  if (!p.sub || !p.email) return null;
  return {
    auth_user_id: String(p.sub),
    email: String(p.email),
    display_name: String(p.display_name ?? p.email),
    role: String(p.role ?? 'owner'),
    organization_id: p.org_id ? String(p.org_id) : 'org_default',
    session_id: p.sid ? String(p.sid) : undefined,
    aal: p.aal === 'aal2' ? 'aal2' : 'aal1',
    mfa_enabled: Boolean(p.mfa_enabled),
    mfa_verified: Boolean(p.mfa_verified),
    email_verified: Boolean(p.email_verified),
    phone: p.phone ? String(p.phone) : null,
    phone_verified: Boolean(p.phone_verified),
    is_demo: Boolean(p.is_demo),
    auth_provider: p.auth_provider ? String(p.auth_provider) : 'password',
  };
}

export function listOwnerAgents(db: DatabaseSync, ownerUserId: string): AgentRecord[] {
  const rows = db
    .prepare('SELECT * FROM agents WHERE owner_user_id = ? ORDER BY depth ASC, created_at ASC')
    .all(ownerUserId) as Array<Record<string, unknown>>;

  return rows.map((r) => {
    const creds = db
      .prepare(
        'SELECT id, key_prefix, created_at, expires_at, revoked_at, last_used_at FROM agent_credentials WHERE agent_id = ? ORDER BY created_at DESC'
      )
      .all(String(r.id)) as Array<Record<string, unknown>>;

    return {
      id: String(r.id),
      owner_user_id: String(r.owner_user_id),
      parent_agent_id: r.parent_agent_id ? String(r.parent_agent_id) : null,
      name: String(r.name),
      purpose: String(r.purpose),
      status: String(r.status) as AgentStatus,
      depth: Number(r.depth),
      expires_at: String(r.expires_at),
      token_version: Number(r.token_version),
      created_at: String(r.created_at),
      revoked_at: r.revoked_at ? String(r.revoked_at) : null,
      credentials: creds.map((c) => ({
        id: String(c.id),
        key_prefix: String(c.key_prefix),
        created_at: String(c.created_at),
        expires_at: String(c.expires_at),
        revoked_at: c.revoked_at ? String(c.revoked_at) : null,
        last_used_at: c.last_used_at ? String(c.last_used_at) : null,
      })),
    };
  });
}

export function getOwnerAgent(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string
): AgentRecord | null {
  const row = db
    .prepare('SELECT * FROM agents WHERE id = ? AND owner_user_id = ?')
    .get(agentId, ownerUserId) as Record<string, unknown> | undefined;
  if (!row) return null;
  const creds = db
    .prepare(
      'SELECT id, key_prefix, created_at, expires_at, revoked_at, last_used_at FROM agent_credentials WHERE agent_id = ? ORDER BY created_at DESC'
    )
    .all(agentId) as Array<Record<string, unknown>>;

  return {
    id: String(row.id),
    owner_user_id: String(row.owner_user_id),
    parent_agent_id: row.parent_agent_id ? String(row.parent_agent_id) : null,
    name: String(row.name),
    purpose: String(row.purpose),
    status: String(row.status) as AgentStatus,
    depth: Number(row.depth),
    expires_at: String(row.expires_at),
    token_version: Number(row.token_version),
    created_at: String(row.created_at),
    revoked_at: row.revoked_at ? String(row.revoked_at) : null,
    credentials: creds.map((c) => ({
      id: String(c.id),
      key_prefix: String(c.key_prefix),
      created_at: String(c.created_at),
      expires_at: String(c.expires_at),
      revoked_at: c.revoked_at ? String(c.revoked_at) : null,
      last_used_at: c.last_used_at ? String(c.last_used_at) : null,
    })),
  };
}

export function registerAgent(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    name: string;
    purpose: string;
    parent_agent_id?: string | null;
    ttl_hours?: number;
    activate_immediately?: boolean;
  }
): { agent: AgentRecord; raw_api_key: string; key_prefix: string } {
  const now = new Date().toISOString();
  const ttlHours = Math.min(Math.max(input.ttl_hours ?? 720, 1), 8760);
  const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000).toISOString();

  let depth = 0;
  let parentId: string | null = null;
  if (input.parent_agent_id) {
    const parent = db
      .prepare('SELECT id, owner_user_id, depth, status FROM agents WHERE id = ?')
      .get(input.parent_agent_id) as Record<string, unknown> | undefined;
    if (!parent || String(parent.owner_user_id) !== input.owner_user_id) {
      throw new Error('PARENT_NOT_FOUND_OR_FORBIDDEN');
    }
    if (String(parent.status) === 'REVOKED') {
      throw new Error('PARENT_REVOKED');
    }
    parentId = String(parent.id);
    depth = Number(parent.depth) + 1;
    if (depth > 3) {
      throw new Error('DELEGATION_DEPTH_EXCEEDED');
    }
  }

  const agentId = generateId('agt');
  const initialStatus: AgentStatus = input.activate_immediately === false ? 'PENDING' : 'ACTIVE';

  const { rawKey, keyPrefix, secretHash } = generateAgentApiKey();
  const credId = generateId('cred');

  const polId = generateId('pol');
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO agents (
        id, owner_user_id, parent_agent_id, name, purpose, status, depth, expires_at, token_version, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    ).run(agentId, input.owner_user_id, parentId, input.name.trim(), input.purpose.trim(), initialStatus, depth, expiresAt, now);

    db.prepare(
      `INSERT INTO agent_credentials (
        id, agent_id, key_prefix, secret_hash, created_at, expires_at, revoked_at, last_used_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)`
    ).run(credId, agentId, keyPrefix, secretHash, now, expiresAt);

    // Create default-deny empty baseline policy for the new agent
    db.prepare(
      `INSERT INTO policies (
        id, owner_user_id, subject_agent_id, name, version, default_effect, active_from, status, created_at
      ) VALUES (?, ?, ?, ?, 1, 'DENY', ?, 'ACTIVE', ?)`
    ).run(polId, input.owner_user_id, agentId, `${input.name.trim()} Default-Deny Policy v1`, now, now);

    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: input.owner_user_id,
      actor: input.owner_user_id,
      parent_chain: parentId ? [parentId] : [],
      tool: 'identity_registry',
      action: 'register',
      resource: agentId,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: 1,
      channel: 'REST',
      result_summary: `Registered agent ${input.name.trim()} (${agentId}) with status ${initialStatus} and default-deny policy.`,
    });

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  runSupabaseTaskBg(() => syncPolicyWithRulesToSupabase(db, polId));

  const agent = getOwnerAgent(db, input.owner_user_id, agentId)!;
  return { agent, raw_api_key: rawKey, key_prefix: keyPrefix };
}

export function transitionAgentStatus(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string,
  targetStatus: AgentStatus
): { ok: true; agent: AgentRecord } | { ok: false; error: string } {
  const existing = getOwnerAgent(db, ownerUserId, agentId);
  if (!existing) return { ok: false, error: 'AGENT_NOT_FOUND' };
  const allowed = VALID_AGENT_TRANSITIONS[existing.status];
  if (!allowed.includes(targetStatus)) {
    return {
      ok: false,
      error: `INVALID_TRANSITION:${existing.status}->${targetStatus}`,
    };
  }
  const now = new Date().toISOString();
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('UPDATE agents SET status = ?, token_version = token_version + 1 WHERE id = ? AND owner_user_id = ?').run(
      targetStatus,
      agentId,
      ownerUserId
    );
    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: ownerUserId,
      actor: ownerUserId,
      parent_chain: existing.parent_agent_id ? [existing.parent_agent_id] : [],
      tool: 'identity_registry',
      action: `transition_${targetStatus.toLowerCase()}`,
      resource: agentId,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: `Agent ${existing.name} (${agentId}) transitioned ${existing.status} -> ${targetStatus}.`,
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  runSupabaseTaskBg(() => syncAgentWithCredentialsToSupabase(db, agentId));
  return { ok: true, agent: getOwnerAgent(db, ownerUserId, agentId)! };
}

export function rotateAgentCredential(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string
): { raw_api_key: string; key_prefix: string; token_version: number } | null {
  const existing = getOwnerAgent(db, ownerUserId, agentId);
  if (!existing) return null;
  if (existing.status === 'REVOKED') {
    throw new Error('AGENT_REVOKED');
  }

  const now = new Date().toISOString();
  const expiresAt = existing.expires_at;
  const { rawKey, keyPrefix, secretHash } = generateAgentApiKey();
  const credId = generateId('cred');

  let newVersion = existing.token_version + 1;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      'UPDATE agent_credentials SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL'
    ).run(now, agentId);

    db.prepare(
      `INSERT INTO agent_credentials (
        id, agent_id, key_prefix, secret_hash, created_at, expires_at, revoked_at, last_used_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)`
    ).run(credId, agentId, keyPrefix, secretHash, now, expiresAt);

    db.prepare('UPDATE agents SET token_version = token_version + 1 WHERE id = ?').run(agentId);
    const updated = db.prepare('SELECT token_version FROM agents WHERE id = ?').get(agentId) as {
      token_version: number;
    };
    newVersion = updated.token_version;

    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: ownerUserId,
      actor: ownerUserId,
      parent_chain: existing.parent_agent_id ? [existing.parent_agent_id] : [],
      tool: 'identity_registry',
      action: 'rotate_credential',
      resource: agentId,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: `Rotated credential for ${existing.name} (${agentId}); previous keys invalidated and token_version bumped to ${newVersion}.`,
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  runSupabaseTaskBg(() => syncAgentWithCredentialsToSupabase(db, agentId));
  return { raw_api_key: rawKey, key_prefix: keyPrefix, token_version: newVersion };
}

export function exchangeAgentApiKeyForToken(
  db: DatabaseSync,
  rawApiKey: string,
  ttlSeconds = 900
):
  | {
      ok: true;
      access_token: string;
      expires_in: number;
      agent_id: string;
      owner_user_id: string;
      token_version: number;
    }
  | { ok: false; reason_code: ReasonCode; message: string } {
  const parts = rawApiKey.split('_');
  if (parts.length < 4 || parts[0] !== 'avk') {
    return { ok: false, reason_code: 'CREDENTIAL_INVALID', message: 'Malformed agent API key.' };
  }
  const keyPrefix = `${parts[0]}_${parts[1]}_${parts[2]}`;
  const credRows = db
    .prepare(
      'SELECT c.*, a.owner_user_id, a.status as agent_status, a.expires_at as agent_expires_at, a.token_version FROM agent_credentials c JOIN agents a ON a.id = c.agent_id WHERE c.key_prefix = ? ORDER BY c.created_at DESC'
    )
    .all(keyPrefix) as Array<Record<string, unknown>>;

  const matched = credRows.find((r) => verifyAgentSecret(rawApiKey, String(r.secret_hash)));
  if (!matched) {
    return { ok: false, reason_code: 'CREDENTIAL_INVALID', message: 'Agent credential not recognized.' };
  }
  if (matched.revoked_at !== null) {
    return { ok: false, reason_code: 'CREDENTIAL_REVOKED', message: 'Agent credential has been revoked or rotated.' };
  }
  const nowIso = new Date().toISOString();
  if (String(matched.expires_at) <= nowIso) {
    return { ok: false, reason_code: 'CREDENTIAL_EXPIRED', message: 'Agent credential has expired.' };
  }
  if (String(matched.agent_status) === 'REVOKED') {
    return { ok: false, reason_code: 'AGENT_REVOKED', message: 'Agent identity is revoked.' };
  }
  if (String(matched.agent_status) === 'SUSPENDED') {
    return { ok: false, reason_code: 'AGENT_SUSPENDED', message: 'Agent identity is suspended.' };
  }
  if (String(matched.agent_status) !== 'ACTIVE') {
    return { ok: false, reason_code: 'AGENT_INACTIVE', message: 'Agent identity is not active.' };
  }
  if (String(matched.agent_expires_at) <= nowIso) {
    return { ok: false, reason_code: 'AGENT_EXPIRED', message: 'Agent registration has expired.' };
  }

  db.prepare('UPDATE agent_credentials SET last_used_at = ? WHERE id = ?').run(nowIso, String(matched.id));

  const boundedTtl = Math.min(Math.max(ttlSeconds, 60), 3600);
  const agentId = String(matched.agent_id);
  const ownerId = String(matched.owner_user_id);
  const tokenVersion = Number(matched.token_version);

  const accessToken = signAgentToken(
    {
      sub: agentId,
      owner_id: ownerId,
      token_version: tokenVersion,
      scopes: [],
    },
    boundedTtl
  );

  return {
    ok: true,
    access_token: accessToken,
    expires_in: boundedTtl,
    agent_id: agentId,
    owner_user_id: ownerId,
    token_version: tokenVersion,
  };
}

export function verifyAgentCredentialOrToken(
  db: DatabaseSync,
  authHeaderOrKey: string
):
  | {
      ok: true;
      agent: AgentRecord;
      claims?: AuthenticatedAgentClaims;
    }
  | { ok: false; reason_code: ReasonCode; message: string } {
  const cleaned = authHeaderOrKey.replace(/^Bearer\s+/i, '').trim();
  if (!cleaned) {
    return { ok: false, reason_code: 'TOKEN_INVALID', message: 'Missing agent credential or token.' };
  }

  // Case 1: Raw Agent API Key (avk_live_...)
  if (cleaned.startsWith('avk_')) {
    const parts = cleaned.split('_');
    if (parts.length < 4) {
      return { ok: false, reason_code: 'CREDENTIAL_INVALID', message: 'Malformed agent API key.' };
    }
    const keyPrefix = `${parts[0]}_${parts[1]}_${parts[2]}`;
    const credRows = db
      .prepare(
        'SELECT c.*, a.owner_user_id FROM agent_credentials c JOIN agents a ON a.id = c.agent_id WHERE c.key_prefix = ? ORDER BY c.created_at DESC'
      )
      .all(keyPrefix) as Array<Record<string, unknown>>;
    const matched = credRows.find((r) => verifyAgentSecret(cleaned, String(r.secret_hash)));
    if (!matched) {
      return { ok: false, reason_code: 'CREDENTIAL_INVALID', message: 'Invalid agent API key.' };
    }
    if (matched.revoked_at !== null) {
      return { ok: false, reason_code: 'CREDENTIAL_REVOKED', message: 'Agent API key has been revoked or rotated.' };
    }
    const nowIso = new Date().toISOString();
    if (String(matched.expires_at) <= nowIso) {
      return { ok: false, reason_code: 'CREDENTIAL_EXPIRED', message: 'Agent API key has expired.' };
    }
    const agent = getOwnerAgent(db, String(matched.owner_user_id), String(matched.agent_id));
    if (!agent) {
      return { ok: false, reason_code: 'AGENT_NOT_FOUND', message: 'Agent record not found.' };
    }
    const statusCheck = checkLiveAgentStatus(agent);
    if (!statusCheck.ok) return statusCheck;
    db.prepare('UPDATE agent_credentials SET last_used_at = ? WHERE id = ?').run(nowIso, String(matched.id));
    return { ok: true, agent };
  }

  // Case 2: Short-lived scoped JWT
  const verified = verifyJwt<AuthenticatedAgentClaims & Record<string, unknown>>(
    cleaned,
    'agentvault',
    'agentvault-gateway'
  );
  if (!verified.valid) {
    if (verified.reason === 'EXPIRED') {
      return { ok: false, reason_code: 'TOKEN_EXPIRED', message: 'Agent token has expired.' };
    }
    if (verified.reason === 'AUDIENCE') {
      return { ok: false, reason_code: 'TOKEN_WRONG_AUDIENCE', message: 'Agent token has wrong audience.' };
    }
    return { ok: false, reason_code: 'TOKEN_INVALID', message: 'Invalid agent token signature or issuer.' };
  }

  const claims = verified.payload;
  const agent = getOwnerAgent(db, String(claims.owner_id), String(claims.sub));
  if (!agent) {
    return { ok: false, reason_code: 'AGENT_NOT_FOUND', message: 'Agent no longer exists for owner.' };
  }

  const statusCheck = checkLiveAgentStatus(agent);
  if (!statusCheck.ok) return statusCheck;

  if (Number(claims.token_version) !== agent.token_version) {
    return {
      ok: false,
      reason_code: 'TOKEN_VERSION_STALE',
      message: 'Token version invalidated by credential rotation, suspension, or revocation.',
    };
  }

  return { ok: true, agent, claims };
}

export function checkLiveAgentStatus(
  agent: AgentRecord
): { ok: true } | { ok: false; reason_code: ReasonCode; message: string } {
  if (agent.status === 'REVOKED') {
    return { ok: false, reason_code: 'AGENT_REVOKED', message: `Agent ${agent.name} has been revoked.` };
  }
  if (agent.status === 'SUSPENDED') {
    return { ok: false, reason_code: 'AGENT_SUSPENDED', message: `Agent ${agent.name} is suspended.` };
  }
  if (agent.status !== 'ACTIVE') {
    return { ok: false, reason_code: 'AGENT_INACTIVE', message: `Agent ${agent.name} is ${agent.status}.` };
  }
  if (agent.expires_at <= new Date().toISOString()) {
    return { ok: false, reason_code: 'AGENT_EXPIRED', message: `Agent ${agent.name} registration expired.` };
  }
  return { ok: true };
}
