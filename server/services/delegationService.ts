import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../core/crypto.ts';
import type { DelegationStatus, ReasonCode } from '../core/types.ts';
import {
  runSupabaseTaskBg,
  syncAgentWithCredentialsToSupabase,
  syncDelegationToSupabase,
} from '../db/supabaseStore.ts';
import { appendAuditEvent } from './auditService.ts';
import { getOwnerAgent } from './identityService.ts';
import { createMonitoringAlert } from './monitoringService.ts';
import { getActivePolicyForAgent, getAgentAllowedScopesFromPolicy } from './policyService.ts';

export const CONFIGURED_MAX_DELEGATION_DEPTH = 3;

export interface DelegationRecord {
  id: string;
  owner_user_id: string;
  parent_agent_id: string;
  child_agent_id: string;
  scope: string[];
  purpose: string;
  depth: number;
  expires_at: string;
  status: DelegationStatus;
  source_policy_version: number;
  created_at: string;
  revoked_at: string | null;
}

/**
 * Pure literal Blueprint delegation math:
 * child_effective_scope = parent_effective_scope INTERSECT explicit_delegated_scope INTERSECT child_task_scope
 */
export function computeDelegatedScope(
  parentEffectiveScope: string[],
  explicitDelegatedScope: string[],
  childTaskScope?: string[]
): string[] {
  const parentSet = new Set(parentEffectiveScope);
  const explicitSet = new Set(explicitDelegatedScope);
  const taskSet = childTaskScope ? new Set(childTaskScope) : null;

  const result: string[] = [];
  for (const s of explicitSet) {
    if (parentSet.has(s) && (!taskSet || taskSet.has(s))) {
      result.push(s);
    }
  }
  return result.sort();
}

export function computeDelegatedExpiry(
  parentExpiryIso: string,
  delegationExpiryIso: string,
  childExpiryIso: string
): string {
  const minMs = Math.min(
    Date.parse(parentExpiryIso),
    Date.parse(delegationExpiryIso),
    Date.parse(childExpiryIso)
  );
  return new Date(minMs).toISOString();
}

export function getAgentEffectiveScope(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string
): {
  ok: boolean;
  effective_scope: string[];
  parent_chain: string[];
  reason_code: ReasonCode;
  message: string;
} {
  const agent = getOwnerAgent(db, ownerUserId, agentId);
  if (!agent) {
    return {
      ok: false,
      effective_scope: [],
      parent_chain: [],
      reason_code: 'AGENT_NOT_FOUND',
      message: 'Agent not found.',
    };
  }

  const nowIso = new Date().toISOString();
  const policyScopes = getAgentAllowedScopesFromPolicy(db, ownerUserId, agentId);

  if (!agent.parent_agent_id) {
    if (agent.status === 'REVOKED') {
      return { ok: false, effective_scope: [], parent_chain: [], reason_code: 'AGENT_REVOKED', message: 'Agent is revoked.' };
    }
    if (agent.status === 'SUSPENDED') {
      return { ok: false, effective_scope: [], parent_chain: [], reason_code: 'AGENT_SUSPENDED', message: 'Agent is suspended.' };
    }
    if (agent.status !== 'ACTIVE' || agent.expires_at <= nowIso) {
      return { ok: false, effective_scope: [], parent_chain: [], reason_code: 'AGENT_EXPIRED', message: 'Agent is inactive or expired.' };
    }
    return {
      ok: true,
      effective_scope: policyScopes,
      parent_chain: [],
      reason_code: 'POLICY_ALLOWED',
      message: 'Root agent effective scope resolved from active policy.',
    };
  }

  // Child agent: resolve parent recursively + active delegation record
  const parentRes = getAgentEffectiveScope(db, ownerUserId, agent.parent_agent_id);
  const chain = [agent.parent_agent_id, ...parentRes.parent_chain];

  if (!parentRes.ok) {
    const mappedReason: ReasonCode =
      parentRes.reason_code === 'AGENT_REVOKED' || parentRes.reason_code === 'PARENT_REVOKED'
        ? 'PARENT_REVOKED'
        : parentRes.reason_code === 'AGENT_SUSPENDED' || parentRes.reason_code === 'PARENT_SUSPENDED'
          ? 'PARENT_SUSPENDED'
          : 'PARENT_EXPIRED';
    return {
      ok: false,
      effective_scope: [],
      parent_chain: chain,
      reason_code: mappedReason,
      message: `Ancestor agent ${agent.parent_agent_id} is not active (${parentRes.reason_code}).`,
    };
  }

  const delRow = db
    .prepare(
      `SELECT * FROM delegations WHERE owner_user_id = ? AND parent_agent_id = ? AND child_agent_id = ? ORDER BY created_at DESC LIMIT 1`
    )
    .get(ownerUserId, agent.parent_agent_id, agentId) as Record<string, unknown> | undefined;

  if (!delRow) {
    return {
      ok: false,
      effective_scope: [],
      parent_chain: chain,
      reason_code: 'DELEGATION_MISSING',
      message: `Child agent ${agent.name} has no delegation record from parent ${agent.parent_agent_id}.`,
    };
  }
  if (String(delRow.status) === 'REVOKED') {
    return {
      ok: false,
      effective_scope: [],
      parent_chain: chain,
      reason_code: 'DELEGATION_REVOKED',
      message: `Delegation ${delRow.id} has been revoked.`,
    };
  }
  if (String(delRow.status) !== 'ACTIVE' || String(delRow.expires_at) <= nowIso) {
    return {
      ok: false,
      effective_scope: [],
      parent_chain: chain,
      reason_code: 'DELEGATION_EXPIRED',
      message: `Delegation ${delRow.id} has expired or is inactive.`,
    };
  }
  if (Number(delRow.depth) > CONFIGURED_MAX_DELEGATION_DEPTH) {
    return {
      ok: false,
      effective_scope: [],
      parent_chain: chain,
      reason_code: 'DELEGATION_DEPTH_EXCEEDED',
      message: `Delegation depth ${delRow.depth} exceeds max ${CONFIGURED_MAX_DELEGATION_DEPTH}.`,
    };
  }

  const explicitDelegated = JSON.parse(String(delRow.scope_json || '[]')) as string[];
  const intersection = computeDelegatedScope(parentRes.effective_scope, explicitDelegated, policyScopes);

  return {
    ok: true,
    effective_scope: intersection,
    parent_chain: chain,
    reason_code: 'POLICY_ALLOWED',
    message: 'Child effective scope resolved via literal delegation intersection.',
  };
}

export function createDelegation(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    parent_agent_id: string;
    child_agent_id: string;
    requested_scopes: string[];
    purpose: string;
    ttl_hours?: number;
  }
):
  | { ok: true; delegation: DelegationRecord; effective_scope: string[] }
  | { ok: false; reason_code: ReasonCode; message: string; effective_scope: string[] } {
  const parent = getOwnerAgent(db, input.owner_user_id, input.parent_agent_id);
  const child = getOwnerAgent(db, input.owner_user_id, input.child_agent_id);

  if (!parent || !child) {
    return {
      ok: false,
      reason_code: 'AGENT_NOT_FOUND',
      message: 'Parent or child agent not found for owner.',
      effective_scope: [],
    };
  }

  if (parent.status !== 'ACTIVE') {
    return {
      ok: false,
      reason_code: parent.status === 'REVOKED' ? 'PARENT_REVOKED' : 'PARENT_SUSPENDED',
      message: `Parent agent ${parent.name} is ${parent.status}.`,
      effective_scope: [],
    };
  }

  const childDepth = parent.depth + 1;
  if (childDepth > CONFIGURED_MAX_DELEGATION_DEPTH) {
    return {
      ok: false,
      reason_code: 'DELEGATION_DEPTH_EXCEEDED',
      message: `Delegation depth ${childDepth} exceeds configured max depth ${CONFIGURED_MAX_DELEGATION_DEPTH}.`,
      effective_scope: [],
    };
  }

  const parentEffective = getAgentEffectiveScope(db, input.owner_user_id, parent.id);
  const parentScopes = new Set(parentEffective.effective_scope);

  // Blueprint Stage 8: Parent must possess agent:delegate AND every delegated action scope
  if (!parentScopes.has('agent:delegate')) {
    createMonitoringAlert(db, {
      owner_user_id: input.owner_user_id,
      agent_id: parent.id,
      severity: 'HIGH',
      alert_type: 'DELEGATION_ESCALATION',
      message: `Agent ${parent.name} attempted delegation without agent:delegate permission.`,
    });
    return {
      ok: false,
      reason_code: 'DELEGATION_SCOPE_EXCEEDED',
      message: `Parent agent ${parent.name} lacks agent:delegate authority.`,
      effective_scope: [],
    };
  }

  const unauthorizedScopes = input.requested_scopes.filter((s) => !parentScopes.has(s));
  if (unauthorizedScopes.length > 0) {
    createMonitoringAlert(db, {
      owner_user_id: input.owner_user_id,
      agent_id: parent.id,
      severity: 'HIGH',
      alert_type: 'DELEGATION_ESCALATION',
      message: `Blocked privilege escalation: ${parent.name} tried to delegate [${unauthorizedScopes.join(', ')}] which it does not hold.`,
    });
    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: input.owner_user_id,
      actor: parent.id,
      parent_chain: parentEffective.parent_chain,
      tool: 'delegation_firewall',
      action: 'delegate',
      resource: child.id,
      decision: 'BLOCKED',
      reason_code: 'DELEGATION_SCOPE_EXCEEDED',
      execution_status: 'BLOCKED',
      policy_version: getActivePolicyForAgent(db, input.owner_user_id, parent.id)?.version ?? null,
      channel: 'REST',
      result_summary: `Blocked delegation from ${parent.name} to ${child.name}: parent lacks [${unauthorizedScopes.join(', ')}].`,
    });
    return {
      ok: false,
      reason_code: 'DELEGATION_SCOPE_EXCEEDED',
      message: `Parent cannot delegate scopes it does not possess: ${unauthorizedScopes.join(', ')}.`,
      effective_scope: getAgentEffectiveScope(db, input.owner_user_id, child.id).effective_scope,
    };
  }

  // Also check child's own policy ceiling if child has a stricter task scope
  const childPolicyScopes = getAgentAllowedScopesFromPolicy(db, input.owner_user_id, child.id);
  const unpermittedByChildTask = input.requested_scopes.filter(
    (s) => childPolicyScopes.length > 0 && !childPolicyScopes.includes(s)
  );
  if (unpermittedByChildTask.length > 0) {
    createMonitoringAlert(db, {
      owner_user_id: input.owner_user_id,
      agent_id: child.id,
      severity: 'HIGH',
      alert_type: 'DELEGATION_ESCALATION',
      message: `Blocked task-scope escalation: ${child.name} is restricted from [${unpermittedByChildTask.join(', ')}].`,
    });
    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: input.owner_user_id,
      actor: parent.id,
      parent_chain: parentEffective.parent_chain,
      tool: 'delegation_firewall',
      action: 'delegate',
      resource: child.id,
      decision: 'BLOCKED',
      reason_code: 'DELEGATION_SCOPE_EXCEEDED',
      execution_status: 'BLOCKED',
      policy_version: getActivePolicyForAgent(db, input.owner_user_id, parent.id)?.version ?? null,
      channel: 'REST',
      result_summary: `Blocked delegation to ${child.name}: requested scopes [${unpermittedByChildTask.join(', ')}] exceed child's task scope.`,
    });
    return {
      ok: false,
      reason_code: 'DELEGATION_SCOPE_EXCEEDED',
      message: `Requested scope [${unpermittedByChildTask.join(', ')}] exceeds child agent '${child.name}' task boundary.`,
      effective_scope: getAgentEffectiveScope(db, input.owner_user_id, child.id).effective_scope,
    };
  }

  const ttlHours = Math.min(Math.max(input.ttl_hours ?? 24, 1), 720);
  const requestedExpiry = new Date(Date.now() + ttlHours * 3600 * 1000).toISOString();
  const boundedExpiry = computeDelegatedExpiry(parent.expires_at, requestedExpiry, child.expires_at);
  const parentPol = getActivePolicyForAgent(db, input.owner_user_id, parent.id);
  const sourceVersion = parentPol?.version ?? 1;
  const now = new Date().toISOString();
  const delegationId = generateId('del');

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE delegations SET status = 'REVOKED', revoked_at = ? WHERE parent_agent_id = ? AND child_agent_id = ? AND status = 'ACTIVE'`
    ).run(now, parent.id, child.id);

    db.prepare(
      `UPDATE agents SET parent_agent_id = ?, depth = ? WHERE id = ? AND owner_user_id = ?`
    ).run(parent.id, childDepth, child.id, input.owner_user_id);

    db.prepare(
      `INSERT INTO delegations (
        id, owner_user_id, parent_agent_id, child_agent_id, scope_json, purpose, depth, expires_at, status, source_policy_version, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`
    ).run(
      delegationId,
      input.owner_user_id,
      parent.id,
      child.id,
      JSON.stringify(input.requested_scopes),
      input.purpose.trim(),
      childDepth,
      boundedExpiry,
      sourceVersion,
      now
    );

    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: input.owner_user_id,
      actor: parent.id,
      parent_chain: parentEffective.parent_chain,
      tool: 'delegation_firewall',
      action: 'delegate',
      resource: child.id,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: sourceVersion,
      channel: 'REST',
      result_summary: `Delegated [${input.requested_scopes.join(', ')}] from ${parent.name} to ${child.name} (depth=${childDepth}).`,
    });

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  runSupabaseTaskBg(() => syncDelegationToSupabase(db, delegationId));

  const effective = getAgentEffectiveScope(db, input.owner_user_id, child.id).effective_scope;
  return {
    ok: true,
    effective_scope: effective,
    delegation: {
      id: delegationId,
      owner_user_id: input.owner_user_id,
      parent_agent_id: parent.id,
      child_agent_id: child.id,
      scope: input.requested_scopes,
      purpose: input.purpose.trim(),
      depth: childDepth,
      expires_at: boundedExpiry,
      status: 'ACTIVE',
      source_policy_version: sourceVersion,
      created_at: now,
      revoked_at: null,
    },
  };
}

export function listOwnerDelegations(db: DatabaseSync, ownerUserId: string): DelegationRecord[] {
  const rows = db
    .prepare('SELECT * FROM delegations WHERE owner_user_id = ? ORDER BY created_at DESC')
    .all(ownerUserId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    owner_user_id: String(r.owner_user_id),
    parent_agent_id: String(r.parent_agent_id),
    child_agent_id: String(r.child_agent_id),
    scope: JSON.parse(String(r.scope_json || '[]')) as string[],
    purpose: String(r.purpose),
    depth: Number(r.depth),
    expires_at: String(r.expires_at),
    status: String(r.status) as DelegationStatus,
    source_policy_version: Number(r.source_policy_version),
    created_at: String(r.created_at),
    revoked_at: r.revoked_at ? String(r.revoked_at) : null,
  }));
}

/**
 * Emergency Kill Switch: revokes target agent, invalidates credentials & token_version,
 * and cascades REVOKED status to all dependent child delegations and descendant agents.
 */
export function revokeAgentCascade(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string,
  reason = 'Emergency kill switch activated by owner'
): { revoked_agent_ids: string[]; revoked_delegation_ids: string[]; revoked_at: string } | null {
  const root = getOwnerAgent(db, ownerUserId, agentId);
  if (!root) return null;

  const now = new Date().toISOString();
  const toVisit = [agentId];
  const affectedAgents = new Set<string>();

  while (toVisit.length > 0) {
    const current = toVisit.shift()!;
    if (affectedAgents.has(current)) continue;
    affectedAgents.add(current);
    const children = db
      .prepare('SELECT id FROM agents WHERE owner_user_id = ? AND parent_agent_id = ?')
      .all(ownerUserId, current) as Array<{ id: string }>;
    for (const c of children) {
      toVisit.push(c.id);
    }
  }

  const revokedAgentIds = Array.from(affectedAgents);
  const revokedDelegationIds: string[] = [];

  db.exec('BEGIN IMMEDIATE');
  try {
    for (const id of revokedAgentIds) {
      db.prepare(
        `UPDATE agents SET status = 'REVOKED', revoked_at = COALESCE(revoked_at, ?), token_version = token_version + 1 WHERE id = ? AND owner_user_id = ?`
      ).run(now, id, ownerUserId);

      db.prepare(
        `UPDATE agent_credentials SET revoked_at = COALESCE(revoked_at, ?) WHERE agent_id = ?`
      ).run(now, id);

      const dels = db
        .prepare(
          `SELECT id FROM delegations WHERE owner_user_id = ? AND (parent_agent_id = ? OR child_agent_id = ?) AND status != 'REVOKED'`
        )
        .all(ownerUserId, id, id) as Array<{ id: string }>;
      for (const d of dels) {
        revokedDelegationIds.push(d.id);
      }

      db.prepare(
        `UPDATE delegations SET status = 'REVOKED', revoked_at = COALESCE(revoked_at, ?) WHERE owner_user_id = ? AND (parent_agent_id = ? OR child_agent_id = ?)`
      ).run(now, ownerUserId, id, id);
    }

    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: ownerUserId,
      actor: ownerUserId,
      parent_chain: root.parent_agent_id ? [root.parent_agent_id] : [],
      tool: 'kill_switch',
      action: 'revoke_cascade',
      resource: agentId,
      decision: 'REVOKED',
      reason_code: 'AGENT_REVOKED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: `${reason}. Revoked agents [${revokedAgentIds.join(', ')}] and ${revokedDelegationIds.length} dependent delegations.`,
    });

    createMonitoringAlert(db, {
      owner_user_id: ownerUserId,
      agent_id: agentId,
      severity: 'CRITICAL',
      alert_type: 'KILL_SWITCH_TRIGGERED',
      message: `Kill switch revoked ${root.name} (${agentId}) and cascaded to ${revokedAgentIds.length - 1} dependent child agent(s).`,
    });

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  runSupabaseTaskBg(async () => {
    for (const id of revokedAgentIds) {
      await syncAgentWithCredentialsToSupabase(db, id);
    }
    for (const did of revokedDelegationIds) {
      await syncDelegationToSupabase(db, did);
    }
  });

  return {
    revoked_agent_ids: revokedAgentIds,
    revoked_delegation_ids: revokedDelegationIds,
    revoked_at: now,
  };
}
