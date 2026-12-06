import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../core/crypto.ts';
import type { PolicyConstraints, PolicyEffect, PolicyRuleRecord, ReasonCode } from '../core/types.ts';
import { runSupabaseTaskBg, syncPolicyWithRulesToSupabase } from '../db/supabaseStore.ts';
import { appendAuditEvent } from './auditService.ts';

export interface PolicyWithRules {
  id: string;
  owner_user_id: string;
  subject_agent_id: string;
  name: string;
  version: number;
  default_effect: 'DENY';
  active_from: string;
  status: string;
  created_at: string;
  rules: PolicyRuleRecord[];
}

export interface PolicyEvaluationContext {
  resource: string;
  action: string;
  amount_inr?: number;
  daily_spend_inr?: number;
  monthly_spend_inr?: number;
  merchant?: string;
  task_scope?: string;
  usage_count?: number;
  now?: Date;
}

export interface PolicyEvaluationResult {
  decision: PolicyEffect;
  reason_code: ReasonCode;
  policy_id: string | null;
  policy_version: number | null;
  matched_rule_id: string | null;
  constraints: PolicyConstraints;
  message: string;
}

/**
 * Pure deterministic policy evaluation function (no LLM, no side effects).
 * Default effect is ALWAYS DENY. Explicit DENY overrides APPROVAL_REQUIRED and ALLOW.
 */
export function evaluateRulesDeterministic(
  policyId: string | null,
  policyVersion: number | null,
  rules: PolicyRuleRecord[],
  ctx: PolicyEvaluationContext
): PolicyEvaluationResult {
  if (!policyId || rules.length === 0) {
    return {
      decision: 'DENY',
      reason_code: 'DEFAULT_DENY_NO_RULE',
      policy_id: policyId,
      policy_version: policyVersion,
      matched_rule_id: null,
      constraints: {},
      message: `Default-deny: no matching rule for ${ctx.resource}:${ctx.action}.`,
    };
  }

  const nowIso = (ctx.now ?? new Date()).toISOString();
  const nowHourUtc = (ctx.now ?? new Date()).getUTCHours();

  // Match exact resource:action rules (wildcards rejected unless deliberate exact match)
  const matching = rules
    .filter((r) => r.resource === ctx.resource && r.action === ctx.action)
    .sort((a, b) => {
      // Explicit DENY has highest precedence, then priority ascending
      const rank = (eff: PolicyEffect) => (eff === 'DENY' ? 0 : eff === 'APPROVAL_REQUIRED' ? 1 : 2);
      if (rank(a.effect) !== rank(b.effect)) return rank(a.effect) - rank(b.effect);
      return a.priority - b.priority;
    });

  if (matching.length === 0) {
    return {
      decision: 'DENY',
      reason_code: 'DEFAULT_DENY_NO_RULE',
      policy_id: policyId,
      policy_version: policyVersion,
      matched_rule_id: null,
      constraints: {},
      message: `Default-deny: agent lacks explicit ${ctx.resource}:${ctx.action} grant.`,
    };
  }

  // 1. Explicit DENY always wins immediately
  const explicitDeny = matching.find((r) => r.effect === 'DENY' && (!r.expires_at || r.expires_at > nowIso));
  if (explicitDeny) {
    return {
      decision: 'DENY',
      reason_code: 'EXPLICIT_DENY_RULE',
      policy_id: policyId,
      policy_version: policyVersion,
      matched_rule_id: explicitDeny.id,
      constraints: explicitDeny.constraints,
      message: `Explicit DENY rule blocks ${ctx.resource}:${ctx.action}.`,
    };
  }

  // 2. Evaluate non-expired ALLOW / APPROVAL_REQUIRED rules
  let sawExpired = false;
  let lastConstraintFailure: PolicyEvaluationResult | null = null;

  for (const rule of matching) {
    if (rule.expires_at && rule.expires_at <= nowIso) {
      sawExpired = true;
      continue;
    }

    const c = rule.constraints ?? {};

    if (c.task_scope && ctx.task_scope && c.task_scope !== ctx.task_scope) {
      lastConstraintFailure = {
        decision: 'DENY',
        reason_code: 'RULE_TASK_SCOPE_MISMATCH',
        policy_id: policyId,
        policy_version: policyVersion,
        matched_rule_id: rule.id,
        constraints: c,
        message: `Task scope '${ctx.task_scope}' does not match required '${c.task_scope}'.`,
      };
      continue;
    }

    if (c.time_window_utc) {
      const { start_hour, end_hour } = c.time_window_utc;
      const inWindow =
        start_hour <= end_hour
          ? nowHourUtc >= start_hour && nowHourUtc < end_hour
          : nowHourUtc >= start_hour || nowHourUtc < end_hour;
      if (!inWindow) {
        lastConstraintFailure = {
          decision: 'DENY',
          reason_code: 'RULE_TIME_WINDOW_CLOSED',
          policy_id: policyId,
          policy_version: policyVersion,
          matched_rule_id: rule.id,
          constraints: c,
          message: `Action outside allowed UTC window (${start_hour}:00-${end_hour}:00).`,
        };
        continue;
      }
    }

    if (typeof c.max_usage_count === 'number' && typeof ctx.usage_count === 'number') {
      if (ctx.usage_count >= c.max_usage_count) {
        lastConstraintFailure = {
          decision: 'DENY',
          reason_code: 'RULE_USAGE_COUNT_EXCEEDED',
          policy_id: policyId,
          policy_version: policyVersion,
          matched_rule_id: rule.id,
          constraints: c,
          message: `Usage count ${ctx.usage_count} reached cap ${c.max_usage_count}.`,
        };
        continue;
      }
    }

    if (c.allowed_merchants && c.allowed_merchants.length > 0 && ctx.merchant) {
      if (!c.allowed_merchants.includes(ctx.merchant)) {
        lastConstraintFailure = {
          decision: 'DENY',
          reason_code: 'MERCHANT_BLOCKED',
          policy_id: policyId,
          policy_version: policyVersion,
          matched_rule_id: rule.id,
          constraints: c,
          message: `Merchant '${ctx.merchant}' is not on the approved merchant allowlist.`,
        };
        continue;
      }
    }

    if (typeof c.max_amount === 'number' && typeof ctx.amount_inr === 'number') {
      if (ctx.amount_inr > c.max_amount) {
        lastConstraintFailure = {
          decision: 'DENY',
          reason_code: 'LIMIT_EXCEEDED',
          policy_id: policyId,
          policy_version: policyVersion,
          matched_rule_id: rule.id,
          constraints: c,
          message: `Amount ₹${ctx.amount_inr} exceeds per-transaction policy limit ₹${c.max_amount}.`,
        };
        continue;
      }
    }

    if (typeof c.max_daily_amount === 'number' && typeof ctx.amount_inr === 'number') {
      const projected = (ctx.daily_spend_inr ?? 0) + ctx.amount_inr;
      if (projected > c.max_daily_amount) {
        lastConstraintFailure = {
          decision: 'DENY',
          reason_code: 'DAILY_LIMIT_EXCEEDED',
          policy_id: policyId,
          policy_version: policyVersion,
          matched_rule_id: rule.id,
          constraints: c,
          message: `Projected daily spend ₹${projected} exceeds daily limit ₹${c.max_daily_amount}.`,
        };
        continue;
      }
    }

    if (typeof c.max_monthly_amount === 'number' && typeof ctx.amount_inr === 'number') {
      const projected = (ctx.monthly_spend_inr ?? 0) + ctx.amount_inr;
      if (projected > c.max_monthly_amount) {
        lastConstraintFailure = {
          decision: 'DENY',
          reason_code: 'MONTHLY_LIMIT_EXCEEDED',
          policy_id: policyId,
          policy_version: policyVersion,
          matched_rule_id: rule.id,
          constraints: c,
          message: `Projected monthly spend ₹${projected} exceeds monthly limit ₹${c.max_monthly_amount}.`,
        };
        continue;
      }
    }

    if (rule.effect === 'APPROVAL_REQUIRED' || c.always_require_approval) {
      return {
        decision: 'APPROVAL_REQUIRED',
        reason_code: 'APPROVAL_REQUIRED_POLICY',
        policy_id: policyId,
        policy_version: policyVersion,
        matched_rule_id: rule.id,
        constraints: c,
        message: `Policy rule requires human approval for ${ctx.resource}:${ctx.action}.`,
      };
    }

    if (
      typeof c.require_approval_above === 'number' &&
      typeof ctx.amount_inr === 'number' &&
      ctx.amount_inr > c.require_approval_above
    ) {
      return {
        decision: 'APPROVAL_REQUIRED',
        reason_code: 'APPROVAL_REQUIRED_THRESHOLD',
        policy_id: policyId,
        policy_version: policyVersion,
        matched_rule_id: rule.id,
        constraints: c,
        message: `Amount ₹${ctx.amount_inr} exceeds approval threshold ₹${c.require_approval_above}.`,
      };
    }

    return {
      decision: 'ALLOW',
      reason_code: 'POLICY_ALLOWED',
      policy_id: policyId,
      policy_version: policyVersion,
      matched_rule_id: rule.id,
      constraints: c,
      message: `Explicit ALLOW rule satisfied for ${ctx.resource}:${ctx.action}.`,
    };
  }

  if (lastConstraintFailure) {
    return lastConstraintFailure;
  }

  if (sawExpired) {
    return {
      decision: 'DENY',
      reason_code: 'RULE_EXPIRED',
      policy_id: policyId,
      policy_version: policyVersion,
      matched_rule_id: null,
      constraints: {},
      message: `Matching rule for ${ctx.resource}:${ctx.action} has expired.`,
    };
  }

  return {
    decision: 'DENY',
    reason_code: 'DEFAULT_DENY_NO_RULE',
    policy_id: policyId,
    policy_version: policyVersion,
    matched_rule_id: null,
    constraints: {},
    message: `Default-deny fallback for ${ctx.resource}:${ctx.action}.`,
  };
}

export function getActivePolicyForAgent(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string
): PolicyWithRules | null {
  const pol = db
    .prepare(
      `SELECT * FROM policies WHERE owner_user_id = ? AND subject_agent_id = ? AND status = 'ACTIVE' ORDER BY version DESC LIMIT 1`
    )
    .get(ownerUserId, agentId) as Record<string, unknown> | undefined;

  if (!pol) return null;
  const rulesRows = db
    .prepare('SELECT * FROM policy_rules WHERE policy_id = ? ORDER BY priority ASC')
    .all(String(pol.id)) as Array<Record<string, unknown>>;

  return {
    id: String(pol.id),
    owner_user_id: String(pol.owner_user_id),
    subject_agent_id: String(pol.subject_agent_id),
    name: String(pol.name),
    version: Number(pol.version),
    default_effect: 'DENY',
    active_from: String(pol.active_from),
    status: String(pol.status),
    created_at: String(pol.created_at),
    rules: rulesRows.map((r) => ({
      id: String(r.id),
      policy_id: String(r.policy_id),
      resource: String(r.resource),
      action: String(r.action),
      effect: String(r.effect) as PolicyEffect,
      constraints: JSON.parse(String(r.constraints_json || '{}')) as PolicyConstraints,
      priority: Number(r.priority),
      expires_at: r.expires_at ? String(r.expires_at) : null,
    })),
  };
}

export function listOwnerPolicies(db: DatabaseSync, ownerUserId: string): PolicyWithRules[] {
  const pols = db
    .prepare('SELECT * FROM policies WHERE owner_user_id = ? ORDER BY created_at DESC, version DESC')
    .all(ownerUserId) as Array<Record<string, unknown>>;

  return pols.map((pol) => {
    const rulesRows = db
      .prepare('SELECT * FROM policy_rules WHERE policy_id = ? ORDER BY priority ASC')
      .all(String(pol.id)) as Array<Record<string, unknown>>;

    return {
      id: String(pol.id),
      owner_user_id: String(pol.owner_user_id),
      subject_agent_id: String(pol.subject_agent_id),
      name: String(pol.name),
      version: Number(pol.version),
      default_effect: 'DENY',
      active_from: String(pol.active_from),
      status: String(pol.status),
      created_at: String(pol.created_at),
      rules: rulesRows.map((r) => ({
        id: String(r.id),
        policy_id: String(r.policy_id),
        resource: String(r.resource),
        action: String(r.action),
        effect: String(r.effect) as PolicyEffect,
        constraints: JSON.parse(String(r.constraints_json || '{}')) as PolicyConstraints,
        priority: Number(r.priority),
        expires_at: r.expires_at ? String(r.expires_at) : null,
      })),
    };
  });
}

export function createNewPolicyVersion(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    subject_agent_id: string;
    name: string;
    rules: Array<{
      resource: string;
      action: string;
      effect: PolicyEffect;
      constraints?: PolicyConstraints;
      priority?: number;
      expires_at?: string | null;
    }>;
  }
): PolicyWithRules {
  // Reject wildcard resources/actions by default for least privilege
  for (const r of input.rules) {
    if (r.resource.includes('*') || r.action.includes('*')) {
      throw new Error('WILDCARD_POLICY_REJECTED');
    }
  }

  const agent = db
    .prepare('SELECT id, owner_user_id FROM agents WHERE id = ? AND owner_user_id = ?')
    .get(input.subject_agent_id, input.owner_user_id);
  if (!agent) {
    throw new Error('AGENT_NOT_FOUND');
  }

  const now = new Date().toISOString();
  const latest = db
    .prepare(
      'SELECT MAX(version) as max_ver FROM policies WHERE owner_user_id = ? AND subject_agent_id = ?'
    )
    .get(input.owner_user_id, input.subject_agent_id) as { max_ver: number | null };

  const nextVersion = (latest.max_ver ?? 0) + 1;
  const policyId = generateId('pol');

  const prevActiveRows = db
    .prepare(
      `SELECT id FROM policies WHERE owner_user_id = ? AND subject_agent_id = ? AND status = 'ACTIVE'`
    )
    .all(input.owner_user_id, input.subject_agent_id) as Array<{ id: string }>;

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE policies SET status = 'ARCHIVED' WHERE owner_user_id = ? AND subject_agent_id = ? AND status = 'ACTIVE'`
    ).run(input.owner_user_id, input.subject_agent_id);

    db.prepare(
      `INSERT INTO policies (
        id, owner_user_id, subject_agent_id, name, version, default_effect, active_from, status, created_at
      ) VALUES (?, ?, ?, ?, ?, 'DENY', ?, 'ACTIVE', ?)`
    ).run(policyId, input.owner_user_id, input.subject_agent_id, input.name.trim(), nextVersion, now, now);

    const insertRule = db.prepare(
      `INSERT INTO policy_rules (
        id, policy_id, resource, action, effect, constraints_json, priority, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const r of input.rules) {
      insertRule.run(
        generateId('rule'),
        policyId,
        r.resource.trim(),
        r.action.trim(),
        r.effect,
        JSON.stringify(r.constraints ?? {}),
        r.priority ?? 100,
        r.expires_at ?? null
      );
    }

    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: input.owner_user_id,
      actor: input.owner_user_id,
      parent_chain: [],
      tool: 'policy_centre',
      action: 'publish_policy',
      resource: input.subject_agent_id,
      decision: 'EXECUTED',
      reason_code: 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: nextVersion,
      channel: 'REST',
      result_summary: `Published policy ${input.name.trim()} v${nextVersion} (${input.rules.length} explicit rules, default DENY).`,
    });

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  runSupabaseTaskBg(async () => {
    for (const oldRow of prevActiveRows) {
      await syncPolicyWithRulesToSupabase(db, oldRow.id);
    }
    await syncPolicyWithRulesToSupabase(db, policyId);
  });

  return getActivePolicyForAgent(db, input.owner_user_id, input.subject_agent_id)!;
}

export function getAgentAllowedScopesFromPolicy(db: DatabaseSync, ownerUserId: string, agentId: string): string[] {
  const pol = getActivePolicyForAgent(db, ownerUserId, agentId);
  if (!pol) return [];
  const nowIso = new Date().toISOString();
  const denied = new Set(
    pol.rules
      .filter((r) => r.effect === 'DENY' && (!r.expires_at || r.expires_at > nowIso))
      .map((r) => `${r.resource}:${r.action}`)
  );
  const allowed = new Set<string>();
  for (const r of pol.rules) {
    if (r.effect !== 'DENY' && (!r.expires_at || r.expires_at > nowIso)) {
      const scope = `${r.resource}:${r.action}`;
      if (!denied.has(scope)) {
        allowed.add(scope);
      }
    }
  }
  return Array.from(allowed);
}
