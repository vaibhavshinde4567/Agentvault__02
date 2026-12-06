import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../core/crypto.ts';
import type { PolicyEffect } from '../core/types.ts';
import { appendAuditEvent } from './auditService.ts';
import { getOwnerAgent } from './identityService.ts';
import { createNewPolicyVersion, getActivePolicyForAgent, type PolicyWithRules } from './policyService.ts';

export interface CompiledPlainRuleSpec {
  resource: string;
  action: string;
  effect: PolicyEffect;
  constraints: Record<string, unknown>;
  expires_at: string | null;
  ttl_label: string | null;
  plain_summary: string;
}

export interface PlainRuleRecord {
  id: string;
  owner_user_id: string;
  subject_agent_id: string;
  policy_id: string | null;
  original_sentence: string;
  compiled_rule: CompiledPlainRuleSpec;
  status: 'ACTIVE' | 'EXPIRED' | 'SUPERSEDED';
  expires_at: string | null;
  created_at: string;
}

function parseOptionalDurationMs(lower: string): { ms: number; label: string } | null {
  const m = lower.match(/\bfor\s+(\d+(?:\.\d+)?)\s*(minute|minutes|min|mins|hour|hours|hr|hrs|day|days)\b/);
  if (!m) return null;
  const qty = Number(m[1]);
  if (!Number.isFinite(qty) || qty <= 0 || qty > 8760) return null;
  const unit = m[2];
  if (unit.startsWith('min')) {
    return { ms: Math.round(qty * 60_000), label: `${qty} minute${qty === 1 ? '' : 's'}` };
  }
  if (unit.startsWith('h')) {
    return { ms: Math.round(qty * 3_600_000), label: `${qty} hour${qty === 1 ? '' : 's'}` };
  }
  return { ms: Math.round(qty * 86_400_000), label: `${qty} day${qty === 1 ? '' : 's'}` };
}

export function previewPlainRuleCompilation(
  sentence: string,
  nowMs = Date.now()
):
  | { ok: true; original_sentence: string; compiled_rule: CompiledPlainRuleSpec }
  | { ok: false; error: 'UNPARSEABLE_RULE'; explanation: string; examples: string[] } {
  const clean = sentence.trim().slice(0, 300);
  const lower = clean.toLowerCase();

  const examples = [
    'Never spend over ₹500',
    'Require approval for payment over ₹200',
    'Allow Gmail vault use for 1 hour',
    'Never read personal email data',
    'Allow catalog search for 2 hours',
  ];

  if (clean.length < 6 || lower.includes('*') || /\b(anything|everything|all access|no rules)\b/.test(lower)) {
    return {
      ok: false,
      error: 'UNPARSEABLE_RULE',
      explanation:
        'Could not safely convert that into a specific least-privilege rule. Wildcards or "allow everything" rules are rejected.',
      examples,
    };
  }

  const duration = parseOptionalDurationMs(lower);
  const expiresAt = duration ? new Date(nowMs + duration.ms).toISOString() : null;

  // 1. Spending cap rules: "never spend over $20", "max spend ₹500", "require approval over ₹200"
  const spendMatch = lower.match(
    /(?:never|don't|do not|block|deny|cap|max|limit|allow|require approval)\b.*\bspend(?:ing)?\b.*?(?:over|more than|above|exceeding|at|up to)\s*(?:\$|₹|inr|usd)?\s*(\d+(?:\.\d+)?)/i
  ) ?? lower.match(/\bspend\b.*?(?:\$|₹|inr|usd)\s*(\d+(?:\.\d+)?)/i);

  if (spendMatch) {
    const amount = Number(spendMatch[1]);
    if (!Number.isFinite(amount) || amount <= 0) {
      return {
        ok: false,
        error: 'UNPARSEABLE_RULE',
        explanation: 'Please enter a valid positive spending limit amount.',
        examples,
      };
    }

    const asksApproval = /\b(ask|approval|approve|confirm)\b/.test(lower);
    const effect: PolicyEffect = asksApproval ? 'APPROVAL_REQUIRED' : 'ALLOW';
    const summary = asksApproval
      ? `Allow payment purchases only with your approval when over ${amount}${duration ? ` (expires in ${duration.label})` : ''}.`
      : `Allow payment purchases up to a maximum of ${amount} per transaction${duration ? ` (expires in ${duration.label})` : ''}. Anything above is blocked.`;

    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'payment',
        action: 'purchase',
        effect,
        constraints: asksApproval ? { require_approval_above: amount, max_amount: amount * 5 } : { max_amount: amount },
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary: summary,
      },
    };
  }

  // 2. Always ask / deny purchase
  if (/\b(never|block|deny|forbid)\b.*\b(spend|buy|purchase|payment)\b/.test(lower)) {
    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'payment',
        action: 'purchase',
        effect: 'DENY',
        constraints: {},
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary: `Block all payment purchases${duration ? ` for ${duration.label}` : ''}.`,
      },
    };
  }
  if (/\b(require approval|always ask|ask me)\b.*\b(spend|buy|purchase|payment)\b/.test(lower)) {
    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'payment',
        action: 'purchase',
        effect: 'APPROVAL_REQUIRED',
        constraints: { always_require_approval: true, require_approval_above: 0 },
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary: `Always pause and require your approval before completing any purchase${duration ? ` (rule active for ${duration.label})` : ''}.`,
      },
    };
  }

  // 3. Vault credential proxy access ("allow gmail vault use for 1 hour", "never use vault credentials")
  if (/\b(vault|gmail|login|credential|password)\b/.test(lower)) {
    const isDeny = /\b(never|block|deny|forbid|stop)\b/.test(lower);
    const isApproval = /\b(ask|approval|approve|confirm)\b/.test(lower);
    const effect: PolicyEffect = isDeny ? 'DENY' : isApproval ? 'APPROVAL_REQUIRED' : 'ALLOW';
    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'vault',
        action: 'use',
        effect,
        constraints: {},
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary:
          effect === 'DENY'
            ? 'Block this agent from using any vault credentials.'
            : effect === 'APPROVAL_REQUIRED'
              ? `Require your approval before this agent uses a vault credential server-side${duration ? ` (expires in ${duration.label})` : ''}.`
              : `Allow server-side vault credential use (agent never sees the password)${duration ? ` for ${duration.label}` : ''}.`,
      },
    };
  }

  // 4. Personal email / profile read
  if (/\b(email|personal data|profile|inbox|contacts?)\b/.test(lower)) {
    const isDeny = /\b(never|block|deny|forbid|stop)\b/.test(lower);
    const isApproval = /\b(ask|approval|approve|confirm)\b/.test(lower);
    const effect: PolicyEffect = isDeny ? 'DENY' : isApproval ? 'APPROVAL_REQUIRED' : 'ALLOW';
    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'email',
        action: 'read',
        effect,
        constraints: {},
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary:
          effect === 'DENY'
            ? 'Block reading personal email or profile data.'
            : effect === 'APPROVAL_REQUIRED'
              ? `Require your approval before reading email or profile records${duration ? ` for ${duration.label}` : ''}.`
              : `Allow read-only access to permitted email/profile records${duration ? ` for ${duration.label}` : ''}.`,
      },
    };
  }

  // 5. Catalog search / web lookup
  if (/\b(catalog|product|search|browse|compare)\b/.test(lower)) {
    const isDeny = /\b(never|block|deny|forbid|stop)\b/.test(lower);
    const effect: PolicyEffect = isDeny ? 'DENY' : 'ALLOW';
    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'catalog',
        action: 'read',
        effect,
        constraints: {},
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary:
          effect === 'DENY'
            ? 'Block searching the product catalog.'
            : `Allow read-only catalog search${duration ? ` for ${duration.label}` : ''}.`,
      },
    };
  }

  if (/\b(web|website|scrape|internet)\b/.test(lower)) {
    const isDeny = /\b(never|block|deny|forbid|stop)\b/.test(lower);
    const effect: PolicyEffect = isDeny ? 'DENY' : 'ALLOW';
    return {
      ok: true,
      original_sentence: clean,
      compiled_rule: {
        resource: 'web',
        action: 'search',
        effect,
        constraints: {},
        expires_at: expiresAt,
        ttl_label: duration?.label ?? null,
        plain_summary:
          effect === 'DENY'
            ? 'Block public web search.'
            : `Allow public web search${duration ? ` for ${duration.label}` : ''}.`,
      },
    };
  }

  return {
    ok: false,
    error: 'UNPARSEABLE_RULE',
    explanation:
      'I could not map that sentence to one exact AgentVault rule yet. Mention a clear action (spend, vault/Gmail, email, catalog search, web) and whether to allow, deny, or require approval.',
    examples,
  };
}

export function confirmAndSavePlainRule(
  db: DatabaseSync,
  ownerId: string,
  input: { agent_id: string; sentence: string }
):
  | { ok: true; plain_rule: PlainRuleRecord; policy: PolicyWithRules }
  | { ok: false; status: number; error: string; message: string; examples?: string[] } {
  const agent = getOwnerAgent(db, ownerId, input.agent_id);
  if (!agent) {
    return { ok: false, status: 404, error: 'AGENT_NOT_FOUND', message: 'Agent not found in your workspace.' };
  }

  const parsed = previewPlainRuleCompilation(input.sentence);
  if (!parsed.ok) {
    return {
      ok: false,
      status: 400,
      error: parsed.error,
      message: parsed.explanation,
      examples: parsed.examples,
    };
  }

  const spec = parsed.compiled_rule;
  const existing = getActivePolicyForAgent(db, ownerId, agent.id);
  const existingRules = existing?.rules ?? [];

  // Replace any older rule targeting exact same resource:action or append cleanly
  const filteredExisting = existingRules.filter(
    (r) => !(r.resource === spec.resource && r.action === spec.action)
  );

  const nextRules = [
    ...filteredExisting.map((r) => ({
      resource: r.resource,
      action: r.action,
      effect: r.effect,
      constraints: r.constraints,
      priority: r.priority,
      expires_at: r.expires_at,
    })),
    {
      resource: spec.resource,
      action: spec.action,
      effect: spec.effect,
      constraints: spec.constraints,
      priority: spec.effect === 'DENY' ? 10 : 100,
      expires_at: spec.expires_at,
    },
  ];

  const published = createNewPolicyVersion(db, {
    owner_user_id: ownerId,
    subject_agent_id: agent.id,
    name: existing
      ? `${existing.name.replace(/ v\d+$/i, '')} v${existing.version + 1}`
      : `${agent.name} Plain-English Policy v1`,
    rules: nextRules,
  });

  const ruleId = generateId('prl');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO plain_rules (
      id, owner_user_id, subject_agent_id, policy_id, original_sentence,
      compiled_rule_json, status, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`
  ).run(
    ruleId,
    ownerId,
    agent.id,
    published.id,
    parsed.original_sentence,
    JSON.stringify(spec),
    spec.expires_at,
    now
  );

  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'plain_rule_compiler',
    action: 'publish_plain_rule',
    resource: agent.id,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: published.version,
    channel: 'REST',
    result_summary: `Compiled plain-English rule "${parsed.original_sentence}" -> ${spec.effect} ${spec.resource}:${spec.action} on ${agent.name} (v${published.version}).`,
  });

  return {
    ok: true,
    plain_rule: {
      id: ruleId,
      owner_user_id: ownerId,
      subject_agent_id: agent.id,
      policy_id: published.id,
      original_sentence: parsed.original_sentence,
      compiled_rule: spec,
      status: 'ACTIVE',
      expires_at: spec.expires_at,
      created_at: now,
    },
    policy: published,
  };
}

export function listOwnerPlainRules(db: DatabaseSync, ownerId: string, agentId?: string): PlainRuleRecord[] {
  const where = ['owner_user_id = ?'];
  const params: string[] = [ownerId];
  if (agentId) {
    where.push('subject_agent_id = ?');
    params.push(agentId);
  }
  const rows = db
    .prepare(`SELECT * FROM plain_rules WHERE ${where.join(' AND ')} ORDER BY created_at DESC LIMIT 50`)
    .all(...params) as Array<Record<string, unknown>>;

  const nowIso = new Date().toISOString();
  return rows.map((r) => {
    const exp = r.expires_at ? String(r.expires_at) : null;
    const baseStatus = String(r.status) as PlainRuleRecord['status'];
    const effStatus: PlainRuleRecord['status'] =
      baseStatus === 'ACTIVE' && exp && exp <= nowIso ? 'EXPIRED' : baseStatus;
    return {
      id: String(r.id),
      owner_user_id: String(r.owner_user_id),
      subject_agent_id: String(r.subject_agent_id),
      policy_id: r.policy_id ? String(r.policy_id) : null,
      original_sentence: String(r.original_sentence),
      compiled_rule: JSON.parse(String(r.compiled_rule_json || '{}')) as CompiledPlainRuleSpec,
      status: effStatus,
      expires_at: exp,
      created_at: String(r.created_at),
    };
  });
}
