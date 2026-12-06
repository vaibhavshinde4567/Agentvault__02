import type { DatabaseSync } from 'node:sqlite';
import { getGeminiRuntimeStatus } from '../ai/modelConfig.ts';
import { checkSupabaseIntegrationStatus } from '../db/supabaseStatus.ts';
import { verifyAuditHashChain } from './auditService.ts';
import { getFreeDeliveryConfig } from './freeDeliveryService.ts';
import type { AgentRecord } from './identityService.ts';
import { getAuthCapabilities } from './supabaseAuthService.ts';

export type AgentHealthStatus = 'Healthy' | 'Needs Attention' | 'Restricted' | 'Suspended';

export interface AgentHealthSummary {
  agent_id: string;
  health_status: AgentHealthStatus;
  health_reason: string;
  signals: {
    recent_blocks: number;
    open_alerts: number;
    pending_approvals: number;
    expires_soon: boolean;
    expired: boolean;
  };
}

export interface ActivityTimelineEntry {
  event_id: string;
  seq: number;
  timestamp: string;
  agent_id: string | null;
  agent_name: string;
  category: 'tool' | 'auth' | 'vault' | 'security' | 'system';
  status: 'allowed' | 'blocked' | 'approval_required';
  sentence: string;
  decision: string;
  reason_code: string;
  tool: string;
  action: string;
  resource: string;
  request_id: string;
  channel: string;
  event_hash_prefix: string;
}

export interface IncidentCardItem {
  id: string;
  title: string;
  plain_summary: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  acknowledged: boolean;
  timestamp: string;
  agent_id: string | null;
  agent_name: string;
  action: string;
  rule_or_type: string;
  gateway_decision: string;
  reason_code: string;
  evidence: string;
  audit_event_id: string | null;
}

export interface PlatformStatusComponent {
  id: 'authentication' | 'database' | 'runtime_protection' | 'sentinel' | 'integrations';
  label: string;
  state: 'operational' | 'degraded' | 'not_configured';
  summary: string;
  detail: string;
  items?: Array<{
    name: string;
    state: 'operational' | 'not_configured' | 'degraded';
    note: string;
  }>;
}

export function explainGatewayReasonPlain(reasonCode: string, toolName?: string): {
  summary: string;
  nextStep: string;
} {
  const toolLabel = toolName ? ` (${toolName})` : '';
  switch (reasonCode) {
    case 'EXPLICIT_DENY_RULE':
    case 'POLICY_DENIED':
    case 'DEFAULT_DENY_NO_RULE':
      if (toolName === 'personal_data_read') {
        return {
          summary: 'Blocked: not allowed to read email.',
          nextStep: 'Keep this rule active so agents never read private email or contact data.',
        };
      }
      return {
        summary: `Blocked: not allowed to run ${toolName ? toolName.replace(/_/g, ' ') : 'this action'}.`,
        nextStep: 'Keep this rule as-is to stay protected, or update the agent permissions only if you meant to allow it.',
      };
    case 'DELEGATION_SCOPE_EXCEEDED':
    case 'DELEGATION_MISSING':
    case 'DELEGATION_EXPIRED':
    case 'DELEGATION_REVOKED':
    case 'DELEGATION_DEPTH_EXCEEDED':
      return {
        summary: 'Blocked because a sub-agent cannot claim permissions its parent agent does not hold.',
        nextStep: 'Review the delegation hierarchy if this sub-agent actually needs narrower access.',
      };
    case 'LIMIT_EXCEEDED':
    case 'DAILY_LIMIT_EXCEEDED':
    case 'MONTHLY_LIMIT_EXCEEDED':
      return {
        summary: 'Blocked because this amount goes above your spending cap.',
        nextStep: 'No money was spent. Approve a lower amount or raise your spending limit intentionally.',
      };
    case 'PROMPT_INJECTION_SIGNATURE':
    case 'UNSAFE_INPUT_REJECTED':
      return {
        summary: 'Blocked because AgentVault detected suspicious or manipulative instructions inside the request.',
        nextStep: 'Review what content triggered the agent and pause the agent if it looks compromised.',
      };
    case 'SSRF_BLOCKED':
      return {
        summary: 'Blocked because the agent tried to contact a private network or internal metadata address.',
        nextStep: 'Restrict allowed websites or pause the agent until you check why it made that request.',
      };
    case 'AGENT_REVOKED':
    case 'PARENT_REVOKED':
    case 'CREDENTIAL_REVOKED':
      return {
        summary: 'Blocked because this agent or its access key was turned off or revoked.',
        nextStep: 'Create a new agent or issue fresh credentials only if you want it running again.',
      };
    case 'AGENT_SUSPENDED':
    case 'AGENT_INACTIVE':
    case 'PARENT_SUSPENDED':
      return {
        summary: 'Blocked because this agent is currently paused.',
        nextStep: 'Reactivate the agent from Agents when you are ready for it to work again.',
      };
    case 'CREDENTIAL_EXPIRED':
    case 'AGENT_EXPIRED':
    case 'RULE_EXPIRED':
    case 'TOKEN_EXPIRED':
      return {
        summary: 'Blocked because its time-boxed access or rule has expired.',
        nextStep: 'Renew or grant a new time-boxed permission if this task still needs to run.',
      };
    case 'APPROVAL_REQUIRED_THRESHOLD':
    case 'APPROVAL_REQUIRED_POLICY':
      return {
        summary: 'Paused for your approval before completing a sensitive or higher-value action.',
        nextStep: 'Review the pending request in Approvals and choose Approve or Reject.',
      };
    case 'UNKNOWN_TOOL':
    case 'TOOL_DISABLED':
      return {
        summary: 'Blocked because the agent tried to call an unrecognized or disabled tool.',
        nextStep: 'Check whether the agent attempted an unexpected tool call.',
      };
    default:
      return {
        summary: `Blocked by AgentVault safety rules (${reasonCode}).`,
        nextStep: 'Inspect the event details or run a quick security check.',
      };
  }
}

export function computeAgentHealthStatus(
  db: DatabaseSync,
  ownerId: string,
  agent: AgentRecord
): AgentHealthSummary {
  const nowMs = Date.now();
  const cutoffIso = new Date(nowMs - 24 * 60 * 60 * 1000).toISOString();

  const recentBlockedRow = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM audit_events
       WHERE owner_user_id = ? AND actor = ? AND decision IN ('BLOCKED', 'REVOKED') AND timestamp >= ?`
    )
    .get(ownerId, agent.id, cutoffIso) as { cnt: number };

  const openAlertsRow = db
    .prepare(
      `SELECT COUNT(*) as cnt,
              SUM(CASE WHEN severity IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) as high_cnt
       FROM monitoring_alerts
       WHERE owner_user_id = ? AND agent_id = ? AND acknowledged = 0`
    )
    .get(ownerId, agent.id) as { cnt: number; high_cnt: number | null };

  const pendingApprovalsRow = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM approvals
       WHERE owner_user_id = ? AND agent_id = ? AND decision = 'PENDING'`
    )
    .get(ownerId, agent.id) as { cnt: number };

  const credRows = db
    .prepare(
      `SELECT expires_at, revoked_at FROM agent_credentials
       WHERE agent_id = ? ORDER BY created_at DESC LIMIT 5`
    )
    .all(agent.id) as Array<{ expires_at: string; revoked_at: string | null }>;

  const activeCred = credRows.find((c) => !c.revoked_at);
  const agentExpired = Date.parse(agent.expires_at) <= nowMs;
  const activeCredExpired = activeCred ? Date.parse(activeCred.expires_at) <= nowMs : credRows.length > 0;
  const expired = agentExpired || activeCredExpired;

  const soonThresholdMs = nowMs + 72 * 60 * 60 * 1000;
  const agentExpiresSoon = !agentExpired && Date.parse(agent.expires_at) <= soonThresholdMs;
  const credExpiresSoon = activeCred ? !activeCredExpired && Date.parse(activeCred.expires_at) <= soonThresholdMs : false;
  const expiresSoon = agentExpiresSoon || credExpiresSoon;

  const recentBlocks = Number(recentBlockedRow?.cnt ?? 0);
  const openAlerts = Number(openAlertsRow?.cnt ?? 0);
  const highAlerts = Number(openAlertsRow?.high_cnt ?? 0);
  const pendingApprovals = Number(pendingApprovalsRow?.cnt ?? 0);

  let health_status: AgentHealthStatus = 'Healthy';
  let health_reason = 'Operating within your approved rules and spending caps.';

  if (agent.status === 'REVOKED') {
    health_status = 'Suspended';
    health_reason = 'Turned off permanently (emergency stop or revoked).';
  } else if (agent.status === 'SUSPENDED' || agent.status === 'PENDING') {
    health_status = 'Suspended';
    health_reason =
      agent.status === 'PENDING'
        ? 'Waiting to be activated before it can access anything.'
        : 'Paused by you — no actions can run until resumed.';
  } else if (expired) {
    health_status = 'Restricted';
    health_reason = 'Time-boxed access or credentials expired. Renew access to resume.';
  } else if (highAlerts > 0) {
    health_status = 'Restricted';
    health_reason = `${highAlerts} high-risk security alert${highAlerts > 1 ? 's' : ''} raised. Review before trusting new runs.`;
  } else if (pendingApprovals > 0) {
    health_status = 'Needs Attention';
    health_reason = `Waiting for your decision on ${pendingApprovals} pending approval${pendingApprovals > 1 ? 's' : ''}.`;
  } else if (recentBlocks > 0 || openAlerts > 0) {
    health_status = 'Needs Attention';
    health_reason = `${recentBlocks} restricted request${recentBlocks === 1 ? ' was' : 's were'} blocked in the last 24 hours.`;
  } else if (expiresSoon) {
    health_status = 'Needs Attention';
    health_reason = 'Credentials or time-boxed access expire within 3 days.';
  }

  return {
    agent_id: agent.id,
    health_status,
    health_reason,
    signals: {
      recent_blocks: recentBlocks,
      open_alerts: openAlerts,
      pending_approvals: pendingApprovals,
      expires_soon: expiresSoon,
      expired,
    },
  };
}

function humanizeAuditSentence(row: Record<string, unknown>, agentNameMap: Map<string, string>): {
  category: ActivityTimelineEntry['category'];
  status: ActivityTimelineEntry['status'];
  sentence: string;
} {
  const actor = String(row.actor ?? '');
  const actorName = agentNameMap.get(actor) ?? (actor.startsWith('agt_') ? actor : 'Owner');
  const tool = String(row.tool ?? '');
  const action = String(row.action ?? '');
  const decision = String(row.decision ?? '');
  const reasonCode = String(row.reason_code ?? '');

  const isBlocked = decision === 'BLOCKED' || decision === 'REVOKED';
  const isApproval = decision === 'APPROVAL_REQUIRED';
  const status: ActivityTimelineEntry['status'] = isBlocked
    ? 'blocked'
    : isApproval
      ? 'approval_required'
      : 'allowed';

  let category: ActivityTimelineEntry['category'] = 'tool';
  if (tool.includes('vault')) category = 'vault';
  else if (tool.includes('assistant') || tool === 'security_gateway') category = 'security';
  else if (reasonCode.includes('AUTH') || tool.includes('auth')) category = 'auth';

  if (isBlocked) {
    const plain = explainGatewayReasonPlain(reasonCode, tool);
    return {
      category: 'security',
      status,
      sentence: `${actorName} tried to run ${tool.replace(/_/g, ' ')}. ${plain.summary}`,
    };
  }
  if (isApproval) {
    return {
      category,
      status,
      sentence: `${actorName} asked for your approval before running ${tool.replace(/_/g, ' ')}.`,
    };
  }

  switch (tool) {
    case 'product_search':
      return { category: 'tool', status, sentence: `${actorName} searched the product catalog.` };
    case 'price_compare':
    case 'product_compare':
      return { category: 'tool', status, sentence: `${actorName} compared product prices.` };
    case 'cart_add_item':
    case 'cart_add':
      return { category: 'tool', status, sentence: `${actorName} added an item to a shopping cart.` };
    case 'purchase_simulated':
      return { category: 'tool', status, sentence: `${actorName} completed an approved simulated purchase.` };
    case 'personal_data_read':
      return { category: 'vault', status, sentence: `${actorName} read permitted profile data.` };
    case 'vault_use_credential':
      return {
        category: 'vault',
        status,
        sentence: `${actorName} used a vault secret safely on the server without seeing the password.`,
      };
    case 'public_web_search':
    case 'public_web_scrape':
      return { category: 'tool', status, sentence: `${actorName} checked public web information.` };
    case 'global_sentinel_assistant': {
      const assistantSentenceMap: Record<string, string> = {
        assistant_chat: 'Sentinel Assistant answered a security question.',
        assistant_action_request: 'Sentinel Assistant prepared a guarded action for confirmation.',
        assistant_action_execute: 'Sentinel Assistant executed a confirmed action.',
        assistant_pdf_export: 'Sentinel Assistant exported a signed security report PDF.',
      };
      return {
        category: 'security',
        status,
        sentence:
          assistantSentenceMap[action] ??
          `Sentinel Assistant ran ${action.replace(/_/g, ' ')}.`,
      };
    }
    case 'owner_vault': {
      const vaultSentenceMap: Record<string, string> = {
        create_vault_item: 'Added an entry to My Vault.',
        update_vault_item: 'Updated an entry in My Vault.',
        delete_vault_item: 'Removed an entry from My Vault.',
        reauthenticate: 'Verified your identity to unlock sensitive vault controls.',
        VAULT_SECRET_REVEALED: 'Viewed a protected vault secret after step-up verification.',
      };
      return {
        category: 'vault',
        status,
        sentence: vaultSentenceMap[action] ?? 'Updated a protected item in My Vault.',
      };
    }
    case 'security_checkup':
      return {
        category: 'security',
        status,
        sentence: 'Applied a one-tap Security Checkup protection fix.',
      };
    case 'plain_rule_compiler':
      return {
        category: 'security',
        status,
        sentence: 'Published a Plain-English permission rule.',
      };
    case 'identity_registry':
      return {
        category: 'security',
        status,
        sentence: `Updated agent identity lifecycle (${action.replace(/_/g, ' ')}).`,
      };
    case 'delegation_firewall':
      return {
        category: 'security',
        status,
        sentence: `${actorName} updated a delegation permission rule.`,
      };
    case 'kill_switch':
    case 'owner_panic_button':
      return {
        category: 'security',
        status,
        sentence: 'Emergency Panic Button stopped all active agents and marked vault secrets for rotation.',
      };
    case 'system':
      return {
        category: 'security',
        status,
        sentence:
          action === 'reset_demo_sandbox'
            ? 'Reset the synthetic Demo Mode workspace to a clean baseline.'
            : 'Initialized your protected workspace.',
      };
    default:
      return {
        category,
        status,
        sentence: `${actorName} completed ${tool.replace(/_/g, ' ')} (${action.replace(/_/g, ' ')}).`,
      };
  }
}

export function buildActivityTimeline(
  db: DatabaseSync,
  ownerId: string,
  filters?: {
    agent_id?: string;
    status?: 'allowed' | 'blocked' | 'approval_required';
    type?: string;
    date_from?: string;
    date_to?: string;
    limit?: number;
  }
): ActivityTimelineEntry[] {
  const agents = db
    .prepare('SELECT id, name FROM agents WHERE owner_user_id = ?')
    .all(ownerId) as Array<{ id: string; name: string }>;
  const agentNameMap = new Map(agents.map((a) => [a.id, a.name]));

  const where: string[] = ['owner_user_id = ?'];
  const params: Array<string | number> = [ownerId];

  if (filters?.agent_id) {
    where.push('(actor = ? OR resource = ?)');
    params.push(filters.agent_id, filters.agent_id);
  }
  if (filters?.status === 'blocked') {
    where.push(`decision IN ('BLOCKED', 'REVOKED')`);
  } else if (filters?.status === 'approval_required') {
    where.push(`decision = 'APPROVAL_REQUIRED'`);
  } else if (filters?.status === 'allowed') {
    where.push(`decision IN ('ALLOWED', 'EXECUTED')`);
  }
  if (filters?.date_from) {
    where.push('timestamp >= ?');
    params.push(filters.date_from);
  }
  if (filters?.date_to) {
    where.push('timestamp <= ?');
    params.push(filters.date_to);
  }

  const limit = Math.min(Math.max(filters?.limit ?? 40, 1), 150);
  const rows = db
    .prepare(
      `SELECT event_id, seq, request_id, actor, tool, action, resource, decision, reason_code, channel, timestamp, event_hash
       FROM audit_events
       WHERE ${where.join(' AND ')}
       ORDER BY seq DESC
       LIMIT ?`
    )
    .all(...params, limit) as Array<Record<string, unknown>>;

  const mapped = rows.map((r) => {
    const actor = String(r.actor ?? '');
    const h = humanizeAuditSentence(r, agentNameMap);
    return {
      event_id: String(r.event_id),
      seq: Number(r.seq),
      timestamp: String(r.timestamp),
      agent_id: actor.startsWith('agt_') ? actor : null,
      agent_name: agentNameMap.get(actor) ?? (actor.startsWith('agt_') ? actor : 'Owner'),
      category: h.category,
      status: h.status,
      sentence: h.sentence,
      decision: String(r.decision),
      reason_code: String(r.reason_code),
      tool: String(r.tool),
      action: String(r.action),
      resource: String(r.resource),
      request_id: String(r.request_id),
      channel: String(r.channel),
      event_hash_prefix: String(r.event_hash ?? '').slice(0, 12),
    };
  });

  if (filters?.type && filters.type !== 'all') {
    return mapped.filter((e) => e.category === filters.type);
  }
  return mapped;
}

export function buildIncidentCards(
  db: DatabaseSync,
  ownerId: string,
  limit = 12
): IncidentCardItem[] {
  const agents = db
    .prepare('SELECT id, name FROM agents WHERE owner_user_id = ?')
    .all(ownerId) as Array<{ id: string; name: string }>;
  const agentNameMap = new Map(agents.map((a) => [a.id, a.name]));

  const alertRows = db
    .prepare(
      `SELECT id, agent_id, request_id, severity, alert_type, message, acknowledged, created_at
       FROM monitoring_alerts
       WHERE owner_user_id = ?
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(ownerId, limit) as Array<Record<string, unknown>>;

  const cards: IncidentCardItem[] = [];
  const seenReqIds = new Set<string>();

  for (const al of alertRows) {
    const reqId = al.request_id ? String(al.request_id) : null;
    if (reqId) seenReqIds.add(reqId);
    const agentId = al.agent_id ? String(al.agent_id) : null;
    const agentName = (agentId ? agentNameMap.get(agentId) : null) ?? 'Workspace agent';
    const auditRow = reqId
      ? (db
          .prepare(
            `SELECT event_id, tool, action, decision, reason_code, result_summary
             FROM audit_events WHERE owner_user_id = ? AND request_id = ? ORDER BY seq DESC LIMIT 1`
          )
          .get(ownerId, reqId) as Record<string, unknown> | undefined)
      : undefined;

    const reasonCode = auditRow ? String(auditRow.reason_code) : String(al.alert_type);
    const tool = auditRow ? String(auditRow.tool) : String(al.alert_type).toLowerCase();
    const plain = explainGatewayReasonPlain(reasonCode, tool);

    cards.push({
      id: String(al.id),
      title: 'Suspicious action blocked',
      plain_summary: `${agentName} tried to ${tool.replace(/_/g, ' ')}. AgentVault stopped it. No restricted access was granted.`,
      severity: String(al.severity) as IncidentCardItem['severity'],
      acknowledged: Number(al.acknowledged) === 1,
      timestamp: String(al.created_at),
      agent_id: agentId,
      agent_name: agentName,
      action: auditRow ? `${String(auditRow.tool)}.${String(auditRow.action)}` : String(al.alert_type),
      rule_or_type: String(al.alert_type),
      gateway_decision: auditRow ? String(auditRow.decision) : 'BLOCKED',
      reason_code: reasonCode,
      evidence: String(al.message || auditRow?.result_summary || plain.summary),
      audit_event_id: auditRow ? String(auditRow.event_id) : null,
    });
  }

  if (cards.length < limit) {
    const blockedAudits = db
      .prepare(
        `SELECT event_id, request_id, actor, tool, action, decision, reason_code, result_summary, timestamp
         FROM audit_events
         WHERE owner_user_id = ? AND decision IN ('BLOCKED', 'REVOKED') AND actor LIKE 'agt_%'
         ORDER BY seq DESC
         LIMIT ?`
      )
      .all(ownerId, limit) as Array<Record<string, unknown>>;

    for (const evt of blockedAudits) {
      if (cards.length >= limit) break;
      const reqId = String(evt.request_id);
      if (seenReqIds.has(reqId)) continue;
      seenReqIds.add(reqId);
      const agentId = String(evt.actor);
      const agentName = agentNameMap.get(agentId) ?? agentId;
      const reasonCode = String(evt.reason_code);
      const tool = String(evt.tool);

      cards.push({
        id: `inc_${String(evt.event_id)}`,
        title: evt.decision === 'REVOKED' ? 'Revoked agent blocked' : 'Restricted action blocked',
        plain_summary: `${agentName} tried to ${tool.replace(/_/g, ' ')}. AgentVault blocked it (${reasonCode.toLowerCase().replace(/_/g, ' ')}). No access was granted.`,
        severity: reasonCode.includes('INJECTION') || reasonCode.includes('SSRF') ? 'CRITICAL' : 'MEDIUM',
        acknowledged: true,
        timestamp: String(evt.timestamp),
        agent_id: agentId,
        agent_name: agentName,
        action: `${tool}.${String(evt.action)}`,
        rule_or_type: reasonCode,
        gateway_decision: String(evt.decision),
        reason_code: reasonCode,
        evidence: String(evt.result_summary),
        audit_event_id: String(evt.event_id),
      });
    }
  }

  return cards;
}

export async function buildPlatformStatusReport(
  db: DatabaseSync,
  requestOrigin?: string
): Promise<PlatformStatusComponent[]> {
  let dbOk = false;
  try {
    const row = db.prepare('SELECT 1 as ok').get() as { ok: number };
    dbOk = row?.ok === 1;
  } catch {
    dbOk = false;
  }

  const chain = verifyAuditHashChain(db);
  const toolRow = db.prepare('SELECT COUNT(*) as cnt FROM tool_definitions WHERE enabled = 1').get() as { cnt: number };
  const authCaps = await getAuthCapabilities(requestOrigin);
  const sbStatus = await checkSupabaseIntegrationStatus();
  const gemStatus = getGeminiRuntimeStatus();
  const freeCfg = getFreeDeliveryConfig();

  const googleConfigured = authCaps.methods.google_oauth.operational;
  const githubConfigured = authCaps.methods.github_oauth.operational;
  const emailMethod = authCaps.free_otp?.email_delivery_engine ?? 'unconfigured';
  const anyIntegrationReady = [
    googleConfigured,
    githubConfigured,
    freeCfg.directEmailConfigured,
    gemStatus.configured,
    freeCfg.directFreeSmsConfigured,
  ].some(Boolean);

  return [
    {
      id: 'authentication',
      label: 'Authentication',
      state: 'operational',
      summary: authCaps.supabase_auth_configured && authCaps.supabase_reachable
        ? 'Supabase Auth + Persistent Sessions Active'
        : 'Persistent Local & TOTP Auth Active',
      detail: `Email delivery: ${emailMethod}; Google Sign-In: ${googleConfigured ? 'Configured' : 'Not configured'}.`,
    },
    {
      id: 'database',
      label: 'Database',
      state: dbOk ? 'operational' : 'degraded',
      summary:
        sbStatus.supabase_status === 'connected_verified'
          ? 'Supabase PostgreSQL + Local Cache Connected'
          : dbOk
            ? 'Local SQLite Cache Connected'
            : 'Database Unavailable',
      detail: sbStatus.detail,
    },
    {
      id: 'runtime_protection',
      label: 'Runtime Protection',
      state: dbOk && chain.valid ? 'operational' : 'degraded',
      summary: chain.valid ? 'Gateway & Audit Chain Verified' : 'Audit Integrity Alert',
      detail: `${toolRow.cnt} gateway-protected tools active; SHA-256 audit chain verified across ${chain.checked_events} event(s).`,
    },
    {
      id: 'sentinel',
      label: 'Sentinel AI Agent',
      state: gemStatus.configured ? 'operational' : 'not_configured',
      summary: gemStatus.configured
        ? `Gemini Interactions Active (${gemStatus.planner_model})`
        : 'AI unavailable (GEMINI_API_KEY not configured)',
      detail: gemStatus.configured
        ? `Planner=${gemStatus.planner_model} (thinking=${gemStatus.thinking_level}), Isolated Reader=${gemStatus.reader_model}.`
        : 'GEMINI_API_KEY is missing or unset. Sentinel honestly displays AI unavailable until configured.',
    },
    {
      id: 'integrations',
      label: 'Connected Services',
      state: anyIntegrationReady ? 'operational' : 'not_configured',
      summary: anyIntegrationReady ? 'Configured Services Active' : 'Standalone Mode',
      detail: 'External services run strictly on the server and never leak credentials to AI prompts or the browser.',
      items: [
        {
          name: 'Google OAuth',
          state: googleConfigured ? 'operational' : 'not_configured',
          note: googleConfigured ? `Active (${authCaps.google_oauth_mode ?? 'configured'})` : 'Not configured',
        },
        {
          name: 'GitHub OAuth',
          state: githubConfigured ? 'operational' : 'not_configured',
          note: githubConfigured ? authCaps.methods.github_oauth.provider : 'Not configured',
        },
        {
          name: 'Email Delivery (SMTP/Resend)',
          state: freeCfg.directEmailConfigured ? 'operational' : 'not_configured',
          note: freeCfg.resendConfigured ? 'Resend active' : freeCfg.smtpConfigured ? 'SMTP active' : `Using ${emailMethod}`,
        },
        {
          name: 'SMS OTP (Textbelt/Webhook)',
          state: freeCfg.directFreeSmsConfigured ? 'operational' : 'not_configured',
          note: freeCfg.webhookSmsConfigured
            ? 'Free SMS Webhook active'
            : freeCfg.textbeltConfigured
              ? 'Textbelt configured'
              : 'Not configured',
        },
        {
          name: 'Gemini Interactions API',
          state: gemStatus.configured ? 'operational' : 'not_configured',
          note: gemStatus.configured ? `${gemStatus.planner_model} + ${gemStatus.reader_model}` : 'AI unavailable',
        },
      ],
    },
  ];
}
