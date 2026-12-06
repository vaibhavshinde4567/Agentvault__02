import net from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import { syncRowToSupabaseBg } from '../db/supabaseStore.ts';
import { getDailyModelBudgetDefault } from './modelConfig.ts';

export const ALLOWED_MEMORY_SOURCES = new Set(['user', 'sentinel_verified', 'patrol'] as const);

export function isAllowedMemorySource(source: string): source is 'user' | 'sentinel_verified' | 'patrol' {
  return ALLOWED_MEMORY_SOURCES.has(source as 'user' | 'sentinel_verified' | 'patrol');
}

export function isSentinelSelfModification(
  actorAgentId: string,
  toolName: string,
  args: Record<string, unknown>,
  approverUserId?: string | null
): boolean {
  if (approverUserId && approverUserId === actorAgentId) {
    return true;
  }
  if (actorAgentId !== 'agt_sentinel' && !actorAgentId.startsWith('agt_sentinel_')) {
    return false;
  }
  if (toolName === 'change_policy' || toolName === 'pause_agent' || toolName === 'revoke_agent') {
    const targetId = String(args.agent_id ?? args.subject_agent_id ?? '').trim();
    if (targetId === 'agt_sentinel' || targetId.startsWith('agt_sentinel_') || targetId === actorAgentId) {
      return true;
    }
  }
  return false;
}

export function scrubSecretValues(input: unknown, secretsToProtect: string[]): unknown {
  const validSecrets = secretsToProtect.filter((s) => typeof s === 'string' && s.length >= 4);
  if (validSecrets.length === 0) return input;

  const scrubStr = (val: string): string => {
    let out = val;
    for (const sec of validSecrets) {
      if (out.includes(sec)) {
        out = out.split(sec).join('[REDACTED_SECRET]');
      }
    }
    return out;
  };

  if (typeof input === 'string') return scrubStr(input);
  if (Array.isArray(input)) return input.map((item) => scrubSecretValues(item, validSecrets));
  if (input && typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      out[k] = scrubSecretValues(v, validSecrets);
    }
    return out;
  }
  return input;
}

export function containsOrLeaksSecret(text: string, secretsToProtect: string[]): boolean {
  const validSecrets = secretsToProtect.filter((s) => typeof s === 'string' && s.length >= 4);
  return validSecrets.some((sec) => text.includes(sec));
}

export function isPrivateOrBlockedAddress(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean === 'localhost.localdomain' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean === 'metadata.google.internal' ||
    clean === 'metadata' ||
    clean === '169.254.169.254'
  ) {
    return true;
  }

  // Strip IPv4-mapped IPv6 prefix ::ffff:
  const normalized = clean.startsWith('::ffff:') ? clean.slice(7) : clean;
  const ipType = net.isIP(normalized);
  if (ipType === 4) {
    const parts = normalized.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    if (parts[0] === 0 || parts[0] === 10 || parts[0] === 127) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true; // CGNAT
    if (parts[0] >= 224) return true; // multicast / reserved
  } else if (ipType === 6) {
    if (
      normalized === '::' ||
      normalized === '::1' ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe80')
    ) {
      return true;
    }
  }
  return false;
}

export interface ReportFindingInput {
  title: string;
  detail: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  evidence_step_ids: string[];
}

export function validateReportCitations(
  findings: ReportFindingInput[],
  validStepIds: Set<string>
): { ok: true } | { ok: false; message: string } {
  if (!Array.isArray(findings)) {
    return { ok: false, message: 'findings must be an array.' };
  }
  for (const f of findings) {
    if (!Array.isArray(f.evidence_step_ids) || f.evidence_step_ids.length === 0) {
      return {
        ok: false,
        message: `Finding "${f.title}" has no evidence_step_ids. Every finding must cite at least one real step ID from this run.`,
      };
    }
    for (const sid of f.evidence_step_ids) {
      if (!validStepIds.has(sid)) {
        return {
          ok: false,
          message: `Finding "${f.title}" cited unknown or foreign step ID "${sid}". Only step IDs recorded in this run are allowed.`,
        };
      }
    }
  }
  return { ok: true };
}

export function isKillSwitchActive(db: DatabaseSync): boolean {
  const row = db
    .prepare("SELECT value FROM system_settings WHERE key = 'kill_switch'")
    .get() as { value: string } | undefined;
  return row?.value === '1' || row?.value === 'true';
}

export function setGlobalKillSwitch(db: DatabaseSync, active: boolean): void {
  const now = new Date().toISOString();
  const value = active ? '1' : '0';
  db.prepare(
    `INSERT INTO system_settings (key, value, updated_at) VALUES ('kill_switch', ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
  ).run(value, now);
  syncRowToSupabaseBg('system_settings', { key: 'kill_switch', value, updated_at: now }, 'key');
}

export function getDailyModelBudgetStatus(
  db: DatabaseSync,
  ownerUserId: string
): { budget_date: string; calls_used: number; daily_limit: number; remaining: number } {
  const today = new Date().toISOString().slice(0, 10);
  const row = db
    .prepare('SELECT calls_used, daily_limit FROM daily_model_budgets WHERE owner_user_id = ? AND budget_date = ?')
    .get(ownerUserId, today) as { calls_used: number; daily_limit: number } | undefined;
  const used = Number(row?.calls_used ?? 0);
  const limit = Number(row?.daily_limit ?? getDailyModelBudgetDefault());
  return {
    budget_date: today,
    calls_used: used,
    daily_limit: limit,
    remaining: Math.max(0, limit - used),
  };
}

export function canConsumeDailyBudget(
  db: DatabaseSync,
  ownerUserId: string,
  dailyLimit = getDailyModelBudgetDefault()
): { allowed: boolean; calls_used: number; daily_limit: number } {
  const today = new Date().toISOString().slice(0, 10);
  db.prepare(
    `INSERT OR IGNORE INTO daily_model_budgets (owner_user_id, budget_date, calls_used, daily_limit)
     VALUES (?, ?, 0, ?)`
  ).run(ownerUserId, today, dailyLimit);

  const row = db
    .prepare('SELECT calls_used, daily_limit FROM daily_model_budgets WHERE owner_user_id = ? AND budget_date = ?')
    .get(ownerUserId, today) as { calls_used: number; daily_limit: number };

  const used = Number(row.calls_used);
  const limit = Number(row.daily_limit);
  if (used >= limit) {
    return { allowed: false, calls_used: used, daily_limit: limit };
  }

  db.prepare(
    `UPDATE daily_model_budgets SET calls_used = calls_used + 1 WHERE owner_user_id = ? AND budget_date = ?`
  ).run(ownerUserId, today);

  return { allowed: true, calls_used: used + 1, daily_limit: limit };
}

export function canQueueBlockInvestigation(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string,
  nowMs = Date.now()
): boolean {
  const cutoffIso = new Date(nowMs - 60 * 60 * 1000).toISOString();
  const row = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM sentinel_runs
       WHERE owner_user_id = ? AND trigger_type = 'gateway_block'
       AND goal LIKE ? AND created_at >= ?`
    )
    .get(ownerUserId, `%${agentId}%`, cutoffIso) as { cnt: number };
  return Number(row?.cnt ?? 0) === 0;
}
