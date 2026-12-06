import type { DatabaseSync } from 'node:sqlite';
import { ensureOwnerWorkspaceProvisioned } from '../db/database.ts';
import { syncRowToSupabaseBg } from '../db/supabaseStore.ts';
import { type SentinelRunRecord, startSentinelRun } from './sentinelEngine.ts';

export interface PatrolSettingsRecord {
  owner_user_id: string;
  enabled: boolean;
  email_delivery: boolean;
  last_run_at: string | null;
  updated_at: string;
}

export interface PatrolBriefingRecord {
  id: string;
  owner_user_id: string;
  run_id: string | null;
  summary: string;
  findings: unknown[];
  emailed: boolean;
  created_at: string;
}

export function getPatrolSettings(db: DatabaseSync, ownerId: string): PatrolSettingsRecord {
  ensureOwnerWorkspaceProvisioned(db, ownerId);
  const row = db
    .prepare('SELECT * FROM patrol_settings WHERE owner_user_id = ?')
    .get(ownerId) as Record<string, unknown> | undefined;
  const now = new Date().toISOString();
  if (!row) {
    return {
      owner_user_id: ownerId,
      enabled: false,
      email_delivery: false,
      last_run_at: null,
      updated_at: now,
    };
  }
  return {
    owner_user_id: ownerId,
    enabled: Number(row.enabled ?? 0) === 1,
    email_delivery: Number(row.email_delivery ?? 0) === 1,
    last_run_at: row.last_run_at ? String(row.last_run_at) : null,
    updated_at: String(row.updated_at),
  };
}

export function updatePatrolSettings(
  db: DatabaseSync,
  ownerId: string,
  patch: { enabled?: boolean; email_delivery?: boolean }
): PatrolSettingsRecord {
  const cur = getPatrolSettings(db, ownerId);
  const nextEnabled = patch.enabled !== undefined ? patch.enabled : cur.enabled;
  const nextEmail = patch.email_delivery !== undefined ? patch.email_delivery : cur.email_delivery;
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO patrol_settings (owner_user_id, enabled, email_delivery, last_run_at, updated_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(owner_user_id) DO UPDATE SET
       enabled = excluded.enabled,
       email_delivery = excluded.email_delivery,
       updated_at = excluded.updated_at`
  ).run(ownerId, nextEnabled ? 1 : 0, nextEmail ? 1 : 0, cur.last_run_at, now);

  syncRowToSupabaseBg('patrol_settings', {
    owner_user_id: ownerId,
    enabled: nextEnabled,
    email_delivery: nextEmail,
    last_run_at: cur.last_run_at,
    updated_at: now,
  }, 'owner_user_id');

  return {
    owner_user_id: ownerId,
    enabled: nextEnabled,
    email_delivery: nextEmail,
    last_run_at: cur.last_run_at,
    updated_at: now,
  };
}

export function listPatrolBriefings(db: DatabaseSync, ownerId: string, limit = 15): PatrolBriefingRecord[] {
  const rows = db
    .prepare('SELECT * FROM patrol_briefings WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT ?')
    .all(ownerId, limit) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    owner_user_id: String(r.owner_user_id),
    run_id: r.run_id ? String(r.run_id) : null,
    summary: String(r.summary),
    findings: JSON.parse(String(r.findings_json || '[]')) as unknown[],
    emailed: Number(r.emailed ?? 0) === 1,
    created_at: String(r.created_at),
  }));
}

export async function runDailyPatrolForUser(
  db: DatabaseSync,
  ownerId: string,
  synchronous = true
): Promise<SentinelRunRecord> {
  const settings = getPatrolSettings(db, ownerId);
  const now = new Date().toISOString();
  db.prepare('UPDATE patrol_settings SET last_run_at = ?, updated_at = ? WHERE owner_user_id = ?').run(
    now,
    now,
    ownerId
  );

  const goal = [
    'Run a Daily Security Patrol for this owner account:',
    '1. Check Personal Vault password health (check_password_health) and inspect upcoming reminders (read_activity).',
    '2. Review connected agents (list_agents) and recent gateway activity / blocks (read_activity).',
    '3. Compare what changed versus Sentinel Memory, remember any verified baseline security facts (remember),',
    settings.email_delivery
      ? '4. Save and email a concise Daily Patrol briefing to the owner (send_briefing),'
      : '4. Save an in-app Daily Patrol briefing (send_briefing),',
    '5. Conclude with finish_report citing exact collected step IDs.',
  ].join(' ');

  return startSentinelRun(db, {
    owner_user_id: ownerId,
    goal,
    trigger_type: 'patrol',
    synchronous,
  });
}

export async function runScheduledPatrolSweep(db: DatabaseSync): Promise<{
  checked_users: number;
  runs: Array<{ owner_user_id: string; run_id: string; status: string; model_used: string | null }>;
}> {
  const optedIn = db
    .prepare('SELECT owner_user_id FROM patrol_settings WHERE enabled = 1')
    .all() as Array<{ owner_user_id: string }>;

  const runs: Array<{ owner_user_id: string; run_id: string; status: string; model_used: string | null }> = [];
  for (const row of optedIn) {
    const run = await runDailyPatrolForUser(db, String(row.owner_user_id), true);
    runs.push({
      owner_user_id: String(row.owner_user_id),
      run_id: run.id,
      status: run.status,
      model_used: run.model_used,
    });
  }
  return { checked_users: optedIn.length, runs };
}
