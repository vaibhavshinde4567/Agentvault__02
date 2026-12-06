import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../core/crypto.ts';
import { syncRowToSupabaseBg } from '../db/supabaseStore.ts';

export type AlertSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface MonitoringAlertRecord {
  id: string;
  owner_user_id: string;
  agent_id: string | null;
  request_id: string | null;
  severity: AlertSeverity;
  alert_type: string;
  message: string;
  acknowledged: boolean;
  created_at: string;
}

export function createMonitoringAlert(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    agent_id?: string | null;
    request_id?: string | null;
    severity: AlertSeverity;
    alert_type: string;
    message: string;
  }
): MonitoringAlertRecord {
  const id = generateId('alrt');
  const created_at = new Date().toISOString();
  const safeMsg = input.message.slice(0, 400);
  db.prepare(
    `INSERT INTO monitoring_alerts (
      id, owner_user_id, agent_id, request_id, severity, alert_type, message, acknowledged, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
  ).run(
    id,
    input.owner_user_id,
    input.agent_id ?? null,
    input.request_id ?? null,
    input.severity,
    input.alert_type,
    safeMsg,
    created_at
  );

  syncRowToSupabaseBg('monitoring_alerts', {
    id,
    owner_user_id: input.owner_user_id,
    agent_id: input.agent_id ?? null,
    request_id: input.request_id ?? null,
    severity: input.severity,
    alert_type: input.alert_type,
    message: safeMsg,
    acknowledged: false,
    created_at,
  }, 'id');

  return {
    id,
    owner_user_id: input.owner_user_id,
    agent_id: input.agent_id ?? null,
    request_id: input.request_id ?? null,
    severity: input.severity,
    alert_type: input.alert_type,
    message: safeMsg,
    acknowledged: false,
    created_at,
  };
}

export function listMonitoringAlerts(
  db: DatabaseSync,
  ownerUserId: string,
  severity?: string
): MonitoringAlertRecord[] {
  const rows = severity
    ? (db
        .prepare(
          'SELECT * FROM monitoring_alerts WHERE owner_user_id = ? AND severity = ? ORDER BY created_at DESC LIMIT 100'
        )
        .all(ownerUserId, severity) as Array<Record<string, unknown>>)
    : (db
        .prepare(
          'SELECT * FROM monitoring_alerts WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 100'
        )
        .all(ownerUserId) as Array<Record<string, unknown>>);

  return rows.map((r) => ({
    id: String(r.id),
    owner_user_id: String(r.owner_user_id),
    agent_id: r.agent_id ? String(r.agent_id) : null,
    request_id: r.request_id ? String(r.request_id) : null,
    severity: String(r.severity) as AlertSeverity,
    alert_type: String(r.alert_type),
    message: String(r.message),
    acknowledged: Number(r.acknowledged) === 1,
    created_at: String(r.created_at),
  }));
}

export function acknowledgeAlert(db: DatabaseSync, ownerUserId: string, alertId: string): boolean {
  const res = db
    .prepare('UPDATE monitoring_alerts SET acknowledged = 1 WHERE id = ? AND owner_user_id = ?')
    .run(alertId, ownerUserId);
  if (res.changes > 0) {
    const row = db.prepare('SELECT * FROM monitoring_alerts WHERE id = ?').get(alertId) as Record<string, unknown> | undefined;
    if (row) {
      syncRowToSupabaseBg('monitoring_alerts', {
        ...row,
        acknowledged: true,
      }, 'id');
    }
  }
  return res.changes > 0;
}
