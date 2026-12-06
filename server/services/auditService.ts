import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { generateId, redactSecrets } from '../core/crypto.ts';
import { syncAuditEventToSupabaseTx } from '../db/supabaseStore.ts';

export interface AppendAuditInput {
  request_id: string;
  owner_user_id: string;
  actor: string;
  parent_chain: string[];
  tool: string;
  action: string;
  resource: string;
  decision: string;
  reason_code: string;
  execution_status: string;
  policy_version: number | null;
  channel: string;
  result_summary: string;
}

export interface AuditEventRecord {
  event_id: string;
  seq: number;
  request_id: string;
  owner_user_id: string;
  actor: string;
  parent_chain: string[];
  tool: string;
  action: string;
  resource: string;
  decision: string;
  reason_code: string;
  execution_status: string;
  policy_version: number | null;
  channel: string;
  timestamp: string;
  result_summary: string;
  previous_hash: string;
  event_hash: string;
}

export function computeAuditEventHash(fields: {
  event_id: string;
  seq: number;
  request_id: string;
  owner_user_id: string;
  actor: string;
  tool: string;
  action: string;
  resource: string;
  decision: string;
  reason_code: string;
  execution_status: string;
  result_summary: string;
  timestamp: string;
  previous_hash: string;
}): string {
  const hashInput = `${fields.event_id}|${fields.seq}|${fields.request_id}|${fields.owner_user_id}|${fields.actor}|${fields.tool}|${fields.action}|${fields.resource}|${fields.decision}|${fields.reason_code}|${fields.execution_status}|${fields.result_summary}|${fields.timestamp}|${fields.previous_hash}`;
  return crypto.createHash('sha256').update(hashInput).digest('hex');
}

export function appendAuditEvent(db: DatabaseSync, input: AppendAuditInput): AuditEventRecord {
  const event_id = generateId('evt');
  const timestamp = new Date().toISOString();
  const safeSummary = String(redactSecrets(input.result_summary)).slice(0, 600);

  let seq = 1;
  let previous_hash = '0'.repeat(64);
  let event_hash = '';

  db.exec('SAVEPOINT sp_audit');
  try {
    const lastRow = db
      .prepare('SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1')
      .get() as { seq: number; event_hash: string } | undefined;

    seq = (lastRow?.seq ?? 0) + 1;
    previous_hash = lastRow?.event_hash ?? '0'.repeat(64);

    event_hash = computeAuditEventHash({
      event_id,
      seq,
      request_id: input.request_id,
      owner_user_id: input.owner_user_id,
      actor: input.actor,
      tool: input.tool,
      action: input.action,
      resource: input.resource,
      decision: input.decision,
      reason_code: input.reason_code,
      execution_status: input.execution_status,
      result_summary: safeSummary,
      timestamp,
      previous_hash,
    });

    db.prepare(
      `INSERT INTO audit_events (
        event_id, seq, request_id, owner_user_id, actor, parent_chain_json,
        tool, action, resource, decision, reason_code, execution_status,
        policy_version, channel, timestamp, result_summary, previous_hash, event_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      event_id,
      seq,
      input.request_id,
      input.owner_user_id,
      input.actor,
      JSON.stringify(input.parent_chain),
      input.tool,
      input.action,
      input.resource,
      input.decision,
      input.reason_code,
      input.execution_status,
      input.policy_version,
      input.channel,
      timestamp,
      safeSummary,
      previous_hash,
      event_hash
    );

    db.exec('RELEASE SAVEPOINT sp_audit');
  } catch (err) {
    try {
      db.exec('ROLLBACK TO SAVEPOINT sp_audit');
      db.exec('RELEASE SAVEPOINT sp_audit');
    } catch {
      // Ignore savepoint rollback failure
    }
    throw err;
  }

  const record: AuditEventRecord = {
    event_id,
    seq,
    request_id: input.request_id,
    owner_user_id: input.owner_user_id,
    actor: input.actor,
    parent_chain: input.parent_chain,
    tool: input.tool,
    action: input.action,
    resource: input.resource,
    decision: input.decision,
    reason_code: input.reason_code,
    execution_status: input.execution_status,
    policy_version: input.policy_version,
    channel: input.channel,
    timestamp,
    result_summary: safeSummary,
    previous_hash,
    event_hash,
  };

  void syncAuditEventToSupabaseTx(db, record);

  return record;
}

export interface AuditQueryFilter {
  owner_user_id: string;
  actor?: string;
  tool?: string;
  decision?: string;
  reason_code?: string;
  search?: string;
  from_iso?: string;
  to_iso?: string;
  limit?: number;
}

export function queryAuditEvents(db: DatabaseSync, filter: AuditQueryFilter): AuditEventRecord[] {
  const clauses: string[] = ['owner_user_id = ?'];
  const params: Array<string | number> = [filter.owner_user_id];

  if (filter.actor) {
    clauses.push('actor = ?');
    params.push(filter.actor);
  }
  if (filter.tool) {
    clauses.push('tool = ?');
    params.push(filter.tool);
  }
  if (filter.decision) {
    clauses.push('decision = ?');
    params.push(filter.decision);
  }
  if (filter.reason_code) {
    clauses.push('reason_code = ?');
    params.push(filter.reason_code);
  }
  if (filter.from_iso) {
    clauses.push('timestamp >= ?');
    params.push(filter.from_iso);
  }
  if (filter.to_iso) {
    clauses.push('timestamp <= ?');
    params.push(filter.to_iso);
  }
  if (filter.search) {
    clauses.push('(request_id LIKE ? OR result_summary LIKE ? OR actor LIKE ? OR tool LIKE ? OR reason_code LIKE ?)');
    const like = `%${filter.search}%`;
    params.push(like, like, like, like, like);
  }

  const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
  const sql = `SELECT * FROM audit_events WHERE ${clauses.join(' AND ')} ORDER BY seq DESC LIMIT ?`;
  params.push(limit);

  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    event_id: String(r.event_id),
    seq: Number(r.seq),
    request_id: String(r.request_id),
    owner_user_id: String(r.owner_user_id),
    actor: String(r.actor),
    parent_chain: JSON.parse(String(r.parent_chain_json || '[]')) as string[],
    tool: String(r.tool),
    action: String(r.action),
    resource: String(r.resource),
    decision: String(r.decision),
    reason_code: String(r.reason_code),
    execution_status: String(r.execution_status),
    policy_version: r.policy_version === null ? null : Number(r.policy_version),
    channel: String(r.channel),
    timestamp: String(r.timestamp),
    result_summary: String(r.result_summary),
    previous_hash: String(r.previous_hash),
    event_hash: String(r.event_hash),
  }));
}

export interface AuditChainVerification {
  valid: boolean;
  checked_events: number;
  hashes_recomputed: number;
  genesis_valid: boolean;
  chain_links_valid: boolean;
  broken_event_id: string | null;
  failure_reason: string | null;
  head_hash: string | null;
  verified_at: string;
}

export function verifyAuditHashChain(db: DatabaseSync): AuditChainVerification {
  const rows = db
    .prepare(
      `SELECT event_id, seq, request_id, owner_user_id, actor, tool, action, resource,
              decision, reason_code, execution_status, result_summary, timestamp, previous_hash, event_hash
       FROM audit_events ORDER BY seq ASC`
    )
    .all() as Array<{
    event_id: string;
    seq: number;
    request_id: string;
    owner_user_id: string;
    actor: string;
    tool: string;
    action: string;
    resource: string;
    decision: string;
    reason_code: string;
    execution_status: string;
    result_summary: string;
    timestamp: string;
    previous_hash: string;
    event_hash: string;
  }>;

  const verifiedAt = new Date().toISOString();
  if (rows.length === 0) {
    return {
      valid: true,
      checked_events: 0,
      hashes_recomputed: 0,
      genesis_valid: true,
      chain_links_valid: true,
      broken_event_id: null,
      failure_reason: null,
      head_hash: null,
      verified_at: verifiedAt,
    };
  }

  let hashesRecomputed = 0;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (i === 0 && r.previous_hash !== '0'.repeat(64)) {
      return {
        valid: false,
        checked_events: rows.length,
        hashes_recomputed: hashesRecomputed,
        genesis_valid: false,
        chain_links_valid: false,
        broken_event_id: r.event_id,
        failure_reason: 'Genesis event previous_hash does not match 64-zero anchor.',
        head_hash: rows[rows.length - 1].event_hash,
        verified_at: verifiedAt,
      };
    }
    if (i > 0 && r.previous_hash !== rows[i - 1].event_hash) {
      return {
        valid: false,
        checked_events: rows.length,
        hashes_recomputed: hashesRecomputed,
        genesis_valid: true,
        chain_links_valid: false,
        broken_event_id: r.event_id,
        failure_reason: `Chain link mismatch at seq #${r.seq}: previous_hash differs from seq #${rows[i - 1].seq} event_hash.`,
        head_hash: rows[rows.length - 1].event_hash,
        verified_at: verifiedAt,
      };
    }

    const expectedHash = computeAuditEventHash({
      event_id: r.event_id,
      seq: r.seq,
      request_id: r.request_id,
      owner_user_id: r.owner_user_id,
      actor: r.actor,
      tool: r.tool,
      action: r.action,
      resource: r.resource,
      decision: r.decision,
      reason_code: r.reason_code,
      execution_status: r.execution_status,
      result_summary: r.result_summary,
      timestamp: r.timestamp,
      previous_hash: r.previous_hash,
    });
    hashesRecomputed += 1;

    if (expectedHash !== r.event_hash) {
      return {
        valid: false,
        checked_events: rows.length,
        hashes_recomputed: hashesRecomputed,
        genesis_valid: true,
        chain_links_valid: true,
        broken_event_id: r.event_id,
        failure_reason: `SHA-256 content digest mismatch at seq #${r.seq} (${r.event_id}); record fields were altered.`,
        head_hash: rows[rows.length - 1].event_hash,
        verified_at: verifiedAt,
      };
    }
  }

  return {
    valid: true,
    checked_events: rows.length,
    hashes_recomputed: hashesRecomputed,
    genesis_valid: true,
    chain_links_valid: true,
    broken_event_id: null,
    failure_reason: null,
    head_hash: rows[rows.length - 1].event_hash,
    verified_at: verifiedAt,
  };
}
