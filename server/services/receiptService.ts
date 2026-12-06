import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../core/crypto.ts';
import type { AuthenticatedOwner } from '../core/types.ts';
import { appendAuditEvent } from './auditService.ts';
import { revokeAgentCascade } from './delegationService.ts';
import { listOwnerAgents, transitionAgentStatus } from './identityService.ts';
import { buildActivityTimeline } from './monitoringUxService.ts';
import { restoreVaultItemFromHistory } from './vaultService.ts';

export interface AgentReceiptRecord {
  id: string;
  owner_user_id: string;
  audit_event_id: string;
  agent_id: string | null;
  agent_name: string;
  action_type: string;
  plain_sentence: string;
  reversible: boolean;
  undo_target_type: string | null;
  undo_target_id: string | null;
  undone_at: string | null;
  created_at: string;
}

export function syncAndListAgentReceipts(
  db: DatabaseSync,
  ownerId: string,
  limit = 40
): AgentReceiptRecord[] {
  const timeline = buildActivityTimeline(db, ownerId, { limit: 60 });
  const timelineMap = new Map(timeline.map((evt) => [evt.event_id, evt]));
  const existingRows = db
    .prepare('SELECT id, audit_event_id, plain_sentence FROM agent_receipts WHERE owner_user_id = ?')
    .all(ownerId) as Array<{ id: string; audit_event_id: string; plain_sentence: string }>;
  const seenAuditIds = new Set(existingRows.map((r) => String(r.audit_event_id)));
  const updateSentenceStmt = db.prepare('UPDATE agent_receipts SET plain_sentence = ? WHERE id = ?');
  for (const row of existingRows) {
    const fresh = timelineMap.get(String(row.audit_event_id));
    if (fresh && fresh.sentence !== row.plain_sentence) {
      updateSentenceStmt.run(fresh.sentence, row.id);
    }
  }

  const insertStmt = db.prepare(
    `INSERT INTO agent_receipts (
      id, owner_user_id, audit_event_id, agent_id, agent_name,
      action_type, plain_sentence, reversible, undo_target_type, undo_target_id, undone_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
  );

  for (const evt of timeline) {
    if (seenAuditIds.has(evt.event_id)) continue;

    let reversible = 0;
    let undoTargetType: string | null = null;
    let undoTargetId: string | null = null;

    if (evt.tool === 'delegation_firewall' && evt.decision === 'EXECUTED' && evt.resource.startsWith('agt_')) {
      const activeDel = db
        .prepare(
          `SELECT id FROM delegations WHERE owner_user_id = ? AND child_agent_id = ? AND status = 'ACTIVE' ORDER BY created_at DESC LIMIT 1`
        )
        .get(ownerId, evt.resource) as { id: string } | undefined;
      if (activeDel) {
        reversible = 1;
        undoTargetType = 'delegation';
        undoTargetId = activeDel.id;
      }
    } else if (evt.status === 'approval_required') {
      const pendingApr = db
        .prepare(
          `SELECT id FROM approvals WHERE owner_user_id = ? AND action_request_id = ? AND decision = 'PENDING' LIMIT 1`
        )
        .get(ownerId, evt.request_id) as { id: string } | undefined;
      if (pendingApr) {
        reversible = 1;
        undoTargetType = 'approval';
        undoTargetId = pendingApr.id;
      }
    } else if (evt.tool === 'purchase_simulated' && evt.decision === 'EXECUTED') {
      const committedSpend = db
        .prepare(
          `SELECT id FROM spend_ledger WHERE owner_user_id = ? AND request_id = ? AND state = 'COMMITTED' LIMIT 1`
        )
        .get(ownerId, evt.request_id) as { id: string } | undefined;
      if (committedSpend) {
        reversible = 1;
        undoTargetType = 'spend_ledger';
        undoTargetId = committedSpend.id;
      }
    }

    insertStmt.run(
      generateId('rcp'),
      ownerId,
      evt.event_id,
      evt.agent_id,
      evt.agent_name,
      `${evt.tool}.${evt.action}`,
      evt.sentence,
      reversible,
      undoTargetType,
      undoTargetId,
      evt.timestamp
    );
    seenAuditIds.add(evt.event_id);
  }

  const rows = db
    .prepare(
      `SELECT * FROM agent_receipts WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT ?`
    )
    .all(ownerId, limit) as Array<Record<string, unknown>>;

  return rows.map((r) => {
    let stillReversible = Number(r.reversible ?? 0) === 1 && !r.undone_at;
    const tType = r.undo_target_type ? String(r.undo_target_type) : null;
    const tId = r.undo_target_id ? String(r.undo_target_id) : null;

    if (stillReversible && tType === 'delegation' && tId) {
      const row = db.prepare('SELECT status FROM delegations WHERE id = ?').get(tId) as { status: string } | undefined;
      if (!row || row.status !== 'ACTIVE') stillReversible = false;
    } else if (stillReversible && tType === 'approval' && tId) {
      const row = db.prepare('SELECT decision FROM approvals WHERE id = ?').get(tId) as { decision: string } | undefined;
      if (!row || row.decision !== 'PENDING') stillReversible = false;
    } else if (stillReversible && tType === 'spend_ledger' && tId) {
      const row = db.prepare('SELECT state FROM spend_ledger WHERE id = ?').get(tId) as { state: string } | undefined;
      if (!row || row.state !== 'COMMITTED') stillReversible = false;
    } else if (stillReversible && tType === 'vault_password_rotation' && tId) {
      const row = db.prepare('SELECT id FROM vault_item_history WHERE id = ? AND owner_user_id = ?').get(tId, ownerId) as { id: string } | undefined;
      if (!row) stillReversible = false;
    }

    const freshSentence = timelineMap.get(String(r.audit_event_id))?.sentence;
    return {
      id: String(r.id),
      owner_user_id: String(r.owner_user_id),
      audit_event_id: String(r.audit_event_id),
      agent_id: r.agent_id ? String(r.agent_id) : null,
      agent_name: String(r.agent_name),
      action_type: String(r.action_type),
      plain_sentence: freshSentence ?? String(r.plain_sentence),
      reversible: stillReversible,
      undo_target_type: tType,
      undo_target_id: tId,
      undone_at: r.undone_at ? String(r.undone_at) : null,
      created_at: String(r.created_at),
    };
  });
}

export function undoAgentReceipt(
  db: DatabaseSync,
  ownerId: string,
  receiptId: string
):
  | { ok: true; receipt: AgentReceiptRecord; message: string }
  | { ok: false; status: number; error: string; message: string } {
  const row = db
    .prepare('SELECT * FROM agent_receipts WHERE id = ? AND owner_user_id = ?')
    .get(receiptId, ownerId) as Record<string, unknown> | undefined;

  if (!row) {
    return { ok: false, status: 404, error: 'RECEIPT_NOT_FOUND', message: 'Receipt not found.' };
  }
  if (row.undone_at) {
    return { ok: false, status: 409, error: 'ALREADY_UNDONE', message: 'This action has already been undone.' };
  }
  if (Number(row.reversible ?? 0) !== 1 || !row.undo_target_type || !row.undo_target_id) {
    return {
      ok: false,
      status: 400,
      error: 'NOT_REVERSIBLE',
      message: "This past action can't be undone automatically.",
    };
  }

  const now = new Date().toISOString();
  const targetType = String(row.undo_target_type);
  const targetId = String(row.undo_target_id);
  let outcomeMsg = '';

  if (targetType === 'delegation') {
    const del = db
      .prepare('SELECT * FROM delegations WHERE id = ? AND owner_user_id = ?')
      .get(targetId, ownerId) as Record<string, unknown> | undefined;
    if (!del || String(del.status) !== 'ACTIVE') {
      return { ok: false, status: 409, error: 'NOT_ACTIVE', message: 'Delegation is already inactive or revoked.' };
    }
    db.prepare(`UPDATE delegations SET status = 'REVOKED', revoked_at = ? WHERE id = ?`).run(now, targetId);
    outcomeMsg = `Revoked delegation ${targetId}. Child agent access has been removed.`;
  } else if (targetType === 'approval') {
    const apr = db
      .prepare('SELECT * FROM approvals WHERE id = ? AND owner_user_id = ?')
      .get(targetId, ownerId) as Record<string, unknown> | undefined;
    if (!apr || String(apr.decision) !== 'PENDING') {
      return { ok: false, status: 409, error: 'NOT_PENDING', message: 'Pending approval was already decided.' };
    }
    db.prepare(`UPDATE approvals SET decision = 'REJECTED', decided_at = ?, approver_user_id = ? WHERE id = ?`).run(
      now,
      ownerId,
      targetId
    );
    outcomeMsg = `Cancelled pending approval ${targetId}.`;
  } else if (targetType === 'spend_ledger') {
    const led = db
      .prepare('SELECT * FROM spend_ledger WHERE id = ? AND owner_user_id = ?')
      .get(targetId, ownerId) as Record<string, unknown> | undefined;
    if (!led || String(led.state) !== 'COMMITTED') {
      return { ok: false, status: 409, error: 'NOT_COMMITTED', message: 'Simulated transaction was already reversed.' };
    }
    db.prepare(`UPDATE spend_ledger SET state = 'RELEASED' WHERE id = ?`).run(targetId);
    outcomeMsg = `Reversed simulated spend entry ${targetId} (${String(led.currency)} ${Number(led.amount)}).`;
  } else if (targetType === 'agent_activate') {
    const res = transitionAgentStatus(db, ownerId, targetId, 'SUSPENDED');
    if (!res.ok) {
      return { ok: false, status: 409, error: res.error, message: 'Agent is no longer active.' };
    }
    outcomeMsg = `Paused agent ${res.agent.name}.`;
  } else if (targetType === 'vault_password_rotation') {
    const res = restoreVaultItemFromHistory(db, ownerId, targetId);
    if (!res.ok) {
      return { ok: false, status: 409, error: 'RESTORE_FAILED', message: res.message };
    }
    outcomeMsg = `Restored previous saved password for '${res.item_title}' in Vault.`;
  } else {
    return { ok: false, status: 400, error: 'NOT_REVERSIBLE', message: "This action can't be undone." };
  }

  db.prepare('UPDATE agent_receipts SET undone_at = ?, reversible = 0 WHERE id = ?').run(now, receiptId);
  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'activity_receipts',
    action: 'undo_receipt',
    resource: targetId,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: outcomeMsg,
  });

  const updated = db.prepare('SELECT * FROM agent_receipts WHERE id = ?').get(receiptId) as Record<string, unknown>;
  return {
    ok: true,
    message: outcomeMsg,
    receipt: {
      id: String(updated.id),
      owner_user_id: String(updated.owner_user_id),
      audit_event_id: String(updated.audit_event_id),
      agent_id: updated.agent_id ? String(updated.agent_id) : null,
      agent_name: String(updated.agent_name),
      action_type: String(updated.action_type),
      plain_sentence: String(updated.plain_sentence),
      reversible: false,
      undo_target_type: targetType,
      undo_target_id: targetId,
      undone_at: now,
      created_at: String(updated.created_at),
    },
  };
}

export function triggerOwnerPanicButton(
  db: DatabaseSync,
  owner: AuthenticatedOwner,
  reason = 'Emergency Panic Button triggered by account owner'
): {
  panic_executed: true;
  revoked_agent_ids: string[];
  revoked_delegation_ids: string[];
  cancelled_approvals: number;
  flagged_vault_items: number;
  audit_event_id: string;
  message: string;
} {
  const ownerId = owner.auth_user_id;
  const agents = listOwnerAgents(db, ownerId).filter((a) => a.status !== 'REVOKED');
  const revokedAgentSet = new Set<string>();
  const revokedDelegationSet = new Set<string>();

  for (const ag of agents) {
    const res = revokeAgentCascade(db, ownerId, ag.id, reason);
    if (res) {
      res.revoked_agent_ids.forEach((id) => revokedAgentSet.add(id));
      res.revoked_delegation_ids.forEach((id) => revokedDelegationSet.add(id));
    }
  }

  const now = new Date().toISOString();
  const cancelRes = db
    .prepare(
      `UPDATE approvals
       SET decision = 'REJECTED', decided_at = ?, approver_user_id = ?
       WHERE owner_user_id = ? AND decision = 'PENDING'`
    )
    .run(now, ownerId, ownerId);

  const vaultFlagRes = db
    .prepare('UPDATE vault_items SET rotate_recommended = 1, updated_at = ? WHERE owner_user_id = ?')
    .run(now, ownerId);

  const evt = appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'owner_panic_button',
    action: 'emergency_stop_all',
    resource: ownerId,
    decision: 'REVOKED',
    reason_code: 'AGENT_REVOKED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: `Emergency Panic Button revoked ${revokedAgentSet.size} agent(s), ${revokedDelegationSet.size} delegation(s), cancelled ${Number(cancelRes.changes)} pending approval(s), and marked ${Number(vaultFlagRes.changes)} vault item(s) as rotate-recommended.`,
  });

  return {
    panic_executed: true,
    revoked_agent_ids: [...revokedAgentSet],
    revoked_delegation_ids: [...revokedDelegationSet],
    cancelled_approvals: Number(cancelRes.changes ?? 0),
    flagged_vault_items: Number(vaultFlagRes.changes ?? 0),
    audit_event_id: evt.event_id,
    message: `Emergency stop complete: stopped ${revokedAgentSet.size} agent(s), revoked all active delegations, cancelled ${Number(cancelRes.changes ?? 0)} pending approval(s), and flagged ${Number(vaultFlagRes.changes ?? 0)} vault secret(s) as rotate-recommended.`,
  };
}
