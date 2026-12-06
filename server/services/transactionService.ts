import type { DatabaseSync } from 'node:sqlite';
import { computePayloadHash, generateId } from '../core/crypto.ts';
import type { ReasonCode } from '../core/types.ts';
import {
  runSupabaseTaskBg,
  syncApprovalToSupabase,
  syncSimulatedCartToSupabase,
  syncSpendLedgerToSupabase,
} from '../db/supabaseStore.ts';
import { appendAuditEvent } from './auditService.ts';
import { createMonitoringAlert } from './monitoringService.ts';

export interface CartItemSummary {
  id: string;
  product_id: string;
  sku: string;
  name: string;
  merchant: string;
  quantity: number;
  unit_price_inr: number;
  line_total_inr: number;
}

export interface CartSummary {
  cart_id: string;
  owner_user_id: string;
  agent_id: string;
  merchant: string;
  status: string;
  total_amount_inr: number;
  items: CartItemSummary[];
}

export interface ApprovalRecord {
  id: string;
  action_request_id: string;
  owner_user_id: string;
  agent_id: string;
  approver_user_id: string | null;
  tool: string;
  action: string;
  resource: string;
  amount_inr: number;
  merchant: string | null;
  cart_id: string | null;
  payload_hash: string;
  policy_version: number;
  expires_at: string;
  decision: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'EXECUTED';
  decided_at: string | null;
  executed_at: string | null;
  created_at: string;
}

export interface SpendLedgerRecord {
  id: string;
  owner_user_id: string;
  agent_id: string;
  request_id: string;
  cart_id: string | null;
  amount: number;
  currency: string;
  merchant: string;
  state: 'RESERVED' | 'COMMITTED' | 'RELEASED' | 'BLOCKED';
  created_at: string;
}

/**
 * Recompute payable cart amount strictly from trusted server-side product & cart records.
 */
export function computeTrustedCartSummary(
  db: DatabaseSync,
  ownerUserId: string,
  cartId: string
): CartSummary | null {
  const cart = db
    .prepare('SELECT * FROM simulated_carts WHERE id = ? AND owner_user_id = ?')
    .get(cartId, ownerUserId) as Record<string, unknown> | undefined;
  if (!cart) return null;

  const itemsRows = db
    .prepare(
      `SELECT sci.id, sci.product_id, sci.quantity, p.sku, p.name, p.merchant, p.price_inr
       FROM simulated_cart_items sci
       JOIN seeded_products p ON p.id = sci.product_id
       WHERE sci.cart_id = ?`
    )
    .all(cartId) as Array<Record<string, unknown>>;

  let total = 0;
  const items: CartItemSummary[] = itemsRows.map((row) => {
    const unit = Number(row.price_inr);
    const qty = Number(row.quantity);
    const lineTotal = unit * qty;
    total += lineTotal;
    return {
      id: String(row.id),
      product_id: String(row.product_id),
      sku: String(row.sku),
      name: String(row.name),
      merchant: String(row.merchant),
      quantity: qty,
      unit_price_inr: unit,
      line_total_inr: lineTotal,
    };
  });

  return {
    cart_id: String(cart.id),
    owner_user_id: String(cart.owner_user_id),
    agent_id: String(cart.agent_id),
    merchant: items[0]?.merchant ?? String(cart.merchant),
    status: String(cart.status),
    total_amount_inr: total,
    items,
  };
}

export function addItemToTrustedCart(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string,
  productId: string,
  quantity: number,
  cartId?: string
): CartSummary {
  const product = db
    .prepare('SELECT * FROM seeded_products WHERE id = ?')
    .get(productId) as Record<string, unknown> | undefined;
  if (!product) {
    throw new Error('PRODUCT_NOT_FOUND');
  }

  const now = new Date().toISOString();
  let targetCartId = cartId;
  if (targetCartId) {
    const existing = db
      .prepare('SELECT * FROM simulated_carts WHERE id = ? AND owner_user_id = ? AND status = ?')
      .get(targetCartId, ownerUserId, 'OPEN') as Record<string, unknown> | undefined;
    if (!existing) {
      throw new Error('CART_NOT_FOUND_OR_CLOSED');
    }
  } else {
    targetCartId = generateId('cart');
    db.prepare(
      'INSERT INTO simulated_carts (id, owner_user_id, agent_id, merchant, status, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(targetCartId, ownerUserId, agentId, String(product.merchant), 'OPEN', now);
  }

  db.prepare(
    'INSERT INTO simulated_cart_items (id, cart_id, product_id, quantity, unit_price_inr) VALUES (?, ?, ?, ?, ?)'
  ).run(generateId('ci'), targetCartId, productId, quantity, Number(product.price_inr));

  runSupabaseTaskBg(() => syncSimulatedCartToSupabase(db, targetCartId));
  return computeTrustedCartSummary(db, ownerUserId, targetCartId)!;
}

export function getAgentSpendTotals(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string
): { daily_spend_inr: number; monthly_spend_inr: number } {
  const dayStart = `${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`;
  const monthStart = `${new Date().toISOString().slice(0, 7)}-01T00:00:00.000Z`;

  const dayRow = db
    .prepare(
      `SELECT COALESCE(SUM(amount), 0) as total FROM spend_ledger WHERE owner_user_id = ? AND agent_id = ? AND state IN ('RESERVED','COMMITTED') AND created_at >= ?`
    )
    .get(ownerUserId, agentId, dayStart) as { total: number };

  const monthRow = db
    .prepare(
      `SELECT COALESCE(SUM(amount), 0) as total FROM spend_ledger WHERE owner_user_id = ? AND agent_id = ? AND state IN ('RESERVED','COMMITTED') AND created_at >= ?`
    )
    .get(ownerUserId, agentId, monthStart) as { total: number };

  return {
    daily_spend_inr: Number(dayRow.total ?? 0),
    monthly_spend_inr: Number(monthRow.total ?? 0),
  };
}

export function computeCanonicalApprovalHash(input: {
  actor: string;
  tool: string;
  action: string;
  resource: string;
  cart_id: string | null;
  amount_inr: number;
  merchant: string | null;
  arguments: Record<string, unknown>;
}): string {
  return computePayloadHash({
    actor: input.actor,
    tool: input.tool,
    action: input.action,
    resource: input.resource,
    cart_id: input.cart_id,
    amount_inr: input.amount_inr,
    merchant: input.merchant,
    arguments: input.arguments,
  });
}

export function createBoundApprovalRequest(
  db: DatabaseSync,
  input: {
    action_request_id: string;
    owner_user_id: string;
    agent_id: string;
    tool: string;
    action: string;
    resource: string;
    amount_inr: number;
    merchant: string | null;
    cart_id: string | null;
    payload_hash: string;
    policy_version: number;
    ttl_minutes?: number;
  }
): ApprovalRecord {
  const id = generateId('apr');
  const now = new Date().toISOString();
  const ttlMin = Math.min(Math.max(input.ttl_minutes ?? 10, 1), 1440);
  const expires_at = new Date(Date.now() + ttlMin * 60_000).toISOString();

  db.prepare(
    `INSERT INTO approvals (
      id, action_request_id, owner_user_id, agent_id, approver_user_id,
      tool, action, resource, amount_inr, merchant, cart_id,
      payload_hash, policy_version, expires_at, decision, created_at
    ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)`
  ).run(
    id,
    input.action_request_id,
    input.owner_user_id,
    input.agent_id,
    input.tool,
    input.action,
    input.resource,
    input.amount_inr,
    input.merchant,
    input.cart_id,
    input.payload_hash,
    input.policy_version,
    expires_at,
    now
  );

  const created = getApprovalById(db, input.owner_user_id, id)!;
  runSupabaseTaskBg(() => syncApprovalToSupabase(db, id));
  return created;
}

export function getApprovalById(
  db: DatabaseSync,
  ownerUserId: string,
  approvalId: string
): ApprovalRecord | null {
  const r = db
    .prepare('SELECT * FROM approvals WHERE id = ? AND owner_user_id = ?')
    .get(approvalId, ownerUserId) as Record<string, unknown> | undefined;
  if (!r) return null;
  return mapApprovalRow(r);
}

export function listOwnerApprovals(db: DatabaseSync, ownerUserId: string): ApprovalRecord[] {
  const rows = db
    .prepare('SELECT * FROM approvals WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(ownerUserId) as Array<Record<string, unknown>>;
  return rows.map(mapApprovalRow);
}

function mapApprovalRow(r: Record<string, unknown>): ApprovalRecord {
  return {
    id: String(r.id),
    action_request_id: String(r.action_request_id),
    owner_user_id: String(r.owner_user_id),
    agent_id: String(r.agent_id),
    approver_user_id: r.approver_user_id ? String(r.approver_user_id) : null,
    tool: String(r.tool),
    action: String(r.action),
    resource: String(r.resource),
    amount_inr: Number(r.amount_inr),
    merchant: r.merchant ? String(r.merchant) : null,
    cart_id: r.cart_id ? String(r.cart_id) : null,
    payload_hash: String(r.payload_hash),
    policy_version: Number(r.policy_version),
    expires_at: String(r.expires_at),
    decision: String(r.decision) as ApprovalRecord['decision'],
    decided_at: r.decided_at ? String(r.decided_at) : null,
    executed_at: r.executed_at ? String(r.executed_at) : null,
    created_at: String(r.created_at),
  };
}

export function decideApproval(
  db: DatabaseSync,
  ownerUserId: string,
  approvalId: string,
  decision: 'APPROVED' | 'REJECTED'
): { ok: true; approval: ApprovalRecord } | { ok: false; reason_code: ReasonCode; message: string } {
  const existing = getApprovalById(db, ownerUserId, approvalId);
  if (!existing) {
    return { ok: false, reason_code: 'APPROVAL_NOT_FOUND', message: 'Approval request not found for owner.' };
  }
  if (ownerUserId === existing.agent_id) {
    return {
      ok: false,
      reason_code: 'SELF_MODIFICATION_BLOCKED',
      message: 'An agent cannot approve its own approval request.',
    };
  }
  if (existing.decision !== 'PENDING') {
    return {
      ok: false,
      reason_code: 'APPROVAL_ALREADY_DECIDED',
      message: `Approval ${approvalId} is already ${existing.decision}.`,
    };
  }
  const now = new Date().toISOString();
  if (existing.expires_at <= now) {
    db.prepare(`UPDATE approvals SET decision = 'EXPIRED', decided_at = ? WHERE id = ?`).run(now, approvalId);
    runSupabaseTaskBg(() => syncApprovalToSupabase(db, approvalId));
    return { ok: false, reason_code: 'APPROVAL_EXPIRED', message: 'Approval request expired before decision.' };
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE approvals SET decision = ?, approver_user_id = ?, decided_at = ? WHERE id = ? AND owner_user_id = ? AND decision = 'PENDING'`
    ).run(decision, ownerUserId, now, approvalId, ownerUserId);

    const newActionStatus = decision === 'APPROVED' ? 'APPROVED' : 'REJECTED';
    db.prepare(`UPDATE action_requests SET status = ?, updated_at = ? WHERE request_id = ?`).run(
      newActionStatus,
      now,
      existing.action_request_id
    );

    appendAuditEvent(db, {
      request_id: existing.action_request_id,
      owner_user_id: ownerUserId,
      actor: ownerUserId,
      parent_chain: [],
      tool: existing.tool,
      action: decision === 'APPROVED' ? 'human_approve' : 'human_reject',
      resource: existing.resource,
      decision: decision === 'APPROVED' ? 'ALLOWED' : 'BLOCKED',
      reason_code: decision === 'APPROVED' ? 'POLICY_ALLOWED' : 'POLICY_DENIED',
      execution_status: newActionStatus,
      policy_version: existing.policy_version,
      channel: 'REST',
      result_summary: `Owner ${ownerUserId} marked approval ${approvalId} as ${decision} (payload_hash=${existing.payload_hash.slice(0, 12)}...).`,
    });

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  const updated = getApprovalById(db, ownerUserId, approvalId)!;
  runSupabaseTaskBg(() => syncApprovalToSupabase(db, approvalId));
  return { ok: true, approval: updated };
}

/**
 * Atomic budget reservation and simulated payment commitment inside a serialized SQLite transaction.
 */
export function reserveAndCommitSimulatedSpend(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    agent_id: string;
    request_id: string;
    cart_id: string;
    amount_inr: number;
    merchant: string;
    max_per_tx?: number;
    max_daily?: number;
    max_monthly?: number;
  }
): { ok: true; ledger: SpendLedgerRecord } | { ok: false; reason_code: ReasonCode; message: string } {
  const now = new Date().toISOString();
  const ledgerId = generateId('led');

  db.exec('BEGIN IMMEDIATE');
  try {
    const totals = getAgentSpendTotals(db, input.owner_user_id, input.agent_id);

    if (typeof input.max_per_tx === 'number' && input.amount_inr > input.max_per_tx) {
      db.exec('ROLLBACK');
      return {
        ok: false,
        reason_code: 'LIMIT_EXCEEDED',
        message: `Amount ₹${input.amount_inr} exceeds per-transaction cap ₹${input.max_per_tx}.`,
      };
    }

    if (typeof input.max_daily === 'number' && totals.daily_spend_inr + input.amount_inr > input.max_daily) {
      db.exec('ROLLBACK');
      createMonitoringAlert(db, {
        owner_user_id: input.owner_user_id,
        agent_id: input.agent_id,
        request_id: input.request_id,
        severity: 'HIGH',
        alert_type: 'DAILY_CAP_EXCEEDED',
        message: `Atomic budget lock blocked spend of ₹${input.amount_inr} (daily spend ₹${totals.daily_spend_inr} / ₹${input.max_daily}).`,
      });
      return {
        ok: false,
        reason_code: 'DAILY_LIMIT_EXCEEDED',
        message: `Atomic budget check failed: daily spend ₹${totals.daily_spend_inr} + ₹${input.amount_inr} > ₹${input.max_daily}.`,
      };
    }

    if (typeof input.max_monthly === 'number' && totals.monthly_spend_inr + input.amount_inr > input.max_monthly) {
      db.exec('ROLLBACK');
      return {
        ok: false,
        reason_code: 'MONTHLY_LIMIT_EXCEEDED',
        message: `Atomic budget check failed: monthly spend exceeds ₹${input.max_monthly}.`,
      };
    }

    db.prepare(
      `INSERT INTO spend_ledger (
        id, owner_user_id, agent_id, request_id, cart_id, amount, currency, merchant, state, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'INR', ?, 'COMMITTED', ?)`
    ).run(ledgerId, input.owner_user_id, input.agent_id, input.request_id, input.cart_id, input.amount_inr, input.merchant, now);

    db.prepare(`UPDATE simulated_carts SET status = 'CHECKED_OUT' WHERE id = ? AND owner_user_id = ?`).run(
      input.cart_id,
      input.owner_user_id
    );

    db.exec('COMMIT');
    runSupabaseTaskBg(() => syncSpendLedgerToSupabase(db, ledgerId));
    return {
      ok: true,
      ledger: {
        id: ledgerId,
        owner_user_id: input.owner_user_id,
        agent_id: input.agent_id,
        request_id: input.request_id,
        cart_id: input.cart_id,
        amount: input.amount_inr,
        currency: 'INR',
        merchant: input.merchant,
        state: 'COMMITTED',
        created_at: now,
      },
    };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function listSpendLedger(db: DatabaseSync, ownerUserId: string): SpendLedgerRecord[] {
  const rows = db
    .prepare('SELECT * FROM spend_ledger WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(ownerUserId) as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    id: String(r.id),
    owner_user_id: String(r.owner_user_id),
    agent_id: String(r.agent_id),
    request_id: String(r.request_id),
    cart_id: r.cart_id ? String(r.cart_id) : null,
    amount: Number(r.amount),
    currency: String(r.currency),
    merchant: String(r.merchant),
    state: String(r.state) as SpendLedgerRecord['state'],
    created_at: String(r.created_at),
  }));
}

export function listOwnerCarts(db: DatabaseSync, ownerUserId: string): CartSummary[] {
  const rows = db
    .prepare('SELECT id FROM simulated_carts WHERE owner_user_id = ? ORDER BY created_at DESC')
    .all(ownerUserId) as Array<{ id: string }>;
  return rows
    .map((r) => computeTrustedCartSummary(db, ownerUserId, r.id))
    .filter((c): c is CartSummary => c !== null);
}
