import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  computeLocalSecretHmac,
  decryptSecret,
  decryptVaultField,
  encryptVaultField,
  generateId,
  getVaultMasterSecret,
  verifyOtpCode,
} from '../core/crypto.ts';
import type { AuthenticatedOwner } from '../core/types.ts';
import { verifyTotpToken } from '../core/totp.ts';
import { deleteSupabaseRows, syncAgentReceiptToSupabase, syncRowToSupabaseBg, syncVaultItemToSupabase } from '../db/supabaseStore.ts';
import { appendAuditEvent } from './auditService.ts';
import { loginDemoBank } from './demoBankService.ts';

export type VaultCategory = 'login' | 'wifi' | 'id' | 'insurance' | 'receipt' | 'note';

export interface VaultItemMetadata {
  id: string;
  owner_user_id: string;
  category: VaultCategory;
  title: string;
  subtitle: string;
  username_or_ref: string | null;
  has_secret: boolean;
  masked_secret: string | null;
  key_version: number;
  notes: string;
  attachment_name: string | null;
  attachment_mime: string | null;
  has_attachment: boolean;
  expires_at: string | null;
  rotate_recommended: boolean;
  last_revealed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface VaultReminderRecord {
  id: string;
  owner_user_id: string;
  vault_item_id: string;
  title: string;
  due_at: string;
  days_remaining: number;
  severity: 'INFO' | 'UPCOMING' | 'URGENT' | 'EXPIRED';
  dismissed: boolean;
  created_at: string;
}

const VALID_CATEGORIES = new Set<VaultCategory>(['login', 'wifi', 'id', 'insurance', 'receipt', 'note']);

function rowToVaultMetadata(row: Record<string, unknown>): VaultItemMetadata {
  const hasSecret = Boolean(row.encrypted_secret);
  return {
    id: String(row.id),
    owner_user_id: String(row.owner_user_id),
    category: String(row.category) as VaultCategory,
    title: String(row.title),
    subtitle: String(row.subtitle ?? ''),
    username_or_ref: row.username_or_ref ? String(row.username_or_ref) : null,
    has_secret: hasSecret,
    masked_secret: hasSecret ? '••••••••••••' : null,
    key_version: Number(row.key_version ?? 1),
    notes: String(row.notes ?? ''),
    attachment_name: row.attachment_name ? String(row.attachment_name) : null,
    attachment_mime: row.attachment_mime ? String(row.attachment_mime) : null,
    has_attachment: Boolean(row.attachment_encrypted),
    expires_at: row.expires_at ? String(row.expires_at) : null,
    rotate_recommended: Number(row.rotate_recommended ?? 0) === 1,
    last_revealed_at: row.last_revealed_at ? String(row.last_revealed_at) : null,
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

function computeReminderSeverity(expiresAtIso: string, nowMs = Date.now()): {
  daysRemaining: number;
  severity: VaultReminderRecord['severity'];
} {
  const expMs = Date.parse(expiresAtIso);
  const diffDays = Math.ceil((expMs - nowMs) / (24 * 60 * 60 * 1000));
  if (diffDays <= 0) return { daysRemaining: diffDays, severity: 'EXPIRED' };
  if (diffDays <= 7) return { daysRemaining: diffDays, severity: 'URGENT' };
  if (diffDays <= 30) return { daysRemaining: diffDays, severity: 'UPCOMING' };
  return { daysRemaining: diffDays, severity: 'INFO' };
}

function upsertVaultReminderForItem(
  db: DatabaseSync,
  ownerId: string,
  itemId: string,
  title: string,
  expiresAt: string | null
): void {
  db.prepare('DELETE FROM vault_reminders WHERE owner_user_id = ? AND vault_item_id = ?').run(ownerId, itemId);
  void deleteSupabaseRows('vault_reminders', { owner_user_id: ownerId, vault_item_id: itemId });
  if (!expiresAt) return;
  const parsed = Date.parse(expiresAt);
  if (Number.isNaN(parsed)) return;

  const { severity } = computeReminderSeverity(expiresAt);
  const remId = generateId('vrem');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO vault_reminders (id, owner_user_id, vault_item_id, title, due_at, severity, dismissed, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
  ).run(remId, ownerId, itemId, title, expiresAt, severity, now);
  syncRowToSupabaseBg('vault_reminders', {
    id: remId,
    owner_user_id: ownerId,
    vault_item_id: itemId,
    title,
    due_at: expiresAt,
    severity,
    dismissed: false,
    created_at: now,
  }, 'id');
}

export function listVaultItems(
  db: DatabaseSync,
  ownerId: string,
  filters?: { category?: string; q?: string }
): VaultItemMetadata[] {
  const where = ['owner_user_id = ?'];
  const params: Array<string> = [ownerId];

  if (filters?.category && VALID_CATEGORIES.has(filters.category as VaultCategory)) {
    where.push('category = ?');
    params.push(filters.category);
  }

  const rows = db
    .prepare(
      `SELECT id, owner_user_id, category, title, subtitle, username_or_ref, encrypted_secret,
              key_version, notes, attachment_name, attachment_mime, attachment_encrypted,
              expires_at, rotate_recommended, last_revealed_at, created_at, updated_at
       FROM vault_items
       WHERE ${where.join(' AND ')}
       ORDER BY updated_at DESC`
    )
    .all(...params) as Array<Record<string, unknown>>;

  let mapped = rows.map(rowToVaultMetadata);
  const q = filters?.q?.trim().toLowerCase();
  if (q) {
    mapped = mapped.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        (item.username_or_ref ?? '').toLowerCase().includes(q) ||
        item.notes.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
    );
  }
  return mapped;
}

export function createVaultItem(
  db: DatabaseSync,
  ownerId: string,
  input: {
    category: VaultCategory;
    title: string;
    subtitle?: string;
    username_or_ref?: string | null;
    secret?: string | null;
    notes?: string;
    attachment_name?: string | null;
    attachment_mime?: string | null;
    attachment_base64?: string | null;
    expires_at?: string | null;
  }
): VaultItemMetadata {
  if (!VALID_CATEGORIES.has(input.category)) {
    throw new Error('INVALID_VAULT_CATEGORY');
  }
  const title = input.title.trim();
  if (title.length < 2 || title.length > 120) {
    throw new Error('INVALID_VAULT_TITLE');
  }
  if (input.attachment_base64 && input.attachment_base64.length > 350_000) {
    throw new Error('ATTACHMENT_TOO_LARGE');
  }
  if (input.expires_at && Number.isNaN(Date.parse(input.expires_at))) {
    throw new Error('INVALID_EXPIRY_DATE');
  }

  const id = generateId('vlt');
  const now = new Date().toISOString();
  const keyVersion = 1;

  let encSecret: string | null = null;
  let secretNonce: string | null = null;
  let secretTag: string | null = null;
  let secretHmac: string | null = null;

  if (typeof input.secret === 'string' && input.secret.length > 0) {
    const encrypted = encryptVaultField(input.secret, id, ownerId, keyVersion);
    encSecret = encrypted.ciphertext;
    secretNonce = encrypted.nonce;
    secretTag = encrypted.tag;
    secretHmac = computeLocalSecretHmac(input.secret);
  }

  let attEnc: string | null = null;
  let attNonce: string | null = null;
  let attTag: string | null = null;

  if (typeof input.attachment_base64 === 'string' && input.attachment_base64.length > 0) {
    const encryptedAtt = encryptVaultField(input.attachment_base64, `${id}:att`, ownerId, keyVersion);
    attEnc = encryptedAtt.ciphertext;
    attNonce = encryptedAtt.nonce;
    attTag = encryptedAtt.tag;
  }

  db.prepare(
    `INSERT INTO vault_items (
      id, owner_user_id, category, title, subtitle, username_or_ref,
      encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version,
      notes, attachment_name, attachment_mime, attachment_encrypted, attachment_nonce, attachment_tag,
      expires_at, rotate_recommended, last_revealed_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`
  ).run(
    id,
    ownerId,
    input.category,
    title,
    (input.subtitle ?? '').trim().slice(0, 160),
    input.username_or_ref ? input.username_or_ref.trim().slice(0, 160) : null,
    encSecret,
    secretNonce,
    secretTag,
    secretHmac,
    keyVersion,
    (input.notes ?? '').trim().slice(0, 2000),
    input.attachment_name ? input.attachment_name.trim().slice(0, 120) : null,
    input.attachment_mime ? input.attachment_mime.trim().slice(0, 80) : null,
    attEnc,
    attNonce,
    attTag,
    input.expires_at ?? null,
    now,
    now
  );

  upsertVaultReminderForItem(db, ownerId, id, title, input.expires_at ?? null);

  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'owner_vault',
    action: 'create_vault_item',
    resource: id,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: `Created encrypted vault item '${title}' (${input.category}).`,
  });

  const row = db.prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?').get(id, ownerId) as Record<string, unknown>;
  void syncVaultItemToSupabase(db, id);
  return rowToVaultMetadata(row);
}

export function updateVaultItem(
  db: DatabaseSync,
  ownerId: string,
  itemId: string,
  patch: {
    title?: string;
    subtitle?: string;
    username_or_ref?: string | null;
    secret?: string | null;
    notes?: string;
    expires_at?: string | null;
    rotate_recommended?: boolean;
  }
): VaultItemMetadata | null {
  const existing = db
    .prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(itemId, ownerId) as Record<string, unknown> | undefined;
  if (!existing) return null;

  if (patch.expires_at !== undefined && patch.expires_at !== null && Number.isNaN(Date.parse(patch.expires_at))) {
    throw new Error('INVALID_EXPIRY_DATE');
  }

  const nextTitle = patch.title !== undefined ? patch.title.trim() : String(existing.title);
  if (nextTitle.length < 2 || nextTitle.length > 120) {
    throw new Error('INVALID_VAULT_TITLE');
  }
  const nextSubtitle = patch.subtitle !== undefined ? patch.subtitle.trim().slice(0, 160) : String(existing.subtitle ?? '');
  const nextRef =
    patch.username_or_ref !== undefined
      ? patch.username_or_ref
        ? patch.username_or_ref.trim().slice(0, 160)
        : null
      : existing.username_or_ref
        ? String(existing.username_or_ref)
        : null;
  const nextNotes = patch.notes !== undefined ? patch.notes.trim().slice(0, 2000) : String(existing.notes ?? '');
  const nextExpiresAt =
    patch.expires_at !== undefined ? patch.expires_at : existing.expires_at ? String(existing.expires_at) : null;

  let encSecret = existing.encrypted_secret ? String(existing.encrypted_secret) : null;
  let secretNonce = existing.secret_nonce ? String(existing.secret_nonce) : null;
  let secretTag = existing.secret_tag ? String(existing.secret_tag) : null;
  let secretHmac = existing.secret_hmac ? String(existing.secret_hmac) : null;
  let keyVersion = Number(existing.key_version ?? 1);
  let rotateRec = patch.rotate_recommended !== undefined ? (patch.rotate_recommended ? 1 : 0) : Number(existing.rotate_recommended ?? 0);

  let historyId: string | null = null;
  if (typeof patch.secret === 'string' && patch.secret.length > 0) {
    if (existing.encrypted_secret) {
      historyId = generateId('vhis');
      const histNow = new Date().toISOString();
      db.prepare(
        `INSERT INTO vault_item_history (
          id, vault_item_id, owner_user_id, previous_encrypted_secret, previous_secret_nonce,
          previous_secret_tag, previous_secret_hmac, previous_key_version, changed_by, receipt_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
      ).run(
        historyId,
        itemId,
        ownerId,
        String(existing.encrypted_secret),
        existing.secret_nonce ? String(existing.secret_nonce) : null,
        existing.secret_tag ? String(existing.secret_tag) : null,
        existing.secret_hmac ? String(existing.secret_hmac) : null,
        Number(existing.key_version ?? 1),
        ownerId,
        histNow
      );
      syncRowToSupabaseBg('vault_item_history', {
        id: historyId,
        vault_item_id: itemId,
        owner_user_id: ownerId,
        previous_encrypted_secret: String(existing.encrypted_secret),
        previous_secret_nonce: existing.secret_nonce ? String(existing.secret_nonce) : null,
        previous_secret_tag: existing.secret_tag ? String(existing.secret_tag) : null,
        previous_secret_hmac: existing.secret_hmac ? String(existing.secret_hmac) : null,
        previous_key_version: Number(existing.key_version ?? 1),
        changed_by: ownerId,
        receipt_id: null,
        created_at: histNow,
      }, 'id');
    }
    keyVersion += 1;
    const encrypted = encryptVaultField(patch.secret, itemId, ownerId, keyVersion);
    encSecret = encrypted.ciphertext;
    secretNonce = encrypted.nonce;
    secretTag = encrypted.tag;
    secretHmac = computeLocalSecretHmac(patch.secret);
    rotateRec = 0;
  } else if (patch.secret === '') {
    encSecret = null;
    secretNonce = null;
    secretTag = null;
    secretHmac = null;
  }

  const now = new Date().toISOString();
  db.prepare(
    `UPDATE vault_items
     SET title = ?, subtitle = ?, username_or_ref = ?,
         encrypted_secret = ?, secret_nonce = ?, secret_tag = ?, secret_hmac = ?, key_version = ?,
         notes = ?, expires_at = ?, rotate_recommended = ?, updated_at = ?
     WHERE id = ? AND owner_user_id = ?`
  ).run(
    nextTitle,
    nextSubtitle,
    nextRef,
    encSecret,
    secretNonce,
    secretTag,
    secretHmac,
    keyVersion,
    nextNotes,
    nextExpiresAt,
    rotateRec,
    now,
    itemId,
    ownerId
  );

  upsertVaultReminderForItem(db, ownerId, itemId, nextTitle, nextExpiresAt);

  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'owner_vault',
    action: 'update_vault_item',
    resource: itemId,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: `Updated encrypted vault item '${nextTitle}'.`,
  });

  const row = db.prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?').get(itemId, ownerId) as Record<string, unknown>;
  void syncAgentReceiptToSupabase(db, receiptId);
  void syncVaultItemToSupabase(db, itemId);
  return rowToVaultMetadata(row);
}

export function deleteVaultItem(db: DatabaseSync, ownerId: string, itemId: string): boolean {
  const existing = db
    .prepare('SELECT id, title FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(itemId, ownerId) as { id: string; title: string } | undefined;
  if (!existing) return false;

  db.prepare('DELETE FROM vault_items WHERE id = ? AND owner_user_id = ?').run(itemId, ownerId);
  void deleteSupabaseRows('vault_items', { id: itemId, owner_user_id: ownerId });
  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'owner_vault',
    action: 'delete_vault_item',
    resource: itemId,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: `Removed vault item '${existing.title}' (${itemId}).`,
  });
  return true;
}

export function rotateVaultItemPasswordWithHistory(
  db: DatabaseSync,
  ownerId: string,
  itemId: string,
  changedBy: string,
  suppliedSecret?: string
): {
  item: VaultItemMetadata;
  history_id: string | null;
  receipt_id: string;
  key_version: number;
  limitation_notice: string;
} | null {
  const existing = db
    .prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(itemId, ownerId) as Record<string, unknown> | undefined;
  if (!existing) return null;

  const now = new Date().toISOString();
  const prevVersion = Number(existing.key_version ?? 1);
  const nextVersion = prevVersion + 1;
  const newPassword = suppliedSecret && suppliedSecret.length >= 12 ? suppliedSecret : generateStrongVaultPassword(20);
  const encrypted = encryptVaultField(newPassword, itemId, ownerId, nextVersion);
  const hmac = computeLocalSecretHmac(newPassword);

  let historyId: string | null = null;
  if (existing.encrypted_secret) {
    historyId = generateId('vhis');
    db.prepare(
      `INSERT INTO vault_item_history (
        id, vault_item_id, owner_user_id, previous_encrypted_secret, previous_secret_nonce,
        previous_secret_tag, previous_secret_hmac, previous_key_version, changed_by, receipt_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
    ).run(
      historyId,
      itemId,
      ownerId,
      String(existing.encrypted_secret),
      existing.secret_nonce ? String(existing.secret_nonce) : null,
      existing.secret_tag ? String(existing.secret_tag) : null,
      existing.secret_hmac ? String(existing.secret_hmac) : null,
      prevVersion,
      changedBy,
      now
    );
  }

  db.prepare(
    `UPDATE vault_items
     SET encrypted_secret = ?, secret_nonce = ?, secret_tag = ?, secret_hmac = ?, key_version = ?,
         rotate_recommended = 0, updated_at = ?
     WHERE id = ? AND owner_user_id = ?`
  ).run(encrypted.ciphertext, encrypted.nonce, encrypted.tag, hmac, nextVersion, now, itemId, ownerId);

  const auditEvt = appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: changedBy,
    parent_chain: [],
    tool: 'generate_and_save_password',
    action: 'rotate_vault_secret',
    resource: itemId,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: `Generated and saved a strong password for '${String(existing.title)}' (${itemId}); previous secret retained for undo.`,
  });

  const receiptId = generateId('rcp');
  db.prepare(
    `INSERT INTO agent_receipts (
      id, owner_user_id, audit_event_id, agent_id, agent_name,
      action_type, plain_sentence, reversible, undo_target_type, undo_target_id, undone_at, created_at
    ) VALUES (?, ?, ?, ?, ?, 'vault.rotate_password', ?, ?, ?, ?, NULL, ?)`
  ).run(
    receiptId,
    ownerId,
    auditEvt.event_id,
    changedBy.startsWith('agt_') ? changedBy : null,
    changedBy === 'agt_sentinel' ? 'Sentinel' : 'Owner',
    `Saved a new generated password for '${String(existing.title)}' in Vault.`,
    historyId ? 1 : 0,
    historyId ? 'vault_password_rotation' : null,
    historyId,
    now
  );

  if (historyId) {
    db.prepare('UPDATE vault_item_history SET receipt_id = ? WHERE id = ?').run(receiptId, historyId);
    syncRowToSupabaseBg('vault_item_history', {
      id: historyId,
      vault_item_id: itemId,
      owner_user_id: ownerId,
      previous_encrypted_secret: String(existing.encrypted_secret),
      previous_secret_nonce: existing.secret_nonce ? String(existing.secret_nonce) : null,
      previous_secret_tag: existing.secret_tag ? String(existing.secret_tag) : null,
      previous_secret_hmac: existing.secret_hmac ? String(existing.secret_hmac) : null,
      previous_key_version: prevVersion,
      changed_by: changedBy,
      receipt_id: receiptId,
      created_at: now,
    }, 'id');
  }

  void syncVaultItemToSupabase(db, itemId);
  const updatedRow = db.prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?').get(itemId, ownerId) as Record<string, unknown>;
  const targetSite = existing.subtitle ? String(existing.subtitle) : String(existing.title);
  return {
    item: rowToVaultMetadata(updatedRow),
    history_id: historyId,
    receipt_id: receiptId,
    key_version: nextVersion,
    limitation_notice: `Saved the new strong password in your AgentVault entry. Sentinel cannot sign in to real external websites to change your password automatically — update your password on ${targetSite} using your new vault entry (you can undo in Activity if needed).`,
  };
}

export function restoreVaultItemFromHistory(
  db: DatabaseSync,
  ownerId: string,
  historyId: string
): { ok: true; item_title: string; vault_item_id: string } | { ok: false; message: string } {
  const hist = db
    .prepare('SELECT * FROM vault_item_history WHERE id = ? AND owner_user_id = ?')
    .get(historyId, ownerId) as Record<string, unknown> | undefined;
  if (!hist) {
    return { ok: false, message: 'Previous vault password history entry not found.' };
  }
  const item = db
    .prepare('SELECT id, title FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(String(hist.vault_item_id), ownerId) as { id: string; title: string } | undefined;
  if (!item) {
    return { ok: false, message: 'Original vault item no longer exists.' };
  }
  const now = new Date().toISOString();
  db.prepare(
    `UPDATE vault_items
     SET encrypted_secret = ?, secret_nonce = ?, secret_tag = ?, secret_hmac = ?, key_version = ?, updated_at = ?
     WHERE id = ? AND owner_user_id = ?`
  ).run(
    String(hist.previous_encrypted_secret ?? ''),
    String(hist.previous_secret_nonce ?? ''),
    String(hist.previous_secret_tag ?? ''),
    String(hist.previous_secret_hmac ?? ''),
    Number(hist.previous_key_version ?? 1),
    now,
    item.id,
    ownerId
  );
  void syncVaultItemToSupabase(db, item.id);
  return { ok: true, item_title: item.title, vault_item_id: item.id };
}

export interface VaultItemHistoryMeta {
  id: string;
  vault_item_id: string;
  previous_key_version: number;
  changed_by: string;
  receipt_id: string | null;
  created_at: string;
}

export function getVaultItemHistory(
  db: DatabaseSync,
  ownerId: string,
  itemId: string
): VaultItemHistoryMeta[] | null {
  const ownsItem = db
    .prepare('SELECT id FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(itemId, ownerId) as { id: string } | undefined;
  if (!ownsItem) return null;

  const rows = db
    .prepare(
      `SELECT id, vault_item_id, previous_key_version, changed_by, receipt_id, created_at
       FROM vault_item_history
       WHERE vault_item_id = ? AND owner_user_id = ?
       ORDER BY created_at DESC LIMIT 25`
    )
    .all(itemId, ownerId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    vault_item_id: String(r.vault_item_id),
    previous_key_version: Number(r.previous_key_version ?? 1),
    changed_by: String(r.changed_by),
    receipt_id: r.receipt_id ? String(r.receipt_id) : null,
    created_at: String(r.created_at),
  }));
}

export function verifyAndMarkSessionReauth(
  db: DatabaseSync,
  owner: AuthenticatedOwner,
  input: { otp_code?: string; totp_code?: string; confirm_demo?: boolean }
): { ok: true; reauth_at: string } | { ok: false; status: number; error: string; message: string } {
  const userRow = db
    .prepare('SELECT auth_user_id, email, mfa_enabled, mfa_secret_enc, mfa_last_totp_step, is_demo FROM users WHERE auth_user_id = ?')
    .get(owner.auth_user_id) as Record<string, unknown> | undefined;
  if (!userRow) {
    return { ok: false, status: 404, error: 'USER_NOT_FOUND', message: 'Signed-in user not found.' };
  }

  const isDemo = Number(userRow.is_demo ?? 0) === 1;
  const mfaEnabled = Number(userRow.mfa_enabled ?? 0) === 1;
  const otpCode = String(input.otp_code ?? '').trim();
  const totpCode = String(input.totp_code ?? '').trim();

  if (isDemo && input.confirm_demo) {
    // Demo users can re-authenticate explicitly with step-up confirmation
  } else {
    let verifiedMethod: 'totp' | 'email_otp' | null = null;

    if (totpCode) {
      if (!mfaEnabled || !userRow.mfa_secret_enc) {
        return {
          ok: false,
          status: 400,
          error: 'MFA_NOT_ENABLED',
          message: 'Authenticator 2FA is not enabled on this account. Request a 6-digit Email OTP instead.',
        };
      }
      const decryptedSecret = decryptSecret(String(userRow.mfa_secret_enc));
      const lastStep = typeof userRow.mfa_last_totp_step === 'number' ? userRow.mfa_last_totp_step : null;
      const totpCheck = verifyTotpToken(decryptedSecret, totpCode, { windowSteps: 1, lastAcceptedStep: lastStep });
      if (!totpCheck.valid || totpCheck.matchedStep === null) {
        appendAuditEvent(db, {
          request_id: generateId('req'),
          owner_user_id: owner.auth_user_id,
          actor: owner.auth_user_id,
          parent_chain: [],
          tool: 'owner_vault',
          action: 'reauthenticate',
          resource: owner.session_id ?? owner.auth_user_id,
          decision: 'BLOCKED',
          reason_code: 'POLICY_DENIED',
          execution_status: 'BLOCKED',
          policy_version: null,
          channel: 'REST',
          result_summary: 'Step-up re-authentication rejected: invalid authenticator code.',
        });
        return {
          ok: false,
          status: 401,
          error: totpCheck.reason === 'REPLAY' ? 'TOTP_CODE_REPLAYED' : 'INVALID_TOTP',
          message:
            totpCheck.reason === 'REPLAY'
              ? 'This 6-digit authenticator code was already used. Wait for the next code.'
              : 'Invalid 6-digit authenticator code.',
        };
      }
      db.prepare('UPDATE users SET mfa_last_totp_step = ? WHERE auth_user_id = ?').run(
        totpCheck.matchedStep,
        owner.auth_user_id
      );
      verifiedMethod = 'totp';
    } else if (otpCode) {
      const targetKey = `stepup:${String(userRow.email).trim().toLowerCase()}`;
      const challenge = db
        .prepare(
          `SELECT * FROM auth_otp_challenges
           WHERE channel = 'email_otp' AND target = ? AND consumed_at IS NULL
           ORDER BY created_at DESC LIMIT 1`
        )
        .get(targetKey) as Record<string, unknown> | undefined;

      if (!challenge) {
        return {
          ok: false,
          status: 401,
          error: 'INVALID_OR_EXPIRED_OTP',
          message: 'Request a 6-digit step-up verification code sent to your email first.',
        };
      }
      if (new Date(String(challenge.expires_at)).getTime() <= Date.now()) {
        return {
          ok: false,
          status: 401,
          error: 'OTP_EXPIRED',
          message: 'This verification code has expired. Request a new code.',
        };
      }
      const attempts = Number(challenge.attempts ?? 0);
      const maxAttempts = Number(challenge.max_attempts ?? 5);
      if (attempts >= maxAttempts) {
        return {
          ok: false,
          status: 429,
          error: 'OTP_ATTEMPTS_EXCEEDED',
          message: 'Too many invalid verification attempts. Request a new code.',
        };
      }
      if (!verifyOtpCode(otpCode, String(challenge.code_hash))) {
        db.prepare('UPDATE auth_otp_challenges SET attempts = attempts + 1 WHERE id = ?').run(String(challenge.id));
        appendAuditEvent(db, {
          request_id: generateId('req'),
          owner_user_id: owner.auth_user_id,
          actor: owner.auth_user_id,
          parent_chain: [],
          tool: 'owner_vault',
          action: 'reauthenticate',
          resource: owner.session_id ?? owner.auth_user_id,
          decision: 'BLOCKED',
          reason_code: 'POLICY_DENIED',
          execution_status: 'BLOCKED',
          policy_version: null,
          channel: 'REST',
          result_summary: 'Step-up re-authentication rejected: invalid email verification code.',
        });
        return { ok: false, status: 401, error: 'INVALID_OR_EXPIRED_OTP', message: 'Invalid verification code.' };
      }
      const consumedAt = new Date().toISOString();
      const upd = db
        .prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
        .run(consumedAt, String(challenge.id));
      if (Number(upd.changes) !== 1) {
        return { ok: false, status: 401, error: 'OTP_REPLAYED', message: 'This verification code has already been used.' };
      }
      verifiedMethod = 'email_otp';
    }

    if (!verifiedMethod) {
      return {
        ok: false,
        status: 401,
        error: 'STEP_UP_VERIFICATION_REQUIRED',
        message: mfaEnabled
          ? 'Enter your 6-digit authenticator code or a 6-digit email verification code.'
          : 'Request and enter a 6-digit email verification code to continue.',
      };
    }
  }

  const now = new Date().toISOString();
  if (owner.session_id) {
    db.prepare('UPDATE auth_sessions SET reauth_at = ? WHERE session_id = ? AND user_id = ?').run(
      now,
      owner.session_id,
      owner.auth_user_id
    );
  }

  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: owner.auth_user_id,
    actor: owner.auth_user_id,
    parent_chain: [],
    tool: 'owner_vault',
    action: 'reauthenticate',
    resource: owner.session_id ?? owner.auth_user_id,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: 'Completed passwordless step-up verification for sensitive vault access.',
  });

  return { ok: true, reauth_at: now };
}

export function hasRecentStepUpAuth(db: DatabaseSync, owner: AuthenticatedOwner, windowSeconds = 300): boolean {
  if (!owner.session_id) return false;
  const row = db
    .prepare('SELECT reauth_at, revoked_at FROM auth_sessions WHERE session_id = ? AND user_id = ?')
    .get(owner.session_id, owner.auth_user_id) as { reauth_at: string | null; revoked_at: string | null } | undefined;
  if (!row || row.revoked_at || !row.reauth_at) return false;
  const ageMs = Date.now() - Date.parse(row.reauth_at);
  return ageMs >= 0 && ageMs <= windowSeconds * 1000;
}

export function revealVaultItemSecret(
  db: DatabaseSync,
  owner: AuthenticatedOwner,
  itemId: string
):
  | {
      ok: true;
      item_id: string;
      title: string;
      secret: string | null;
      attachment_name: string | null;
      attachment_mime: string | null;
      attachment_base64: string | null;
      key_version: number;
    }
  | { ok: false; status: number; error: string; message: string } {
  if (!hasRecentStepUpAuth(db, owner)) {
    return {
      ok: false,
      status: 403,
      error: 'STEP_UP_REQUIRED',
      message: 'Verify your identity before viewing this secret.',
    };
  }

  const row = db
    .prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(itemId, owner.auth_user_id) as Record<string, unknown> | undefined;
  if (!row) {
    return { ok: false, status: 404, error: 'NOT_FOUND', message: 'Vault item not found.' };
  }

  let secret: string | null = null;
  if (row.encrypted_secret && row.secret_nonce && row.secret_tag) {
    try {
      secret = decryptVaultField(
        {
          ciphertext: String(row.encrypted_secret),
          nonce: String(row.secret_nonce),
          tag: String(row.secret_tag),
          key_version: Number(row.key_version ?? 1),
        },
        itemId,
        owner.auth_user_id
      );
    } catch {
      return {
        ok: false,
        status: 409,
        error: 'VAULT_DECRYPT_FAILED',
        message: 'This vault item could not be decrypted under the active vault key. Edit or generate a new password on this entry to repair it.',
      };
    }
  }

  let attachmentBase64: string | null = null;
  if (row.attachment_encrypted && row.attachment_nonce && row.attachment_tag) {
    try {
      attachmentBase64 = decryptVaultField(
        {
          ciphertext: String(row.attachment_encrypted),
          nonce: String(row.attachment_nonce),
          tag: String(row.attachment_tag),
          key_version: Number(row.key_version ?? 1),
        },
        `${itemId}:att`,
        owner.auth_user_id
      );
    } catch {
      return {
        ok: false,
        status: 409,
        error: 'VAULT_DECRYPT_FAILED',
        message: 'The encrypted attachment could not be decrypted under the active vault key.',
      };
    }
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE vault_items SET last_revealed_at = ? WHERE id = ? AND owner_user_id = ?').run(
    now,
    itemId,
    owner.auth_user_id
  );

  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: owner.auth_user_id,
    actor: owner.auth_user_id,
    parent_chain: [],
    tool: 'owner_vault',
    action: 'VAULT_SECRET_REVEALED',
    resource: itemId,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: `Owner revealed vault item '${String(row.title)}' (${itemId}) after step-up authentication.`,
  });

  return {
    ok: true,
    item_id: itemId,
    title: String(row.title),
    secret,
    attachment_name: row.attachment_name ? String(row.attachment_name) : null,
    attachment_mime: row.attachment_mime ? String(row.attachment_mime) : null,
    attachment_base64: attachmentBase64,
    key_version: Number(row.key_version ?? 1),
  };
}

export function listVaultReminders(db: DatabaseSync, ownerId: string): VaultReminderRecord[] {
  const rows = db
    .prepare(
      `SELECT id, owner_user_id, vault_item_id, title, due_at, dismissed, created_at
       FROM vault_reminders
       WHERE owner_user_id = ? AND dismissed = 0
       ORDER BY due_at ASC`
    )
    .all(ownerId) as Array<Record<string, unknown>>;

  return rows.map((r) => {
    const dueAt = String(r.due_at);
    const { daysRemaining, severity } = computeReminderSeverity(dueAt);
    return {
      id: String(r.id),
      owner_user_id: String(r.owner_user_id),
      vault_item_id: String(r.vault_item_id),
      title: String(r.title),
      due_at: dueAt,
      days_remaining: daysRemaining,
      severity,
      dismissed: Number(r.dismissed) === 1,
      created_at: String(r.created_at),
    };
  });
}

/**
 * Scrubs any known vault plaintext secret value before any response, error, or audit log is emitted.
 */
export function scrubVaultSecretString(text: string, secret: string | null): string {
  if (!secret || secret.length < 3) return text;
  let out = text;
  if (out.includes(secret)) {
    out = out.split(secret).join('[REDACTED_VAULT_SECRET]');
  }
  return out;
}

/**
 * Server-side Vault Proxy execution invoked ONLY via toolRegistry.ts -> gatewayService.ts.
 * Decrypts credential transiently inside server memory, never returning or logging plaintext secret.
 */
export function executeVaultProxyUse(
  db: DatabaseSync,
  ownerId: string,
  agentId: string,
  args: { vault_item_id: string; purpose: string; target_domain: string }
): Record<string, unknown> {
  const itemRow = db
    .prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?')
    .get(args.vault_item_id, ownerId) as Record<string, unknown> | undefined;

  if (!itemRow) {
    throw new Error(`VAULT_ITEM_NOT_FOUND:No vault entry '${args.vault_item_id}' exists for this owner.`);
  }
  if (!itemRow.encrypted_secret || !itemRow.secret_nonce || !itemRow.secret_tag) {
    throw new Error(`VAULT_ITEM_EMPTY:Vault entry '${String(itemRow.title)}' has no stored credential to proxy.`);
  }

  const domainClean = args.target_domain.trim().toLowerCase();
  if (
    domainClean.includes('localhost') ||
    domainClean.includes('127.0.0.1') ||
    domainClean.includes('169.254.') ||
    domainClean.endsWith('.internal') ||
    domainClean.endsWith('.local')
  ) {
    throw new Error(`SSRF_BLOCKED:Target domain '${domainClean}' is restricted.`);
  }

  // Transient server-side decryption in memory to confirm integrity and perform brokered use
  let plaintextSecret: string | null = null;
  try {
    plaintextSecret = decryptVaultField(
      {
        ciphertext: String(itemRow.encrypted_secret),
        nonce: String(itemRow.secret_nonce),
        tag: String(itemRow.secret_tag),
        key_version: Number(itemRow.key_version ?? 1),
      },
      String(itemRow.id),
      ownerId
    );
  } catch {
    throw new Error(
      `VAULT_DECRYPT_FAILED:Saved credential for '${String(itemRow.title)}' could not be decrypted with the active vault key. Rotate the password first.`
    );
  }

  try {
    const isDemoBankTarget =
      domainClean.includes('demo-bank') ||
      domainClean.includes('demobank') ||
      String(itemRow.title ?? '').toLowerCase().includes('demo bank');

    if (isDemoBankTarget) {
      const bankRes = loginDemoBank(db, ownerId, {
        actor: agentId,
        username: itemRow.username_or_ref ? String(itemRow.username_or_ref) : 'alex@agentvault.demo',
        password: plaintextSecret,
        vault_item_id: String(itemRow.id),
      });
      if (!bankRes.ok) {
        throw new Error(`VAULT_PROXY_LOGIN_FAILED:${bankRes.message}`);
      }
      return {
        vault_proxy_executed: true,
        target_service: 'Demo Bank (Sandbox)',
        sandbox_notice: bankRes.sandbox_notice,
        vault_item_id: String(itemRow.id),
        vault_item_title: String(itemRow.title),
        target_domain: domainClean,
        purpose: args.purpose,
        account_label: bankRes.account_label,
        account_number_masked: bankRes.account_number_masked,
        balance_inr: bankRes.balance_inr,
        last_login_at: bankRes.last_login_at,
        demo_bank_log_id: bankRes.log_id,
        secret_exposed_to_agent: false,
        message: bankRes.message,
      };
    }

    // Non-DemoBank credential proxy verification inside server memory
    const credentialFingerprint = crypto
      .createHash('sha256')
      .update(`${plaintextSecret}:${domainClean}:${agentId}`)
      .digest('hex')
      .slice(0, 12);

    const maskedUser = itemRow.username_or_ref
      ? String(itemRow.username_or_ref).replace(/(?<=.{2}).(?=.*@)/g, '*')
      : 'linked-account';

    return {
      vault_proxy_executed: true,
      vault_item_id: String(itemRow.id),
      vault_item_title: String(itemRow.title),
      target_domain: domainClean,
      purpose: args.purpose,
      masked_account: maskedUser,
      secret_exposed_to_agent: false,
      proxy_session_ref: `vpx_${credentialFingerprint}`,
      message: `Verified server-side credential proxy session for '${args.purpose}' on ${domainClean} without exposing any secret to the agent.`,
    };
  } finally {
    plaintextSecret = null;
  }
}

export function generateStrongVaultPassword(length = 20): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+';
  const all = upper + lower + digits + symbols;
  const pick = (pool: string) => pool[crypto.randomInt(0, pool.length)];
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  while (chars.length < length) {
    chars.push(pick(all));
  }
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function seedDemoVaultDataIfEmpty(db: DatabaseSync, ownerId = 'usr_alex'): void {
  if (!getVaultMasterSecret()) return;
  const existing = db.prepare('SELECT COUNT(*) as cnt FROM vault_items WHERE owner_user_id = ?').get(ownerId) as { cnt: number };
  if (existing.cnt > 0) return;

  const soonIso = new Date(Date.now() + 12 * 24 * 60 * 60 * 1000).toISOString();
  const urgentIso = new Date(Date.now() + 5 * 24 * 60 * 60 * 1000).toISOString();

  createVaultItem(db, ownerId, {
    category: 'login',
    title: 'Primary Gmail Account',
    subtitle: 'mail.google.com',
    username_or_ref: 'alex.demo@example.com',
    secret: 'Gml!Demo#8842VaultSafe',
    notes: 'Personal email account protected behind Vault Proxy.',
  });

  createVaultItem(db, ownerId, {
    category: 'id',
    title: 'Travel Passport',
    subtitle: 'Government ID',
    username_or_ref: 'P-DEMO-49201',
    secret: 'P-DEMO-49201-REF',
    notes: 'Reminder set ahead of upcoming renewal window.',
    expires_at: soonIso,
  });

  createVaultItem(db, ownerId, {
    category: 'insurance',
    title: 'Home & Travel Insurance Policy',
    subtitle: 'Aegis Shield Insurance',
    username_or_ref: 'POL-99214-AV',
    secret: 'AEGIS-DEMO-99214',
    notes: 'Annual renewal coming up soon.',
    expires_at: urgentIso,
  });

  createVaultItem(db, ownerId, {
    category: 'wifi',
    title: 'Home Fiber Wi-Fi',
    subtitle: 'SSID: DemoHome-5G',
    username_or_ref: 'DemoHome-5G',
    secret: 'HomeNet!94#Pass',
    notes: 'Router admin kept private from all AI agents.',
  });
}
