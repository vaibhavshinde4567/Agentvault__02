import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { computeLocalSecretHmac, decryptVaultField, encryptVaultField, generateId } from '../core/crypto.ts';
import { syncRowToSupabaseBg } from '../db/supabaseStore.ts';

export interface DemoBankAccountRecord {
  owner_user_id: string;
  account_label: string;
  account_number_masked: string;
  balance_inr: number;
  expected_username: string;
  last_login_at: string | null;
  created_at: string;
}

export interface DemoBankLogEntry {
  id: string;
  owner_user_id: string;
  actor: string;
  status: 'SUCCESS' | 'FAILED';
  detail: string;
  created_at: string;
}

function ensureDemoBankAccount(db: DatabaseSync, ownerId: string): DemoBankAccountRecord {
  const existing = db
    .prepare('SELECT * FROM demo_bank_accounts WHERE owner_user_id = ?')
    .get(ownerId) as Record<string, unknown> | undefined;

  if (existing) {
    return {
      owner_user_id: String(existing.owner_user_id),
      account_label: String(existing.account_label),
      account_number_masked: String(existing.account_number_masked),
      balance_inr: Number(existing.balance_inr),
      expected_username: String(existing.expected_username),
      last_login_at: existing.last_login_at ? String(existing.last_login_at) : null,
      created_at: String(existing.created_at),
    };
  }

  const user = db
    .prepare('SELECT email FROM users WHERE auth_user_id = ?')
    .get(ownerId) as { email: string } | undefined;
  const expectedUser = user?.email ?? 'alex@agentvault.demo';
  const now = new Date().toISOString();

  db.prepare(
    `INSERT OR IGNORE INTO demo_bank_accounts (
      owner_user_id, account_label, account_number_masked, balance_inr, expected_username, last_login_at, created_at
    ) VALUES (?, ?, ?, ?, ?, NULL, ?)`
  ).run(ownerId, 'Demo Bank Everyday Checking (Sandbox)', '•••• 4821', 142850.5, expectedUser, now);

  const row = {
    owner_user_id: ownerId,
    account_label: 'Demo Bank Everyday Checking (Sandbox)',
    account_number_masked: '•••• 4821',
    balance_inr: 142850.5,
    expected_username: expectedUser,
    last_login_at: null,
    created_at: now,
  };
  syncRowToSupabaseBg('demo_bank_accounts', row, 'owner_user_id');
  return row;
}

export function getDemoBankStatus(
  db: DatabaseSync,
  ownerId: string
): {
  sandbox_notice: string;
  account: DemoBankAccountRecord;
  linked_vault_item: { id: string; title: string; username_or_ref: string | null } | null;
  logs: DemoBankLogEntry[];
} {
  const account = ensureDemoBankAccount(db, ownerId);

  const linked = db
    .prepare(
      `SELECT id, title, username_or_ref FROM vault_items
       WHERE owner_user_id = ? AND category = 'login'
       AND (LOWER(title) LIKE '%demo bank%' OR LOWER(subtitle) LIKE '%demo-bank%')
       ORDER BY updated_at DESC LIMIT 1`
    )
    .get(ownerId) as { id: string; title: string; username_or_ref: string | null } | undefined;

  const logRows = db
    .prepare('SELECT * FROM demo_bank_logs WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(ownerId) as Array<Record<string, unknown>>;

  return {
    sandbox_notice: 'Demo Bank is a sandbox test target. Never store real banking credentials here.',
    account,
    linked_vault_item: linked ?? null,
    logs: logRows.map((r) => ({
      id: String(r.id),
      owner_user_id: String(r.owner_user_id),
      actor: String(r.actor),
      status: String(r.status) as 'SUCCESS' | 'FAILED',
      detail: String(r.detail),
      created_at: String(r.created_at),
    })),
  };
}

export function seedDemoBankCredential(
  db: DatabaseSync,
  ownerId: string,
  customPassword?: string
): { vault_item_id: string; username: string; title: string } {
  const account = ensureDemoBankAccount(db, ownerId);
  const existing = db
    .prepare(
      `SELECT id, title, username_or_ref FROM vault_items
       WHERE owner_user_id = ? AND category = 'login'
       AND (LOWER(title) LIKE '%demo bank%' OR LOWER(subtitle) LIKE '%demo-bank%')
       LIMIT 1`
    )
    .get(ownerId) as { id: string; title: string; username_or_ref: string | null } | undefined;

  if (existing) {
    return {
      vault_item_id: String(existing.id),
      username: existing.username_or_ref ? String(existing.username_or_ref) : account.expected_username,
      title: String(existing.title),
    };
  }

  const secret = customPassword && customPassword.length >= 6
    ? customPassword
    : `DemoBank!${crypto.randomBytes(6).toString('hex')}`;

  const itemId = generateId('vlt');
  const now = new Date().toISOString();
  const enc = encryptVaultField(secret, itemId, ownerId, 1);
  const hmac = computeLocalSecretHmac(secret);
  const title = 'Demo Bank Sandbox Account';

  db.prepare(
    `INSERT INTO vault_items (
      id, owner_user_id, category, title, subtitle, username_or_ref,
      encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version,
      notes, expires_at, rotate_recommended, last_revealed_at, created_at, updated_at
    ) VALUES (?, ?, 'login', ?, 'demo-bank.agentvault.sandbox', ?, ?, ?, ?, ?, 1, ?, NULL, 0, NULL, ?, ?)`
  ).run(
    itemId,
    ownerId,
    title,
    account.expected_username,
    enc.ciphertext,
    enc.nonce,
    enc.tag,
    hmac,
    'Sandbox login used exclusively for AgentVault credential proxy testing.',
    now,
    now
  );

  syncRowToSupabaseBg('vault_items', {
    id: itemId,
    owner_user_id: ownerId,
    category: 'login',
    title,
    subtitle: 'demo-bank.agentvault.sandbox',
    username_or_ref: account.expected_username,
    encrypted_secret: enc.ciphertext,
    secret_nonce: enc.nonce,
    secret_tag: enc.tag,
    secret_hmac: hmac,
    key_version: 1,
    notes: 'Sandbox login used exclusively for AgentVault credential proxy testing.',
    expires_at: null,
    rotate_recommended: false,
    last_revealed_at: null,
    created_at: now,
    updated_at: now,
  }, 'id');

  return {
    vault_item_id: itemId,
    username: account.expected_username,
    title,
  };
}

export function loginDemoBank(
  db: DatabaseSync,
  ownerId: string,
  input: {
    actor: string;
    username: string;
    password: string;
    vault_item_id?: string;
  }
): {
  ok: boolean;
  sandbox_notice: string;
  account_label: string;
  account_number_masked: string;
  balance_inr?: number;
  last_login_at?: string;
  log_id: string;
  message: string;
} {
  const account = ensureDemoBankAccount(db, ownerId);
  const now = new Date().toISOString();
  const submittedUser = input.username.trim().toLowerCase();
  const maskedUser = submittedUser
    ? submittedUser.replace(/(?<=.{2}).(?=.*@)/g, '*')
    : 'unknown';

  const recordLog = (status: 'SUCCESS' | 'FAILED', detail: string): string => {
    const id = generateId('dbk');
    db.prepare(
      `INSERT INTO demo_bank_logs (id, owner_user_id, actor, status, detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, ownerId, input.actor, status, detail, now);
    syncRowToSupabaseBg('demo_bank_logs', {
      id,
      owner_user_id: ownerId,
      actor: input.actor,
      status,
      detail,
      created_at: now,
    }, 'id');
    return id;
  };

  // Locate matching vault item if vault_item_id given or linked Demo Bank entry exists
  const vaultRow = input.vault_item_id
    ? (db
        .prepare('SELECT * FROM vault_items WHERE id = ? AND owner_user_id = ?')
        .get(input.vault_item_id, ownerId) as Record<string, unknown> | undefined)
    : (db
        .prepare(
          `SELECT * FROM vault_items
           WHERE owner_user_id = ? AND category = 'login'
           AND (LOWER(title) LIKE '%demo bank%' OR LOWER(subtitle) LIKE '%demo-bank%')
           ORDER BY updated_at DESC LIMIT 1`
        )
        .get(ownerId) as Record<string, unknown> | undefined);

  let passwordMatched = false;
  let expectedUser = account.expected_username.toLowerCase();

  if (vaultRow && vaultRow.encrypted_secret && vaultRow.secret_nonce && vaultRow.secret_tag) {
    if (vaultRow.username_or_ref) {
      expectedUser = String(vaultRow.username_or_ref).trim().toLowerCase();
    }
    let storedSecret = '';
    try {
      storedSecret = decryptVaultField(
        {
          ciphertext: String(vaultRow.encrypted_secret),
          nonce: String(vaultRow.secret_nonce),
          tag: String(vaultRow.secret_tag),
          key_version: Number(vaultRow.key_version ?? 1),
        },
        String(vaultRow.id),
        ownerId
      );
      const a = Buffer.from(input.password, 'utf8');
      const b = Buffer.from(storedSecret, 'utf8');
      passwordMatched = a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch {
      const logId = recordLog(
        'FAILED',
        `Demo Bank credential for ${maskedUser} could not be decrypted with the active vault key; rotate the linked vault item.`
      );
      return {
        ok: false,
        sandbox_notice: 'Demo Bank is a sandbox.',
        account_label: account.account_label,
        account_number_masked: account.account_number_masked,
        log_id: logId,
        message: 'Linked vault credential could not be decrypted under the active vault key. Rotate the saved password first.',
      };
    } finally {
      storedSecret = '';
    }
  } else {
    // Fallback if no vault credential was created yet: require exact username match and non-empty demo secret
    passwordMatched = input.password.length >= 6;
  }

  const userMatched =
    submittedUser === expectedUser ||
    submittedUser === account.expected_username.toLowerCase();

  if (!userMatched || !passwordMatched) {
    const logId = recordLog(
      'FAILED',
      `Failed sandbox sign-in attempt for ${maskedUser} via ${input.actor}.`
    );
    return {
      ok: false,
      sandbox_notice: 'Demo Bank is a sandbox.',
      account_label: account.account_label,
      account_number_masked: account.account_number_masked,
      log_id: logId,
      message: 'Demo Bank sign-in rejected: username or credential did not match.',
    };
  }

  db.prepare('UPDATE demo_bank_accounts SET last_login_at = ? WHERE owner_user_id = ?').run(now, ownerId);
  syncRowToSupabaseBg('demo_bank_accounts', {
    ...account,
    last_login_at: now,
  }, 'owner_user_id');

  const logId = recordLog(
    'SUCCESS',
    `Signed in as ${maskedUser} via ${input.actor}; returned sandbox balance ₹${account.balance_inr.toLocaleString('en-IN')}.`
  );

  return {
    ok: true,
    sandbox_notice: 'Demo Bank is a sandbox.',
    account_label: account.account_label,
    account_number_masked: account.account_number_masked,
    balance_inr: account.balance_inr,
    last_login_at: now,
    log_id: logId,
    message: `Signed in to ${account.account_label} (${account.account_number_masked}). Balance: ₹${account.balance_inr.toLocaleString('en-IN')}.`,
  };
}
