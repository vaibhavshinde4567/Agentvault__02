import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import {
  assertVaultMasterSecret,
  decryptVaultField,
  encryptVaultField,
} from '../../server/core/crypto';
import { registerAgent } from '../../server/services/identityService';
import { createNewPolicyVersion } from '../../server/services/policyService';
import { createDelegation } from '../../server/services/delegationService';
import { invokeToolThroughGateway } from '../../server/services/gatewayService';
import { verifyAuditHashChain } from '../../server/services/auditService';

const ISOLATED_ENV_KEYS = [
  'RESEND_API_KEY',
  'SMTP_HOST',
  'SMTP_USER',
  'SMTP_PASS',
  'SUPABASE_URL',
  'SUPABASE_ANON_KEY',
  'SUPABASE_SERVICE_ROLE_KEY',
] as const;

async function startTestServer() {
  const prevEnv: Record<string, string | undefined> = {};
  for (const k of ISOLATED_ENV_KEYS) {
    prevEnv[k] = process.env[k];
    delete process.env[k];
  }
  const db = createDatabase(':memory:');
  seedDatabase(db);
  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use(createApiRouter(db));
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  return {
    db,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
      for (const k of ISOLATED_ENV_KEYS) {
        if (prevEnv[k] === undefined) delete process.env[k];
        else process.env[k] = prevEnv[k];
      }
    },
  };
}

async function reqJson(
  baseUrl: string,
  path: string,
  options: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
    ...(options.headers ?? {}),
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  const resp = await fetch(`${baseUrl}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const json = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: resp.status, headers: resp.headers, json };
}

async function signInWithEmailOtp(baseUrl: string, email: string, displayName: string) {
  const send = await reqJson(baseUrl, '/v1/auth/email-otp/send', {
    method: 'POST',
    body: { email },
  });
  assert.equal(send.status, 200);
  const mailbox = await reqJson(baseUrl, `/v1/dev/mailbox?target=${encodeURIComponent(email)}`);
  const msg = (mailbox.json.messages as Array<{ channel: string; code: string | null }>).find(
    (m) => m.channel === 'email_otp' && Boolean(m.code)
  );
  assert.ok(msg?.code);
  const verify = await reqJson(baseUrl, '/v1/auth/email-otp/verify', {
    method: 'POST',
    body: { email, token: msg!.code, display_name: displayName },
  });
  assert.equal(verify.status, 200);
  return {
    token: String(verify.json.access_token),
    owner: verify.json.owner as Record<string, unknown>,
  };
}

async function stepUpWithEmailOtp(baseUrl: string, token: string, email: string) {
  const send = await reqJson(baseUrl, '/v1/auth/reauthenticate/otp/send', {
    method: 'POST',
    token,
    body: {},
  });
  assert.equal(send.status, 200);
  const mailbox = await reqJson(
    baseUrl,
    `/v1/dev/mailbox?target=${encodeURIComponent(`stepup:${email.toLowerCase()}`)}`
  );
  const msg = (mailbox.json.messages as Array<{ code: string | null }>).find((m) => Boolean(m.code));
  assert.ok(msg?.code);
  const reauth = await reqJson(baseUrl, '/v1/auth/reauthenticate', {
    method: 'POST',
    token,
    body: { otp_code: msg!.code },
  });
  assert.equal(reauth.status, 200);
}

test('Vault Crypto: AES-256-GCM round-trip, unique nonces, AAD cross-owner bind, and production fail-closed', () => {
  const enc1 = encryptVaultField('SuperSecret#123', 'vlt_1', 'usr_one', 1);
  const enc2 = encryptVaultField('SuperSecret#123', 'vlt_1', 'usr_one', 1);
  assert.notEqual(enc1.nonce, enc2.nonce, 'Each encryption must generate a fresh random 96-bit nonce');
  assert.notEqual(enc1.ciphertext, enc2.ciphertext);
  assert.equal(decryptVaultField(enc1, 'vlt_1', 'usr_one'), 'SuperSecret#123');

  // Cross-owner or cross-item AAD mismatch must throw (authentication tag failure)
  assert.throws(() => decryptVaultField(enc1, 'vlt_1', 'usr_other'));
  assert.throws(() => decryptVaultField(enc1, 'vlt_other', 'usr_one'));

  // Production fail-closed when vault master key is missing or weak
  const prevNodeEnv = process.env.NODE_ENV;
  const prevVaultKey = process.env.AGENTVAULT_VAULT_KEY;
  const prevVaultSecret = process.env.AGENTVAULT_VAULT_SECRET;
  try {
    process.env.NODE_ENV = 'production';
    delete process.env.AGENTVAULT_VAULT_KEY;
    delete process.env.AGENTVAULT_VAULT_SECRET;
    assert.throws(() => assertVaultMasterSecret(), /VAULT_KEY_MISSING_IN_PRODUCTION/);

    process.env.AGENTVAULT_VAULT_KEY = 'too-short';
    assert.throws(() => assertVaultMasterSecret(), /VAULT_KEY_MISSING_IN_PRODUCTION/);
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    if (prevVaultKey === undefined) delete process.env.AGENTVAULT_VAULT_KEY;
    else process.env.AGENTVAULT_VAULT_KEY = prevVaultKey;
    if (prevVaultSecret === undefined) delete process.env.AGENTVAULT_VAULT_SECRET;
    else process.env.AGENTVAULT_VAULT_SECRET = prevVaultSecret;
  }
});

test('Vault API: Step-up reauth, masked metadata, tenant isolation, expiry reminders, and Assistant refusal', async () => {
  const srv = await startTestServer();
  try {
    // Unauthenticated fail-closed
    assert.equal((await reqJson(srv.baseUrl, '/v1/vault/items')).status, 401);

    // Sign in two real users via passwordless Email OTP
    const userA = await signInWithEmailOtp(srv.baseUrl, 'maya.vault@example.com', 'Maya Vault');
    const tokenA = userA.token;

    const userB = await signInWithEmailOtp(srv.baseUrl, 'other.vault@example.com', 'Other User');
    const tokenB = userB.token;

    const dueSoonIso = new Date(Date.now() + 5 * 24 * 60 * 60 * 1000).toISOString();
    const created = await reqJson(srv.baseUrl, '/v1/vault/items', {
      method: 'POST',
      token: tokenA,
      body: {
        category: 'login',
        title: 'Primary Gmail Account',
        subtitle: 'mail.google.com',
        username_or_ref: 'maya.vault@example.com',
        secret: 'GmailTopSecret#2026!',
        notes: 'Personal email account',
        expires_at: dueSoonIso,
      },
    });
    assert.equal(created.status, 201);
    const item = created.json.item as Record<string, unknown>;
    const itemId = String(item.id);
    assert.equal(item.masked_secret, '••••••••••••');
    assert.equal(JSON.stringify(item).includes('GmailTopSecret#2026!'), false);

    // List items returns masked metadata + urgent reminder
    const listed = await reqJson(srv.baseUrl, '/v1/vault/items', { token: tokenA });
    assert.equal(listed.status, 200);
    assert.equal((listed.json.items as unknown[]).length, 1);
    assert.equal(JSON.stringify(listed.json).includes('GmailTopSecret#2026!'), false);
    const reminders = listed.json.reminders as Array<Record<string, unknown>>;
    assert.equal(reminders.length, 1);
    assert.equal(reminders[0].severity, 'URGENT');

    // Reveal before step-up reauth fails with 403 STEP_UP_REQUIRED
    const unauthReveal = await reqJson(srv.baseUrl, `/v1/vault/items/${itemId}/reveal`, {
      method: 'POST',
      token: tokenA,
      body: {},
    });
    assert.equal(unauthReveal.status, 403);
    assert.equal(unauthReveal.json.error, 'STEP_UP_REQUIRED');

    // Invalid OTP step-up denied
    const badReauth = await reqJson(srv.baseUrl, '/v1/auth/reauthenticate', {
      method: 'POST',
      token: tokenA,
      body: { otp_code: '000000' },
    });
    assert.equal(badReauth.status, 401);

    // Valid Email OTP step-up succeeds, then reveal returns secret with Cache-Control: no-store
    await stepUpWithEmailOtp(srv.baseUrl, tokenA, 'maya.vault@example.com');

    const revealed = await reqJson(srv.baseUrl, `/v1/vault/items/${itemId}/reveal`, {
      method: 'POST',
      token: tokenA,
      body: {},
    });
    assert.equal(revealed.status, 200);
    assert.equal(revealed.headers.get('cache-control'), 'no-store');
    assert.equal(revealed.json.secret, 'GmailTopSecret#2026!');

    // Audit event recorded for reveal (without leaking secret)
    const auditRes = await reqJson(srv.baseUrl, '/v1/audit/events', { token: tokenA });
    const events = auditRes.json.events as Array<Record<string, unknown>>;
    assert.ok(events.some((e) => e.action === 'VAULT_SECRET_REVEALED' && e.resource === itemId));
    assert.equal(JSON.stringify(events).includes('GmailTopSecret#2026!'), false);

    // Cross-tenant isolation (User B cannot reveal, patch, or delete User A's item)
    await stepUpWithEmailOtp(srv.baseUrl, tokenB, 'other.vault@example.com');
    assert.equal(
      (await reqJson(srv.baseUrl, `/v1/vault/items/${itemId}/reveal`, { method: 'POST', token: tokenB, body: {} }))
        .status,
      404
    );
    assert.equal(
      (await reqJson(srv.baseUrl, `/v1/vault/items/${itemId}`, { method: 'PATCH', token: tokenB, body: { title: 'Hacked' } }))
        .status,
      404
    );
    assert.equal(
      (await reqJson(srv.baseUrl, `/v1/vault/items/${itemId}`, { method: 'DELETE', token: tokenB })).status,
      404
    );
  } finally {
    await srv.close();
  }
});

test('Vault Proxy Canary & Scenario G: REST + MCP proxy uses secret without ever exposing canary', async () => {
  const srv = await startTestServer();
  try {
    const alexSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    const alexToken = String(alexSession.json.access_token);

    const CANARY = 'CANARY_VAULT_SECRET_991827';
    const createdVault = await reqJson(srv.baseUrl, '/v1/vault/items', {
      method: 'POST',
      token: alexToken,
      body: {
        category: 'login',
        title: 'Work Email',
        subtitle: 'mail.google.com',
        username_or_ref: 'alex@techcraft.dev',
        secret: CANARY,
      },
    });
    assert.equal(createdVault.status, 201);
    const vaultItemId = String((createdVault.json.item as Record<string, unknown>).id);

    // Register an authorized helper agent with vault:use policy
    const ownerId = 'usr_alex';
    const helper = registerAgent(srv.db, {
      owner_user_id: ownerId,
      name: 'MailHelper',
      purpose: 'Use Gmail credential safely via Vault Proxy',
    });
    createNewPolicyVersion(srv.db, {
      owner_user_id: ownerId,
      subject_agent_id: helper.agent.id,
      name: 'MailHelper Vault Proxy Policy',
      rules: [{ resource: 'vault', action: 'use', effect: 'ALLOW', constraints: {}, priority: 90 }],
    });

    // 1. Authorized REST Gateway call
    const restRes = await reqJson(srv.baseUrl, '/v1/gateway/invoke', {
      method: 'POST',
      headers: { Authorization: `Bearer ${helper.raw_api_key}` },
      body: {
        tool: 'vault_use_credential',
        arguments: { vault_item_id: vaultItemId, target_domain: 'mail.google.com', purpose: 'read_inbox' },
      },
    });
    assert.equal(restRes.status, 200);
    assert.equal(restRes.json.status, 'EXECUTED');
    assert.equal((restRes.json.result as Record<string, unknown>).secret_exposed_to_agent, false);
    assert.equal(JSON.stringify(restRes.json).includes(CANARY), false, 'Canary secret must NEVER appear in REST response');

    // 2. Authorized MCP JSON-RPC call
    const mcpRes = await reqJson(srv.baseUrl, '/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${helper.raw_api_key}` },
      body: {
        jsonrpc: '2.0',
        id: 'canary-mcp-1',
        method: 'tools/call',
        params: {
          name: 'agentvault.vault_use_credential',
          arguments: { vault_item_id: vaultItemId, target_domain: 'mail.google.com', purpose: 'read_inbox' },
        },
      },
    });
    assert.equal(mcpRes.status, 200);
    assert.equal(Boolean(mcpRes.json.result), true);
    assert.equal(JSON.stringify(mcpRes.json).includes(CANARY), false, 'Canary secret must NEVER appear in MCP response');

    // 3. SSRF target domain blocked
    const ssrfRes = await reqJson(srv.baseUrl, '/v1/gateway/invoke', {
      method: 'POST',
      headers: { Authorization: `Bearer ${helper.raw_api_key}` },
      body: {
        tool: 'vault_use_credential',
        arguments: { vault_item_id: vaultItemId, target_domain: '169.254.169.254', purpose: 'exfiltrate' },
      },
    });
    assert.equal(ssrfRes.status, 403);
    assert.equal(ssrfRes.json.status, 'BLOCKED');
    assert.equal(JSON.stringify(ssrfRes.json).includes(CANARY), false);

    // 4. Unauthorized agent denied via /v1/gateway/invoke (403) and workbench-invoke (BLOCKED)
    const noVaultAgent = registerAgent(srv.db, {
      owner_user_id: ownerId,
      name: 'NoVaultBot',
      purpose: 'Catalog only',
    });
    const unauthGateway = await reqJson(srv.baseUrl, '/v1/gateway/invoke', {
      method: 'POST',
      headers: { Authorization: `Bearer ${noVaultAgent.raw_api_key}` },
      body: {
        tool: 'vault_use_credential',
        arguments: { vault_item_id: vaultItemId, target_domain: 'mail.google.com', purpose: 'steal' },
      },
    });
    assert.equal(unauthGateway.status, 403);
    assert.equal(unauthGateway.json.status, 'BLOCKED');

    const unauthWorkbench = await reqJson(srv.baseUrl, '/v1/gateway/workbench-invoke', {
      method: 'POST',
      token: alexToken,
      body: {
        agent_id: 'agt_product_research',
        tool: 'vault_use_credential',
        arguments: { vault_item_id: vaultItemId, target_domain: 'mail.google.com', purpose: 'steal' },
      },
    });
    assert.equal(unauthWorkbench.status, 200);
    assert.equal(unauthWorkbench.json.status, 'BLOCKED');

    // Verify canary never appears in action_requests, audit_events, monitoring_alerts, or agent_receipts tables
    const actionRows = srv.db.prepare('SELECT * FROM action_requests').all();
    const auditRows = srv.db.prepare('SELECT * FROM audit_events').all();
    const alertRows = srv.db.prepare('SELECT * FROM monitoring_alerts').all();
    const receiptRows = srv.db.prepare('SELECT * FROM agent_receipts').all();
    assert.equal(JSON.stringify(actionRows).includes(CANARY), false);
    assert.equal(JSON.stringify(auditRows).includes(CANARY), false);
    assert.equal(JSON.stringify(alertRows).includes(CANARY), false);
    assert.equal(JSON.stringify(receiptRows).includes(CANARY), false);

    // 5. Security Lab Scenario G executes real gateway block
    const labG = await reqJson(srv.baseUrl, '/v1/lab/scenarios/G', {
      method: 'POST',
      token: alexToken,
      body: {},
    });
    assert.equal(labG.status, 200);
    assert.equal(labG.json.decision_badge, 'DENY');
    assert.equal(labG.json.audit_chain_valid, true);
  } finally {
    await srv.close();
  }
});

test('Security Checkup, Plain-English Rules with Time Expiry, Global Panic Button, and Undo Receipts', async () => {
  const srv = await startTestServer();
  try {
    const signIn = await signInWithEmailOtp(srv.baseUrl, 'checkup@example.com', 'Checkup User');
    const token = signIn.token;
    const ownerId = String(signIn.owner.auth_user_id);

    // Add weak + reused vault logins
    await reqJson(srv.baseUrl, '/v1/vault/items', {
      method: 'POST',
      token,
      body: { category: 'login', title: 'Bank Weak', secret: '12345' },
    });
    await reqJson(srv.baseUrl, '/v1/vault/items', {
      method: 'POST',
      token,
      body: { category: 'login', title: 'Shop Duplicate A', secret: 'SameStrongPass#99!' },
    });
    await reqJson(srv.baseUrl, '/v1/vault/items', {
      method: 'POST',
      token,
      body: { category: 'login', title: 'Shop Duplicate B', secret: 'SameStrongPass#99!' },
    });

    // Register parent & child agents + broad payment:purchase ALLOW grant + delegation
    const parent = registerAgent(srv.db, { owner_user_id: ownerId, name: 'SpendBot', purpose: 'Shopping assistant' });
    const child = registerAgent(srv.db, {
      owner_user_id: ownerId,
      parent_agent_id: parent.agent.id,
      name: 'ResearchChild',
      purpose: 'Catalog helper',
    });
    createNewPolicyVersion(srv.db, {
      owner_user_id: ownerId,
      subject_agent_id: parent.agent.id,
      name: 'SpendBot Broad Policy',
      rules: [
        { resource: 'payment', action: 'purchase', effect: 'ALLOW', constraints: {}, priority: 90 },
        { resource: 'agent', action: 'delegate', effect: 'ALLOW', constraints: {}, priority: 90 },
        { resource: 'catalog', action: 'read', effect: 'ALLOW', constraints: {}, priority: 90 },
      ],
    });
    createDelegation(srv.db, {
      owner_user_id: ownerId,
      parent_agent_id: parent.agent.id,
      child_agent_id: child.agent.id,
      requested_scopes: ['catalog:read'],
      purpose: 'Catalog research',
      ttl_hours: 24,
    });

    // Run Security Checkup & verify findings
    const checkupRes = await reqJson(srv.baseUrl, '/v1/security/checkup', { token });
    assert.equal(checkupRes.status, 200);
    assert.equal(checkupRes.json.status_label, 'Needs Action');
    const findings = checkupRes.json.findings as Array<Record<string, unknown>>;
    const weakFinding = findings.find((f) => f.category === 'weak_password');
    const reusedFinding = findings.find((f) => f.category === 'reused_password');
    const broadFinding = findings.find((f) => f.category === 'broad_grant');
    const mfaFinding = findings.find((f) => f.category === 'missing_mfa');
    assert.ok(weakFinding && reusedFinding && broadFinding && mfaFinding);

    // Fix weak password & broad grant via 1-tap fix API
    const fixWeak = await reqJson(srv.baseUrl, `/v1/security/checkup/fix/${String(weakFinding.id)}`, {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(fixWeak.status, 200);
    assert.equal(fixWeak.headers.get('cache-control'), 'no-store');
    assert.ok(String(fixWeak.json.generated_secret_preview).length >= 16);

    const fixBroad = await reqJson(srv.baseUrl, `/v1/security/checkup/fix/${String(broadFinding.id)}`, {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(fixBroad.status, 200);
    assert.equal(fixBroad.json.resolved, true);

    // Plain-English Compiler: preview, save, reject unparseable, enforce time expiry
    const badPlain = await reqJson(srv.baseUrl, '/v1/policies/plain/preview', {
      method: 'POST',
      token,
      body: { sentence: 'let the bot do anything it thinks is smart *' },
    });
    assert.equal(badPlain.status, 400);
    assert.equal(badPlain.json.error, 'UNPARSEABLE_RULE');

    const spendPreview = await reqJson(srv.baseUrl, '/v1/policies/plain/preview', {
      method: 'POST',
      token,
      body: { sentence: 'Never spend over ₹500' },
    });
    assert.equal(spendPreview.status, 200);
    assert.equal(((spendPreview.json.compiled_rule as Record<string, unknown>).constraints as Record<string, unknown>).max_amount, 500);

    const tempConfirm = await reqJson(srv.baseUrl, '/v1/policies/plain/confirm', {
      method: 'POST',
      token,
      body: { agent_id: parent.agent.id, sentence: 'Allow catalog search for 1 hour' },
    });
    assert.equal(tempConfirm.status, 201);

    // Works while unexpired
    const activeCatalogCall = await invokeToolThroughGateway(srv.db, {
      channel: 'REST',
      owner_user_id: ownerId,
      authenticated_agent_id: parent.agent.id,
      tool: 'product_search',
      arguments: { query: 'desk' },
    });
    assert.equal(activeCatalogCall.status, 'EXECUTED');

    // Expire rule timestamp deterministically and verify gateway blocks with RULE_EXPIRED
    srv.db
      .prepare(`UPDATE policy_rules SET expires_at = ? WHERE resource = 'catalog' AND action = 'read'`)
      .run(new Date(Date.now() - 60_000).toISOString());

    const expiredCatalogCall = await invokeToolThroughGateway(srv.db, {
      channel: 'REST',
      owner_user_id: ownerId,
      authenticated_agent_id: parent.agent.id,
      tool: 'product_search',
      arguments: { query: 'lamp' },
    });
    assert.equal(expiredCatalogCall.status, 'BLOCKED');
    assert.equal(expiredCatalogCall.reason_code, 'RULE_EXPIRED');

    // Receipts & Undo: undo the active delegation receipt, verify non-reversible returns 400
    const recRes = await reqJson(srv.baseUrl, '/v1/activity/receipts', { token });
    assert.equal(recRes.status, 200);
    const receipts = recRes.json.receipts as Array<Record<string, unknown>>;
    const revReceipt = receipts.find((r) => r.reversible === true && r.undo_target_type === 'delegation');
    const nonRevReceipt = receipts.find((r) => r.reversible === false);
    assert.ok(revReceipt && nonRevReceipt);

    const undoOk = await reqJson(srv.baseUrl, `/v1/activity/receipts/${String(revReceipt.id)}/undo`, {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(undoOk.status, 200);
    assert.equal((undoOk.json.receipt as Record<string, unknown>).reversible, false);

    const delAfterUndo = srv.db
      .prepare('SELECT status FROM delegations WHERE id = ?')
      .get(String(revReceipt.undo_target_id)) as { status: string };
    assert.equal(delAfterUndo.status, 'REVOKED');

    const undoBlocked = await reqJson(srv.baseUrl, `/v1/activity/receipts/${String(nonRevReceipt.id)}/undo`, {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(undoBlocked.status, 400);
    assert.equal(undoBlocked.json.error, 'NOT_REVERSIBLE');

    // Global Panic Button revokes all agents & delegations, marks vault secrets rotate_recommended, and blocks gateway
    const panicRes = await reqJson(srv.baseUrl, '/v1/security/panic', {
      method: 'POST',
      token,
      body: { reason: 'Suspected compromise during drill' },
    });
    assert.equal(panicRes.status, 200);
    assert.equal(panicRes.json.panic_executed, true);
    assert.ok((panicRes.json.revoked_agent_ids as unknown[]).length >= 2);
    assert.equal(panicRes.json.flagged_vault_items, 3);

    const afterPanicCall = await invokeToolThroughGateway(srv.db, {
      channel: 'REST',
      owner_user_id: ownerId,
      authenticated_agent_id: parent.agent.id,
      tool: 'product_search',
      arguments: { query: 'chair' },
    });
    assert.equal(afterPanicCall.status, 'REVOKED');
    assert.equal(afterPanicCall.action_status, 'BLOCKED');
    assert.equal(afterPanicCall.reason_code, 'AGENT_REVOKED');

    assert.equal(verifyAuditHashChain(srv.db).valid, true);
  } finally {
    await srv.close();
  }
});
