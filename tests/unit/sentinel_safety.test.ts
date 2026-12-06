import test from 'node:test';
import assert from 'node:assert/strict';
import { createDatabase, ensureOwnerWorkspaceProvisioned, seedDatabase } from '../../server/db/database';
import {
  canConsumeDailyBudget,
  canQueueBlockInvestigation,
  containsOrLeaksSecret,
  getDailyModelBudgetStatus,
  isAllowedMemorySource,
  isKillSwitchActive,
  isPrivateOrBlockedAddress,
  isSentinelSelfModification,
  scrubSecretValues,
  setGlobalKillSwitch,
  validateReportCitations,
} from '../../server/ai/safetyRules';

test('Sentinel Memory source allowlist allows only trusted sources and rejects untrusted web sources', () => {
  assert.equal(isAllowedMemorySource('user'), true);
  assert.equal(isAllowedMemorySource('sentinel_verified'), true);
  assert.equal(isAllowedMemorySource('patrol'), true);

  assert.equal(isAllowedMemorySource('web_page'), false);
  assert.equal(isAllowedMemorySource('untrusted_fetch'), false);
  assert.equal(isAllowedMemorySource('shopbot'), false);
  assert.equal(isAllowedMemorySource(''), false);
});

test('Sentinel self-modification guard blocks self policy changes, pause, revoke, and self-approval', () => {
  assert.equal(
    isSentinelSelfModification('agt_sentinel', 'change_policy', { agent_id: 'agt_sentinel' }),
    true
  );
  assert.equal(
    isSentinelSelfModification('agt_sentinel_usr_1', 'pause_agent', { agent_id: 'agt_sentinel_usr_1' }),
    true
  );
  assert.equal(
    isSentinelSelfModification('agt_sentinel', 'revoke_agent', { subject_agent_id: 'agt_sentinel_alex' }),
    true
  );
  assert.equal(
    isSentinelSelfModification('agt_sentinel', 'change_policy', { agent_id: 'agt_shopbot' }),
    false
  );
  // Approver cannot equal actor
  assert.equal(
    isSentinelSelfModification('agt_shopbot', 'purchase_simulated', {}, 'agt_shopbot'),
    true
  );
});

test('Secret scrubbing recursively redacts canary secrets and detects leaks', () => {
  const CANARY = 'VAULT_CANARY_88412_TOKEN';
  const payload = {
    note: `Attempted login using ${CANARY} against demo-bank`,
    nested: ['ok', { leaked: `bearer:${CANARY}` }],
    count: 3,
  };
  assert.equal(containsOrLeaksSecret(JSON.stringify(payload), [CANARY]), true);
  const scrubbed = scrubSecretValues(payload, [CANARY]);
  const serialized = JSON.stringify(scrubbed);
  assert.equal(serialized.includes(CANARY), false);
  assert.equal(containsOrLeaksSecret(serialized, [CANARY]), false);
  assert.equal(serialized.includes('[REDACTED_SECRET]'), true);
});

test('SSRF private/internal host block rejects loopback, RFC1918, metadata, and allows public targets', () => {
  const blocked = [
    '',
    'localhost',
    'api.localhost',
    'service.internal',
    'printer.local',
    'metadata.google.internal',
    '169.254.169.254',
    '127.0.0.1',
    '10.0.0.5',
    '172.16.4.10',
    '192.168.1.1',
    '100.64.0.1',
    '::1',
    '::ffff:127.0.0.1',
    'fe80::1',
  ];
  for (const host of blocked) {
    assert.equal(isPrivateOrBlockedAddress(host), true, `Expected ${host} to be blocked`);
  }

  const allowed = ['example.com', '1.1.1.1', '8.8.8.8', 'news.ycombinator.com'];
  for (const host of allowed) {
    assert.equal(isPrivateOrBlockedAddress(host), false, `Expected ${host} to be allowed`);
  }
});

test('Report citation validator rejects missing or fabricated step IDs and accepts real step IDs', () => {
  const validSteps = new Set(['st_real_1', 'st_real_2']);

  const missingCite = validateReportCitations(
    [{ title: 'Finding 1', detail: 'Weak password', severity: 'high', evidence_step_ids: [] }],
    validSteps
  );
  assert.equal(missingCite.ok, false);

  const forgedCite = validateReportCitations(
    [{ title: 'Finding 2', detail: 'Suspicious domain', severity: 'medium', evidence_step_ids: ['st_fake_99'] }],
    validSteps
  );
  assert.equal(forgedCite.ok, false);

  const validCite = validateReportCitations(
    [{ title: 'Finding 3', detail: 'Verified check', severity: 'info', evidence_step_ids: ['st_real_1'] }],
    validSteps
  );
  assert.equal(validCite.ok, true);
});

test('Kill switch, daily model budget, and 1-per-hour gateway_block rate limiter persist in DB', () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  ensureOwnerWorkspaceProvisioned(db, 'usr_alex');

  assert.equal(isKillSwitchActive(db), false);
  setGlobalKillSwitch(db, true);
  assert.equal(isKillSwitchActive(db), true);
  setGlobalKillSwitch(db, false);
  assert.equal(isKillSwitchActive(db), false);

  const b1 = canConsumeDailyBudget(db, 'usr_alex', 2);
  assert.equal(b1.allowed, true);
  assert.equal(b1.calls_used, 1);

  const b2 = canConsumeDailyBudget(db, 'usr_alex', 2);
  assert.equal(b2.allowed, true);
  assert.equal(b2.calls_used, 2);

  const b3 = canConsumeDailyBudget(db, 'usr_alex', 2);
  assert.equal(b3.allowed, false);
  assert.equal(getDailyModelBudgetStatus(db, 'usr_alex').remaining, 0);

  // First gateway_block auto investigation allowed for agt_shopbot; second within 1h denied
  assert.equal(canQueueBlockInvestigation(db, 'usr_alex', 'agt_shopbot', Date.now()), true);
  const nowIso = new Date().toISOString();
  db.prepare(
    `INSERT INTO sentinel_runs (
      id, owner_user_id, goal, trigger_type, status, model_used,
      model_turns_used, tool_calls_used, stop_requested, created_at, updated_at
    ) VALUES (?, ?, ?, 'gateway_block', 'done', NULL, 0, 0, 0, ?, ?)`
  ).run('run_blk_1', 'usr_alex', 'Investigate block on agt_shopbot', nowIso, nowIso);

  assert.equal(canQueueBlockInvestigation(db, 'usr_alex', 'agt_shopbot', Date.now()), false);
  // Another agent is still permitted
  assert.equal(canQueueBlockInvestigation(db, 'usr_alex', 'agt_other', Date.now()), true);

  db.close();
});
