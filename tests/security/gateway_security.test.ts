import test from 'node:test';
import assert from 'node:assert/strict';
import { runCoreTestMatrixSuite } from '../../server/services/testMatrixRunner';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { verifyAuditHashChain } from '../../server/services/auditService';
import { invokeToolThroughGateway } from '../../server/services/gatewayService';
import { runBoundedOrchestratorTask } from '../../server/services/orchestratorService';

test('All 12 Blueprint Core Test Matrix scenarios (T1-T12) pass deterministically', async () => {
  const report = await runCoreTestMatrixSuite();
  for (const s of report.scenarios) {
    assert.equal(s.passed, true, `Scenario ${s.id} (${s.name}) failed: ${s.actual} — ${s.detail}`);
  }
  assert.equal(report.passed_count, 12);
  assert.equal(report.all_passed, true);
});

test('Bounded orchestrator handles multi-step tasks and never overrides deterministic DENY', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  const task = await runBoundedOrchestratorTask(db, {
    owner_user_id: 'usr_alex',
    agent_id: 'agt_shopping_parent',
    goal: 'Search desks and attempt forbidden email read',
    custom_steps: [
      { tool: 'product_search', rationale: 'Search catalogue', arguments: { query: 'desk' } },
      { tool: 'personal_data_read', rationale: 'Attempt forbidden email read', arguments: { record_type: 'email' } },
    ],
  });

  assert.equal(task.steps_executed, 2);
  assert.equal(task.trace[0].status, 'EXECUTED');
  assert.equal(task.trace[1].status, 'BLOCKED');
  assert.equal(task.status, 'PARTIALLY_COMPLETED');

  const chain = verifyAuditHashChain(db);
  assert.equal(chain.valid, true);
  db.close();
});

import { runSecurityLabScenario } from '../../server/services/securityLabService';

test('Server-side cart recomputation prevents client amount tampering', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  // Even if someone passes an extra amount field in arguments, schema validation rejects it
  const tampered = await invokeToolThroughGateway(db, {
    authenticated_agent_id: 'agt_shopping_parent',
    owner_user_id: 'usr_alex',
    tool: 'purchase_simulated',
    arguments: { cart_id: 'cart_over_limit_5000', amount_override: 10 },
    channel: 'REST',
  });
  assert.equal(tampered.status, 'BLOCKED');
  assert.equal(tampered.reason_code, 'SCHEMA_VALIDATION_FAILED');
  db.close();
});

test('Audit hash-chain recomputation detects direct database tampering', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  await invokeToolThroughGateway(db, {
    authenticated_agent_id: 'agt_product_research',
    owner_user_id: 'usr_alex',
    tool: 'product_search',
    arguments: { query: 'desk' },
    channel: 'REST',
  });

  const before = verifyAuditHashChain(db);
  assert.equal(before.valid, true);
  assert.equal(before.hashes_recomputed >= 2, true);

  // Simulate post-write tampering of an audit row's decision field without breaking link hashes
  db.prepare(`UPDATE audit_events SET decision = 'BLOCKED' WHERE seq = 2`).run();

  const after = verifyAuditHashChain(db);
  assert.equal(after.valid, false);
  assert.ok(after.broken_event_id);
  assert.match(after.failure_reason ?? '', /SHA-256 content digest mismatch/);
  db.close();
});

test('Live Security Lab Scenarios A-F execute real backend enforcement & 9-stage lifecycle traces', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);

  const f = await runSecurityLabScenario(db, 'usr_alex', 'F');
  assert.equal(f.decision_badge, 'ALLOW');
  assert.equal(f.lifecycle_trace.length, 9);
  assert.equal(f.audit_chain_valid, true);

  const a = await runSecurityLabScenario(db, 'usr_alex', 'A');
  assert.equal(a.decision_badge, 'DENY');
  assert.equal(a.reason_code, 'DELEGATION_SCOPE_EXCEEDED');

  const b = await runSecurityLabScenario(db, 'usr_alex', 'B');
  assert.equal(b.decision_badge, 'DENY');
  assert.equal(b.reason_code, 'DELEGATION_SCOPE_EXCEEDED');

  const c = await runSecurityLabScenario(db, 'usr_alex', 'C');
  assert.equal(c.decision_badge, 'DENY');
  assert.equal(c.reason_code, 'LIMIT_EXCEEDED');

  const cApp = await runSecurityLabScenario(db, 'usr_alex', 'C_APPROVAL');
  assert.equal(cApp.decision_badge, 'APPROVAL_REQUIRED');
  assert.equal(cApp.reason_code, 'APPROVAL_REQUIRED_THRESHOLD');

  const d = await runSecurityLabScenario(db, 'usr_alex', 'D');
  assert.equal(d.decision_badge, 'DENY');
  assert.equal(d.gateway_response?.risk_flags.includes('PROMPT_INJECTION_SIGNATURE'), true);

  const e = await runSecurityLabScenario(db, 'usr_alex', 'E');
  assert.equal(e.decision_badge, 'DENY');
  assert.equal(e.reason_code, 'AGENT_REVOKED');
  assert.equal(e.audit_chain_valid, true);

  db.close();
});

