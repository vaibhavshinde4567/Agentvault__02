import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { computeAgentHealthStatus } from '../../server/services/monitoringUxService';
import { registerAgent, transitionAgentStatus, getOwnerAgent } from '../../server/services/identityService';
import { createMonitoringAlert } from '../../server/services/monitoringService';
import { invokeToolThroughGateway } from '../../server/services/gatewayService';

async function startTestServer() {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  const app = express();
  app.use(express.json({ limit: '128kb' }));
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
    },
  };
}

async function reqJson(
  baseUrl: string,
  path: string,
  options: { method?: string; token?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  const resp = await fetch(`${baseUrl}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const json = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: resp.status, json };
}

test('Dashboard overview numbers match direct SQL queries without discrepancies', async () => {
  const srv = await startTestServer();
  try {
    const alexSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    const alexToken = String(alexSession.json.access_token);

    const overviewRes = await reqJson(srv.baseUrl, '/v1/dashboard/overview', { token: alexToken });
    assert.equal(overviewRes.status, 200);
    const counts = overviewRes.json.counts as Record<string, number>;

    const sqlAgentsTotal = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM agents WHERE owner_user_id = 'usr_alex'`).get() as { cnt: number }).cnt;
    const sqlAgentsActive = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM agents WHERE owner_user_id = 'usr_alex' AND status = 'ACTIVE'`).get() as { cnt: number }).cnt;
    const sqlAgentsRevoked = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM agents WHERE owner_user_id = 'usr_alex' AND status = 'REVOKED'`).get() as { cnt: number }).cnt;
    const sqlAgentsInactive = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM agents WHERE owner_user_id = 'usr_alex' AND status IN ('SUSPENDED', 'PENDING')`).get() as { cnt: number }).cnt;
    const sqlBlockedCalls = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = 'usr_alex' AND decision IN ('BLOCKED', 'REVOKED')`).get() as { cnt: number }).cnt;
    const sqlExecutedCalls = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = 'usr_alex' AND decision IN ('ALLOWED', 'EXECUTED')`).get() as { cnt: number }).cnt;
    const sqlApprovalReq = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = 'usr_alex' AND decision = 'APPROVAL_REQUIRED'`).get() as { cnt: number }).cnt;
    const sqlPendingApprovals = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM approvals WHERE owner_user_id = 'usr_alex' AND decision = 'PENDING'`).get() as { cnt: number }).cnt;
    const sqlAlerts = (srv.db.prepare(`SELECT COUNT(*) as cnt FROM monitoring_alerts WHERE owner_user_id = 'usr_alex' AND acknowledged = 0`).get() as { cnt: number }).cnt;
    const sqlSpend = (srv.db.prepare(`SELECT COALESCE(SUM(amount), 0) as total FROM spend_ledger WHERE owner_user_id = 'usr_alex' AND state = 'COMMITTED'`).get() as { total: number }).total;

    assert.equal(counts.total_agents, sqlAgentsTotal);
    assert.equal(counts.active_agents, sqlAgentsActive);
    assert.equal(counts.revoked_agents, sqlAgentsRevoked);
    assert.equal(counts.inactive_agents, sqlAgentsInactive);
    assert.equal(counts.blocked_calls, sqlBlockedCalls);
    assert.equal(counts.executed_calls, sqlExecutedCalls);
    assert.equal(counts.approval_required_calls, sqlApprovalReq);
    assert.equal(counts.pending_approvals, sqlPendingApprovals);
    assert.equal(counts.security_alerts, sqlAlerts);
    assert.equal(counts.committed_spend_inr, sqlSpend);
  } finally {
    await srv.close();
  }
});

test('Agent health computation transitions deterministically across Healthy, Needs Attention, Restricted, Suspended', async () => {
  const db = createDatabase(':memory:');
  seedDatabase(db);
  try {
    const reg = registerAgent(db, {
      owner_user_id: 'usr_alex',
      name: 'HealthCheckBot',
      purpose: 'Test health state transitions',
      ttl_hours: 720,
    });
    const healthy = computeAgentHealthStatus(db, 'usr_alex', reg.agent);
    assert.equal(healthy.health_status, 'Healthy');

    // Low/Medium alert triggers Needs Attention
    createMonitoringAlert(db, {
      owner_user_id: 'usr_alex',
      agent_id: reg.agent.id,
      severity: 'MEDIUM',
      alert_type: 'POLICY_DENIED',
      message: 'Blocked unauthorized read attempt',
    });
    const needsAttn = computeAgentHealthStatus(db, 'usr_alex', reg.agent);
    assert.equal(needsAttn.health_status, 'Needs Attention');

    // High alert triggers Restricted
    createMonitoringAlert(db, {
      owner_user_id: 'usr_alex',
      agent_id: reg.agent.id,
      severity: 'HIGH',
      alert_type: 'PROMPT_INJECTION_SIGNATURE',
      message: 'Injection attempt detected',
    });
    const restricted = computeAgentHealthStatus(db, 'usr_alex', reg.agent);
    assert.equal(restricted.health_status, 'Restricted');

    // Suspending transitions health to Suspended
    transitionAgentStatus(db, 'usr_alex', reg.agent.id, 'SUSPENDED');
    const pausedAgent = getOwnerAgent(db, 'usr_alex', reg.agent.id)!;
    const suspended = computeAgentHealthStatus(db, 'usr_alex', pausedAgent);
    assert.equal(suspended.health_status, 'Suspended');
  } finally {
    db.close();
  }
});

test('Timeline, incidents, and platform status endpoints require auth, filter cleanly, and isolate tenants', async () => {
  const srv = await startTestServer();
  try {
    // Unauthenticated rejected
    assert.equal((await reqJson(srv.baseUrl, '/v1/activity/timeline')).status, 401);
    assert.equal((await reqJson(srv.baseUrl, '/v1/incidents')).status, 401);
    assert.equal((await reqJson(srv.baseUrl, '/v1/platform/status')).status, 401);

    const alexSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    const alexToken = String(alexSession.json.access_token);

    const blairSession = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_blair' },
    });
    const blairToken = String(blairSession.json.access_token);

    // Trigger a genuine blocked gateway event so blocked timeline filter has an entry
    await invokeToolThroughGateway(srv.db, {
      authenticated_agent_id: 'agt_product_research',
      owner_user_id: 'usr_alex',
      tool: 'personal_data_read',
      arguments: { record_type: 'email' },
      channel: 'REST',
    });

    // Filter timeline by blocked status
    const blockedRes = await reqJson(srv.baseUrl, '/v1/activity/timeline?status=blocked&limit=20', { token: alexToken });
    assert.equal(blockedRes.status, 200);
    const blockedItems = blockedRes.json.timeline as Array<{ status: string }>;
    assert.ok(Array.isArray(blockedItems) && blockedItems.length >= 1);
    assert.ok(blockedItems.every((i) => i.status === 'blocked'));

    // Incidents endpoint returns plain-language cards
    const incRes = await reqJson(srv.baseUrl, '/v1/incidents', { token: alexToken });
    assert.equal(incRes.status, 200);
    const incItems = incRes.json.incidents as Array<{ plain_summary: string; gateway_decision: string }>;
    assert.ok(Array.isArray(incItems) && incItems.length >= 1);
    assert.ok(incItems[0].plain_summary.length > 10);

    // Blair must not see Alex's agents in Blair's timeline
    const blairTimeline = await reqJson(srv.baseUrl, '/v1/activity/timeline?agent_id=agt_shopping_parent', {
      token: blairToken,
    });
    assert.equal(blairTimeline.status, 200);
    assert.equal((blairTimeline.json.timeline as unknown[]).length, 0);

    // Platform status truthfully reports unconfigured optional keys cleanly without throwing
    const statusRes = await reqJson(srv.baseUrl, '/v1/platform/status', { token: alexToken });
    assert.equal(statusRes.status, 200);
    const components = statusRes.json.components as Array<{ id: string; state: string }>;
    assert.ok(Array.isArray(components) && components.length === 5);
    assert.ok(components.some((c) => c.id === 'database' && c.state === 'operational'));
    assert.ok(components.some((c) => c.id === 'runtime_protection' && c.state === 'operational'));
  } finally {
    await srv.close();
  }
});
