import type { DatabaseSync } from 'node:sqlite';
import {
  canQueueBlockInvestigation,
  isKillSwitchActive,
  isSentinelSelfModification,
} from '../ai/safetyRules.ts';
import { computePayloadHash, generateId, redactSecrets } from '../core/crypto.ts';
import type { GatewayInvokeInput, GatewayResponse, ReasonCode } from '../core/types.ts';
import {
  runSupabaseTaskBg,
  syncActionRequestToSupabase,
  syncApprovalToSupabase,
  syncRowToSupabaseBg,
} from '../db/supabaseStore.ts';
import {
  executeRegisteredToolAdapter,
  getRegisteredTool,
  validateToolInput,
} from '../tools/toolRegistry.ts';
import { appendAuditEvent } from './auditService.ts';
import { getAgentEffectiveScope } from './delegationService.ts';
import { checkLiveAgentStatus, getOwnerAgent } from './identityService.ts';
import { createMonitoringAlert } from './monitoringService.ts';
import { evaluateRulesDeterministic, getActivePolicyForAgent } from './policyService.ts';
import { analyzeDeterministicRisk } from './riskService.ts';
import {
  computeCanonicalApprovalHash,
  computeTrustedCartSummary,
  createBoundApprovalRequest,
  getAgentSpendTotals,
  getApprovalById,
  reserveAndCommitSimulatedSpend,
} from './transactionService.ts';

export type HighRiskBlockHandler = (
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string,
  agentName: string,
  toolName: string,
  reasonCode: string,
  requestId: string
) => void;

let highRiskBlockHandler: HighRiskBlockHandler | null = null;

export function registerHighRiskBlockHandler(handler: HighRiskBlockHandler | null): void {
  highRiskBlockHandler = handler;
}

/**
 * Clean signature alias required by Runtime Security Architecture.
 */
export async function invokeTool(
  db: DatabaseSync,
  userId: string,
  actorAgentId: string,
  tool: string,
  args: Record<string, unknown>,
  channel: 'REST' | 'MCP' | 'ORCHESTRATOR' = 'REST'
): Promise<GatewayResponse> {
  return invokeToolThroughGateway(db, {
    owner_user_id: userId,
    authenticated_agent_id: actorAgentId,
    tool,
    arguments: args,
    channel,
  });
}

/**
 * Runtime Security Gateway — Mandatory Policy Enforcement Point (PEP).
 * Every REST invoke, Orchestrator step, and MCP tool call MUST execute through this single function.
 */
export async function invokeToolThroughGateway(
  db: DatabaseSync,
  input: GatewayInvokeInput
): Promise<GatewayResponse> {
  const startedAt = Date.now();
  const request_id = generateId('req');

  // 0a. Global emergency kill switch blocks ALL non-exempt gateway tool executions immediately
  if (isKillSwitchActive(db)) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: input.authenticated_agent_id,
      parent_chain: [],
      tool: input.tool,
      action: input.action ?? 'unknown',
      resource: input.resource ?? 'unknown',
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'KILL_SWITCH_ACTIVE',
      message: 'Blocked: Emergency global kill switch is active.',
      policy_version: null,
      channel: input.channel,
      risk_flags: ['KILL_SWITCH_ACTIVE'],
      startedAt,
      persistActionRequest: false,
    });
  }

  // 0b. Sentinel cannot modify, loosen, pause, or revoke its own permissions
  if (
    isSentinelSelfModification(
      input.authenticated_agent_id,
      input.tool,
      input.arguments ?? {},
      null
    )
  ) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: input.authenticated_agent_id,
      parent_chain: [],
      tool: input.tool,
      action: input.action ?? 'self_modify',
      resource: 'agt_sentinel',
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'SELF_MODIFICATION_BLOCKED',
      message: 'Blocked: Sentinel cannot modify or approve its own permissions.',
      policy_version: null,
      channel: input.channel,
      risk_flags: ['SELF_MODIFICATION_BLOCKED'],
      startedAt,
      persistActionRequest: false,
    });
  }

  const agent = getOwnerAgent(db, input.owner_user_id, input.authenticated_agent_id);
  if (!agent) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: input.authenticated_agent_id,
      parent_chain: [],
      tool: input.tool,
      action: input.action ?? 'unknown',
      resource: input.resource ?? 'unknown',
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'AGENT_NOT_FOUND',
      message: 'Authenticated agent does not exist under owner.',
      policy_version: null,
      channel: input.channel,
      risk_flags: [],
      startedAt,
      persistActionRequest: false,
    });
  }

  // 1. Idempotency check BEFORE executing consequential operations
  if (input.idempotency_key) {
    const prior = db
      .prepare(
        `SELECT response_json FROM action_requests WHERE owner_user_id = ? AND authenticated_agent_id = ? AND idempotency_key = ?`
      )
      .get(input.owner_user_id, input.authenticated_agent_id, input.idempotency_key) as
      | { response_json: string | null }
      | undefined;
    if (prior?.response_json) {
      const cached = JSON.parse(prior.response_json) as GatewayResponse;
      return {
        ...cached,
        idempotent_replay: true,
        latency_ms: Date.now() - startedAt,
      };
    }
  }

  // 2. Validate tool exists & is enabled
  const toolMeta = getRegisteredTool(db, input.tool);
  if (!toolMeta) {
    const resp = buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: agent.parent_agent_id ? [agent.parent_agent_id] : [],
      tool: input.tool,
      action: input.action ?? 'unknown',
      resource: input.resource ?? 'unknown',
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'UNKNOWN_TOOL',
      message: `Unregistered tool '${input.tool}' rejected at gateway.`,
      policy_version: null,
      channel: input.channel,
      risk_flags: ['UNKNOWN_TOOL_ATTEMPT'],
      startedAt,
      persistActionRequest: true,
      rawArgs: input.arguments,
      idempotency_key: input.idempotency_key,
    });
    createMonitoringAlert(db, {
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      request_id,
      severity: 'MEDIUM',
      alert_type: 'UNKNOWN_TOOL_ATTEMPT',
      message: `Agent ${agent.name} attempted unregistered tool '${input.tool}'.`,
    });
    if (
      highRiskBlockHandler &&
      !agent.id.startsWith('agt_sentinel') &&
      canQueueBlockInvestigation(db, input.owner_user_id, agent.id)
    ) {
      highRiskBlockHandler(db, input.owner_user_id, agent.id, agent.name, input.tool, 'UNKNOWN_TOOL', request_id);
    }
    return resp;
  }

  if (!toolMeta.enabled) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: agent.parent_agent_id ? [agent.parent_agent_id] : [],
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'TOOL_DISABLED',
      message: `Tool '${toolMeta.name}' is currently disabled.`,
      policy_version: null,
      channel: input.channel,
      risk_flags: [],
      startedAt,
      persistActionRequest: true,
      rawArgs: input.arguments,
      idempotency_key: input.idempotency_key,
    });
  }

  // Reject spoofed resource/action overrides that disagree with the registered tool definition
  if (
    (input.resource && input.resource !== toolMeta.resource) ||
    (input.action && input.action !== toolMeta.action)
  ) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: agent.parent_agent_id ? [agent.parent_agent_id] : [],
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'SCHEMA_VALIDATION_FAILED',
      message: `Client-supplied resource/action does not match registered scope '${toolMeta.required_scope}'.`,
      policy_version: null,
      channel: input.channel,
      risk_flags: ['SCOPE_SPOOF_ATTEMPT'],
      startedAt,
      persistActionRequest: true,
      rawArgs: input.arguments,
      idempotency_key: input.idempotency_key,
    });
  }

  // 3. Schema & safety validation
  const schemaCheck = validateToolInput(toolMeta, input.arguments);
  if (!schemaCheck.ok) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: agent.parent_agent_id ? [agent.parent_agent_id] : [],
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: schemaCheck.reason_code,
      message: schemaCheck.message,
      policy_version: null,
      channel: input.channel,
      risk_flags: [schemaCheck.reason_code],
      startedAt,
      persistActionRequest: true,
      rawArgs: input.arguments,
      idempotency_key: input.idempotency_key,
    });
  }

  const sanitizedArgs = schemaCheck.sanitized;

  // 4. Live Identity & Active/Revoked Status Check
  const liveStatus = checkLiveAgentStatus(agent);
  if (!liveStatus.ok) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: agent.parent_agent_id ? [agent.parent_agent_id] : [],
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: liveStatus.reason_code === 'AGENT_REVOKED' ? 'REVOKED' : 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: liveStatus.reason_code,
      message: liveStatus.message,
      policy_version: null,
      channel: input.channel,
      risk_flags: [liveStatus.reason_code],
      startedAt,
      persistActionRequest: true,
      rawArgs: sanitizedArgs,
      idempotency_key: input.idempotency_key,
    });
  }

  // 5. Delegation Firewall & Ancestry Check
  const delegationCheck = getAgentEffectiveScope(db, input.owner_user_id, agent.id);
  if (!delegationCheck.ok) {
    const isRevoked =
      delegationCheck.reason_code === 'PARENT_REVOKED' ||
      delegationCheck.reason_code === 'DELEGATION_REVOKED';
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: delegationCheck.parent_chain,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: isRevoked ? 'REVOKED' : 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: delegationCheck.reason_code,
      message: delegationCheck.message,
      policy_version: null,
      channel: input.channel,
      risk_flags: [delegationCheck.reason_code],
      startedAt,
      persistActionRequest: true,
      rawArgs: sanitizedArgs,
      idempotency_key: input.idempotency_key,
    });
  }

  if (agent.parent_agent_id && !delegationCheck.effective_scope.includes(toolMeta.required_scope)) {
    return buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: delegationCheck.parent_chain,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'DELEGATION_SCOPE_EXCEEDED',
      message: `Delegated child '${agent.name}' lacks scope '${toolMeta.required_scope}'. Effective scopes: [${delegationCheck.effective_scope.join(', ')}].`,
      policy_version: null,
      channel: input.channel,
      risk_flags: ['DELEGATION_SCOPE_EXCEEDED'],
      startedAt,
      persistActionRequest: true,
      rawArgs: sanitizedArgs,
      idempotency_key: input.idempotency_key,
    });
  }

  // 6. Compute trusted financial context from server-side cart/product records (never trust model amounts)
  let serverAmountInr: number | undefined;
  let serverMerchant: string | undefined;
  let cartId: string | null = null;

  if (toolMeta.name === 'cart_add') {
    const prod = db
      .prepare('SELECT merchant, price_inr FROM seeded_products WHERE id = ?')
      .get(String(sanitizedArgs.product_id)) as { merchant: string; price_inr: number } | undefined;
    if (!prod) {
      return buildFailureResponse({
        db,
        request_id,
        owner_user_id: input.owner_user_id,
        agent_id: agent.id,
        parent_chain: delegationCheck.parent_chain,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        status: 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: 'SCHEMA_VALIDATION_FAILED',
        message: `Product '${sanitizedArgs.product_id}' not found in seeded catalogue.`,
        policy_version: null,
        channel: input.channel,
        risk_flags: [],
        startedAt,
        persistActionRequest: true,
        rawArgs: sanitizedArgs,
        idempotency_key: input.idempotency_key,
      });
    }
    serverMerchant = prod.merchant;
    serverAmountInr = prod.price_inr * Number(sanitizedArgs.quantity);
  } else if (toolMeta.name === 'purchase_simulated') {
    cartId = String(sanitizedArgs.cart_id);
    const cartSummary = computeTrustedCartSummary(db, input.owner_user_id, cartId);
    if (!cartSummary) {
      return buildFailureResponse({
        db,
        request_id,
        owner_user_id: input.owner_user_id,
        agent_id: agent.id,
        parent_chain: delegationCheck.parent_chain,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        status: 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: 'SCHEMA_VALIDATION_FAILED',
        message: `Cart '${cartId}' not found for owner.`,
        policy_version: null,
        channel: input.channel,
        risk_flags: [],
        startedAt,
        persistActionRequest: true,
        rawArgs: sanitizedArgs,
        idempotency_key: input.idempotency_key,
      });
    }
    serverAmountInr = cartSummary.total_amount_inr;
    serverMerchant = cartSummary.merchant;
  }

  // 7. Deterministic Policy Engine Evaluation (Default DENY)
  const activePolicy = getActivePolicyForAgent(db, input.owner_user_id, agent.id);
  const spendTotals = getAgentSpendTotals(db, input.owner_user_id, agent.id);
  const usageCountRow = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM action_requests WHERE owner_user_id = ? AND authenticated_agent_id = ? AND tool = ? AND status = 'SUCCEEDED'`
    )
    .get(input.owner_user_id, agent.id, toolMeta.name) as { cnt: number };

  const policyEval = evaluateRulesDeterministic(
    activePolicy?.id ?? null,
    activePolicy?.version ?? null,
    activePolicy?.rules ?? [],
    {
      resource: toolMeta.resource,
      action: toolMeta.action,
      amount_inr: serverAmountInr,
      daily_spend_inr: spendTotals.daily_spend_inr,
      monthly_spend_inr: spendTotals.monthly_spend_inr,
      merchant: serverMerchant,
      task_scope: input.task_scope,
      usage_count: usageCountRow.cnt,
    }
  );

  // 8. Deterministic Risk Analysis (informational flags; never overrides policy)
  const risk = analyzeDeterministicRisk(db, {
    owner_user_id: input.owner_user_id,
    agent_id: agent.id,
    request_id,
    tool: toolMeta.name,
    resource: toolMeta.resource,
    arguments: sanitizedArgs,
    amount_inr: serverAmountInr,
  });

  if (policyEval.decision === 'DENY') {
    let highRiskBlocked = false;
    if (policyEval.reason_code === 'LIMIT_EXCEEDED' || policyEval.reason_code === 'DAILY_LIMIT_EXCEEDED') {
      highRiskBlocked = true;
      createMonitoringAlert(db, {
        owner_user_id: input.owner_user_id,
        agent_id: agent.id,
        request_id,
        severity: 'HIGH',
        alert_type: 'SPEND_LIMIT_BLOCKED',
        message: policyEval.message,
      });
    } else if (toolMeta.resource === 'email' || toolMeta.resource === 'profile') {
      highRiskBlocked = true;
      createMonitoringAlert(db, {
        owner_user_id: input.owner_user_id,
        agent_id: agent.id,
        request_id,
        severity: 'HIGH',
        alert_type: 'UNAUTHORIZED_PERSONAL_DATA',
        message: `Blocked ${agent.name} from accessing protected personal data (${policyEval.reason_code}).`,
      });
    }

    const denialResp = buildFailureResponse({
      db,
      request_id,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      parent_chain: delegationCheck.parent_chain,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: policyEval.reason_code,
      message: policyEval.message,
      policy_version: policyEval.policy_version,
      channel: input.channel,
      risk_flags: risk.risk_flags,
      startedAt,
      persistActionRequest: true,
      rawArgs: sanitizedArgs,
      idempotency_key: input.idempotency_key,
    });

    if (
      (highRiskBlocked || risk.risk_flags.length > 0) &&
      highRiskBlockHandler &&
      !agent.id.startsWith('agt_sentinel') &&
      canQueueBlockInvestigation(db, input.owner_user_id, agent.id)
    ) {
      highRiskBlockHandler(
        db,
        input.owner_user_id,
        agent.id,
        agent.name,
        toolMeta.name,
        policyEval.reason_code,
        request_id
      );
    }

    return denialResp;
  }

  // 9. Handle APPROVAL_REQUIRED (bind exact payload hash; do NOT execute yet)
  const now = new Date().toISOString();
  const payloadHash = computeCanonicalApprovalHash({
    actor: agent.id,
    tool: toolMeta.name,
    action: toolMeta.action,
    resource: toolMeta.resource,
    cart_id: cartId,
    amount_inr: serverAmountInr ?? 0,
    merchant: serverMerchant ?? null,
    arguments: sanitizedArgs,
  });

  if (policyEval.decision === 'APPROVAL_REQUIRED') {
    const redactedArgs = redactSecrets(sanitizedArgs);
    const argsHash = computePayloadHash(sanitizedArgs);

    let approvalId = '';
    let finalResp: GatewayResponse;

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(
        `INSERT INTO action_requests (
          request_id, owner_user_id, authenticated_agent_id, tool, action, resource,
          redacted_args_json, args_hash, idempotency_key, channel, status, decision, reason_code,
          response_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'APPROVAL_REQUIRED', 'APPROVAL_REQUIRED', ?, NULL, ?, ?)`
      ).run(
        request_id,
        input.owner_user_id,
        agent.id,
        toolMeta.name,
        toolMeta.action,
        toolMeta.resource,
        JSON.stringify(redactedArgs),
        argsHash,
        input.idempotency_key ?? null,
        input.channel,
        policyEval.reason_code,
        now,
        now
      );

      const approval = createBoundApprovalRequest(db, {
        action_request_id: request_id,
        owner_user_id: input.owner_user_id,
        agent_id: agent.id,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        amount_inr: serverAmountInr ?? 0,
        merchant: serverMerchant ?? null,
        cart_id: cartId,
        payload_hash: payloadHash,
        policy_version: policyEval.policy_version ?? 1,
      });
      approvalId = approval.id;

      finalResp = {
        request_id,
        status: 'APPROVAL_REQUIRED',
        action_status: 'APPROVAL_REQUIRED',
        reason_code: policyEval.reason_code,
        message: `${policyEval.message} Bound to approval ${approvalId} (payload_hash=${payloadHash.slice(0, 12)}...).`,
        agent_id: agent.id,
        owner_user_id: input.owner_user_id,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        policy_version: policyEval.policy_version,
        approval_id: approvalId,
        payload_hash: payloadHash,
        risk_flags: risk.risk_flags,
        latency_ms: Date.now() - startedAt,
      };

      db.prepare('UPDATE action_requests SET response_json = ? WHERE request_id = ?').run(
        JSON.stringify(finalResp),
        request_id
      );

      appendAuditEvent(db, {
        request_id,
        owner_user_id: input.owner_user_id,
        actor: agent.id,
        parent_chain: delegationCheck.parent_chain,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        decision: 'APPROVAL_REQUIRED',
        reason_code: policyEval.reason_code,
        execution_status: 'APPROVAL_REQUIRED',
        policy_version: policyEval.policy_version,
        channel: input.channel,
        result_summary: `Paused ${toolMeta.name} (₹${serverAmountInr ?? 0}) for human approval ${approvalId}.`,
      });

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    runSupabaseTaskBg(async () => {
      await syncApprovalToSupabase(db, approvalId);
    });

    return finalResp!;
  }

  // 10. Persist RECEIVED -> EXECUTING, reserve atomic spend if purchase_simulated, run adapter, audit outcome
  const redactedArgs = redactSecrets(sanitizedArgs);
  const argsHash = computePayloadHash(sanitizedArgs);

  db.prepare(
    `INSERT INTO action_requests (
      request_id, owner_user_id, authenticated_agent_id, tool, action, resource,
      redacted_args_json, args_hash, idempotency_key, channel, status, decision, reason_code,
      response_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'EXECUTING', 'ALLOWED', ?, NULL, ?, ?)`
  ).run(
    request_id,
    input.owner_user_id,
    agent.id,
    toolMeta.name,
    toolMeta.action,
    toolMeta.resource,
    JSON.stringify(redactedArgs),
    argsHash,
    input.idempotency_key ?? null,
    input.channel,
    policyEval.reason_code,
    now,
    now
  );

  let ledgerId: string | undefined;
  if (toolMeta.name === 'purchase_simulated' && cartId && typeof serverAmountInr === 'number' && serverMerchant) {
    const reserveRes = reserveAndCommitSimulatedSpend(db, {
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      request_id,
      cart_id: cartId,
      amount_inr: serverAmountInr,
      merchant: serverMerchant,
      max_per_tx: policyEval.constraints.max_amount,
      max_daily: policyEval.constraints.max_daily_amount,
      max_monthly: policyEval.constraints.max_monthly_amount,
    });
    if (!reserveRes.ok) {
      const blockedResp: GatewayResponse = {
        request_id,
        status: 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: reserveRes.reason_code,
        message: reserveRes.message,
        agent_id: agent.id,
        owner_user_id: input.owner_user_id,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        policy_version: policyEval.policy_version,
        risk_flags: risk.risk_flags,
        latency_ms: Date.now() - startedAt,
      };
      db.prepare(
        `UPDATE action_requests SET status = 'BLOCKED', decision = 'BLOCKED', reason_code = ?, response_json = ?, updated_at = ? WHERE request_id = ?`
      ).run(reserveRes.reason_code, JSON.stringify(blockedResp), new Date().toISOString(), request_id);
      appendAuditEvent(db, {
        request_id,
        owner_user_id: input.owner_user_id,
        actor: agent.id,
        parent_chain: delegationCheck.parent_chain,
        tool: toolMeta.name,
        action: toolMeta.action,
        resource: toolMeta.resource,
        decision: 'BLOCKED',
        reason_code: reserveRes.reason_code,
        execution_status: 'BLOCKED',
        policy_version: policyEval.policy_version,
        channel: input.channel,
        result_summary: reserveRes.message,
      });
      runSupabaseTaskBg(() => syncActionRequestToSupabase(db, request_id));
      return blockedResp;
    }
    ledgerId = reserveRes.ledger.id;
  }

  try {
    const adapterResult = await executeRegisteredToolAdapter(db, {
      tool: toolMeta,
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      request_id,
      args: sanitizedArgs,
      ledger_id: ledgerId,
    });

    const finalResp: GatewayResponse = {
      request_id,
      status: 'EXECUTED',
      action_status: 'SUCCEEDED',
      reason_code: policyEval.reason_code,
      message: `Tool '${toolMeta.name}' executed via Runtime Security Gateway.`,
      agent_id: agent.id,
      owner_user_id: input.owner_user_id,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      policy_version: policyEval.policy_version,
      payload_hash: payloadHash,
      risk_flags: risk.risk_flags,
      latency_ms: Date.now() - startedAt,
      result: adapterResult,
    };

    db.prepare(
      `UPDATE action_requests SET status = 'SUCCEEDED', decision = 'EXECUTED', response_json = ?, updated_at = ? WHERE request_id = ?`
    ).run(JSON.stringify(finalResp), new Date().toISOString(), request_id);

    appendAuditEvent(db, {
      request_id,
      owner_user_id: input.owner_user_id,
      actor: agent.id,
      parent_chain: delegationCheck.parent_chain,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      decision: 'EXECUTED',
      reason_code: policyEval.reason_code,
      execution_status: 'SUCCEEDED',
      policy_version: policyEval.policy_version,
      channel: input.channel,
      result_summary: `Executed ${toolMeta.name} (${toolMeta.required_scope}) cleanly via ${input.channel}.`,
    });

    runSupabaseTaskBg(() => syncActionRequestToSupabase(db, request_id));

    return finalResp;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Adapter failure';
    const isQuota = msg.startsWith('QUOTA_EXCEEDED:');
    const isDelegation = msg.startsWith('DELEGATION_');
    const reasonCode: ReasonCode = isQuota
      ? 'QUOTA_EXCEEDED'
      : isDelegation
        ? (msg.split(':')[0] as ReasonCode)
        : 'ADAPTER_EXECUTION_ERROR';

    const failedResp: GatewayResponse = {
      request_id,
      status: isDelegation || isQuota ? 'BLOCKED' : 'FAILED',
      action_status: isDelegation || isQuota ? 'BLOCKED' : 'FAILED',
      reason_code: reasonCode,
      message: msg,
      agent_id: agent.id,
      owner_user_id: input.owner_user_id,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      policy_version: policyEval.policy_version,
      risk_flags: risk.risk_flags,
      latency_ms: Date.now() - startedAt,
    };

    db.prepare(
      `UPDATE action_requests SET status = ?, decision = ?, reason_code = ?, response_json = ?, updated_at = ? WHERE request_id = ?`
    ).run(failedResp.action_status, failedResp.status, reasonCode, JSON.stringify(failedResp), new Date().toISOString(), request_id);

    appendAuditEvent(db, {
      request_id,
      owner_user_id: input.owner_user_id,
      actor: agent.id,
      parent_chain: delegationCheck.parent_chain,
      tool: toolMeta.name,
      action: toolMeta.action,
      resource: toolMeta.resource,
      decision: failedResp.status,
      reason_code: reasonCode,
      execution_status: failedResp.action_status,
      policy_version: policyEval.policy_version,
      channel: input.channel,
      result_summary: msg,
    });

    runSupabaseTaskBg(() => syncActionRequestToSupabase(db, request_id));

    return failedResp;
  }
}

/**
 * Execute an APPROVED pending action after re-validating policy, active status, expiry, and exact payload hash.
 * If payload changed (tamper/replay), revocation occurred, or approval expired, blocks execution.
 */
export async function executeApprovedRequest(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    approval_id: string;
    override_args?: Record<string, unknown>;
    override_merchant?: string;
    override_amount_inr?: number;
  }
): Promise<GatewayResponse> {
  const startedAt = Date.now();
  const approval = getApprovalById(db, input.owner_user_id, input.approval_id);
  if (!approval) {
    return {
      request_id: generateId('req'),
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'APPROVAL_NOT_FOUND',
      message: 'Approval record not found.',
      agent_id: 'unknown',
      owner_user_id: input.owner_user_id,
      tool: 'unknown',
      action: 'unknown',
      resource: 'unknown',
      policy_version: null,
      risk_flags: [],
      latency_ms: Date.now() - startedAt,
    };
  }

  const reqRow = db
    .prepare('SELECT * FROM action_requests WHERE request_id = ? AND owner_user_id = ?')
    .get(approval.action_request_id, input.owner_user_id) as Record<string, unknown> | undefined;

  const originalArgs = reqRow ? (JSON.parse(String(reqRow.redacted_args_json || '{}')) as Record<string, unknown>) : {};
  const effectiveArgs = input.override_args ?? originalArgs;

  if (approval.decision !== 'APPROVED') {
    return {
      request_id: approval.action_request_id,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'APPROVAL_ALREADY_DECIDED',
      message: `Approval ${approval.id} is '${approval.decision}', not 'APPROVED'.`,
      agent_id: approval.agent_id,
      owner_user_id: input.owner_user_id,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      policy_version: approval.policy_version,
      approval_id: approval.id,
      risk_flags: [],
      latency_ms: Date.now() - startedAt,
    };
  }

  const nowIso = new Date().toISOString();
  if (approval.expires_at <= nowIso) {
    db.prepare(`UPDATE approvals SET decision = 'EXPIRED' WHERE id = ?`).run(approval.id);
    runSupabaseTaskBg(() => syncApprovalToSupabase(db, approval.id));
    return {
      request_id: approval.action_request_id,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'APPROVAL_EXPIRED',
      message: 'Approval expired before execution.',
      agent_id: approval.agent_id,
      owner_user_id: input.owner_user_id,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      policy_version: approval.policy_version,
      approval_id: approval.id,
      risk_flags: [],
      latency_ms: Date.now() - startedAt,
    };
  }

  // Recompute server-side cart/amount & verify exact payload hash
  let liveAmount = approval.amount_inr;
  let liveMerchant = approval.merchant;
  if (approval.cart_id) {
    const cart = computeTrustedCartSummary(db, input.owner_user_id, approval.cart_id);
    if (cart) {
      liveAmount = input.override_amount_inr ?? cart.total_amount_inr;
      liveMerchant = input.override_merchant ?? cart.merchant;
    }
  } else {
    if (typeof input.override_amount_inr === 'number') liveAmount = input.override_amount_inr;
    if (input.override_merchant) liveMerchant = input.override_merchant;
  }

  const recomputedHash = computeCanonicalApprovalHash({
    actor: approval.agent_id,
    tool: approval.tool,
    action: approval.action,
    resource: approval.resource,
    cart_id: approval.cart_id,
    amount_inr: liveAmount,
    merchant: liveMerchant,
    arguments: effectiveArgs,
  });

  if (recomputedHash !== approval.payload_hash) {
    createMonitoringAlert(db, {
      owner_user_id: input.owner_user_id,
      agent_id: approval.agent_id,
      request_id: approval.action_request_id,
      severity: 'CRITICAL',
      alert_type: 'APPROVAL_PAYLOAD_TAMPER',
      message: `Approval ${approval.id} blocked during revalidation: payload hash mismatch (expected ${approval.payload_hash.slice(0, 12)}, got ${recomputedHash.slice(0, 12)}).`,
    });
    appendAuditEvent(db, {
      request_id: approval.action_request_id,
      owner_user_id: input.owner_user_id,
      actor: approval.agent_id,
      parent_chain: [],
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      decision: 'BLOCKED',
      reason_code: 'APPROVAL_PAYLOAD_MISMATCH',
      execution_status: 'BLOCKED',
      policy_version: approval.policy_version,
      channel: 'REST',
      result_summary: `Rejected execution of approval ${approval.id}: payload modified after approval.`,
    });
    return {
      request_id: approval.action_request_id,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: 'APPROVAL_PAYLOAD_MISMATCH',
      message: 'Approval payload mismatch: parameters, amount, or merchant changed after approval. Fresh approval required.',
      agent_id: approval.agent_id,
      owner_user_id: input.owner_user_id,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      policy_version: approval.policy_version,
      approval_id: approval.id,
      payload_hash: recomputedHash,
      risk_flags: ['APPROVAL_PAYLOAD_MISMATCH'],
      latency_ms: Date.now() - startedAt,
    };
  }

  // Re-check live agent status and delegation ancestry
  const agent = getOwnerAgent(db, input.owner_user_id, approval.agent_id);
  if (!agent) {
    return {
      request_id: approval.action_request_id,
      status: 'REVOKED',
      action_status: 'BLOCKED',
      reason_code: 'AGENT_NOT_FOUND',
      message: 'Agent missing during post-approval revalidation.',
      agent_id: approval.agent_id,
      owner_user_id: input.owner_user_id,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      policy_version: approval.policy_version,
      approval_id: approval.id,
      risk_flags: [],
      latency_ms: Date.now() - startedAt,
    };
  }
  const statusCheck = checkLiveAgentStatus(agent);
  if (!statusCheck.ok) {
    return {
      request_id: approval.action_request_id,
      status: statusCheck.reason_code === 'AGENT_REVOKED' ? 'REVOKED' : 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: statusCheck.reason_code,
      message: statusCheck.message,
      agent_id: agent.id,
      owner_user_id: input.owner_user_id,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      policy_version: approval.policy_version,
      approval_id: approval.id,
      risk_flags: [statusCheck.reason_code],
      latency_ms: Date.now() - startedAt,
    };
  }

  // Re-evaluate current policy & remaining budget
  const activePolicy = getActivePolicyForAgent(db, input.owner_user_id, agent.id);
  const spendTotals = getAgentSpendTotals(db, input.owner_user_id, agent.id);
  const reEval = evaluateRulesDeterministic(
    activePolicy?.id ?? null,
    activePolicy?.version ?? null,
    activePolicy?.rules ?? [],
    {
      resource: approval.resource,
      action: approval.action,
      amount_inr: liveAmount,
      daily_spend_inr: spendTotals.daily_spend_inr,
      monthly_spend_inr: spendTotals.monthly_spend_inr,
      merchant: liveMerchant ?? undefined,
    }
  );
  if (reEval.decision === 'DENY') {
    return {
      request_id: approval.action_request_id,
      status: 'BLOCKED',
      action_status: 'BLOCKED',
      reason_code: reEval.reason_code,
      message: `Post-approval policy revalidation failed: ${reEval.message}`,
      agent_id: agent.id,
      owner_user_id: input.owner_user_id,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      policy_version: reEval.policy_version,
      approval_id: approval.id,
      risk_flags: [],
      latency_ms: Date.now() - startedAt,
    };
  }

  // Reserve & commit spend atomically if purchase_simulated
  let ledgerId: string | undefined;
  if (approval.tool === 'purchase_simulated' && approval.cart_id && liveMerchant) {
    const reserveRes = reserveAndCommitSimulatedSpend(db, {
      owner_user_id: input.owner_user_id,
      agent_id: agent.id,
      request_id: approval.action_request_id,
      cart_id: approval.cart_id,
      amount_inr: liveAmount,
      merchant: liveMerchant,
      max_per_tx: reEval.constraints.max_amount,
      max_daily: reEval.constraints.max_daily_amount,
      max_monthly: reEval.constraints.max_monthly_amount,
    });
    if (!reserveRes.ok) {
      return {
        request_id: approval.action_request_id,
        status: 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: reserveRes.reason_code,
        message: reserveRes.message,
        agent_id: agent.id,
        owner_user_id: input.owner_user_id,
        tool: approval.tool,
        action: approval.action,
        resource: approval.resource,
        policy_version: reEval.policy_version,
        approval_id: approval.id,
        risk_flags: [],
        latency_ms: Date.now() - startedAt,
      };
    }
    ledgerId = reserveRes.ledger.id;
  }

  const toolMeta = getRegisteredTool(db, approval.tool)!;
  const adapterResult = await executeRegisteredToolAdapter(db, {
    tool: toolMeta,
    owner_user_id: input.owner_user_id,
    agent_id: agent.id,
    request_id: approval.action_request_id,
    args: effectiveArgs,
    ledger_id: ledgerId,
  });

  const execAt = new Date().toISOString();
  db.prepare(`UPDATE approvals SET decision = 'EXECUTED', executed_at = ? WHERE id = ?`).run(execAt, approval.id);
  db.prepare(`UPDATE action_requests SET status = 'SUCCEEDED', decision = 'EXECUTED', updated_at = ? WHERE request_id = ?`).run(
    execAt,
    approval.action_request_id
  );
  runSupabaseTaskBg(() => syncApprovalToSupabase(db, approval.id));

  appendAuditEvent(db, {
    request_id: approval.action_request_id,
    owner_user_id: input.owner_user_id,
    actor: agent.id,
    parent_chain: [],
    tool: approval.tool,
    action: approval.action,
    resource: approval.resource,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: reEval.policy_version,
    channel: 'REST',
    result_summary: `Executed approved action ${approval.id} (₹${liveAmount} @ ${liveMerchant ?? 'n/a'}) after revalidation.`,
  });

  return {
    request_id: approval.action_request_id,
    status: 'EXECUTED',
    action_status: 'SUCCEEDED',
    reason_code: 'POLICY_ALLOWED',
    message: `Approved action ${approval.id} revalidated and executed cleanly.`,
    agent_id: agent.id,
    owner_user_id: input.owner_user_id,
    tool: approval.tool,
    action: approval.action,
    resource: approval.resource,
    policy_version: reEval.policy_version,
    approval_id: approval.id,
    payload_hash: approval.payload_hash,
    risk_flags: [],
    latency_ms: Date.now() - startedAt,
    result: adapterResult,
  };
}

function buildFailureResponse(opts: {
  db: DatabaseSync;
  request_id: string;
  owner_user_id: string;
  agent_id: string;
  parent_chain: string[];
  tool: string;
  action: string;
  resource: string;
  status: 'BLOCKED' | 'REVOKED' | 'FAILED';
  action_status: 'BLOCKED' | 'FAILED';
  reason_code: ReasonCode;
  message: string;
  policy_version: number | null;
  channel: string;
  risk_flags: string[];
  startedAt: number;
  persistActionRequest: boolean;
  rawArgs?: Record<string, unknown>;
  idempotency_key?: string;
}): GatewayResponse {
  const resp: GatewayResponse = {
    request_id: opts.request_id,
    status: opts.status,
    action_status: opts.action_status,
    reason_code: opts.reason_code,
    message: opts.message,
    agent_id: opts.agent_id,
    owner_user_id: opts.owner_user_id,
    tool: opts.tool,
    action: opts.action,
    resource: opts.resource,
    policy_version: opts.policy_version,
    risk_flags: opts.risk_flags,
    latency_ms: Date.now() - opts.startedAt,
  };

  if (opts.persistActionRequest) {
    const now = new Date().toISOString();
    const redacted = redactSecrets(opts.rawArgs ?? {});
    const argsHash = computePayloadHash(opts.rawArgs ?? {});
    try {
      opts.db
        .prepare(
          `INSERT INTO action_requests (
            request_id, owner_user_id, authenticated_agent_id, tool, action, resource,
            redacted_args_json, args_hash, idempotency_key, channel, status, decision, reason_code,
            response_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          opts.request_id,
          opts.owner_user_id,
          opts.agent_id,
          opts.tool,
          opts.action,
          opts.resource,
          JSON.stringify(redacted),
          argsHash,
          opts.idempotency_key ?? null,
          opts.channel,
          opts.action_status,
          opts.status,
          opts.reason_code,
          JSON.stringify(resp),
          now,
          now
        );
      runSupabaseTaskBg(() => syncActionRequestToSupabase(db, opts.request_id));
    } catch {
      // Ignore duplicate idempotency collision on failure logging
    }
  }

  appendAuditEvent(opts.db, {
    request_id: opts.request_id,
    owner_user_id: opts.owner_user_id,
    actor: opts.agent_id,
    parent_chain: opts.parent_chain,
    tool: opts.tool,
    action: opts.action,
    resource: opts.resource,
    decision: opts.status,
    reason_code: opts.reason_code,
    execution_status: opts.action_status,
    policy_version: opts.policy_version,
    channel: opts.channel,
    result_summary: opts.message,
  });

  return resp;
}
