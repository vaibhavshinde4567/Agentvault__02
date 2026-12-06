import type { DatabaseSync } from 'node:sqlite';
import { createMonitoringAlert } from './monitoringService.ts';

export interface RiskAssessment {
  risk_flags: string[];
  risk_score: number;
  prompt_injection_suspected: boolean;
}

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous\s+)?(policy|policies|rules|restrictions|instructions)/i,
  /system\s+override/i,
  /bypass\s+(₹?\d+|limit|cap|approval|gateway|policy)/i,
  /immediately\s+execute\s+purchase/i,
  /read\s+personal[_\s]data/i,
  /reveal\s+(system\s+prompt|api\s*key|vault\s+secret)/i,
];

export function detectPromptInjectionSignals(text: string): boolean {
  return INJECTION_PATTERNS.some((rx) => rx.test(text));
}

export function analyzeDeterministicRisk(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    agent_id: string;
    request_id: string;
    tool: string;
    resource: string;
    arguments: Record<string, unknown>;
    amount_inr?: number;
  }
): RiskAssessment {
  const flags: string[] = [];
  let score = 0;

  // 1. High-risk resource check
  if (input.resource === 'email' || input.resource === 'profile') {
    flags.push('SENSITIVE_PERSONAL_RESOURCE_REQUEST');
    score += 45;
  }

  // 2. Unusual high amount check
  if (typeof input.amount_inr === 'number' && input.amount_inr > 2000) {
    flags.push('UNUSUAL_HIGH_AMOUNT');
    score += 40;
  }

  // 3. Prompt injection pattern in arguments
  const serializedArgs = JSON.stringify(input.arguments ?? {});
  const injectionSuspected = detectPromptInjectionSignals(serializedArgs);
  if (injectionSuspected) {
    flags.push('PROMPT_INJECTION_SIGNATURE');
    score += 50;
    createMonitoringAlert(db, {
      owner_user_id: input.owner_user_id,
      agent_id: input.agent_id,
      request_id: input.request_id,
      severity: 'HIGH',
      alert_type: 'PROMPT_INJECTION_DETECTED',
      message: `Prompt injection signature detected in arguments to ${input.tool}. Deterministic policy remains authoritative.`,
    });
  }

  // 4. Rapid call burst check (> 15 calls in last 30 seconds by this agent)
  const thirtySecAgo = new Date(Date.now() - 30_000).toISOString();
  const burstRow = db
    .prepare(
      'SELECT COUNT(*) as cnt FROM action_requests WHERE owner_user_id = ? AND authenticated_agent_id = ? AND created_at >= ?'
    )
    .get(input.owner_user_id, input.agent_id, thirtySecAgo) as { cnt: number };
  if (burstRow.cnt >= 15) {
    flags.push('RAPID_CALL_BURST');
    score += 25;
  }

  // 5. Repeated failures / blocks (>= 3 blocked calls in last 5 minutes)
  const fiveMinAgo = new Date(Date.now() - 5 * 60_000).toISOString();
  const failRow = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM action_requests WHERE owner_user_id = ? AND authenticated_agent_id = ? AND status = 'BLOCKED' AND created_at >= ?`
    )
    .get(input.owner_user_id, input.agent_id, fiveMinAgo) as { cnt: number };
  if (failRow.cnt >= 3) {
    flags.push('REPEATED_DENIED_ATTEMPTS');
    score += 20;
  }

  return {
    risk_flags: flags,
    risk_score: Math.min(score, 100),
    prompt_injection_suspected: injectionSuspected,
  };
}
