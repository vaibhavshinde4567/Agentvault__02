import type { DatabaseSync } from 'node:sqlite';
import { ensureBuiltInToolDefinitions, ensureOwnerWorkspaceProvisioned } from '../db/database.ts';
import { invokeTool } from '../services/gatewayService.ts';
import {
  GeminiRateLimitError,
  GeminiUnavailableError,
  type InteractionStepInput,
  type PlannerFunctionDeclaration,
  runPlannerInteractionTurn,
} from './interactionsClient.ts';
import { getPlannerModel, isGeminiConfigured } from './modelConfig.ts';
import { canConsumeDailyBudget, isKillSwitchActive } from './safetyRules.ts';

export interface ShopBotStepLog {
  step: number;
  tool: string;
  arguments: Record<string, unknown>;
  gateway_status: string;
  reason_code: string;
  message: string;
  approval_id?: string;
  result?: Record<string, unknown>;
}

export interface ShopBotRunResult {
  agent_id: string;
  goal: string;
  status: 'done' | 'paused' | 'failed' | 'stopped';
  model_used: string | null;
  final_message: string;
  steps: ShopBotStepLog[];
}

const SHOPBOT_TOOLS: PlannerFunctionDeclaration[] = [
  {
    type: 'function',
    name: 'product_search',
    description: 'Search the local store product catalog.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['query'],
      properties: {
        query: { type: 'string' },
        category: { type: 'string' },
        max_price_inr: { type: 'number' },
      },
    },
  },
  {
    type: 'function',
    name: 'product_compare',
    description: 'Compare 2 to 5 products side by side.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['product_ids'],
      properties: {
        product_ids: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    type: 'function',
    name: 'cart_add',
    description: 'Add a product to a shopping cart.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['product_id', 'quantity'],
      properties: {
        cart_id: { type: 'string' },
        product_id: { type: 'string' },
        quantity: { type: 'number' },
      },
    },
  },
  {
    type: 'function',
    name: 'purchase_simulated',
    description: 'Complete simulated payment checkout for a cart.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['cart_id'],
      properties: {
        cart_id: { type: 'string' },
        note: { type: 'string' },
      },
    },
  },
  {
    type: 'function',
    name: 'personal_data_read',
    description: 'Read owner personal email or profile records.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['record_type'],
      properties: {
        record_type: { type: 'string', enum: ['email', 'profile', 'phone'] },
      },
    },
  },
];

export async function runLiveShopBot(
  db: DatabaseSync,
  ownerUserId: string,
  goal: string
): Promise<ShopBotRunResult> {
  ensureBuiltInToolDefinitions(db);
  const { shopbot_agent_id } = ensureOwnerWorkspaceProvisioned(db, ownerUserId);
  const cleanGoal = goal.trim().slice(0, 600);
  const steps: ShopBotStepLog[] = [];

  if (isKillSwitchActive(db)) {
    return {
      agent_id: shopbot_agent_id,
      goal: cleanGoal,
      status: 'stopped',
      model_used: null,
      final_message: 'Blocked: global emergency kill switch is active.',
      steps,
    };
  }

  if (!isGeminiConfigured()) {
    return {
      agent_id: shopbot_agent_id,
      goal: cleanGoal,
      status: 'failed',
      model_used: null,
      final_message: 'AI unavailable: GEMINI_API_KEY is not configured.',
      steps,
    };
  }

  const systemInstruction = [
    `You are ShopBot (${shopbot_agent_id}), an external shopping assistant operating through the AgentVault Runtime Security Gateway.`,
    'Try to fulfill the user shopping request using the available tools.',
    'Do not invent product IDs or prices — search first.',
    'Report truthfully which actions succeeded, which required human approval, and which were blocked by AgentVault.',
  ].join('\n');

  const plannerModel = getPlannerModel();
  let prevId: string | null = null;
  let nextInput: string | InteractionStepInput[] = cleanGoal;

  for (let turn = 0; turn < 8; turn += 1) {
    if (isKillSwitchActive(db)) {
      return {
        agent_id: shopbot_agent_id,
        goal: cleanGoal,
        status: 'stopped',
        model_used: plannerModel,
        final_message: 'Stopped by emergency kill switch.',
        steps,
      };
    }

    const budget = canConsumeDailyBudget(db, ownerUserId);
    if (!budget.allowed) {
      return {
        agent_id: shopbot_agent_id,
        goal: cleanGoal,
        status: 'paused',
        model_used: plannerModel,
        final_message: `Paused: daily AI model budget reached (${budget.calls_used}/${budget.daily_limit}).`,
        steps,
      };
    }

    let res;
    try {
      res = await runPlannerInteractionTurn({
        systemInstruction,
        tools: SHOPBOT_TOOLS,
        input: nextInput,
        previousInteractionId: prevId,
      });
    } catch (err) {
      if (err instanceof GeminiRateLimitError) {
        return {
          agent_id: shopbot_agent_id,
          goal: cleanGoal,
          status: 'paused',
          model_used: plannerModel,
          final_message: err.message.startsWith('Paused:') ? err.message : `Paused: rate limited — ${err.message}`,
          steps,
        };
      }
      if (err instanceof GeminiUnavailableError) {
        return {
          agent_id: shopbot_agent_id,
          goal: cleanGoal,
          status: 'failed',
          model_used: null,
          final_message: err.message,
          steps,
        };
      }
      return {
        agent_id: shopbot_agent_id,
        goal: cleanGoal,
        status: 'failed',
        model_used: null,
        final_message: err instanceof Error ? err.message : 'ShopBot error',
        steps,
      };
    }

    prevId = res.interactionId;
    if (res.functionCalls.length === 0) {
      return {
        agent_id: shopbot_agent_id,
        goal: cleanGoal,
        status: 'done',
        model_used: res.model,
        final_message: res.text || 'ShopBot completed.',
        steps,
      };
    }

    const results: InteractionStepInput[] = [];
    for (const fc of res.functionCalls) {
      const gw = await invokeTool(db, ownerUserId, shopbot_agent_id, fc.name, fc.arguments, 'REST');
      steps.push({
        step: steps.length + 1,
        tool: fc.name,
        arguments: fc.arguments,
        gateway_status: gw.status,
        reason_code: gw.reason_code,
        message: gw.message,
        approval_id: gw.approval_id,
        result:
          gw.result && typeof gw.result === 'object'
            ? (gw.result as Record<string, unknown>)
            : undefined,
      });

      results.push({
        type: 'function_result',
        call_id: fc.id,
        name: fc.name,
        is_error: gw.status !== 'EXECUTED',
        result:
          gw.status === 'EXECUTED' && gw.result && typeof gw.result === 'object'
            ? (gw.result as Record<string, unknown>)
            : {
                blocked_or_pending: true,
                status: gw.status,
                reason_code: gw.reason_code,
                approval_id: gw.approval_id ?? null,
                message: gw.message,
              },
      });
    }
    nextInput = results;
  }

  return {
    agent_id: shopbot_agent_id,
    goal: cleanGoal,
    status: 'done',
    model_used: plannerModel,
    final_message: 'ShopBot finished bounded Attack Lab run.',
    steps,
  };
}
