import { GoogleGenAI } from '@google/genai';
import { getCleanEnv } from '../core/env.ts';

export const DEFAULT_PLANNER_MODEL = 'gemini-4-hydrogen';
export const DEFAULT_READER_MODEL = 'gemini-3.5-flash-lite';
export const DEFAULT_READER_FALLBACK_MODEL = 'gemini-3.1-flash-lite';
export const DEFAULT_PLANNER_THINKING_LEVEL = 'medium' as const;

export const MAX_MODEL_TURNS = 12;
export const MAX_TOOL_CALLS = 20;
export const MAX_RUN_DURATION_MS = 180_000;
export const DAILY_MODEL_BUDGET_DEFAULT = 80;

export type PlannerThinkingLevel = 'low' | 'medium' | 'high' | 'xhigh';

export function getPlannerModel(): string {
  return getCleanEnv('PLANNER_MODEL') || DEFAULT_PLANNER_MODEL;
}

export function getReaderModel(): string {
  return getCleanEnv('READER_MODEL') || DEFAULT_READER_MODEL;
}

export function getReaderFallbackModel(): string {
  return getCleanEnv('READER_FALLBACK_MODEL') || DEFAULT_READER_FALLBACK_MODEL;
}

export function getPlannerThinkingLevel(): PlannerThinkingLevel {
  const raw = getCleanEnv('PLANNER_THINKING_LEVEL').toLowerCase();
  if (raw === 'low' || raw === 'medium' || raw === 'high' || raw === 'xhigh') {
    return raw;
  }
  return DEFAULT_PLANNER_THINKING_LEVEL;
}

export function getDailyModelBudgetDefault(): number {
  const raw = Number(getCleanEnv('DAILY_MODEL_BUDGET_DEFAULT'));
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : DAILY_MODEL_BUDGET_DEFAULT;
}

// Legacy constant exports kept aligned with defaults for backwards compatibility
export const PLANNER_MODEL = DEFAULT_PLANNER_MODEL;
export const PLANNER_THINKING_LEVEL = DEFAULT_PLANNER_THINKING_LEVEL;
export const READER_MODEL = DEFAULT_READER_MODEL;
export const READER_FALLBACK_MODEL = DEFAULT_READER_FALLBACK_MODEL;

export function isGeminiConfigured(): boolean {
  return getCleanEnv('GEMINI_API_KEY').length > 0;
}

export interface GeminiStartupProbeResult {
  probe_status: 'reachable' | 'rejected' | 'not_configured' | 'error' | 'pending';
  planner_model: string;
  reader_model: string;
  reachable: boolean;
  http_status: number | null;
  error: string | null;
  latency_ms: number | null;
  checked_at: string | null;
}

let cachedStartupProbe: GeminiStartupProbeResult | null = null;

function parseProbeHttpStatus(err: unknown): number | null {
  if (!err || typeof err !== 'object') return null;
  const rec = err as Record<string, unknown>;
  if (typeof rec.status === 'number') return rec.status;
  if (typeof rec.statusCode === 'number') return rec.statusCode;
  const msg = rec.message ? String(rec.message) : '';
  const m = msg.match(/\b(400|401|403|404|429|500|502|503)\b/);
  return m ? Number(m[1]) : null;
}

export function resetGeminiProbeCacheForTesting(): void {
  cachedStartupProbe = null;
}

export async function probeGeminiModelsOnStartup(options?: {
  timeoutMs?: number;
  probeFn?: (model: string) => Promise<unknown>;
}): Promise<GeminiStartupProbeResult> {
  const plannerModel = getPlannerModel();
  const readerModel = getReaderModel();
  const apiKey = getCleanEnv('GEMINI_API_KEY');
  const checkedAt = new Date().toISOString();

  if (!apiKey && !options?.probeFn) {
    cachedStartupProbe = {
      probe_status: 'not_configured',
      planner_model: plannerModel,
      reader_model: readerModel,
      reachable: false,
      http_status: null,
      error: 'AI unavailable: GEMINI_API_KEY is not configured.',
      latency_ms: null,
      checked_at: checkedAt,
    };
    return cachedStartupProbe;
  }

  const startedAt = Date.now();
  const timeoutMs = options?.timeoutMs ?? 6000;

  try {
    const runProbe = async () => {
      if (options?.probeFn) {
        return options.probeFn(plannerModel);
      }
      const ai = new GoogleGenAI({ apiKey });
      return ai.interactions.create({
        model: plannerModel,
        input: 'Reply with OK.',
        store: false,
        generation_config: { thinking_level: 'low' },
      } as never);
    };

    await Promise.race([
      runProbe(),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error(`Model startup probe timed out after ${timeoutMs}ms`)), timeoutMs)
      ),
    ]);

    cachedStartupProbe = {
      probe_status: 'reachable',
      planner_model: plannerModel,
      reader_model: readerModel,
      reachable: true,
      http_status: 200,
      error: null,
      latency_ms: Date.now() - startedAt,
      checked_at: checkedAt,
    };
    return cachedStartupProbe;
  } catch (err) {
    const status = parseProbeHttpStatus(err);
    const rawMsg = err instanceof Error ? err.message : String(err ?? 'Unknown Gemini probe error');
    const isRejected =
      status === 400 ||
      status === 401 ||
      status === 403 ||
      status === 404 ||
      /not found|unsupported|invalid|permission_denied|api key/i.test(rawMsg);

    cachedStartupProbe = {
      probe_status: isRejected ? 'rejected' : 'error',
      planner_model: plannerModel,
      reader_model: readerModel,
      reachable: false,
      http_status: status,
      error: isRejected
        ? `Model '${plannerModel}' rejected (${status ?? 'error'}): ${rawMsg.slice(0, 180)}`
        : rawMsg.slice(0, 180),
      latency_ms: Date.now() - startedAt,
      checked_at: checkedAt,
    };
    return cachedStartupProbe;
  }
}

export function getGeminiRuntimeStatus(): {
  configured: boolean;
  planner_model: string;
  reader_model: string;
  reader_fallback_model: string;
  thinking_level: PlannerThinkingLevel;
  label: string;
  reachable: boolean | null;
  probe_status: GeminiStartupProbeResult['probe_status'];
  probe_http_status: number | null;
  probe_error: string | null;
  probe_checked_at: string | null;
} {
  const configured = isGeminiConfigured();
  const plannerModel = getPlannerModel();
  const readerModel = getReaderModel();
  const probe = cachedStartupProbe;
  const probeStatus: GeminiStartupProbeResult['probe_status'] = !configured
    ? 'not_configured'
    : probe && probe.planner_model === plannerModel
      ? probe.probe_status
      : 'pending';

  const label = !configured
    ? 'AI unavailable'
    : probeStatus === 'rejected'
      ? `Model rejected (${plannerModel})`
      : plannerModel;

  return {
    configured,
    planner_model: plannerModel,
    reader_model: readerModel,
    reader_fallback_model: getReaderFallbackModel(),
    thinking_level: getPlannerThinkingLevel(),
    label,
    reachable: probe && probe.planner_model === plannerModel ? probe.reachable : configured ? null : false,
    probe_status: probeStatus,
    probe_http_status: probe?.http_status ?? null,
    probe_error: !configured ? 'AI unavailable: GEMINI_API_KEY is not configured.' : probe?.error ?? null,
    probe_checked_at: probe?.checked_at ?? null,
  };
}
