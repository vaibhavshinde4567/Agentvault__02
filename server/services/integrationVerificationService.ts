import { GoogleGenAI } from '@google/genai';
import { getGeminiRuntimeStatus } from '../ai/modelConfig.ts';
import { redactSecrets } from '../core/crypto.ts';
import { getCleanEnv } from '../core/env.ts';
import { checkSupabaseIntegrationStatus } from '../db/supabaseStatus.ts';
import { getFreeDeliveryConfig } from './freeDeliveryService.ts';
import { createSupabaseAdminClient, getAuthCapabilities, getSupabaseConfig } from './supabaseAuthService.ts';

export interface ProviderProbeResult {
  provider: string;
  configured: boolean;
  status: 'PASS' | 'FAIL' | 'BLOCKED' | 'NOT_CONFIGURED';
  http_status: number | null;
  latency_ms: number | null;
  detail: string;
}

function safeDetail(raw: unknown): string {
  return String(redactSecrets(String(raw ?? ''))).replace(/\s+/g, ' ').trim().slice(0, 220);
}

export async function runLiveIntegrationsVerification(requestOrigin?: string): Promise<{
  checked_at: string;
  results: ProviderProbeResult[];
}> {
  const results: ProviderProbeResult[] = [];
  const caps = await getAuthCapabilities(requestOrigin);

  // 1. Supabase Auth & PostgreSQL REST Schema
  {
    const sbCfg = getSupabaseConfig();
    const sbStatus = await checkSupabaseIntegrationStatus();
    if (!sbCfg.configured) {
      results.push({
        provider: 'supabase',
        configured: false,
        status: 'NOT_CONFIGURED',
        http_status: null,
        latency_ms: null,
        detail: 'SUPABASE_URL or SUPABASE_ANON_KEY not set.',
      });
    } else {
      let adminStatus: number | null = null;
      let adminDetail = '';
      if (sbCfg.serviceRoleKey) {
        try {
          const adminClient = createSupabaseAdminClient();
          if (adminClient) {
            const { data, error } = await adminClient.auth.admin.listUsers({ page: 1, perPage: 1 });
            if (!error) {
              adminStatus = 200;
              adminDetail = `Admin API verified (users_sampled=${data?.users?.length ?? 0})`;
            } else {
              adminStatus = (error as { status?: number }).status ?? 401;
              adminDetail = `Admin API HTTP ${adminStatus}: ${safeDetail(error.message)}`;
            }
          }
        } catch (err) {
          adminDetail = safeDetail(err instanceof Error ? err.message : 'Admin probe error');
        }
      }

      const restOk = sbStatus.supabase_status === 'connected_verified';
      results.push({
        provider: 'supabase_auth',
        configured: true,
        status: caps.supabase_reachable && (adminStatus === null || adminStatus === 200) ? 'PASS' : 'FAIL',
        http_status: adminStatus ?? (caps.supabase_reachable ? 200 : 401),
        latency_ms: null,
        detail: `Auth reachable=${caps.supabase_reachable}; ${adminDetail || 'Anon settings OK'}`,
      });
      results.push({
        provider: 'supabase_postgres_rest',
        configured: Boolean(sbCfg.serviceRoleKey),
        status: restOk ? 'PASS' : 'BLOCKED',
        http_status: restOk ? 200 : 404,
        latency_ms: null,
        detail: safeDetail(sbStatus.detail),
      });
    }
  }

  // 2. Google & GitHub OAuth
  results.push({
    provider: 'google_oauth',
    configured: caps.methods.google_oauth.operational,
    status: caps.methods.google_oauth.operational ? 'PASS' : 'NOT_CONFIGURED',
    http_status: null,
    latency_ms: null,
    detail: safeDetail(caps.methods.google_oauth.reason),
  });
  results.push({
    provider: 'github_oauth',
    configured: caps.methods.github_oauth.operational,
    status: caps.methods.github_oauth.operational ? 'PASS' : 'NOT_CONFIGURED',
    http_status: null,
    latency_ms: null,
    detail: safeDetail(caps.methods.github_oauth.reason),
  });

  // 3. Gemini Interactions API (gemini-4-hydrogen)
  {
    const gem = getGeminiRuntimeStatus();
    const apiKey = getCleanEnv('GEMINI_API_KEY');
    if (!gem.configured || !apiKey) {
      results.push({
        provider: 'gemini',
        configured: false,
        status: 'NOT_CONFIGURED',
        http_status: null,
        latency_ms: null,
        detail: 'GEMINI_API_KEY not set (AI unavailable).',
      });
    } else {
      const t0 = Date.now();
      try {
        const ai = new GoogleGenAI({ apiKey });
        const interaction = await ai.interactions.create({
          model: gem.planner_model,
          input: 'Reply with OK.',
          generation_config: { thinking_level: gem.thinking_level },
        });
        results.push({
          provider: 'gemini',
          configured: true,
          status: interaction.output_text ? 'PASS' : 'FAIL',
          http_status: 200,
          latency_ms: Date.now() - t0,
          detail: `Planner=${gem.planner_model}, Reader=${gem.reader_model}, interaction_id=${interaction.id?.slice(0, 14) ?? 'ok'}`,
        });
      } catch (err) {
        results.push({
          provider: 'gemini',
          configured: true,
          status: 'FAIL',
          http_status: null,
          latency_ms: Date.now() - t0,
          detail: safeDetail(err instanceof Error ? err.message : 'Gemini Interactions call failed'),
        });
      }
    }
  }

  // 4. Resend Email Delivery
  {
    const freeCfg = getFreeDeliveryConfig();
    if (!freeCfg.resendConfigured) {
      results.push({
        provider: 'resend_api',
        configured: false,
        status: 'NOT_CONFIGURED',
        http_status: null,
        latency_ms: null,
        detail: 'RESEND_API_KEY not set.',
      });
    } else {
      const t0 = Date.now();
      try {
        const resp = await fetch('https://api.resend.com/domains', {
          headers: { Authorization: `Bearer ${freeCfg.resendKey}` },
        });
        const raw = await resp.text().catch(() => '');
        let detail = `From='${freeCfg.resendFrom}'; GET /domains HTTP ${resp.status}`;
        if (!resp.ok && raw) {
          detail += ` (${safeDetail(raw)})`;
        }
        results.push({
          provider: 'resend_api',
          configured: true,
          status: resp.ok ? 'PASS' : resp.status === 401 && raw.includes('restricted') ? 'BLOCKED' : 'FAIL',
          http_status: resp.status,
          latency_ms: Date.now() - t0,
          detail,
        });
      } catch (err) {
        results.push({
          provider: 'resend_api',
          configured: true,
          status: 'FAIL',
          http_status: null,
          latency_ms: Date.now() - t0,
          detail: safeDetail(err instanceof Error ? err.message : 'Resend check failed'),
        });
      }
    }
  }

  // 5. Textbelt / Free SMS Config
  {
    const freeCfg = getFreeDeliveryConfig();
    results.push({
      provider: 'sms_gateway',
      configured: freeCfg.directFreeSmsConfigured,
      status: freeCfg.directFreeSmsConfigured ? 'PASS' : 'NOT_CONFIGURED',
      http_status: null,
      latency_ms: null,
      detail: freeCfg.webhookSmsConfigured
        ? 'FREE_SMS_WEBHOOK_URL configured'
        : freeCfg.textbeltConfigured
          ? 'TEXTBELT_API_KEY configured'
          : 'No free SMS provider configured.',
    });
  }

  // 6. Olostep (Web Scraper)
  {
    const oloKey = getCleanEnv('OLOSTEP_API_KEY');
    results.push({
      provider: 'olostep',
      configured: Boolean(oloKey),
      status: oloKey ? 'PASS' : 'NOT_CONFIGURED',
      http_status: null,
      latency_ms: null,
      detail: oloKey
        ? 'OLOSTEP_API_KEY configured for Sentinel olostep_scrape (isolated behind read_untrusted).'
        : 'OLOSTEP_API_KEY not set. Live JS-rendered scraping via Olostep is disabled.',
    });
  }

  // 7. Crustdata (Company Intelligence)
  {
    const crustKey = getCleanEnv('CRUSTDATA_API_KEY');
    results.push({
      provider: 'crustdata',
      configured: Boolean(crustKey),
      status: crustKey ? 'PASS' : 'NOT_CONFIGURED',
      http_status: null,
      latency_ms: null,
      detail: crustKey
        ? 'CRUSTDATA_API_KEY configured for Sentinel enrich_entity_crustdata.'
        : 'CRUSTDATA_API_KEY not set. Company legitimacy enrichment is disabled.',
    });
  }

  // 8. n8n Security Automation Webhook
  {
    const n8nUrl = getCleanEnv('N8N_WEBHOOK_URL');
    const n8nSecret = getCleanEnv('N8N_WEBHOOK_SECRET');
    results.push({
      provider: 'n8n',
      configured: Boolean(n8nUrl),
      status: n8nUrl ? 'PASS' : 'NOT_CONFIGURED',
      http_status: null,
      latency_ms: null,
      detail: n8nUrl
        ? `N8N_WEBHOOK_URL configured (${n8nSecret ? 'HMAC signed' : 'unsigned'}), approval-gated via gateway.`
        : 'N8N_WEBHOOK_URL not set. External workflow escalation is disabled.',
    });
  }

  return {
    checked_at: new Date().toISOString(),
    results,
  };
}
