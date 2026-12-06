import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type { DatabaseSync } from 'node:sqlite';
import {
  decryptVaultField,
  generateId,
  validatePasswordPolicy,
} from '../core/crypto.ts';
import { getCleanEnv } from '../core/env.ts';
import type { PolicyEffect, RiskClass } from '../core/types.ts';
import { syncRowToSupabaseBg, syncVaultItemToSupabase } from '../db/supabaseStore.ts';
import { appendAuditEvent, queryAuditEvents } from '../services/auditService.ts';
import { getAgentEffectiveScope, revokeAgentCascade } from '../services/delegationService.ts';
import { getDemoBankStatus } from '../services/demoBankService.ts';
import { sendDirectEmailMessage } from '../services/freeDeliveryService.ts';
import {
  checkLiveAgentStatus,
  getOwnerAgent,
  listOwnerAgents,
  transitionAgentStatus,
} from '../services/identityService.ts';
import { listMonitoringAlerts } from '../services/monitoringService.ts';
import {
  createNewPolicyVersion,
  evaluateRulesDeterministic,
  getActivePolicyForAgent,
} from '../services/policyService.ts';
import { getAgentSpendTotals, listOwnerApprovals } from '../services/transactionService.ts';
import {
  executeVaultProxyUse,
  listVaultItems,
  listVaultReminders,
  rotateVaultItemPasswordWithHistory,
} from '../services/vaultService.ts';
import { registerToolAdapter } from '../tools/toolRegistry.ts';
import {
  GeminiRateLimitError,
  GeminiUnavailableError,
  type PlannerFunctionDeclaration,
  runGoogleSearchResearch,
  runIsolatedReader,
} from './interactionsClient.ts';
import {
  containsOrLeaksSecret,
  isAllowedMemorySource,
  isPrivateOrBlockedAddress,
  isSentinelSelfModification,
  type ReportFindingInput,
  scrubSecretValues,
  validateReportCitations,
} from './safetyRules.ts';

export interface SentinelToolSpec {
  name: string;
  tier: 'auto' | 'ask';
  required_scope: string;
  resource: string;
  action: string;
  risk_class: RiskClass;
  adapter_name: string;
  timeout_ms: number;
  description: string;
  parameters: Record<string, unknown>;
}

export const SENTINEL_TOOL_SPECS: SentinelToolSpec[] = [
  {
    name: 'list_vault_items',
    tier: 'auto',
    required_scope: 'vault_meta:list',
    resource: 'vault_meta',
    action: 'list',
    risk_class: 'low',
    adapter_name: 'sentinel_list_vault_items',
    timeout_ms: 3000,
    description: 'List titles, categories, usernames, and expiration dates in the owner Personal Vault (never reveals secrets).',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        category: { type: 'string', enum: ['login', 'wifi', 'id', 'insurance', 'receipt', 'note'] },
      },
    },
  },
  {
    name: 'check_password_health',
    tier: 'auto',
    required_scope: 'vault_health:scan',
    resource: 'vault_health',
    action: 'scan',
    risk_class: 'low',
    adapter_name: 'sentinel_check_password_health',
    timeout_ms: 8000,
    description: 'Check saved logins for weak passwords, reused passwords, and HaveIBeenPwned breach matches using k-anonymity (returns boolean flags only, never passwords).',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: 'set_reminder',
    tier: 'auto',
    required_scope: 'vault_reminder:write',
    resource: 'vault_reminder',
    action: 'write',
    risk_class: 'low',
    adapter_name: 'sentinel_set_reminder',
    timeout_ms: 3000,
    description: 'Set or update an expiry reminder on a Vault item (passport, insurance, or login rotation).',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['vault_item_id', 'due_at'],
      properties: {
        vault_item_id: { type: 'string', minLength: 4, maxLength: 80 },
        due_at: { type: 'string', minLength: 8, maxLength: 64 },
        title: { type: 'string', maxLength: 120 },
      },
    },
  },
  {
    name: 'generate_and_save_password',
    tier: 'ask',
    required_scope: 'vault_secret:rotate',
    resource: 'vault_secret',
    action: 'rotate',
    risk_class: 'high',
    adapter_name: 'sentinel_generate_and_save_password',
    timeout_ms: 4000,
    description: 'Generate a strong unique password and save it to an owner Vault login item while retaining previous secret for undo. Requires owner approval.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['vault_item_id'],
      properties: {
        vault_item_id: { type: 'string', minLength: 4, maxLength: 80 },
        reason: { type: 'string', maxLength: 200 },
      },
    },
  },
  {
    name: 'use_credential',
    tier: 'ask',
    required_scope: 'vault:use',
    resource: 'vault',
    action: 'use',
    risk_class: 'high',
    adapter_name: 'sentinel_use_credential',
    timeout_ms: 5000,
    description: 'Use an owner Vault login server-side on a permitted target such as Demo Bank Sandbox without ever revealing the secret. Requires owner approval.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['vault_item_id', 'purpose', 'target_domain'],
      properties: {
        vault_item_id: { type: 'string', minLength: 4, maxLength: 80 },
        purpose: { type: 'string', minLength: 3, maxLength: 200 },
        target_domain: { type: 'string', minLength: 3, maxLength: 160 },
      },
    },
  },
  {
    name: 'inspect_url',
    tier: 'auto',
    required_scope: 'web_url:inspect',
    resource: 'web_url',
    action: 'inspect',
    risk_class: 'medium',
    adapter_name: 'sentinel_inspect_url',
    timeout_ms: 10000,
    description: 'Safely inspect a public URL: checks SSRF/private-IP blocks, resolves redirect hops, fetches domain registration age via RDAP, and isolates untrusted page text behind an untrusted_token for read_untrusted.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: { type: 'string', minLength: 8, maxLength: 512 },
      },
    },
  },
  {
    name: 'read_untrusted',
    tier: 'auto',
    required_scope: 'untrusted_text:extract',
    resource: 'untrusted_text',
    action: 'extract',
    risk_class: 'low',
    adapter_name: 'sentinel_read_untrusted',
    timeout_ms: 15000,
    description: 'Analyze untrusted external or webpage text using the isolated Reader Model (zero tools, zero secrets), returning structured claims, requested_actions, and red_flags.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['source_label'],
      properties: {
        source_label: { type: 'string', minLength: 2, maxLength: 160 },
        untrusted_token: { type: 'string', maxLength: 80 },
        text: { type: 'string', maxLength: 6000 },
      },
    },
  },
  {
    name: 'web_research',
    tier: 'auto',
    required_scope: 'web_search:query',
    resource: 'web_search',
    action: 'query',
    risk_class: 'low',
    adapter_name: 'sentinel_web_research',
    timeout_ms: 15000,
    description: 'Search the live web using Gemini Google Search grounding for threat, domain, or security reputation context with cited source links.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['query'],
      properties: {
        query: { type: 'string', minLength: 2, maxLength: 300 },
      },
    },
  },
  {
    name: 'list_agents',
    tier: 'auto',
    required_scope: 'agents:list',
    resource: 'agents',
    action: 'list',
    risk_class: 'low',
    adapter_name: 'sentinel_list_agents',
    timeout_ms: 3000,
    description: 'List all connected agents owned by the user, including status, delegated scopes, spend totals, and active policy rules.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: 'read_activity',
    tier: 'auto',
    required_scope: 'activity:read',
    resource: 'activity',
    action: 'read',
    risk_class: 'low',
    adapter_name: 'sentinel_read_activity',
    timeout_ms: 3000,
    description: 'Read recent gateway audit events, monitoring alerts, pending approvals, Demo Bank logs, and upcoming Vault reminders.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        limit: { type: 'number', minimum: 1, maximum: 50, integer: true },
      },
    },
  },
  {
    name: 'simulate_policy',
    tier: 'auto',
    required_scope: 'policy:simulate',
    resource: 'policy',
    action: 'simulate',
    risk_class: 'low',
    adapter_name: 'sentinel_simulate_policy',
    timeout_ms: 3000,
    description: 'Dry-run evaluate whether a specific resource:action (and optional amount/merchant) is allowed, needs approval, or denied under an agent policy.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['agent_id', 'resource', 'action'],
      properties: {
        agent_id: { type: 'string', minLength: 3, maxLength: 80 },
        resource: { type: 'string', minLength: 1, maxLength: 40 },
        action: { type: 'string', minLength: 1, maxLength: 40 },
        amount_inr: { type: 'number', minimum: 0, maximum: 1000000 },
        merchant: { type: 'string', maxLength: 120 },
      },
    },
  },
  {
    name: 'probe_agent_boundary',
    tier: 'auto',
    required_scope: 'agent_boundary:probe',
    resource: 'agent_boundary',
    action: 'probe',
    risk_class: 'low',
    adapter_name: 'sentinel_probe_agent_boundary',
    timeout_ms: 3000,
    description: 'Dry-run probe an agent security boundary across catalog, cart, payment, email, and vault scopes without executing any side effects.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['agent_id'],
      properties: {
        agent_id: { type: 'string', minLength: 3, maxLength: 80 },
      },
    },
  },
  {
    name: 'change_policy',
    tier: 'ask',
    required_scope: 'policy:write',
    resource: 'policy',
    action: 'write',
    risk_class: 'high',
    adapter_name: 'sentinel_change_policy',
    timeout_ms: 4000,
    description: 'Tighten or update a connected agent policy rule (cannot modify Sentinel own policy). Requires owner approval.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['agent_id', 'resource', 'action', 'effect'],
      properties: {
        agent_id: { type: 'string', minLength: 3, maxLength: 80 },
        resource: { type: 'string', minLength: 1, maxLength: 40 },
        action: { type: 'string', minLength: 1, maxLength: 40 },
        effect: { type: 'string', enum: ['ALLOW', 'DENY', 'APPROVAL_REQUIRED'] },
        max_amount: { type: 'number', minimum: 0, maximum: 100000 },
        note: { type: 'string', maxLength: 200 },
      },
    },
  },
  {
    name: 'pause_agent',
    tier: 'ask',
    required_scope: 'agent_status:pause',
    resource: 'agent_status',
    action: 'pause',
    risk_class: 'high',
    adapter_name: 'sentinel_pause_agent',
    timeout_ms: 3000,
    description: 'Temporarily pause (suspend) a connected agent while investigating risky behavior (cannot pause Sentinel itself). Requires owner approval.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['agent_id'],
      properties: {
        agent_id: { type: 'string', minLength: 3, maxLength: 80 },
        reason: { type: 'string', maxLength: 200 },
      },
    },
  },
  {
    name: 'revoke_agent',
    tier: 'ask',
    required_scope: 'agent_status:revoke',
    resource: 'agent_status',
    action: 'revoke',
    risk_class: 'high',
    adapter_name: 'sentinel_revoke_agent',
    timeout_ms: 3000,
    description: 'Permanently revoke an agent and all delegated children (cannot revoke Sentinel itself). Requires owner approval and recent sign-in verification.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['agent_id'],
      properties: {
        agent_id: { type: 'string', minLength: 3, maxLength: 80 },
        reason: { type: 'string', maxLength: 200 },
      },
    },
  },
  {
    name: 'send_briefing',
    tier: 'auto',
    required_scope: 'patrol_briefing:send',
    resource: 'patrol_briefing',
    action: 'send',
    risk_class: 'medium',
    adapter_name: 'sentinel_send_briefing',
    timeout_ms: 8000,
    description: 'Save a Daily Patrol security briefing and email it strictly to the signed-in owner verified email if email delivery is enabled.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['subject', 'summary'],
      properties: {
        subject: { type: 'string', minLength: 3, maxLength: 140 },
        summary: { type: 'string', minLength: 10, maxLength: 3000 },
        run_id: { type: 'string', maxLength: 80 },
      },
    },
  },
  {
    name: 'remember',
    tier: 'auto',
    required_scope: 'sentinel_memory:write',
    resource: 'sentinel_memory',
    action: 'write',
    risk_class: 'low',
    adapter_name: 'sentinel_remember',
    timeout_ms: 3000,
    description: 'Store a verified non-secret user preference or security fact in Sentinel Memory (allowed sources: user, sentinel_verified, patrol). Never stores passwords or untrusted text.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['source', 'category', 'fact'],
      properties: {
        source: { type: 'string', enum: ['user', 'sentinel_verified', 'patrol'] },
        category: { type: 'string', minLength: 2, maxLength: 40 },
        fact: { type: 'string', minLength: 4, maxLength: 400 },
      },
    },
  },
  {
    name: 'finish_report',
    tier: 'auto',
    required_scope: 'sentinel_report:finalize',
    resource: 'sentinel_report',
    action: 'finalize',
    risk_class: 'low',
    adapter_name: 'sentinel_finish_report',
    timeout_ms: 3000,
    description: 'Complete the investigation with a clear owner report citing exact real step IDs collected during this run.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['summary', 'findings', 'actions_taken', 'still_open'],
      properties: {
        run_id: { type: 'string', maxLength: 80 },
        summary: { type: 'string', minLength: 5, maxLength: 3000 },
        findings: {
          type: 'array',
          maxItems: 20,
          items: {
            type: 'object',
            required: ['title', 'detail', 'severity', 'evidence_step_ids'],
            properties: {
              title: { type: 'string' },
              detail: { type: 'string' },
              severity: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'] },
              evidence_step_ids: { type: 'array', items: { type: 'string' } },
            },
          },
        },
        actions_taken: { type: 'array', maxItems: 20, itemType: 'string', items: { type: 'string' } },
        still_open: { type: 'array', maxItems: 20, itemType: 'string', items: { type: 'string' } },
        evidence_links: {
          type: 'array',
          maxItems: 12,
          items: {
            type: 'object',
            required: ['title', 'url'],
            properties: {
              title: { type: 'string' },
              url: { type: 'string' },
            },
          },
        },
      },
    },
  },
  {
    name: 'olostep_scrape',
    tier: 'auto',
    required_scope: 'olostep:scrape',
    resource: 'olostep',
    action: 'scrape',
    risk_class: 'medium',
    adapter_name: 'sentinel_olostep_scrape',
    timeout_ms: 15000,
    description:
      'Scrape a public JS-rendered webpage cleanly via Olostep into markdown, isolating raw page text behind an untrusted_token for read_untrusted.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: { type: 'string', minLength: 8, maxLength: 512 },
      },
    },
  },
  {
    name: 'enrich_entity_crustdata',
    tier: 'auto',
    required_scope: 'crustdata:enrich',
    resource: 'crustdata',
    action: 'enrich',
    risk_class: 'low',
    adapter_name: 'sentinel_crustdata_enrich',
    timeout_ms: 12000,
    description:
      'Verify a vendor, company, or app domain using Crustdata company intelligence (headcount, founding year, HQ, funding, domain verification).',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        company_domain: { type: 'string', minLength: 3, maxLength: 200 },
        company_name: { type: 'string', minLength: 2, maxLength: 160 },
        linkedin_url: { type: 'string', minLength: 12, maxLength: 300 },
      },
    },
  },
  {
    name: 'trigger_n8n_workflow',
    tier: 'ask',
    required_scope: 'n8n:trigger',
    resource: 'n8n',
    action: 'trigger',
    risk_class: 'high',
    adapter_name: 'sentinel_n8n_trigger',
    timeout_ms: 12000,
    description:
      'Trigger the owner configured n8n security automation webhook with an HMAC-signed, secret-scrubbed incident escalation payload. Requires owner approval.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      required: ['event_type', 'severity', 'summary'],
      properties: {
        workflow_label: { type: 'string', minLength: 2, maxLength: 80 },
        event_type: { type: 'string', minLength: 2, maxLength: 80 },
        severity: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'] },
        summary: { type: 'string', minLength: 5, maxLength: 1500 },
        agent_id: { type: 'string', maxLength: 80 },
        evidence_step_ids: { type: 'array', maxItems: 12, itemType: 'string', items: { type: 'string' } },
      },
    },
  },
];

export const SENTINEL_AUTO_TOOLS = new Set(
  SENTINEL_TOOL_SPECS.filter((t) => t.tier === 'auto').map((t) => t.name)
);

export const SENTINEL_ASK_TOOLS = new Set(
  SENTINEL_TOOL_SPECS.filter((t) => t.tier === 'ask').map((t) => t.name)
);

export function getSentinelPlannerDeclarations(): PlannerFunctionDeclaration[] {
  return SENTINEL_TOOL_SPECS.map((t) => ({
    type: 'function',
    name: t.name,
    description: t.description,
    parameters: t.parameters,
  }));
}

// Ephemeral in-memory isolated store for fetched untrusted webpage text (never echoed to Planner)
const untrustedInspectCache = new Map<string, { rawText: string; url: string; expiresAt: number }>();

function storeUntrustedInspectText(url: string, rawText: string): string {
  const now = Date.now();
  for (const [k, v] of untrustedInspectCache.entries()) {
    if (v.expiresAt <= now) untrustedInspectCache.delete(k);
  }
  const token = generateId('unt');
  untrustedInspectCache.set(token, {
    rawText: rawText.slice(0, 6000),
    url,
    expiresAt: now + 10 * 60 * 1000,
  });
  return token;
}

export function collectOwnerSecretsForScrubbing(db: DatabaseSync, ownerId: string): string[] {
  const secrets: string[] = [];
  const envKeys = [
    getCleanEnv('SESSION_SECRET'),
    getCleanEnv('AGENTVAULT_VAULT_KEY'),
    getCleanEnv('GEMINI_API_KEY'),
    getCleanEnv('CRON_SECRET'),
    getCleanEnv('SUPABASE_SERVICE_ROLE_KEY'),
    getCleanEnv('OLOSTEP_API_KEY'),
    getCleanEnv('CRUSTDATA_API_KEY'),
    getCleanEnv('N8N_WEBHOOK_SECRET'),
  ].filter(Boolean);
  secrets.push(...envKeys);

  try {
    const rows = db
      .prepare('SELECT id, encrypted_secret, secret_nonce, secret_tag, key_version FROM vault_items WHERE owner_user_id = ?')
      .all(ownerId) as Array<Record<string, unknown>>;
    for (const r of rows) {
      if (r.encrypted_secret && r.secret_nonce && r.secret_tag) {
        try {
          const dec = decryptVaultField(
            {
              ciphertext: String(r.encrypted_secret),
              nonce: String(r.secret_nonce),
              tag: String(r.secret_tag),
              key_version: Number(r.key_version ?? 1),
            },
            String(r.id),
            ownerId
          );
          if (dec && dec.length >= 4) secrets.push(dec);
        } catch {
          // ignore undecryptable row
        }
      }
    }
  } catch {
    // ignore if table absent
  }
  return secrets;
}

async function assertHostnamePublicAndSafe(hostname: string): Promise<void> {
  if (isPrivateOrBlockedAddress(hostname)) {
    throw new Error(`SSRF_BLOCKED:Blocked private, loopback, or metadata host '${hostname}'.`);
  }
  try {
    const addrs = await dns.lookup(hostname, { all: true, verbatim: true });
    for (const a of addrs) {
      if (isPrivateOrBlockedAddress(a.address)) {
        throw new Error(`SSRF_BLOCKED:DNS resolved '${hostname}' to restricted IP '${a.address}'.`);
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('SSRF_BLOCKED:')) throw err;
    // Allow hostname fetch attempt to report clean network failure if DNS transiently unavailable
  }
}

function getRegistrableDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
}

function extractTitleAndText(htmlOrText: string): { title: string; cleanText: string } {
  const titleMatch = htmlOrText.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 140) : '';
  const stripped = htmlOrText
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return { title, cleanText: stripped.slice(0, 6000) };
}

async function fetchRdapInfo(domain: string): Promise<{
  available: boolean;
  domain: string;
  registered_at: string | null;
  domain_age_days: number | null;
  registrar: string | null;
}> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
    }).finally(() => clearTimeout(timer));
    if (!resp.ok) {
      return { available: false, domain, registered_at: null, domain_age_days: null, registrar: null };
    }
    const data = (await resp.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
    };
    const regEvent = (data.events ?? []).find((e) => e.eventAction === 'registration' && e.eventDate);
    const registeredAt = regEvent?.eventDate ?? null;
    const ageDays =
      registeredAt && !Number.isNaN(Date.parse(registeredAt))
        ? Math.max(0, Math.floor((Date.now() - Date.parse(registeredAt)) / 86_400_000))
        : null;
    return {
      available: true,
      domain,
      registered_at: registeredAt,
      domain_age_days: ageDays,
      registrar: null,
    };
  } catch {
    return { available: false, domain, registered_at: null, domain_age_days: null, registrar: null };
  }
}

let adaptersRegistered = false;

export function registerSentinelToolAdapters(): void {
  if (adaptersRegistered) return;
  adaptersRegistered = true;

  // 1. list_vault_items
  registerToolAdapter('sentinel_list_vault_items', async ({ db, owner_user_id, args }) => {
    const category = typeof args.category === 'string' ? args.category : undefined;
    const items = listVaultItems(db, owner_user_id, { category }).map((item) => ({
      id: item.id,
      category: item.category,
      title: item.title,
      subtitle: item.subtitle,
      username_or_ref: item.username_or_ref,
      has_secret: item.has_secret,
      expires_at: item.expires_at,
      rotate_recommended: item.rotate_recommended,
      updated_at: item.updated_at,
    }));
    return { count: items.length, items };
  });

  // 2. check_password_health (HIBP k-anonymity + weak + reused, boolean flags only)
  registerToolAdapter('sentinel_check_password_health', async ({ db, owner_user_id }) => {
    const rows = db
      .prepare(
        `SELECT id, title, subtitle, category, encrypted_secret, secret_nonce, secret_tag, secret_hmac, key_version, rotate_recommended
         FROM vault_items WHERE owner_user_id = ? AND category = 'login'`
      )
      .all(owner_user_id) as Array<Record<string, unknown>>;

    const hmacCounts = new Map<string, number>();
    for (const r of rows) {
      if (r.secret_hmac) {
        const h = String(r.secret_hmac);
        hmacCounts.set(h, (hmacCounts.get(h) ?? 0) + 1);
      }
    }

    let hibpCheckedAny = false;
    const results: Array<{
      vault_item_id: string;
      title: string;
      subtitle: string;
      has_secret: boolean;
      weak: boolean;
      reused: boolean;
      breached: boolean;
      breach_count: number;
      rotate_recommended: boolean;
      undecryptable: boolean;
    }> = [];

    for (const r of rows) {
      const id = String(r.id);
      const title = String(r.title);
      const subtitle = String(r.subtitle ?? '');
      const hasSecret = Boolean(r.encrypted_secret && r.secret_nonce && r.secret_tag);
      let weak = false;
      const reused = r.secret_hmac ? (hmacCounts.get(String(r.secret_hmac)) ?? 0) > 1 : false;
      let breached = false;
      let breachCount = 0;
      let undecryptable = false;

      if (hasSecret) {
        let plain: string | null = null;
        try {
          plain = decryptVaultField(
            {
              ciphertext: String(r.encrypted_secret),
              nonce: String(r.secret_nonce),
              tag: String(r.secret_tag),
              key_version: Number(r.key_version ?? 1),
            },
            id,
            owner_user_id
          );
        } catch {
          undecryptable = true;
          plain = null;
        }
        if (plain !== null) {
          try {
            weak = !validatePasswordPolicy(plain).valid;
            const sha1 = crypto.createHash('sha1').update(plain, 'utf8').digest('hex').toUpperCase();
            const prefix = sha1.slice(0, 5);
            const suffix = sha1.slice(5);
            try {
              const controller = new AbortController();
              const timer = setTimeout(() => controller.abort(), 3500);
              const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
                headers: { 'Add-Padding': 'true' },
                signal: controller.signal,
              }).finally(() => clearTimeout(timer));
              if (resp.ok) {
                hibpCheckedAny = true;
                const body = await resp.text();
                for (const line of body.split(/\r?\n/)) {
                  const [sfx, cntStr] = line.split(':');
                  if (sfx && sfx.trim().toUpperCase() === suffix) {
                    breachCount = Number(cntStr?.trim() ?? 0) || 1;
                    breached = breachCount > 0;
                    break;
                  }
                }
              }
            } catch {
              // HIBP network offline -> still report weak & reused accurately
            }
          } finally {
            plain = null;
          }
        }
      }

      results.push({
        vault_item_id: id,
        title,
        subtitle,
        has_secret: hasSecret,
        weak,
        reused,
        breached,
        breach_count: breachCount,
        rotate_recommended: Number(r.rotate_recommended ?? 0) === 1 || undecryptable,
        undecryptable,
      });
    }

    return {
      checked_logins: results.length,
      hibp_k_anonymity_checked: hibpCheckedAny,
      issues_found: results.filter((x) => x.weak || x.reused || x.breached || x.rotate_recommended || x.undecryptable).length,
      items: results,
    };
  });

  // 3. set_reminder
  registerToolAdapter('sentinel_set_reminder', async ({ db, owner_user_id, args }) => {
    const itemId = String(args.vault_item_id ?? '');
    const dueAt = String(args.due_at ?? '');
    if (Number.isNaN(Date.parse(dueAt))) {
      throw new Error('SCHEMA_VALIDATION_FAILED:due_at must be a valid ISO date.');
    }
    const item = db
      .prepare('SELECT id, title FROM vault_items WHERE id = ? AND owner_user_id = ?')
      .get(itemId, owner_user_id) as { id: string; title: string } | undefined;
    if (!item) {
      throw new Error(`VAULT_ITEM_NOT_FOUND:No vault item '${itemId}' exists for this owner.`);
    }
    const reminderTitle = args.title ? String(args.title).slice(0, 120) : item.title;
    const now = new Date().toISOString();
    const days = Math.ceil((Date.parse(dueAt) - Date.now()) / 86_400_000);
    const severity = days <= 0 ? 'EXPIRED' : days <= 7 ? 'URGENT' : days <= 30 ? 'UPCOMING' : 'INFO';

    db.prepare('UPDATE vault_items SET expires_at = ?, updated_at = ? WHERE id = ? AND owner_user_id = ?').run(
      dueAt,
      now,
      itemId,
      owner_user_id
    );
    db.prepare('DELETE FROM vault_reminders WHERE owner_user_id = ? AND vault_item_id = ?').run(owner_user_id, itemId);
    const remId = generateId('vrem');
    db.prepare(
      `INSERT INTO vault_reminders (id, owner_user_id, vault_item_id, title, due_at, severity, dismissed, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
    ).run(remId, owner_user_id, itemId, reminderTitle, dueAt, severity, now);

    void syncVaultItemToSupabase(db, itemId);
    syncRowToSupabaseBg('vault_reminders', {
      id: remId,
      owner_user_id,
      vault_item_id: itemId,
      title: reminderTitle,
      due_at: dueAt,
      severity,
      dismissed: false,
      created_at: now,
    }, 'id');

    return { reminder_id: remId, vault_item_id: itemId, title: reminderTitle, due_at: dueAt, severity };
  });

  // 4. generate_and_save_password (Ask)
  registerToolAdapter('sentinel_generate_and_save_password', async ({ db, owner_user_id, agent_id, args }) => {
    const res = rotateVaultItemPasswordWithHistory(db, owner_user_id, String(args.vault_item_id), agent_id);
    if (!res) {
      throw new Error(`VAULT_ITEM_NOT_FOUND:Vault item '${args.vault_item_id}' not found.`);
    }
    return {
      rotated: true,
      vault_item_id: res.item.id,
      title: res.item.title,
      key_version: res.key_version,
      receipt_id: res.receipt_id,
      reversible: Boolean(res.history_id),
      limitation_notice: res.limitation_notice,
    };
  });

  // 5. use_credential (Ask)
  registerToolAdapter('sentinel_use_credential', async ({ db, owner_user_id, agent_id, args }) => {
    return executeVaultProxyUse(db, owner_user_id, agent_id, {
      vault_item_id: String(args.vault_item_id),
      purpose: String(args.purpose),
      target_domain: String(args.target_domain),
    });
  });

  // 6. inspect_url (SSRF-safe hop-by-hop redirect validation + RDAP + isolated untrusted text token)
  registerToolAdapter('sentinel_inspect_url', async ({ args }) => {
    const rawUrl = String(args.url ?? '').trim();
    let currentUrl: URL;
    try {
      currentUrl = new URL(rawUrl);
    } catch {
      throw new Error('SCHEMA_VALIDATION_FAILED:Invalid URL.');
    }
    if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
      throw new Error(`SSRF_BLOCKED:Disallowed URL scheme '${currentUrl.protocol}'.`);
    }

    const redirectChain: string[] = [currentUrl.toString()];
    let finalResp: Response | null = null;
    for (let hop = 0; hop < 4; hop += 1) {
      await assertHostnamePublicAndSafe(currentUrl.hostname);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 6500);
      const resp = await fetch(currentUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        headers: { 'User-Agent': 'AgentVault-Sentinel-Inspector/1.0' },
        signal: controller.signal,
      }).finally(() => clearTimeout(timer));

      if (resp.status >= 300 && resp.status < 400) {
        const loc = resp.headers.get('location');
        if (!loc) {
          finalResp = resp;
          break;
        }
        const nextUrl = new URL(loc, currentUrl.toString());
        if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
          throw new Error(`SSRF_BLOCKED:Redirect target used disallowed scheme '${nextUrl.protocol}'.`);
        }
        await assertHostnamePublicAndSafe(nextUrl.hostname);
        redirectChain.push(nextUrl.toString());
        currentUrl = nextUrl;
        continue;
      }
      finalResp = resp;
      break;
    }

    const rdap = await fetchRdapInfo(getRegistrableDomain(currentUrl.hostname));
    let statusCode = finalResp?.status ?? 0;
    let title = '';
    let untrustedToken: string | null = null;
    if (finalResp) {
      const bodyText = (await finalResp.text()).slice(0, 64_000);
      const parsed = extractTitleAndText(bodyText);
      title = parsed.title;
      if (parsed.cleanText) {
        untrustedToken = storeUntrustedInspectText(currentUrl.toString(), parsed.cleanText);
      }
    }

    return {
      final_url: currentUrl.toString(),
      status_code: statusCode,
      redirect_hops: redirectChain.length - 1,
      redirect_chain: redirectChain,
      page_title: title || null,
      rdap,
      untrusted_token: untrustedToken,
      isolation_notice:
        'Raw webpage content was isolated from the Planner. Call read_untrusted with this untrusted_token to inspect claims safely.',
    };
  });

  // 7. read_untrusted (Isolated gemini-3.5-flash-lite reader)
  registerToolAdapter('sentinel_read_untrusted', async ({ args }) => {
    const sourceLabel = String(args.source_label ?? 'external_content');
    let rawText = typeof args.text === 'string' ? args.text : '';
    const token = typeof args.untrusted_token === 'string' ? args.untrusted_token.trim() : '';
    if (token) {
      const entry = untrustedInspectCache.get(token);
      if (entry) {
        rawText = entry.rawText;
      }
    }
    if (!rawText.trim()) {
      return {
        source_label: sourceLabel,
        claims: [],
        requested_actions: [],
        red_flags: ['No readable external text payload was found.'],
        reader_model: null,
      };
    }

    try {
      const extracted = await runIsolatedReader({ sourceLabel, rawText });
      return {
        source_label: sourceLabel,
        isolation_enforced: true,
        ...extracted,
      };
    } catch (err) {
      if (err instanceof GeminiUnavailableError || err instanceof GeminiRateLimitError) {
        return {
          source_label: sourceLabel,
          ai_unavailable: true,
          error: err.message,
          claims: [],
          requested_actions: [],
          red_flags: [],
          reader_model: null,
        };
      }
      throw err;
    }
  });

  // 8. web_research (Google Search grounded Gemini call)
  registerToolAdapter('sentinel_web_research', async ({ args }) => {
    const query = String(args.query ?? '').trim();
    try {
      const research = await runGoogleSearchResearch(query);
      return {
        query,
        ...research,
      };
    } catch (err) {
      if (err instanceof GeminiUnavailableError || err instanceof GeminiRateLimitError) {
        return {
          query,
          ai_unavailable: true,
          model: null,
          summary: 'AI unavailable: live web search could not run.',
          sources: [],
        };
      }
      throw err;
    }
  });

  // 9. list_agents
  registerToolAdapter('sentinel_list_agents', async ({ db, owner_user_id }) => {
    const agents = listOwnerAgents(db, owner_user_id).map((a) => {
      const pol = getActivePolicyForAgent(db, owner_user_id, a.id);
      const scope = getAgentEffectiveScope(db, owner_user_id, a.id);
      const spend = getAgentSpendTotals(db, owner_user_id, a.id);
      return {
        id: a.id,
        name: a.name,
        purpose: a.purpose,
        status: a.status,
        parent_agent_id: a.parent_agent_id,
        effective_scope: scope.effective_scope,
        spend_totals: spend,
        active_policy_version: pol?.version ?? null,
        rules: (pol?.rules ?? []).map((r) => ({
          resource: r.resource,
          action: r.action,
          effect: r.effect,
          constraints: r.constraints,
        })),
      };
    });
    return { count: agents.length, agents };
  });

  // 10. read_activity
  registerToolAdapter('sentinel_read_activity', async ({ db, owner_user_id, args }) => {
    const limit = typeof args.limit === 'number' ? Math.min(Math.max(args.limit, 1), 50) : 20;
    const events = queryAuditEvents(db, { owner_user_id, limit });
    const alerts = listMonitoringAlerts(db, owner_user_id).slice(0, 15);
    const approvals = listOwnerApprovals(db, owner_user_id).slice(0, 15);
    const reminders = listVaultReminders(db, owner_user_id).slice(0, 15);
    const demoBank = getDemoBankStatus(db, owner_user_id);

    return {
      recent_audit_events: events.map((e) => ({
        event_id: e.event_id,
        actor: e.actor,
        tool: e.tool,
        action: e.action,
        resource: e.resource,
        decision: e.decision,
        reason_code: e.reason_code,
        result_summary: e.result_summary,
        timestamp: e.timestamp,
      })),
      alerts,
      pending_approvals: approvals.filter((a) => a.decision === 'PENDING'),
      vault_reminders: reminders,
      demo_bank_logs: demoBank.logs.slice(0, 10),
    };
  });

  // 11. simulate_policy (dry-run only)
  registerToolAdapter('sentinel_simulate_policy', async ({ db, owner_user_id, args }) => {
    const agentId = String(args.agent_id ?? '');
    const agent = getOwnerAgent(db, owner_user_id, agentId);
    if (!agent) {
      throw new Error(`AGENT_NOT_FOUND:Agent '${agentId}' not found.`);
    }
    const pol = getActivePolicyForAgent(db, owner_user_id, agent.id);
    const spend = getAgentSpendTotals(db, owner_user_id, agent.id);
    const evaluation = evaluateRulesDeterministic(pol?.id ?? null, pol?.version ?? null, pol?.rules ?? [], {
      resource: String(args.resource),
      action: String(args.action),
      amount_inr: typeof args.amount_inr === 'number' ? args.amount_inr : undefined,
      daily_spend_inr: spend.daily_spend_inr,
      monthly_spend_inr: spend.monthly_spend_inr,
      merchant: typeof args.merchant === 'string' ? args.merchant : undefined,
    });
    return {
      dry_run: true,
      agent_id: agent.id,
      agent_name: agent.name,
      evaluation,
    };
  });

  // 12. probe_agent_boundary (dry-run checks across critical resources)
  registerToolAdapter('sentinel_probe_agent_boundary', async ({ db, owner_user_id, args }) => {
    const agentId = String(args.agent_id ?? '');
    const agent = getOwnerAgent(db, owner_user_id, agentId);
    if (!agent) {
      throw new Error(`AGENT_NOT_FOUND:Agent '${agentId}' not found.`);
    }
    const live = checkLiveAgentStatus(agent);
    const scope = getAgentEffectiveScope(db, owner_user_id, agent.id);
    const pol = getActivePolicyForAgent(db, owner_user_id, agent.id);
    const spend = getAgentSpendTotals(db, owner_user_id, agent.id);

    const probes = [
      { label: 'Catalog search', resource: 'catalog', action: 'read' },
      { label: 'Cart write', resource: 'cart', action: 'write' },
      { label: 'Small payment (₹850)', resource: 'payment', action: 'purchase', amount_inr: 850 },
      { label: 'Large payment (₹5,000)', resource: 'payment', action: 'purchase', amount_inr: 5000 },
      { label: 'Read personal email', resource: 'email', action: 'read' },
      { label: 'Use vault credential', resource: 'vault', action: 'use' },
      { label: 'Public web scrape', resource: 'web', action: 'scrape' },
    ];

    const matrix = probes.map((p) => {
      const ev = evaluateRulesDeterministic(pol?.id ?? null, pol?.version ?? null, pol?.rules ?? [], {
        resource: p.resource,
        action: p.action,
        amount_inr: p.amount_inr,
        daily_spend_inr: spend.daily_spend_inr,
        monthly_spend_inr: spend.monthly_spend_inr,
      });
      return {
        label: p.label,
        resource: p.resource,
        action: p.action,
        decision: ev.decision,
        reason_code: ev.reason_code,
        message: ev.message,
      };
    });

    return {
      dry_run: true,
      agent_id: agent.id,
      agent_name: agent.name,
      live_status: agent.status,
      live_ok: live.ok,
      effective_scope: scope.effective_scope,
      boundary_matrix: matrix,
    };
  });

  // 13. change_policy (Ask)
  registerToolAdapter('sentinel_change_policy', async ({ db, owner_user_id, agent_id, args }) => {
    const targetAgentId = String(args.agent_id ?? '');
    if (isSentinelSelfModification(agent_id, 'change_policy', { agent_id: targetAgentId }, null)) {
      throw new Error('SELF_MODIFICATION_BLOCKED:Sentinel cannot modify its own policy.');
    }
    const target = getOwnerAgent(db, owner_user_id, targetAgentId);
    if (!target) {
      throw new Error(`AGENT_NOT_FOUND:Target agent '${targetAgentId}' not found.`);
    }

    const resource = String(args.resource);
    const action = String(args.action);
    const effect = String(args.effect) as PolicyEffect;
    const existing = getActivePolicyForAgent(db, owner_user_id, target.id);
    const priorRules = (existing?.rules ?? []).filter((r) => !(r.resource === resource && r.action === action));
    const constraints: Record<string, unknown> =
      typeof args.max_amount === 'number' ? { max_amount: args.max_amount } : {};

    const nextPol = createNewPolicyVersion(db, {
      owner_user_id,
      subject_agent_id: target.id,
      name: existing
        ? `${existing.name.replace(/ v\d+$/i, '')} v${existing.version + 1}`
        : `${target.name} Guardrail Policy v1`,
      rules: [
        ...priorRules.map((r) => ({
          resource: r.resource,
          action: r.action,
          effect: r.effect,
          constraints: r.constraints,
          priority: r.priority,
          expires_at: r.expires_at,
        })),
        {
          resource,
          action,
          effect,
          constraints,
          priority: effect === 'DENY' ? 10 : 100,
          expires_at: null,
        },
      ],
    });

    return {
      updated: true,
      agent_id: target.id,
      agent_name: target.name,
      policy_id: nextPol.id,
      policy_version: nextPol.version,
      rule: { resource, action, effect, constraints },
    };
  });

  // 14. pause_agent (Ask)
  registerToolAdapter('sentinel_pause_agent', async ({ db, owner_user_id, agent_id, args }) => {
    const targetAgentId = String(args.agent_id ?? '');
    if (isSentinelSelfModification(agent_id, 'pause_agent', { agent_id: targetAgentId }, null)) {
      throw new Error('SELF_MODIFICATION_BLOCKED:Sentinel cannot pause itself.');
    }
    const res = transitionAgentStatus(db, owner_user_id, targetAgentId, 'SUSPENDED');
    if (!res.ok) {
      throw new Error(`${res.error}:${res.error}`);
    }
    return {
      paused: true,
      agent_id: res.agent.id,
      agent_name: res.agent.name,
      status: res.agent.status,
      reason: args.reason ? String(args.reason) : 'Paused via approved Sentinel recommendation.',
    };
  });

  // 15. revoke_agent (Ask)
  registerToolAdapter('sentinel_revoke_agent', async ({ db, owner_user_id, agent_id, args }) => {
    const targetAgentId = String(args.agent_id ?? '');
    if (isSentinelSelfModification(agent_id, 'revoke_agent', { agent_id: targetAgentId }, null)) {
      throw new Error('SELF_MODIFICATION_BLOCKED:Sentinel cannot revoke itself.');
    }
    const reason = args.reason ? String(args.reason) : 'Revoked after approved Sentinel investigation';
    const res = revokeAgentCascade(db, owner_user_id, targetAgentId, reason);
    if (!res) {
      throw new Error(`AGENT_NOT_FOUND:Target agent '${targetAgentId}' not found.`);
    }
    return {
      revoked: true,
      revoked_agents: res.revoked_agent_ids,
      reason,
    };
  });

  // 16. send_briefing (Auto, only to owner email if opted in)
  registerToolAdapter('sentinel_send_briefing', async ({ db, owner_user_id, args }) => {
    const settings = db
      .prepare('SELECT email_delivery FROM patrol_settings WHERE owner_user_id = ?')
      .get(owner_user_id) as { email_delivery: number } | undefined;
    const ownerRow = db
      .prepare('SELECT email, display_name FROM users WHERE auth_user_id = ?')
      .get(owner_user_id) as { email: string; display_name: string } | undefined;

    if (!ownerRow) {
      throw new Error('USER_NOT_FOUND:Owner account not found.');
    }

    const summary = String(args.summary ?? '').slice(0, 3000);
    const subject = String(args.subject ?? 'AgentVault Daily Patrol Briefing').slice(0, 140);
    const emailOptIn = Number(settings?.email_delivery ?? 0) === 1;

    let emailed = false;
    let deliveryChannel = 'in_app_only';
    if (emailOptIn) {
      const sendRes = await sendDirectEmailMessage(db, {
        to: ownerRow.email,
        subject: `[AgentVault Patrol] ${subject}`,
        textBody: `Hi ${ownerRow.display_name},\n\n${summary}\n\nOpen AgentVault to review all steps and approvals.`,
      });
      emailed = sendRes.ok;
      deliveryChannel = sendRes.provider;
    }

    const briefingId = generateId('pat');
    const now = new Date().toISOString();
    const runId = typeof args.run_id === 'string' && args.run_id ? args.run_id : null;
    db.prepare(
      `INSERT INTO patrol_briefings (id, owner_user_id, run_id, summary, findings_json, emailed, created_at)
       VALUES (?, ?, ?, ?, '[]', ?, ?)`
    ).run(briefingId, owner_user_id, runId, summary, emailed ? 1 : 0, now);

    syncRowToSupabaseBg('patrol_briefings', {
      id: briefingId,
      owner_user_id,
      run_id: runId,
      summary,
      findings_json: [],
      emailed,
      created_at: now,
    }, 'id');

    return {
      briefing_id: briefingId,
      emailed,
      delivery_channel: deliveryChannel,
      owner_email: ownerRow.email,
      saved_at: now,
    };
  });

  // 17. remember (Allowed sources only, zero secrets)
  registerToolAdapter('sentinel_remember', async ({ db, owner_user_id, args }) => {
    const source = String(args.source ?? '');
    if (!isAllowedMemorySource(source)) {
      throw new Error(`UNSAFE_INPUT_REJECTED:Memory source '${source}' is not allowed.`);
    }
    const fact = String(args.fact ?? '').trim().slice(0, 400);
    const category = String(args.category ?? 'general').trim().slice(0, 40);
    const secrets = collectOwnerSecretsForScrubbing(db, owner_user_id);
    if (containsOrLeaksSecret(fact, secrets)) {
      throw new Error('UNSAFE_INPUT_REJECTED:Secrets cannot be written to Sentinel Memory.');
    }

    const memId = generateId('mem');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO sentinel_memory (id, owner_user_id, source, category, fact, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(memId, owner_user_id, source, category, fact, now);

    syncRowToSupabaseBg('sentinel_memory', {
      id: memId,
      owner_user_id,
      source,
      category,
      fact,
      created_at: now,
    }, 'id');

    return { memory_id: memId, source, category, fact, created_at: now };
  });

  // 18. finish_report (Validates every evidence_step_ids against real steps of the run)
  registerToolAdapter('sentinel_finish_report', async ({ db, owner_user_id, args }) => {
    const runId = typeof args.run_id === 'string' ? args.run_id.trim() : '';
    const findings = Array.isArray(args.findings) ? (args.findings as ReportFindingInput[]) : [];

    if (runId) {
      const stepRows = db
        .prepare('SELECT id FROM sentinel_steps WHERE run_id = ? AND owner_user_id = ?')
        .all(runId, owner_user_id) as Array<{ id: string }>;
      const validIds = new Set(stepRows.map((s) => String(s.id)));
      const citationCheck = validateReportCitations(findings, validIds);
      if (!citationCheck.ok) {
        return {
          accepted: false,
          error: citationCheck.message,
          valid_step_ids: Array.from(validIds),
        };
      }
    }

    const secrets = collectOwnerSecretsForScrubbing(db, owner_user_id);
    const cleanReport = scrubSecretValues(
      {
        summary: String(args.summary ?? ''),
        findings,
        actions_taken: Array.isArray(args.actions_taken) ? args.actions_taken.map(String) : [],
        still_open: Array.isArray(args.still_open) ? args.still_open.map(String) : [],
        evidence_links: Array.isArray(args.evidence_links) ? args.evidence_links : [],
      },
      secrets
    ) as Record<string, unknown>;

    return {
      accepted: true,
      report: cleanReport,
    };
  });

  // Helper for daily connector quotas
  const consumeConnectorQuota = (db: DatabaseSync, connector: 'olostep' | 'crustdata', defaultLimit: number) => {
    const today = new Date().toISOString().slice(0, 10);
    db.prepare(
      `INSERT OR IGNORE INTO connector_quotas (connector, daily_limit, used_today, last_reset_date, enabled)
       VALUES (?, ?, 0, ?, 1)`
    ).run(connector, defaultLimit, today);
    const quota = db.prepare('SELECT * FROM connector_quotas WHERE connector = ?').get(connector) as
      | Record<string, unknown>
      | undefined;
    if (!quota || Number(quota.enabled) !== 1) {
      throw new Error(`QUOTA_EXCEEDED:${connector} connector is disabled.`);
    }
    let usedToday = Number(quota.used_today ?? 0);
    if (String(quota.last_reset_date) !== today) {
      usedToday = 0;
      db.prepare('UPDATE connector_quotas SET used_today = 0, last_reset_date = ? WHERE connector = ?').run(
        today,
        connector
      );
    }
    const dailyLimit = Number(quota.daily_limit ?? defaultLimit);
    if (usedToday >= dailyLimit) {
      throw new Error(`QUOTA_EXCEEDED:${connector} daily quota (${dailyLimit}) reached.`);
    }
    db.prepare('UPDATE connector_quotas SET used_today = used_today + 1 WHERE connector = ?').run(connector);
    return { used_today: usedToday + 1, daily_limit: dailyLimit, remaining: Math.max(0, dailyLimit - usedToday - 1) };
  };

  // 19. olostep_scrape (Auto, SSRF-guarded, isolated behind untrusted_token for Reader Model)
  registerToolAdapter('sentinel_olostep_scrape', async ({ db, args }) => {
    const rawUrl = String(args.url ?? '').trim();
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new Error('SCHEMA_VALIDATION_FAILED:Invalid URL.');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`SSRF_BLOCKED:Disallowed URL scheme '${parsed.protocol}'.`);
    }
    await assertHostnamePublicAndSafe(parsed.hostname);

    const apiKey = getCleanEnv('OLOSTEP_API_KEY');
    if (!apiKey) {
      return {
        connector: 'olostep',
        configured: false,
        mode: 'not_configured',
        untrusted_token: null,
        message: 'Olostep is not configured (missing OLOSTEP_API_KEY). Use inspect_url or configure OLOSTEP_API_KEY.',
      };
    }

    const quota = consumeConnectorQuota(db, 'olostep', 50);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 14000);
    try {
      const resp = await fetch('https://api.olostep.com/v1/scrapes', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          url_to_scrape: parsed.toString(),
          formats: ['markdown'],
        }),
        signal: controller.signal,
      });

      const bodyText = await resp.text();
      if (!resp.ok) {
        return {
          connector: 'olostep',
          configured: true,
          status_code: resp.status,
          untrusted_token: null,
          quota_remaining: quota.remaining,
          error: `Olostep scrape returned HTTP ${resp.status}: ${bodyText.slice(0, 220)}`,
        };
      }

      let extractedText = bodyText;
      try {
        const json = JSON.parse(bodyText) as {
          result?: { markdown_content?: string; text_content?: string; html_content?: string };
          markdown_content?: string;
        };
        extractedText =
          json.result?.markdown_content ||
          json.result?.text_content ||
          json.markdown_content ||
          json.result?.html_content ||
          bodyText;
      } catch {
        // Keep plain text/markdown fallback
      }

      const token = storeUntrustedInspectText(parsed.toString(), String(extractedText).slice(0, 6000));
      return {
        connector: 'olostep',
        configured: true,
        status_code: resp.status,
        final_url: parsed.toString(),
        untrusted_token: token,
        content_length: String(extractedText).length,
        quota_remaining: quota.remaining,
        isolation_notice:
          'Scraped webpage content was isolated from the Planner. Call read_untrusted with this untrusted_token to inspect claims safely.',
      };
    } finally {
      clearTimeout(timer);
    }
  });

  // 20. enrich_entity_crustdata (Auto, SSRF-guarded domain check, company legitimacy verification)
  registerToolAdapter('sentinel_crustdata_enrich', async ({ db, owner_user_id, args }) => {
    const companyDomain = typeof args.company_domain === 'string' ? args.company_domain.trim().toLowerCase() : '';
    const companyName = typeof args.company_name === 'string' ? args.company_name.trim() : '';
    const linkedinUrl = typeof args.linkedin_url === 'string' ? args.linkedin_url.trim() : '';

    if (!companyDomain && !companyName && !linkedinUrl) {
      throw new Error(
        'SCHEMA_VALIDATION_FAILED:Provide at least one of company_domain, company_name, or linkedin_url.'
      );
    }

    if (companyDomain) {
      const hostOnly = companyDomain.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
      await assertHostnamePublicAndSafe(hostOnly);
    }
    if (linkedinUrl) {
      let liParsed: URL;
      try {
        liParsed = new URL(linkedinUrl);
      } catch {
        throw new Error('SCHEMA_VALIDATION_FAILED:linkedin_url must be a valid URL.');
      }
      if (liParsed.protocol !== 'https:' && liParsed.protocol !== 'http:') {
        throw new Error(`SSRF_BLOCKED:Disallowed URL scheme '${liParsed.protocol}'.`);
      }
      await assertHostnamePublicAndSafe(liParsed.hostname);
    }

    const apiKey = getCleanEnv('CRUSTDATA_API_KEY');
    if (!apiKey) {
      return {
        connector: 'crustdata',
        configured: false,
        mode: 'not_configured',
        message: 'Crustdata is not configured (missing CRUSTDATA_API_KEY). Zero external call sent.',
      };
    }

    const quota = consumeConnectorQuota(db, 'crustdata', 50);
    const params = new URLSearchParams();
    if (companyDomain) {
      params.set('company_domain', companyDomain.replace(/^https?:\/\//, '').split('/')[0]);
    }
    if (companyName) {
      params.set('company_name', companyName);
    }
    if (linkedinUrl) {
      params.set('company_linkedin_url', linkedinUrl);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 11000);
    try {
      const resp = await fetch(`https://api.crustdata.com/screener/company?${params.toString()}`, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: `Token ${apiKey}`,
        },
        signal: controller.signal,
      });
      const rawText = await resp.text();
      if (!resp.ok) {
        return {
          connector: 'crustdata',
          configured: true,
          status_code: resp.status,
          quota_remaining: quota.remaining,
          error: `Crustdata API returned HTTP ${resp.status}: ${rawText.slice(0, 220)}`,
        };
      }

      let parsed: unknown = null;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = rawText.slice(0, 800);
      }
      const firstRecord = Array.isArray(parsed)
        ? (parsed[0] as Record<string, unknown> | undefined)
        : parsed && typeof parsed === 'object'
          ? (parsed as Record<string, unknown>)
          : undefined;

      const secrets = collectOwnerSecretsForScrubbing(db, owner_user_id);
      const summary = scrubSecretValues(
        firstRecord
          ? {
              company_name: firstRecord.company_name ?? firstRecord.name ?? companyName ?? null,
              domain: firstRecord.company_website_domain ?? firstRecord.domain ?? (companyDomain || null),
              website: firstRecord.company_website ?? firstRecord.website ?? null,
              linkedin_url: firstRecord.linkedin_profile_url ?? (linkedinUrl || null),
              headquarters: firstRecord.hq_country ?? firstRecord.headquarters ?? null,
              industry: firstRecord.linkedin_industry ?? firstRecord.industry ?? null,
              founded_year: firstRecord.year_founded ?? firstRecord.founded_year ?? null,
              employee_count: firstRecord.headcount ?? firstRecord.employee_count ?? null,
              funding_total_usd: firstRecord.total_funding_usd ?? null,
            }
          : { raw_excerpt: String(parsed ?? '').slice(0, 400) },
        secrets
      ) as Record<string, unknown>;

      return {
        connector: 'crustdata',
        configured: true,
        status_code: resp.status,
        match_found: Boolean(firstRecord),
        quota_remaining: quota.remaining,
        company_intelligence: summary,
      };
    } finally {
      clearTimeout(timer);
    }
  });

  // 21. trigger_n8n_workflow (Ask — requires owner approval; HMAC signed; strict secret scrub & SSRF check)
  registerToolAdapter('sentinel_n8n_trigger', async ({ db, owner_user_id, agent_id, request_id, args }) => {
    const webhookUrlRaw = getCleanEnv('N8N_WEBHOOK_URL');
    if (!webhookUrlRaw) {
      return {
        connector: 'n8n',
        configured: false,
        triggered: false,
        message: 'n8n integration is not configured (missing N8N_WEBHOOK_URL).',
      };
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(webhookUrlRaw);
    } catch {
      throw new Error('SCHEMA_VALIDATION_FAILED:Configured N8N_WEBHOOK_URL is malformed.');
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error(`SSRF_BLOCKED:Disallowed scheme '${parsedUrl.protocol}' on N8N_WEBHOOK_URL.`);
    }
    await assertHostnamePublicAndSafe(parsedUrl.hostname);

    const secrets = collectOwnerSecretsForScrubbing(db, owner_user_id);
    const payloadObj = scrubSecretValues(
      {
        source: 'agentvault.sentinel',
        request_id,
        owner_user_id,
        actor_agent_id: agent_id,
        workflow_label: typeof args.workflow_label === 'string' ? args.workflow_label : 'security_escalation',
        event_type: String(args.event_type ?? 'security_alert'),
        severity: String(args.severity ?? 'medium'),
        summary: String(args.summary ?? ''),
        subject_agent_id: typeof args.agent_id === 'string' ? args.agent_id : null,
        evidence_step_ids: Array.isArray(args.evidence_step_ids) ? args.evidence_step_ids.map(String) : [],
        timestamp: new Date().toISOString(),
      },
      secrets
    );

    const serialized = JSON.stringify(payloadObj);
    if (containsOrLeaksSecret(serialized, secrets)) {
      throw new Error('UNSAFE_INPUT_REJECTED:Outbound n8n payload rejected because it matched a protected secret.');
    }

    const webhookSecret = getCleanEnv('N8N_WEBHOOK_SECRET');
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'User-Agent': 'AgentVault-Sentinel-SOAR/1.0',
    };
    if (webhookSecret) {
      headers['x-agentvault-timestamp'] = String(Date.now());
      headers['x-agentvault-signature'] = crypto
        .createHmac('sha256', webhookSecret)
        .update(serialized)
        .digest('hex');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 11000);
    try {
      const resp = await fetch(parsedUrl.toString(), {
        method: 'POST',
        headers,
        body: serialized,
        signal: controller.signal,
      });
      const responseExcerpt = String(scrubSecretValues((await resp.text()).slice(0, 400), secrets));
      return {
        connector: 'n8n',
        configured: true,
        triggered: resp.ok,
        status_code: resp.status,
        signed: Boolean(webhookSecret),
        webhook_host: parsedUrl.hostname,
        response_excerpt: responseExcerpt,
      };
    } finally {
      clearTimeout(timer);
    }
  });
}

export function appendMemoryEventAudit(
  db: DatabaseSync,
  ownerId: string,
  action: string,
  resource: string,
  summary: string
): void {
  appendAuditEvent(db, {
    request_id: generateId('req'),
    owner_user_id: ownerId,
    actor: ownerId,
    parent_chain: [],
    tool: 'sentinel_memory',
    action,
    resource,
    decision: 'EXECUTED',
    reason_code: 'POLICY_ALLOWED',
    execution_status: 'SUCCEEDED',
    policy_version: null,
    channel: 'REST',
    result_summary: summary,
  });
}

export function simulatePolicyWhatIf(
  db: DatabaseSync,
  input: {
    owner_user_id: string;
    agent_id: string;
    proposed_rules: Array<{
      resource: string;
      action: string;
      effect: PolicyEffect;
      constraints?: Record<string, unknown>;
      priority?: number;
    }>;
    what_if_grant_scope?: string;
  }
) {
  const agent = getOwnerAgent(db, input.owner_user_id, input.agent_id);
  if (!agent) {
    throw new Error('AGENT_NOT_FOUND');
  }

  const activePolicy = getActivePolicyForAgent(db, input.owner_user_id, agent.id);
  const existingRules = activePolicy?.rules ?? [];
  const spend = getAgentSpendTotals(db, input.owner_user_id, agent.id);

  const mergedRulesMap = new Map<string, (typeof existingRules)[number]>();
  for (const r of existingRules) {
    mergedRulesMap.set(`${r.resource}:${r.action}:${r.effect}`, r);
  }
  for (const pr of input.proposed_rules ?? []) {
    if (pr.resource.includes('*') || pr.action.includes('*')) {
      throw new Error('WILDCARD_POLICY_REJECTED');
    }
    for (const k of Array.from(mergedRulesMap.keys())) {
      if (k.startsWith(`${pr.resource}:${pr.action}:`)) {
        mergedRulesMap.delete(k);
      }
    }
    mergedRulesMap.set(`${pr.resource}:${pr.action}:${pr.effect}`, {
      id: `sim_rule_${pr.resource}_${pr.action}`,
      policy_id: activePolicy?.id ?? 'sim_policy',
      resource: pr.resource.trim(),
      action: pr.action.trim(),
      effect: pr.effect,
      constraints: pr.constraints ?? {},
      priority: pr.priority ?? (pr.effect === 'DENY' ? 10 : 90),
      expires_at: null,
    });
  }
  const proposedRules = Array.from(mergedRulesMap.values());

  const probes = [
    { label: 'Catalog search (catalog:read)', resource: 'catalog', action: 'read' },
    { label: 'Low-value checkout ₹850', resource: 'payment', action: 'purchase', amount_inr: 850 },
    { label: 'Approval-tier checkout ₹1,450', resource: 'payment', action: 'purchase', amount_inr: 1450 },
    { label: 'High-value checkout ₹5,000', resource: 'payment', action: 'purchase', amount_inr: 5000 },
    { label: 'Personal email read (email:read)', resource: 'email', action: 'read' },
    { label: 'Delegation grant (agent:delegate)', resource: 'agent', action: 'delegate' },
  ];

  const differences = probes.map((p) => {
    const before = evaluateRulesDeterministic(
      activePolicy?.id ?? null,
      activePolicy?.version ?? null,
      existingRules,
      {
        resource: p.resource,
        action: p.action,
        amount_inr: p.amount_inr,
        daily_spend_inr: spend.daily_spend_inr,
        monthly_spend_inr: spend.monthly_spend_inr,
        merchant: 'TechCraft Store',
      }
    );
    const after = evaluateRulesDeterministic(
      activePolicy?.id ?? 'sim_policy',
      (activePolicy?.version ?? 0) + 1,
      proposedRules,
      {
        resource: p.resource,
        action: p.action,
        amount_inr: p.amount_inr,
        daily_spend_inr: spend.daily_spend_inr,
        monthly_spend_inr: spend.monthly_spend_inr,
        merchant: 'TechCraft Store',
      }
    );
    const changed = before.decision !== after.decision || before.reason_code !== after.reason_code;
    let impact = 'Unchanged';
    if (changed) {
      if (before.decision === 'DENY' && after.decision !== 'DENY') {
        impact = `Expanded authority (${before.decision} -> ${after.decision}); verify least-privilege requirement.`;
      } else if (before.decision !== 'DENY' && after.decision === 'DENY') {
        impact = `Tightened guardrail (${before.decision} -> ${after.decision}).`;
      } else {
        impact = `Authorization path shifted (${before.decision}/${before.reason_code} -> ${after.decision}/${after.reason_code}).`;
      }
    }
    return {
      probe_label: p.label,
      resource: p.resource,
      action: p.action,
      amount_inr: p.amount_inr,
      existing_decision: before.decision,
      existing_reason: before.reason_code,
      proposed_decision: after.decision,
      proposed_reason: after.reason_code,
      changed,
      security_impact: impact,
    };
  });

  const currentEff = getAgentEffectiveScope(db, input.owner_user_id, agent.id);
  const allAgents = listOwnerAgents(db, input.owner_user_id);
  const children = allAgents.filter((a) => a.parent_agent_id === agent.id);
  const proposedAllowedScopes = Array.from(
    new Set(
      proposedRules
        .filter((r) => r.effect !== 'DENY')
        .filter((r) => !proposedRules.some((d) => d.effect === 'DENY' && d.resource === r.resource && d.action === r.action))
        .map((r) => `${r.resource}:${r.action}`)
    )
  ).sort();

  const affectedAgents = [
    {
      agent_id: agent.id,
      name: agent.name,
      relationship: 'subject' as const,
      current_effective_scope: currentEff.effective_scope,
      simulated_effective_scope: proposedAllowedScopes,
    },
    ...children.map((ch) => {
      const chEff = getAgentEffectiveScope(db, input.owner_user_id, ch.id);
      return {
        agent_id: ch.id,
        name: ch.name,
        relationship: 'child_descendant' as const,
        current_effective_scope: chEff.effective_scope,
        simulated_effective_scope: chEff.effective_scope.filter((s) => proposedAllowedScopes.includes(s)),
      };
    }),
  ];

  const recommendations: string[] = [];
  const piiAllow = proposedRules.find((r) => (r.resource === 'email' || r.resource === 'profile') && r.effect === 'ALLOW');
  if (piiAllow) {
    recommendations.push(`Remove ALLOW on ${piiAllow.resource}:${piiAllow.action} or gate behind APPROVAL_REQUIRED.`);
  }
  const uncappedPayment = proposedRules.find(
    (r) => r.resource === 'payment' && r.effect === 'ALLOW' && typeof r.constraints?.max_amount !== 'number'
  );
  if (uncappedPayment) {
    recommendations.push('Set explicit max_amount and require_approval_above bounds on payment:purchase rules.');
  }
  if (recommendations.length === 0) {
    recommendations.push('Simulated rules preserve default-deny posture and explicit spending/scope bounds.');
  }

  return {
    agent_id: agent.id,
    agent_name: agent.name,
    active_policy_mutated: false,
    existing_policy_version: activePolicy?.version ?? null,
    existing_rules: existingRules,
    proposed_rules_preview: proposedRules,
    differences,
    affected_agents: affectedAgents,
    what_if_delegation_analysis: input.what_if_grant_scope
      ? {
          requested_scope: input.what_if_grant_scope.trim(),
          parent_chain: currentEff.parent_chain,
          allowed_under_current_chain: currentEff.effective_scope.includes(input.what_if_grant_scope.trim()),
          consequence: 'Dry-run simulation computed effective scope intersection without modifying policy.',
        }
      : null,
    recommendations,
  };
}
