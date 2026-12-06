import type {
  ActivityTimelineEntry,
  AgentItem,
  AgentReceiptRecord,
  AlertItem,
  ApprovalItem,
  AuditChainVerification,
  AuditEventItem,
  AuthCapabilitiesReport,
  AuthSecurityEventItem,
  AuthSessionItem,
  AuthSessionResponse,
  CartSummaryItem,
  CheckupFixResult,
  CompiledPlainRuleSpec,
  DashboardOverview,
  DelegationItem,
  DemoBankStatusResponse,
  GatewayResult,
  GeminiRuntimeStatus,
  IncidentCardItem,
  LabScenarioId,
  LabScenarioResult,
  MatrixScenarioItem,
  OrganizationMemberItem,
  OwnerProfile,
  PatrolBriefingRecord,
  PatrolSettingsRecord,
  PlainRuleRecord,
  PlatformStatusComponent,
  PolicyItem,
  PolicySimulationResult,
  ProductItem,
  ProviderProbeResult,
  SecurityCheckupReport,
  SentinelMemoryItem,
  SentinelRunRecord,
  SentinelRunStreamEvent,
  SentinelToolSpec,
  ShopBotRunResult,
  SpendLedgerItem,
  SystemHealthReport,
  UserRole,
  VaultCategory,
  VaultItemHistoryMeta,
  VaultItemMetadata,
  VaultReminderRecord,
  VaultRevealResult,
} from '../types/agentvault';

// Token stored strictly in JS memory (never localStorage/sessionStorage).
let activeOwnerToken: string | null = null;
let onMfaRequiredListener: (() => void) | null = null;
let onTokenRefreshedListener: ((owner: OwnerProfile, token: string) => void) | null = null;
let refreshInFlight: Promise<string | null> | null = null;

export function setOwnerToken(token: string | null): void {
  activeOwnerToken = token;
}

export function getOwnerToken(): string | null {
  return activeOwnerToken;
}

export function setMfaRequiredHandler(handler: (() => void) | null): void {
  onMfaRequiredListener = handler;
}

export function setOnTokenRefreshedHandler(
  handler: ((owner: OwnerProfile, token: string) => void) | null
): void {
  onTokenRefreshedListener = handler;
}

export interface ApiClientError extends Error {
  status?: number;
  code?: string;
  payload?: Record<string, unknown>;
}

function shouldSkipRefreshRetry(path: string): boolean {
  return (
    path.startsWith('/v1/auth/session/refresh') ||
    path.startsWith('/v1/auth/email-otp/') ||
    path.startsWith('/v1/auth/mfa/') ||
    path.startsWith('/v1/gateway/invoke') ||
    path.startsWith('/api/gateway/invoke')
  );
}

export async function refreshOwnerSessionOnce(): Promise<string | null> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    try {
      const resp = await fetch('/v1/auth/session/refresh', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'AgentVault-SPA',
        },
        body: JSON.stringify({}),
      });
      if (!resp.ok) return null;
      const data = (await resp.json().catch(() => ({}))) as {
        restored?: boolean;
        owner?: OwnerProfile | null;
        access_token?: string | null;
      };
      if (data.restored && data.access_token && data.owner) {
        activeOwnerToken = data.access_token;
        if (onTokenRefreshedListener) {
          onTokenRefreshedListener(data.owner, data.access_token);
        }
        return data.access_token;
      }
      return null;
    } catch {
      return null;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

async function fetchWithAutoRefresh(
  path: string,
  buildInit: (token: string | null) => RequestInit
): Promise<Response> {
  const firstResp = await fetch(path, buildInit(activeOwnerToken));
  if (firstResp.status === 401 && !shouldSkipRefreshRetry(path)) {
    const newToken = await refreshOwnerSessionOnce();
    if (newToken) {
      return fetch(path, buildInit(newToken));
    }
  }
  return firstResp;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const customHeaders = (init.headers as Record<string, string>) ?? {};
  const hasExplicitAuth = Boolean(customHeaders.Authorization);
  const resp = hasExplicitAuth
    ? await fetch(path, {
        credentials: 'include',
        ...init,
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'AgentVault-SPA',
          ...customHeaders,
        },
      })
    : await fetchWithAutoRefresh(path, (token) => {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-Requested-With': 'AgentVault-SPA',
          ...customHeaders,
        };
        if (token) {
          headers.Authorization = `Bearer ${token}`;
        }
        return {
          credentials: 'include',
          ...init,
          headers,
        };
      });

  const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  if (!resp.ok) {
    const err = new Error(
      String(data.message || data.error || `HTTP ${resp.status}`)
    ) as ApiClientError;
    err.status = resp.status;
    err.code = typeof data.error === 'string' ? data.error : undefined;
    err.payload = data;
    if (err.code === 'MFA_REQUIRED' && onMfaRequiredListener) {
      onMfaRequiredListener();
    }
    throw err;
  }
  return data as T;
}

export const api = {
  health: () =>
    apiFetch<{
      status: string;
      runtime: string;
      database: string;
      supabase: { status: string; project_url: string; detail: string };
      gemini: GeminiRuntimeStatus;
      kill_switch: boolean;
      timestamp: string;
    }>('/api/health'),

  authCapabilities: () => apiFetch<AuthCapabilitiesReport>('/v1/auth/capabilities'),

  demoSession: (userId: 'usr_alex' | 'usr_blair') =>
    apiFetch<{ owner: OwnerProfile; access_token: string }>('/v1/auth/demo-session', {
      method: 'POST',
      body: JSON.stringify({ user_id: userId }),
    }),

  refreshSession: () =>
    apiFetch<{
      restored: boolean;
      owner: OwnerProfile | null;
      access_token: string | null;
      expires_in?: number;
    }>('/v1/auth/session/refresh', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  logout: () =>
    apiFetch<{ logged_out: boolean }>('/v1/auth/logout', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  authMe: () =>
    apiFetch<{
      owner: OwnerProfile;
      sessions: AuthSessionItem[];
      security_events: AuthSecurityEventItem[];
      members: OrganizationMemberItem[];
    }>('/v1/auth/me'),

  revokeSession: (sessionId: string) =>
    apiFetch<{ revoked: boolean; session_id: string }>(`/v1/auth/sessions/${sessionId}/revoke`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  revokeAllOtherSessions: (keepCurrent = true) =>
    apiFetch<{ revoked_count: number }>('/v1/auth/sessions/revoke-all', {
      method: 'POST',
      body: JSON.stringify({ keep_current: keepCurrent }),
    }),

  updateProfile: (payload: { display_name?: string; phone?: string | null }) =>
    apiFetch<{ owner: OwnerProfile }>('/v1/auth/profile', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  sendEmailOtp: (identifier: string) =>
    apiFetch<{
      ok: boolean;
      message: string;
      delivery_channel?: 'email' | 'mobile_linked_email';
      delivery_engine?: string;
      expires_in_seconds: number;
      cooldown_seconds: number;
    }>('/v1/auth/email-otp/send', {
      method: 'POST',
      body: JSON.stringify({ identifier }),
    }),

  verifyEmailOtp: (identifier: string, token: string, rememberMe = false, displayName?: string) =>
    apiFetch<AuthSessionResponse>('/v1/auth/email-otp/verify', {
      method: 'POST',
      body: JSON.stringify({
        identifier,
        token,
        remember_me: rememberMe,
        ...(displayName?.trim() ? { display_name: displayName.trim() } : {}),
      }),
    }),

  sendPhoneOtp: (phone: string) =>
    apiFetch<{ ok: boolean; message: string; expires_in_seconds: number; cooldown_seconds: number }>(
      '/v1/auth/phone-otp/send',
      {
        method: 'POST',
        body: JSON.stringify({ phone }),
      }
    ),

  verifyPhoneOtp: (phone: string, token: string, rememberMe = false) =>
    apiFetch<AuthSessionResponse>('/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: JSON.stringify({ phone, token, remember_me: rememberMe }),
    }),

  getOAuthUrl: (provider: 'google' | 'github') => {
    const openerOrigin = typeof window !== 'undefined' ? window.location.origin : '';
    const qs = new URLSearchParams({ provider });
    if (openerOrigin) qs.set('opener_origin', openerOrigin);
    return apiFetch<{ ok: boolean; url: string; callback_url: string; nonce?: string; poll_secret?: string }>(
      `/v1/auth/oauth/url?${qs.toString()}`
    );
  },

  getOAuthHandshakeStatus: (nonce: string, secret: string) => {
    const qs = new URLSearchParams({ nonce, secret });
    return apiFetch<{
      ok: boolean;
      state: 'PENDING' | 'COMPLETED' | 'ERROR';
      error_message?: string | null;
      owner?: OwnerProfile;
      access_token?: string;
      mfa_required?: boolean;
      expires_in?: number;
    }>(`/v1/auth/oauth/status?${qs.toString()}`);
  },

  exchangeOAuthCallback: (payload: {
    code?: string | null;
    state?: string | null;
    access_token?: string | null;
    provider?: string;
  }) =>
    apiFetch<AuthSessionResponse>('/v1/auth/oauth/exchange', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  beginTotpEnrollment: () =>
    apiFetch<{ secret: string; otpauth_uri: string; qr_data_url: string }>('/v1/auth/mfa/enroll', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  confirmTotpEnrollment: (code: string) =>
    apiFetch<{
      ok: true;
      mfa_enabled: true;
      recovery_codes: string[];
      owner: OwnerProfile;
      access_token: string;
    }>('/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  verifyMfaChallenge: (code: string) =>
    apiFetch<{
      ok: true;
      owner: OwnerProfile;
      access_token: string;
      used_recovery_code: boolean;
    }>('/v1/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  disableTotpMfa: (code: string) =>
    apiFetch<{ mfa_enabled: false }>('/v1/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  inviteOrgMember: (payload: { email: string; display_name: string; role: UserRole }) =>
    apiFetch<{ member: OrganizationMemberItem }>('/v1/auth/roles/invite', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateOrgMemberRole: (userId: string, role: UserRole) =>
    apiFetch<{ members: OrganizationMemberItem[] }>('/v1/auth/roles/update', {
      method: 'POST',
      body: JSON.stringify({ user_id: userId, role }),
    }),

  overview: () => apiFetch<DashboardOverview>('/v1/dashboard/overview'),

  platformStatus: () =>
    apiFetch<{ components: PlatformStatusComponent[]; checked_at: string }>('/v1/platform/status'),

  // ── Real Sentinel Agent Runs ──────────────────────────────────────────────
  listSentinelTools: () =>
    apiFetch<{
      tools: SentinelToolSpec[];
      auto_tools: string[];
      ask_tools: string[];
      gemini: GeminiRuntimeStatus;
    }>('/api/sentinel/tools'),

  listRuns: (limit = 25) =>
    apiFetch<{ runs: SentinelRunRecord[]; gemini: GeminiRuntimeStatus }>(`/api/runs?limit=${limit}`),

  getRun: (runId: string) =>
    apiFetch<{ run: SentinelRunRecord }>(`/api/runs/${encodeURIComponent(runId)}`),

  startRun: (goal: string, synchronous = false) =>
    apiFetch<{ run: SentinelRunRecord }>('/api/runs', {
      method: 'POST',
      body: JSON.stringify({ goal, synchronous }),
    }),

  stopRun: (runId: string) =>
    apiFetch<{ run: SentinelRunRecord }>(`/api/runs/${encodeURIComponent(runId)}/stop`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  streamRunEvents: async (
    runId: string,
    onEvent: (evt: SentinelRunStreamEvent) => void,
    signal?: AbortSignal
  ): Promise<void> => {
    const resp = await fetchWithAutoRefresh(`/api/runs/${encodeURIComponent(runId)}/stream`, (token) => ({
      method: 'GET',
      credentials: 'include',
      signal,
      headers: {
        'X-Requested-With': 'AgentVault-SPA',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    }));
    if (!resp.ok || !resp.body) {
      const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      throw new Error(String(data.message || data.error || `HTTP ${resp.status}`));
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split('\n\n');
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const line = part.split('\n').find((l) => l.startsWith('data:'));
        if (!line) continue;
        const raw = line.slice(5).trim();
        if (!raw) continue;
        try {
          onEvent(JSON.parse(raw) as SentinelRunStreamEvent);
        } catch {
          // Ignore malformed chunk
        }
      }
    }
    if (buffer.trim()) {
      const line = buffer.split('\n').find((l) => l.startsWith('data:'));
      if (line) {
        const raw = line.slice(5).trim();
        if (raw) {
          try {
            onEvent(JSON.parse(raw) as SentinelRunStreamEvent);
          } catch {
            // Ignore malformed trailing chunk
          }
        }
      }
    }
  },

  // ── Approvals & Transactions ──────────────────────────────────────────────
  listApprovals: () => apiFetch<{ approvals: ApprovalItem[] }>('/v1/approvals'),

  decideApproval: (approvalId: string, decision: 'APPROVED' | 'REJECTED', autoExecute = true) =>
    apiFetch<{ approval: ApprovalItem; execution?: GatewayResult | null; resumed_run?: SentinelRunRecord | null }>(
      `/api/approvals/${encodeURIComponent(approvalId)}`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, auto_execute: autoExecute }),
      }
    ),

  approveRequest: (approvalId: string, autoExecute = true) =>
    apiFetch<{ approval: ApprovalItem; execution?: GatewayResult | null; resumed_run?: SentinelRunRecord | null }>(
      `/v1/approvals/${encodeURIComponent(approvalId)}/approve`,
      {
        method: 'POST',
        body: JSON.stringify({ auto_execute: autoExecute }),
      }
    ),

  rejectRequest: (approvalId: string) =>
    apiFetch<{ approval: ApprovalItem; resumed_run?: SentinelRunRecord | null }>(
      `/v1/approvals/${encodeURIComponent(approvalId)}/reject`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    ),

  executeApprovalWithOptionalTamper: (
    approvalId: string,
    overrides?: { override_amount_inr?: number; override_merchant?: string }
  ) =>
    fetchWithAutoRefresh(`/v1/approvals/${encodeURIComponent(approvalId)}/execute`, (token) => ({
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'AgentVault-SPA',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(overrides ?? {}),
    })).then(async (r) => ({ status: r.status, body: (await r.json()) as GatewayResult })),

  getTransactionLedger: () =>
    apiFetch<{ ledger: SpendLedgerItem[]; carts: CartSummaryItem[]; catalogue: ProductItem[] }>(
      '/v1/transactions/ledger'
    ),

  // ── Vault & Labelled Demo Bank Sandbox ────────────────────────────────────
  sendStepUpOtp: () =>
    apiFetch<{
      ok: boolean;
      message: string;
      delivery_engine?: string;
      expires_in_seconds: number;
      cooldown_seconds: number;
    }>('/v1/auth/reauthenticate/otp/send', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  reauthenticateSession: (payload: { otp_code?: string; totp_code?: string; confirm_demo?: boolean }) =>
    apiFetch<{ ok: true; reauth_at: string }>('/v1/auth/reauthenticate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listVaultItems: (params?: { category?: VaultCategory | ''; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.category) qs.set('category', params.category);
    if (params?.q) qs.set('q', params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiFetch<{ items: VaultItemMetadata[]; reminders: VaultReminderRecord[] }>(`/v1/vault/items${suffix}`);
  },

  getVaultItemHistory: (itemId: string) =>
    apiFetch<{ history: VaultItemHistoryMeta[] }>(`/api/vault/history/${encodeURIComponent(itemId)}`),

  createVaultItem: (payload: {
    category: VaultCategory;
    title: string;
    subtitle?: string;
    username_or_ref?: string | null;
    secret?: string | null;
    notes?: string;
    attachment_name?: string;
    attachment_mime?: string;
    attachment_base64?: string;
    expires_at?: string | null;
  }) =>
    apiFetch<{ item: VaultItemMetadata }>('/v1/vault/items', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateVaultItem: (
    itemId: string,
    payload: {
      title?: string;
      subtitle?: string;
      username_or_ref?: string | null;
      secret?: string | null;
      notes?: string;
      expires_at?: string | null;
      rotate_recommended?: boolean;
    }
  ) =>
    apiFetch<{ item: VaultItemMetadata }>(`/v1/vault/items/${encodeURIComponent(itemId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteVaultItem: (itemId: string) =>
    apiFetch<{ deleted: boolean; item_id: string }>(`/v1/vault/items/${encodeURIComponent(itemId)}`, {
      method: 'DELETE',
    }),

  revealVaultItem: (itemId: string) =>
    apiFetch<VaultRevealResult>(`/v1/vault/items/${encodeURIComponent(itemId)}/reveal`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  getSecurityCheckup: () => apiFetch<SecurityCheckupReport>('/v1/security/checkup'),

  fixCheckupFinding: (findingId: string) =>
    apiFetch<CheckupFixResult>(`/v1/security/checkup/fix/${encodeURIComponent(findingId)}`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  getDemoBankStatus: () => apiFetch<DemoBankStatusResponse>('/api/demo-bank/status'),

  seedDemoBankCredential: (password?: string) =>
    apiFetch<{ vault_item_id: string; username: string; title: string; status: DemoBankStatusResponse }>(
      '/api/demo-bank/seed',
      {
        method: 'POST',
        body: JSON.stringify(password ? { password } : {}),
      }
    ),

  loginDemoBank: (payload: { username: string; password: string; vault_item_id?: string }) =>
    apiFetch<{
      ok: boolean;
      sandbox_notice: string;
      account_label: string;
      account_number_masked: string;
      balance_inr?: number;
      last_login_at?: string;
      log_id: string;
      message: string;
    }>('/api/demo-bank/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // ── My Agents, Policies, Plain Rules & Delegations ────────────────────────
  listAgents: () => apiFetch<{ agents: AgentItem[] }>('/v1/agents'),

  registerAgent: (payload: { name: string; purpose: string; parent_agent_id?: string | null; ttl_hours?: number }) =>
    apiFetch<{ agent: AgentItem; raw_api_key: string; key_prefix: string }>('/v1/agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  rotateCredential: (agentId: string) =>
    apiFetch<{ raw_api_key: string; key_prefix: string; token_version: number }>(
      `/v1/agents/${encodeURIComponent(agentId)}/credentials/rotate`,
      { method: 'POST' }
    ),

  transitionAgentStatus: (agentId: string, status: 'ACTIVE' | 'SUSPENDED') =>
    apiFetch<{ agent: AgentItem }>(`/v1/agents/${encodeURIComponent(agentId)}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),

  revokeAgent: (agentId: string, reason?: string) =>
    apiFetch<{ revoked_agent_ids: string[]; revoked_delegation_ids: string[]; revoked_at: string }>(
      `/v1/agents/${encodeURIComponent(agentId)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      }
    ),

  exchangeAgentToken: (apiKey: string) =>
    apiFetch<{ access_token: string; expires_in: number; agent_id: string; token_version: number }>(
      '/v1/agents/token',
      {
        method: 'POST',
        body: JSON.stringify({ api_key: apiKey }),
      }
    ),

  listPolicies: () => apiFetch<{ policies: PolicyItem[] }>('/v1/policies'),

  publishPolicy: (payload: {
    subject_agent_id: string;
    name: string;
    rules: Array<{
      resource: string;
      action: string;
      effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
      constraints: Record<string, unknown>;
      priority: number;
    }>;
  }) =>
    apiFetch<{ policy: PolicyItem }>('/v1/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  simulatePolicyWhatIf: (payload: {
    agent_id: string;
    proposed_rules?: Array<{
      resource: string;
      action: string;
      effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
      constraints?: Record<string, unknown>;
      priority?: number;
    }>;
    what_if_grant_scope?: string;
  }) =>
    apiFetch<{ simulation: PolicySimulationResult }>('/v1/policies/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listPlainRules: (agentId?: string) =>
    apiFetch<{ rules: PlainRuleRecord[] }>(
      `/v1/policies/plain${agentId ? `?agent_id=${encodeURIComponent(agentId)}` : ''}`
    ),

  previewPlainRule: (sentence: string) =>
    apiFetch<{ ok: true; original_sentence: string; compiled_rule: CompiledPlainRuleSpec }>(
      '/v1/policies/plain/preview',
      {
        method: 'POST',
        body: JSON.stringify({ sentence }),
      }
    ),

  confirmPlainRule: (agentId: string, sentence: string) =>
    apiFetch<{ ok: true; plain_rule: PlainRuleRecord; policy_version: number; message: string }>(
      '/v1/policies/plain/confirm',
      {
        method: 'POST',
        body: JSON.stringify({ agent_id: agentId, sentence }),
      }
    ),

  listDelegations: () => apiFetch<{ delegations: DelegationItem[] }>('/v1/delegations'),

  createDelegation: (payload: {
    parent_agent_id: string;
    child_agent_id: string;
    requested_scopes: string[];
    purpose: string;
    ttl_hours: number;
  }) =>
    apiFetch<{ ok: boolean; delegation?: DelegationItem; effective_scope: string[]; reason_code?: string; message?: string }>(
      '/v1/delegations',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  // ── Activity, Receipts, Alerts & Audit Chain ──────────────────────────────
  activityTimeline: (params?: {
    agent_id?: string;
    status?: string;
    type?: string;
    date_from?: string;
    date_to?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.agent_id) qs.set('agent_id', params.agent_id);
    if (params?.status) qs.set('status', params.status);
    if (params?.type) qs.set('type', params.type);
    if (params?.date_from) qs.set('date_from', params.date_from);
    if (params?.date_to) qs.set('date_to', params.date_to);
    if (params?.limit) qs.set('limit', String(params.limit));
    const q = qs.toString();
    return apiFetch<{ timeline: ActivityTimelineEntry[] }>(`/v1/activity/timeline${q ? `?${q}` : ''}`);
  },

  listActivityReceipts: (limit = 40) =>
    apiFetch<{ receipts: AgentReceiptRecord[] }>(`/v1/activity/receipts?limit=${limit}`),

  undoActivityReceipt: (receiptId: string) =>
    apiFetch<{ ok: true; receipt: AgentReceiptRecord; message: string }>(
      `/v1/activity/receipts/${encodeURIComponent(receiptId)}/undo`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    ),

  listAuditEvents: (params?: { actor?: string; tool?: string; decision?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.actor) qs.set('actor', params.actor);
    if (params?.tool) qs.set('tool', params.tool);
    if (params?.decision) qs.set('decision', params.decision);
    if (params?.search) qs.set('search', params.search);
    const queryStr = qs.toString();
    return apiFetch<{
      events: AuditEventItem[];
      integrity: AuditChainVerification;
    }>(`/v1/audit/events${queryStr ? `?${queryStr}` : ''}`);
  },

  verifyAuditChain: () => apiFetch<{ integrity: AuditChainVerification }>('/api/audit/verify'),

  summarizeAudit: () =>
    apiFetch<{ provider: string; summary: string }>('/v1/audit/summarize', { method: 'POST' }),

  listAlerts: () => apiFetch<{ alerts: AlertItem[] }>('/v1/monitoring/alerts'),

  acknowledgeAlert: (alertId: string) =>
    apiFetch<{ acknowledged: boolean }>(`/v1/monitoring/alerts/${encodeURIComponent(alertId)}/ack`, {
      method: 'POST',
    }),

  listIncidents: (limit = 20) => apiFetch<{ incidents: IncidentCardItem[] }>(`/v1/incidents?limit=${limit}`),

  // ── Attack Lab: Live ShopBot + Gateway Matrix Scenarios ───────────────────
  runLiveShopBot: (goal: string) =>
    apiFetch<ShopBotRunResult>('/api/shopbot/run', {
      method: 'POST',
      body: JSON.stringify({ goal }),
    }),

  runLabScenario: (scenarioId: LabScenarioId) =>
    apiFetch<LabScenarioResult>(`/v1/lab/scenarios/${scenarioId}`, { method: 'POST' }),

  resetLabSandbox: () => apiFetch<{ reset: boolean; message: string }>('/v1/lab/reset', { method: 'POST' }),

  runTestMatrix: () =>
    apiFetch<{
      passed_count: number;
      total_count: number;
      all_passed: boolean;
      run_at: string;
      scenarios: MatrixScenarioItem[];
    }>('/v1/test-matrix/run', { method: 'POST' }),

  workbenchInvoke: (payload: {
    agent_id: string;
    channel: 'REST' | 'MCP';
    tool: string;
    arguments: Record<string, unknown>;
    idempotency_key?: string;
  }) =>
    apiFetch<GatewayResult>('/v1/gateway/workbench-invoke', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // ── Settings: Daily Patrol, Memory, Kill Switch & System Health ───────────
  getPatrolSettings: () =>
    apiFetch<{ settings: PatrolSettingsRecord; briefings: PatrolBriefingRecord[] }>('/api/settings/patrol'),

  updatePatrolSettings: (payload: { enabled?: boolean; email_delivery?: boolean }) =>
    apiFetch<{ settings: PatrolSettingsRecord }>('/api/settings/patrol', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  triggerPatrolNow: () =>
    apiFetch<{ ok: true; mode: string; run: SentinelRunRecord }>('/api/patrol', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  listMemories: () => apiFetch<{ memories: SentinelMemoryItem[] }>('/api/memory'),

  addMemory: (fact: string, category = 'general') =>
    apiFetch<{ memory: SentinelMemoryItem }>('/api/memory', {
      method: 'POST',
      body: JSON.stringify({ fact, category }),
    }),

  deleteMemory: (memoryId: string) =>
    apiFetch<{ deleted: boolean; id: string }>(`/api/memory/${encodeURIComponent(memoryId)}`, {
      method: 'DELETE',
    }),

  getKillSwitch: () => apiFetch<{ active: boolean }>('/api/kill-switch'),

  setKillSwitch: (active: boolean) =>
    apiFetch<{ active: boolean }>('/api/kill-switch', {
      method: 'POST',
      body: JSON.stringify({ active }),
    }),

  systemHealth: () => apiFetch<SystemHealthReport>('/v1/system/health'),

  verifyIntegrations: () =>
    apiFetch<{ checked_at: string; results: ProviderProbeResult[] }>('/v1/system/integrations/verify', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  resetDemo: () => apiFetch<{ reset: boolean; message: string }>('/v1/demo/reset', { method: 'POST' }),
};
