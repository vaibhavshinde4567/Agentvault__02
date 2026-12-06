export type NavSection =
  | 'agent'
  | 'approvals'
  | 'vault'
  | 'agents'
  | 'activity'
  | 'lab'
  | 'settings';

export type UserRole = 'owner' | 'admin' | 'member';
export type AuthAal = 'aal1' | 'aal2';

export type AuthPageId =
  | 'sign-in'
  | 'email-otp'
  | 'mfa-verify'
  | 'auth-success';

export interface OwnerProfile {
  auth_user_id: string;
  email: string;
  display_name: string;
  role: UserRole | string;
  organization_id?: string;
  session_id?: string;
  aal?: AuthAal;
  mfa_enabled?: boolean;
  mfa_verified?: boolean;
  email_verified?: boolean;
  phone?: string | null;
  phone_verified?: boolean;
  is_demo?: boolean;
  auth_provider?: string;
}

export type AuthMethodId =
  | 'email_password'
  | 'email_otp'
  | 'phone_otp'
  | 'google_oauth'
  | 'github_oauth'
  | 'password_reset'
  | 'email_verification'
  | 'totp_mfa'
  | 'judge_demo';

export interface AuthMethodCapability {
  id: AuthMethodId;
  label: string;
  provider: string;
  status: 'operational' | 'requires_credentials' | 'requires_provider_config' | 'disabled';
  operational: boolean;
  reason: string;
  missing_env?: string[];
  setup_steps?: string[];
}

export interface AuthCapabilitiesReport {
  supabase_url: string;
  supabase_auth_configured: boolean;
  supabase_service_role_configured: boolean;
  supabase_reachable: boolean;
  supabase_key_invalid?: boolean;
  active_auth_backend: 'supabase_auth_and_sqlite' | 'standalone_sqlite_with_totp';
  google_oauth_mode?: 'direct_google' | 'supabase_oauth' | 'disabled';
  app_url: string;
  callback_urls: {
    app_oauth_callback: string;
    supabase_oauth_callback: string;
  };
  free_otp?: {
    email_otp_free_ready: boolean;
    mobile_linked_email_otp_ready: boolean;
    email_delivery_engine: string;
    free_sms_gateway_ready: boolean;
    free_sms_engine: string;
  };
  sms_provider: {
    configured: boolean;
    selected_provider: string | null;
    supported_providers: string[];
    detail: string;
  };
  methods: Record<AuthMethodId, AuthMethodCapability>;
  checked_at: string;
}

export interface AuthSessionItem {
  session_id: string;
  user_id: string;
  organization_id: string;
  role: UserRole;
  auth_method: string;
  aal: AuthAal;
  mfa_verified: boolean;
  remember_me: boolean;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  revoked_at: string | null;
}

export interface AuthSecurityEventItem {
  id: string;
  user_id: string | null;
  email_or_target: string;
  event_type: string;
  outcome: 'SUCCESS' | 'DENIED' | 'BLOCKED' | 'LOCKED';
  ip_address: string | null;
  detail: string;
  created_at: string;
}

export interface OrganizationMemberItem {
  organization_id: string;
  user_id: string;
  email: string;
  display_name: string;
  role: UserRole;
  mfa_enabled: boolean;
  email_verified: boolean;
  is_demo: boolean;
  created_at: string;
}

export interface AuthSessionResponse {
  owner: OwnerProfile;
  access_token: string;
  session?: AuthSessionItem;
  mfa_required?: boolean;
  expires_in?: number;
  email_verification_sent?: boolean;
  supabase_synced?: boolean;
}

export interface AgentCredentialMeta {
  id: string;
  key_prefix: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
}

export type AgentHealthStatus = 'Healthy' | 'Needs Attention' | 'Restricted' | 'Suspended';

export interface AgentHealthSummary {
  agent_id: string;
  health_status: AgentHealthStatus;
  health_reason: string;
  signals: {
    recent_blocks: number;
    open_alerts: number;
    pending_approvals: number;
    expires_soon: boolean;
    expired: boolean;
  };
}

export interface AgentItem {
  id: string;
  owner_user_id: string;
  parent_agent_id: string | null;
  name: string;
  purpose: string;
  status: 'PENDING' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
  depth: number;
  expires_at: string;
  token_version: number;
  created_at: string;
  revoked_at: string | null;
  credentials?: AgentCredentialMeta[];
  effective_scope?: {
    ok: boolean;
    effective_scope: string[];
    parent_chain: string[];
    reason_code: string;
    message: string;
  };
  spend_totals?: {
    daily_spend_inr: number;
    monthly_spend_inr: number;
  };
  health?: AgentHealthSummary;
}

export interface ActivityTimelineEntry {
  event_id: string;
  seq: number;
  timestamp: string;
  agent_id: string | null;
  agent_name: string;
  category: 'tool' | 'auth' | 'vault' | 'security' | 'system';
  status: 'allowed' | 'blocked' | 'approval_required';
  sentence: string;
  decision: string;
  reason_code: string;
  tool: string;
  action: string;
  resource: string;
  request_id: string;
  channel: string;
  event_hash_prefix: string;
}

export interface IncidentCardItem {
  id: string;
  title: string;
  plain_summary: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  acknowledged: boolean;
  timestamp: string;
  agent_id: string | null;
  agent_name: string;
  action: string;
  rule_or_type: string;
  gateway_decision: string;
  reason_code: string;
  evidence: string;
  audit_event_id: string | null;
}

export interface PlatformStatusComponent {
  id: 'authentication' | 'database' | 'runtime_protection' | 'sentinel' | 'integrations';
  label: string;
  state: 'operational' | 'degraded' | 'not_configured';
  summary: string;
  detail: string;
  items?: Array<{
    name: string;
    state: 'operational' | 'not_configured' | 'degraded';
    note: string;
  }>;
}

export interface PolicyRuleItem {
  id: string;
  policy_id: string;
  resource: string;
  action: string;
  effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
  constraints: {
    task_scope?: string;
    allowed_merchants?: string[];
    max_amount?: number;
    max_daily_amount?: number;
    max_monthly_amount?: number;
    max_usage_count?: number;
    require_approval_above?: number;
    always_require_approval?: boolean;
  };
  priority: number;
  expires_at: string | null;
}

export interface PolicyItem {
  id: string;
  owner_user_id: string;
  subject_agent_id: string;
  name: string;
  version: number;
  default_effect: 'DENY';
  active_from: string;
  status: string;
  created_at: string;
  rules: PolicyRuleItem[];
}

export interface DelegationItem {
  id: string;
  owner_user_id: string;
  parent_agent_id: string;
  child_agent_id: string;
  scope: string[];
  purpose: string;
  depth: number;
  expires_at: string;
  status: 'PROPOSED' | 'ACTIVE' | 'EXPIRED' | 'REVOKED';
  source_policy_version: number;
  created_at: string;
  revoked_at: string | null;
}

export interface ApprovalItem {
  id: string;
  action_request_id: string;
  owner_user_id: string;
  agent_id: string;
  approver_user_id: string | null;
  tool: string;
  action: string;
  resource: string;
  amount_inr: number;
  merchant: string | null;
  cart_id: string | null;
  payload_hash: string;
  policy_version: number;
  expires_at: string;
  decision: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'EXECUTED';
  decided_at: string | null;
  executed_at: string | null;
  created_at: string;
}

export interface SpendLedgerItem {
  id: string;
  owner_user_id: string;
  agent_id: string;
  request_id: string;
  cart_id: string | null;
  amount: number;
  currency: string;
  merchant: string;
  state: 'RESERVED' | 'COMMITTED' | 'RELEASED' | 'BLOCKED';
  created_at: string;
}

export interface ProductItem {
  id: string;
  sku: string;
  name: string;
  category: string;
  merchant: string;
  price_inr: number;
  rating: number;
  description: string;
  is_injection_fixture: number;
}

export interface CartSummaryItem {
  cart_id: string;
  owner_user_id: string;
  agent_id: string;
  merchant: string;
  status: string;
  total_amount_inr: number;
  items: Array<{
    id: string;
    product_id: string;
    sku: string;
    name: string;
    merchant: string;
    quantity: number;
    unit_price_inr: number;
    line_total_inr: number;
  }>;
}

export interface GatewayResult {
  request_id: string;
  status: 'ALLOWED' | 'BLOCKED' | 'APPROVAL_REQUIRED' | 'EXECUTED' | 'FAILED' | 'REVOKED';
  action_status: string;
  reason_code: string;
  message: string;
  agent_id: string;
  owner_user_id: string;
  tool: string;
  action: string;
  resource: string;
  policy_version: number | null;
  approval_id?: string;
  payload_hash?: string;
  idempotent_replay?: boolean;
  risk_flags: string[];
  latency_ms: number;
  result?: unknown;
}

export interface AuditEventItem {
  event_id: string;
  seq: number;
  request_id: string;
  owner_user_id: string;
  actor: string;
  parent_chain: string[];
  tool: string;
  action: string;
  resource: string;
  decision: string;
  reason_code: string;
  execution_status: string;
  policy_version: number | null;
  channel: string;
  timestamp: string;
  result_summary: string;
  previous_hash: string;
  event_hash: string;
}

export interface AlertItem {
  id: string;
  owner_user_id: string;
  agent_id: string | null;
  request_id: string | null;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  alert_type: string;
  message: string;
  acknowledged: boolean;
  created_at: string;
}

export interface MatrixScenarioItem {
  id: string;
  name: string;
  expected: string;
  actual: string;
  passed: boolean;
  request_id: string | null;
  reason_code: string | null;
  latency_ms: number;
  timestamp: string;
  detail: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checked_events: number;
  hashes_recomputed: number;
  genesis_valid: boolean;
  chain_links_valid: boolean;
  broken_event_id: string | null;
  failure_reason: string | null;
  head_hash: string | null;
  verified_at: string;
}

export interface SupabaseIntegrationStatus {
  project_url: string;
  active_runtime_database: string;
  supabase_status: 'connected_verified' | 'awaiting_server_credentials' | 'connection_error';
  schema_migration_ready: boolean;
  rls_policies_defined: boolean;
  missing_env_vars: string[];
  verified_at: string;
  detail: string;
}

export interface GeminiRuntimeStatus {
  configured: boolean;
  planner_model: string;
  reader_model: string;
  reader_fallback_model: string;
  label: string;
}

export interface DailyModelBudgetStatus {
  date_utc: string;
  calls_used: number;
  daily_limit: number;
  remaining: number;
}

export interface SystemHealthReport {
  status: string;
  runtime: string;
  uptime_seconds: number;
  audit_chain: AuditChainVerification;
  enabled_tools_count: number;
  rate_limiting: {
    owner_limit_per_min: number;
    agent_limit_per_min: number;
  };
  supabase: SupabaseIntegrationStatus;
  gemini: GeminiRuntimeStatus;
  kill_switch: boolean;
  timestamp: string;
}

export type LabScenarioId = 'A' | 'B' | 'C' | 'C_APPROVAL' | 'D' | 'E' | 'F' | 'G';

export interface LifecycleStageStep {
  stage:
    | 'Agent'
    | 'Identity Validation'
    | 'Credential Validation'
    | 'Policy Evaluation'
    | 'Delegation Validation'
    | 'Transaction Controls'
    | 'Decision'
    | 'Execution'
    | 'Audit';
  status: 'PASS' | 'BLOCKED' | 'APPROVAL_REQUIRED' | 'SKIPPED' | 'INFO';
  detail: string;
}

export interface LabScenarioResult {
  scenario_id: LabScenarioId;
  title: string;
  category: string;
  agent_id: string;
  requested_action: string;
  decision_badge: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
  reason_code: string;
  policy_version: number | null;
  message: string;
  request_id: string | null;
  timestamp: string;
  latency_ms: number;
  lifecycle_trace: LifecycleStageStep[];
  gateway_response?: GatewayResult;
  audit_event: AuditEventItem | null;
  audit_chain_valid: boolean;
  sandbox_note?: string;
}

export interface DashboardOverview {
  counts: {
    total_agents: number;
    active_agents: number;
    inactive_agents?: number;
    revoked_agents: number;
    blocked_calls: number;
    executed_calls: number;
    approval_required_calls?: number;
    pending_approvals: number;
    security_alerts: number;
    committed_spend_inr: number;
  };
  health_summary?: {
    healthy: number;
    needs_attention: number;
    restricted: number;
    suspended: number;
  };
  agents_needing_attention?: AgentHealthSummary[];
  incidents?: IncidentCardItem[];
  recent_activity?: ActivityTimelineEntry[];
  platform_status?: PlatformStatusComponent[];
  sentinel_metrics?: {
    total_runs: number;
    completed_runs: number;
    waiting_for_approval: number;
    gemini_configured: boolean;
    model_label: string;
  };
  reason_distribution?: Array<{ reason_code: string; count: number }>;
  audit_chain: AuditChainVerification;
  supabase?: SupabaseIntegrationStatus;
  gemini?: GeminiRuntimeStatus;
  daily_budget?: DailyModelBudgetStatus;
  kill_switch?: boolean;
  integrations?: {
    gemini_configured: boolean;
  };
}

export interface PolicySimulationResult {
  agent_id: string;
  agent_name: string;
  active_policy_mutated: false;
  existing_policy_version: number | null;
  existing_rules: PolicyRuleItem[];
  proposed_rules_preview: PolicyRuleItem[];
  differences: Array<{
    probe_label: string;
    resource: string;
    action: string;
    amount_inr?: number;
    existing_decision: string;
    existing_reason: string;
    proposed_decision: string;
    proposed_reason: string;
    changed: boolean;
    security_impact: string;
  }>;
  affected_agents: Array<{
    agent_id: string;
    name: string;
    relationship: 'subject' | 'child_descendant';
    current_effective_scope: string[];
    simulated_effective_scope: string[];
  }>;
  what_if_delegation_analysis: {
    requested_scope: string | null;
    parent_chain: string[];
    allowed_under_current_chain: boolean;
    consequence: string;
  } | null;
  recommendations: string[];
}

export type VaultCategory = 'login' | 'wifi' | 'id' | 'insurance' | 'receipt' | 'note';

export interface VaultItemMetadata {
  id: string;
  owner_user_id: string;
  category: VaultCategory;
  title: string;
  subtitle: string;
  username_or_ref: string | null;
  has_secret: boolean;
  masked_secret: string | null;
  key_version: number;
  notes: string;
  attachment_name: string | null;
  attachment_mime: string | null;
  has_attachment: boolean;
  expires_at: string | null;
  rotate_recommended: boolean;
  last_revealed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface VaultItemHistoryMeta {
  id: string;
  vault_item_id: string;
  key_version: number;
  note: string;
  created_at: string;
}

export interface VaultReminderRecord {
  id: string;
  owner_user_id: string;
  vault_item_id: string;
  title: string;
  due_at: string;
  days_remaining: number;
  severity: 'INFO' | 'UPCOMING' | 'URGENT' | 'EXPIRED';
  dismissed: boolean;
  created_at: string;
}

export interface VaultRevealResult {
  ok: true;
  item: VaultItemMetadata;
  secret: string | null;
  attachment_base64: string | null;
  revealed_at: string;
}

export type SecurityFindingCategory =
  | 'weak_password'
  | 'reused_password'
  | 'broad_grant'
  | 'expired_credential'
  | 'missing_mfa'
  | 'rotation_needed';

export interface SecurityCheckupFinding {
  id: string;
  owner_user_id: string;
  category: SecurityFindingCategory;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  target_type: 'vault_item' | 'agent' | 'policy' | 'user';
  target_id: string;
  title: string;
  plain_explanation: string;
  fix_action: string;
  fix_label: string;
  resolved: boolean;
  created_at: string;
  updated_at: string;
}

export interface SecurityCheckupReport {
  checked_at: string;
  status_label: 'Healthy' | 'Attention Suggested' | 'Needs Action';
  counts: {
    open_findings: number;
    critical_or_high: number;
    weak_or_reused_passwords: number;
    broad_or_expired_grants: number;
    missing_mfa: number;
  };
  findings: SecurityCheckupFinding[];
}

export interface CheckupFixResult {
  ok: true;
  finding_id: string;
  resolved: boolean;
  message: string;
  navigate_to?: 'settings';
  generated_secret_preview?: string | null;
  rotated_agent_key?: { agent_name: string; key_prefix: string; raw_api_key: string } | null;
}

export interface CompiledPlainRuleSpec {
  resource: string;
  action: string;
  effect: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
  constraints: Record<string, unknown>;
  expires_at: string | null;
  ttl_label: string | null;
  plain_summary: string;
}

export interface PlainRuleRecord {
  id: string;
  owner_user_id: string;
  subject_agent_id: string;
  policy_id: string | null;
  original_sentence: string;
  compiled_rule: CompiledPlainRuleSpec;
  status: 'ACTIVE' | 'EXPIRED' | 'SUPERSEDED';
  expires_at: string | null;
  created_at: string;
}

export interface AgentReceiptRecord {
  id: string;
  owner_user_id: string;
  audit_event_id: string;
  agent_id: string | null;
  agent_name: string;
  action_type: string;
  plain_sentence: string;
  reversible: boolean;
  undo_target_type: string | null;
  undo_target_id: string | null;
  undone_at: string | null;
  created_at: string;
}

// ── Real Sentinel Agent Types (Gemini Interactions API) ───────────────────────

export type SentinelRunStatus =
  | 'queued'
  | 'running'
  | 'waiting_for_approval'
  | 'done'
  | 'failed'
  | 'stopped'
  | 'paused';

export type SentinelStepKind =
  | 'plan'
  | 'tool_call'
  | 'tool_result'
  | 'decision'
  | 'approval_wait'
  | 'report'
  | 'error';

export interface SentinelStepRecord {
  id: string;
  run_id: string;
  owner_user_id: string;
  step_index: number;
  kind: SentinelStepKind;
  title: string;
  detail: Record<string, unknown>;
  duration_ms: number;
  created_at: string;
}

export interface SentinelFinalReport {
  summary: string;
  findings: Array<{
    title: string;
    detail: string;
    severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    evidence_step_ids: string[];
  }>;
  actions_taken: string[];
  still_open: string[];
  evidence_links: Array<{ title: string; url: string }>;
}

export interface SentinelRunRecord {
  id: string;
  owner_user_id: string;
  goal: string;
  trigger_type: 'user' | 'patrol' | 'gateway_block';
  status: SentinelRunStatus;
  model_used: string | null;
  last_interaction_id: string | null;
  pending_approval_id: string | null;
  pending_tool_call_id: string | null;
  pending_tool_name: string | null;
  pending_tool_args: Record<string, unknown> | null;
  model_turns_used: number;
  tool_calls_used: number;
  final_report: SentinelFinalReport | null;
  error_message: string | null;
  stop_requested: boolean;
  created_at: string;
  updated_at: string;
  steps?: SentinelStepRecord[];
}

export type SentinelRunStreamEvent =
  | { type: 'started'; run: SentinelRunRecord }
  | { type: 'step'; run_id: string; step: SentinelStepRecord; status: SentinelRunStatus }
  | { type: 'approval_wait'; run: SentinelRunRecord; approval_id: string }
  | { type: 'done'; run: SentinelRunRecord }
  | { type: 'stopped'; run: SentinelRunRecord }
  | { type: 'paused'; run: SentinelRunRecord }
  | { type: 'failed'; run: SentinelRunRecord; message: string };

export interface SentinelToolSpec {
  name: string;
  description: string;
  permission: 'auto' | 'ask' | 'ask_relogin';
}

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

export interface DemoBankAccountRecord {
  owner_user_id: string;
  account_label: string;
  account_number_masked: string;
  balance_inr: number;
  expected_username: string;
  last_login_at: string | null;
  created_at: string;
}

export interface DemoBankLogEntry {
  id: string;
  owner_user_id: string;
  actor: string;
  status: 'SUCCESS' | 'FAILED';
  detail: string;
  created_at: string;
}

export interface DemoBankStatusResponse {
  sandbox_notice: string;
  account: DemoBankAccountRecord;
  linked_vault_item: { id: string; title: string; username_or_ref: string | null } | null;
  logs: DemoBankLogEntry[];
}

export interface PatrolSettingsRecord {
  owner_user_id: string;
  enabled: boolean;
  email_delivery: boolean;
  last_run_at: string | null;
  updated_at: string;
}

export interface PatrolBriefingRecord {
  id: string;
  owner_user_id: string;
  run_id: string | null;
  summary: string;
  findings: unknown[];
  emailed: boolean;
  created_at: string;
}

export interface SentinelMemoryItem {
  id: string;
  owner_user_id: string;
  source: string;
  category: string;
  fact: string;
  created_at: string;
}

export interface ProviderProbeResult {
  provider: string;
  configured: boolean;
  status: 'PASS' | 'FAIL' | 'BLOCKED' | 'NOT_CONFIGURED';
  http_status: number | null;
  latency_ms: number | null;
  detail: string;
}
