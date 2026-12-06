export type AgentStatus = 'PENDING' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED';

export type ActionStatus =
  | 'RECEIVED'
  | 'VALIDATING'
  | 'BLOCKED'
  | 'APPROVAL_REQUIRED'
  | 'APPROVED'
  | 'REJECTED'
  | 'REVALIDATING'
  | 'EXECUTING'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'CANCELLED';

export type DelegationStatus = 'PROPOSED' | 'ACTIVE' | 'EXPIRED' | 'REVOKED';

export type PolicyEffect = 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';

export type GatewayDecision =
  | 'ALLOWED'
  | 'BLOCKED'
  | 'APPROVAL_REQUIRED'
  | 'EXECUTED'
  | 'FAILED'
  | 'REVOKED';

export type RiskClass = 'low' | 'medium' | 'high';

export type ReasonCode =
  | 'POLICY_ALLOWED'
  | 'POLICY_DENIED'
  | 'DEFAULT_DENY_NO_RULE'
  | 'EXPLICIT_DENY_RULE'
  | 'RULE_EXPIRED'
  | 'RULE_TASK_SCOPE_MISMATCH'
  | 'RULE_MERCHANT_NOT_ALLOWED'
  | 'RULE_TIME_WINDOW_CLOSED'
  | 'RULE_USAGE_COUNT_EXCEEDED'
  | 'AGENT_NOT_FOUND'
  | 'AGENT_INACTIVE'
  | 'AGENT_SUSPENDED'
  | 'AGENT_REVOKED'
  | 'AGENT_EXPIRED'
  | 'PARENT_REVOKED'
  | 'PARENT_SUSPENDED'
  | 'PARENT_EXPIRED'
  | 'DELEGATION_MISSING'
  | 'DELEGATION_EXPIRED'
  | 'DELEGATION_REVOKED'
  | 'DELEGATION_DEPTH_EXCEEDED'
  | 'DELEGATION_SCOPE_EXCEEDED'
  | 'CREDENTIAL_INVALID'
  | 'CREDENTIAL_EXPIRED'
  | 'CREDENTIAL_REVOKED'
  | 'TOKEN_INVALID'
  | 'TOKEN_EXPIRED'
  | 'TOKEN_WRONG_AUDIENCE'
  | 'TOKEN_VERSION_STALE'
  | 'UNKNOWN_TOOL'
  | 'TOOL_DISABLED'
  | 'SCHEMA_VALIDATION_FAILED'
  | 'UNSAFE_INPUT_REJECTED'
  | 'SSRF_BLOCKED'
  | 'LIMIT_EXCEEDED'
  | 'DAILY_LIMIT_EXCEEDED'
  | 'MONTHLY_LIMIT_EXCEEDED'
  | 'MERCHANT_BLOCKED'
  | 'APPROVAL_REQUIRED_THRESHOLD'
  | 'APPROVAL_REQUIRED_POLICY'
  | 'APPROVAL_NOT_FOUND'
  | 'APPROVAL_EXPIRED'
  | 'APPROVAL_ALREADY_DECIDED'
  | 'APPROVAL_PAYLOAD_MISMATCH'
  | 'IDEMPOTENCY_REPLAY'
  | 'RATE_LIMIT_EXCEEDED'
  | 'QUOTA_EXCEEDED'
  | 'AUDIT_WRITE_FAILED'
  | 'ADAPTER_EXECUTION_ERROR'
  | 'TOOL_TIMEOUT'
  | 'OWNER_MISMATCH'
  | 'KILL_SWITCH_ACTIVE'
  | 'SELF_MODIFICATION_BLOCKED';

export interface PolicyConstraints {
  task_scope?: string;
  allowed_merchants?: string[];
  max_amount?: number;
  max_daily_amount?: number;
  max_monthly_amount?: number;
  max_usage_count?: number;
  time_window_utc?: { start_hour: number; end_hour: number };
  require_approval_above?: number;
  always_require_approval?: boolean;
}

export interface PolicyRuleRecord {
  id: string;
  policy_id: string;
  resource: string;
  action: string;
  effect: PolicyEffect;
  constraints: PolicyConstraints;
  priority: number;
  expires_at: string | null;
}

export interface GatewayInvokeInput {
  authenticated_agent_id: string;
  owner_user_id: string;
  tool: string;
  action?: string;
  resource?: string;
  arguments: Record<string, unknown>;
  idempotency_key?: string;
  task_id?: string;
  task_scope?: string;
  channel: 'REST' | 'MCP' | 'ORCHESTRATOR';
}

export interface GatewayResponse {
  request_id: string;
  status: GatewayDecision;
  action_status: ActionStatus;
  reason_code: ReasonCode;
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

export type UserRole = 'owner' | 'admin' | 'member';

export type AuthAal = 'aal1' | 'aal2';

export type AuthProviderType = 'password' | 'email_otp' | 'phone_otp' | 'google' | 'github' | 'demo';

export interface AuthenticatedOwner {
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

export interface AuthenticatedAgentClaims {
  sub: string; // agent_id
  owner_id: string;
  token_version: number;
  scopes: string[];
  iss: string;
  aud: string;
  iat: number;
  exp: number;
}
