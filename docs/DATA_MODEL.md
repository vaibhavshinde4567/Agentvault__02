# AgentVault — Core Data Model & State Machines

## Tables
- `users`: `auth_user_id`, `email`, `display_name`, `password_hash`, `role`, `created_at`
- `agents`: `id`, `owner_user_id`, `parent_agent_id`, `name`, `purpose`, `status`, `depth`, `expires_at`, `token_version`, `created_at`, `revoked_at`
- `agent_credentials`: `id`, `agent_id`, `key_prefix`, `secret_hash`, `created_at`, `expires_at`, `revoked_at`, `last_used_at`
- `policies`: `id`, `owner_user_id`, `subject_agent_id`, `name`, `version`, `default_effect='DENY'`, `active_from`, `status`, `created_at`
- `policy_rules`: `id`, `policy_id`, `resource`, `action`, `effect`, `constraints_json`, `priority`, `expires_at`
- `delegations`: `id`, `owner_user_id`, `parent_agent_id`, `child_agent_id`, `scope_json`, `purpose`, `depth`, `expires_at`, `status`, `source_policy_version`, `created_at`, `revoked_at`
- `tool_definitions`: `name`, `version`, `schema_json`, `required_scope`, `risk_class`, `adapter_name`, `timeout_ms`, `enabled`
- `action_requests`: `request_id`, `owner_user_id`, `authenticated_agent_id`, `tool`, `action`, `resource`, `redacted_args_json`, `args_hash`, `idempotency_key`, `channel`, `status`, `decision`, `reason_code`, `response_json`
- `approvals`: `id`, `action_request_id`, `owner_user_id`, `agent_id`, `approver_user_id`, `amount_inr`, `merchant`, `cart_id`, `payload_hash`, `policy_version`, `expires_at`, `decision`, `decided_at`, `executed_at`
- `spend_ledger`: `id`, `owner_user_id`, `agent_id`, `request_id`, `cart_id`, `amount`, `currency`, `merchant`, `state`, `created_at`
- `audit_events`: `event_id`, `seq`, `request_id`, `owner_user_id`, `actor`, `parent_chain_json`, `tool`, `action`, `resource`, `decision`, `reason_code`, `execution_status`, `policy_version`, `channel`, `timestamp`, `result_summary`, `previous_hash`, `event_hash`

## State Machines
- **Agent**: `PENDING -> ACTIVE -> SUSPENDED -> ACTIVE` and `PENDING|ACTIVE|SUSPENDED -> REVOKED (terminal)`
- **Action**: `RECEIVED -> VALIDATING -> BLOCKED` or `APPROVAL_REQUIRED -> APPROVED|REJECTED -> REVALIDATING -> EXECUTING -> SUCCEEDED|FAILED|CANCELLED`
- **Delegation**: `PROPOSED -> ACTIVE -> EXPIRED | REVOKED`
