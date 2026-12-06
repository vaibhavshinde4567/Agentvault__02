# AgentVault — v1 REST & MCP API Contract

## Base URL
- Local / Preview: `http://localhost:3000`
- Structured Gateway Response Statuses: `ALLOWED | BLOCKED | APPROVAL_REQUIRED | EXECUTED | FAILED | REVOKED`

## Endpoints
| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Report API & DB connectivity without leaking secrets. |
| `POST /v1/auth/demo-session` | Public (sandbox demo users) | Issue signed Owner JWT for synthetic `usr_alex` or `usr_blair`. |
| `POST /v1/auth/login` | Public | Verify email + scrypt password hash and return Owner JWT. |
| `POST /v1/auth/register` | Public | Register a new owner account with scrypt password hashing. |
| `GET /v1/agents` | Owner Bearer | List only the authenticated owner's agents, effective scopes, and credentials (prefixes only). |
| `POST /v1/agents` | Owner Bearer | Register a new parent/child agent and reveal raw API key once. |
| `POST /v1/agents/{id}/credentials/rotate` | Owner Bearer | Rotate agent credential, invalidate prior keys, bump `token_version`. |
| `POST /v1/agents/{id}/status` | Owner Bearer | Validated transition (`ACTIVE` <-> `SUSPENDED`). |
| `POST /v1/agents/{id}/revoke` | Owner Bearer | Emergency kill switch: revoke agent and cascade to dependent children & delegations. |
| `POST /v1/agents/token` | Agent API Key | Exchange `avk_live_*` key for a short-lived scoped gateway JWT. |
| `GET /v1/policies` | Owner Bearer | Inspect versioned policies and rules for owner's agents. |
| `POST /v1/policies` | Owner Bearer | Publish a new policy version (`default_effect=DENY`, wildcards rejected). |
| `POST /v1/policies/evaluate-preview` | Owner Bearer | Dry-run deterministic policy evaluation. |
| `GET /v1/delegations` | Owner Bearer | List parent-child delegations owned by user. |
| `POST /v1/delegations` | Owner Bearer | Create constrained delegation (blocks privilege escalation above parent/child scope). |
| `POST /v1/gateway/invoke` | Agent Bearer / API Key | Mandatory Runtime Security Gateway. Derives `agent_id` & `owner_id` solely from verified credential. |
| `POST /v1/approvals/{id}/approve` | Owner Bearer | Approve pending action (optionally auto-execute after revalidation). |
| `POST /v1/approvals/{id}/reject` | Owner Bearer | Reject pending action. |
| `POST /v1/approvals/{id}/execute` | Owner Bearer | Re-verify payload hash, policy, status, and budget before executing approved action. |
| `GET /v1/audit/events` | Owner Bearer | Search append-only audit log with filters (`actor`, `tool`, `decision`, `search`) + chain integrity. |
| `POST /mcp` | Agent Bearer / API Key | MCP JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) routing through the same gateway. |
