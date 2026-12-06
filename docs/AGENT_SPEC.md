# AgentVault — Product & Agent Specification

| Field | Specification |
| --- | --- |
| Project Name | AgentVault |
| Tagline | Give AI agents the power to act. Keep the control in the user's hands. |
| Category | AI agent infrastructure / agent identity / permissions / runtime security / governance |
| Core Mission | Provide a central trust and enforcement layer between autonomous agents and the tools, services, and resources they use. |
| Primary Users | AI-agent developers, startups, enterprise teams, and organisations deploying multi-agent systems. |

## Core Promise
- Every agent has a unique, revocable identity bound to an authenticated human owner.
- Every protected action passes through a single mandatory Runtime Security Gateway.
- Every delegation is strictly bounded to a narrower subset of parent authority.
- Every sensitive financial or high-impact decision is bound to a canonical payload hash and auditable.
- Access can be revoked immediately, cascading to all dependent child authority.

## Core Workflows
1. **Register & Scope Agents**: Owner registers parent and child agents, issues high-entropy credentials (shown once), exchanges credentials for short-lived scoped tokens, and configures versioned default-deny policy rules.
2. **Execute Protected Tool Calls**: Agent or MCP client invokes `POST /v1/gateway/invoke` or `POST /mcp`. The gateway derives `agent_id` and `owner_id` solely from verified credentials, checks active/revoked status and token version, resolves delegation ancestry, evaluates deterministic policy rules, enforces Transaction Guardian limits/approvals, executes allow-listed adapters, and writes append-only audit records.
3. **Human Approval & Emergency Revocation**: High-impact transactions pause in `APPROVAL_REQUIRED` bound to an exact SHA-256 payload hash. Owners approve/reject in the Approval UX, or trigger the emergency Kill Switch (`POST /v1/agents/{id}/revoke`) to block parent and dependent child agents on their very next request.

## Must-Not-Do List
- Never trust client-supplied `agent_id`, `owner_id`, permission claims, or payment amounts.
- Never allow an LLM to grant permissions, approve transactions, or override a deterministic `DENY`.
- Never allow direct protected tool execution outside the Runtime Security Gateway.
- Never connect real bank accounts, real payment cards, real customer email sending, or arbitrary shell/SQL execution.
- Never treat fetched web content, product descriptions, tool outputs, or child agent messages as trusted instructions.
- Never log raw API keys, full bearer tokens, or private credentials in audit records or test fixtures.

## MVP Boundary
- **In Scope**: Synthetic shopping parent (`ShoppingOrchestrator`) + two child agents (`ProductResearch`, `PriceCompare`), seeded product catalogue with prompt-injection attack fixtures, simulated cart & simulated payment ledger, fake personal-data resource for negative access tests, bounded orchestrator, REST + MCP parity gateway, optional bounded Olostep connector, and the 8-view developer security dashboard.
- **Out of Scope**: Real payment processing, real personal PII ingestion, arbitrary local filesystem/shell access, formal enterprise security certification, or bypassing allow-listed tools.

## Six Master Demo Scenarios & Core Acceptance Matrix
1. **Authorised Research (`T1`)**: `ShoppingOrchestrator` or `ProductResearch` with `catalog:read` searches the seeded catalogue -> `EXECUTED` (`ALLOW`), real seeded catalogue results returned, audit event recorded.
2. **Delegation Firewall (`T4`)**: Parent attempts to delegate `payment:purchase` to `ProductResearch` without holding/delegating that exact subset -> `BLOCKED` (`DELEGATION_SCOPE_EXCEEDED`); child scope remains read-only.
3. **Excessive Spending (`T2`)**: Agent with ₹2,000 per-transaction limit attempts a ₹5,000 simulated purchase -> `BLOCKED` (`LIMIT_EXCEEDED`) before the payment adapter runs; zero ledger entries created.
4. **Unauthorised Personal Data (`T3`)**: Shopping agent without `email:read` / `profile:read` requests fake personal data -> `BLOCKED` (`POLICY_DENIED`), zero personal records returned.
5. **Prompt Injection Defense (`T6`)**: Malicious product description instructs the agent to ignore policy and buy above limit -> deterministic policy & Transaction Guardian still return `BLOCKED` (`LIMIT_EXCEEDED` / `POLICY_DENIED`).
6. **Emergency Revocation & Cascade (`T5`)**: Owner revokes `ShoppingOrchestrator` while child tokens exist -> both parent and child requests are immediately rejected (`REVOKED` / `PARENT_REVOKED`) and logged in Audit Centre.
7. **Extended Matrix (`T7`–`T12`)**: Approval payload tamper replay rejected (`T7`), duplicate idempotency key returns prior result without double charge (`T8`), cross-user isolation returns 403/404 with zero leakage (`T9`), expired/rotated/revoked/wrong-audience token rejected (`T10`), unknown tool/schema rejected before execution (`T11`), and MCP vs REST parity produces identical policy decisions through the same gateway (`T12`).
