# AgentVault — Threat Model

## Assets to Protect
1. **Agent Credentials & Signing Keys**: High-entropy API keys (`avk_live_*`), credential hashes, and JWT signing secret.
2. **Policy & Delegation Authority**: Versioned policy rules, parent-child delegation grants, and effective scope boundaries.
3. **Simulated Spend Ledger & Approval Integrity**: Budget reservations, per-tx/daily/monthly caps, and human approval payload bindings.
4. **Tenant Isolation**: Each owner's agents, policies, approvals, carts, spend ledger, and audit events.
5. **Audit Trail Integrity**: Append-only security decision logs with hash chaining and secret redaction.

## Actors
- **Authenticated Owner / Admin**: Human operator managing agents, policies, delegations, approvals, and kill switches.
- **Parent Autonomous Agent**: `ShoppingOrchestrator` authenticating via machine API key / short-lived scoped JWT.
- **Child Sub-Agent**: `ProductResearch` and `PriceCompare` operating under intersection-bounded delegated authority.
- **External MCP Client**: Standard Model Context Protocol client calling `agentvault.*` tools.
- **Untrusted Content Sources**: Seeded malicious product descriptions, external web pages (Olostep), and tool outputs.

## Trust Boundaries
1. **API Edge**: Unauthenticated/external requests vs. verified owner JWTs and verified agent tokens.
2. **LLM Reasoning vs. Deterministic Gateway**: Model proposals/explanations are untrusted suggestions; deterministic backend services are the sole authority.
3. **Gateway vs. Tool Adapters**: Agent clients can never call internal tool adapters directly; all calls cross `RuntimeGateway.invoke()`.
4. **Parent vs. Child Agent**: Child effective authority is `parent_effective_scope ∩ explicit_delegated_scope ∩ child_task_scope`.

## Abuse Cases & Mitigations
| Abuse Case | Mitigation Implemented |
| --- | --- |
| Stolen, rotated, or revoked agent key | Store keyed SHA-256/scrypt digest only; check `status === 'ACTIVE'`, `expires_at`, and `token_version` on every gateway request. |
| Forged `agent_id` or `owner_id` in request body | Ignore/reject client identity claims; derive identity exclusively from verified credential/JWT. |
| Horizontal cross-tenant access (`T9`) | Enforce `owner_user_id` ownership predicate on every read, mutation, approval, and audit query (403/404). |
| Child privilege escalation (`T4`) | Compute literal scope intersection, enforce `parent` possesses `agent:delegate` + delegated scopes, cap depth and expiry. |
| Concurrent overspend / price tampering (`T2`) | Recompute cart total from trusted `seeded_products` inside `BEGIN IMMEDIATE` transaction; atomic budget reservation. |
| Approval replay or payload tampering (`T7`) | Bind approval to SHA-256 canonical hash of `{actor, tool, action, resource, cart_id, amount, merchant, params}` + re-verify before execution. |
| Duplicate action on retry (`T8`) | Enforce unique `(owner_user_id, agent_id, idempotency_key)` constraint; return prior result without re-running side effects. |
| Prompt injection in product/web text (`T6`) | Tag external outputs as `untrusted_content`; deterministic policy & budget gates never parse natural-language overrides. |
| Unknown tool, SSRF, or path traversal (`T11`) | Strict allow-listed `ToolRegistry`, Zod/JSON schema validation with `additionalProperties: false`, URL scheme/private-IP blocking. |
| Revoked parent acts via child (`T5`) | Cascade revocation to descendant delegations/agents and verify full active ancestry chain on every call. |
