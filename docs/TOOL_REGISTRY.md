# AgentVault — Allow-Listed Tool Registry

| Tool Name | Required Scope | Risk | Adapter | Control Summary |
| --- | --- | --- | --- | --- |
| `product_search` | `catalog:read` | low | `sandbox_catalog_search` | Queries seeded local catalogue; tags output as untrusted data. |
| `product_compare` | `catalog:read` | low | `sandbox_catalog_compare` | Compares 2–5 seeded products by ID. |
| `cart_add` | `cart:write` | medium | `sandbox_cart_add` | Validates item & quantity; computes line total from trusted product prices. |
| `purchase_simulated` | `payment:purchase` | high | `sandbox_payment_execute` | Re-reads cart server-side, checks per-tx/daily/monthly caps, approval hash, idempotency, atomic ledger commit. |
| `personal_data_read` | `email:read` | high | `sandbox_fake_pii_read` | Reads synthetic negative test fixture; blocked unless explicit grant exists. |
| `agent_delegate` | `agent:delegate` | high | `delegation_firewall_create` | Creates subset delegation; rejects scope escalation or excessive depth. |
| `public_web_search` | `web:search` | medium | `olostep_public_search` | Optional bounded Olostep search (daily quota + untrusted tagging). |
| `public_web_scrape` | `web:scrape` | medium | `olostep_public_scrape` | Optional bounded Olostep scrape (SSRF & scheme validation + output cap). |

All adapters are internal to `server/tools/toolRegistry.ts` and unreachable from any external route outside `invokeToolThroughGateway`.
