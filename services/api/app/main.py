"""AgentVault FastAPI Application & Runtime Security Gateway Reference."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.policies.engine import PolicyRuleInput, compute_delegated_scope, evaluate_policy_deterministic

app = FastAPI(title="AgentVault Runtime Security Gateway", version="1.0.0")


class GatewayInvokeBody(BaseModel):
    tool: str = Field(..., min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, max_length=128)


@app.get("/health")
def health() -> dict[str, str]:
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "runtime": "python-fastapi",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/v1/gateway/invoke")
def gateway_invoke(
    body: GatewayInvokeBody,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail={"reason_code": "TOKEN_INVALID", "message": "Missing agent Bearer token."})
    # Reference gateway entrypoint; see server/services/gatewayService.ts for the full live execution engine in preview.
    demo_rules = [
        PolicyRuleInput(id="r1", resource="catalog", action="read", effect="ALLOW", constraints={}),
        PolicyRuleInput(
            id="r2",
            resource="payment",
            action="purchase",
            effect="ALLOW",
            constraints={"max_amount": 2000, "require_approval_above": 1000},
        ),
    ]
    tool_scope_map = {
        "product_search": ("catalog", "read"),
        "purchase_simulated": ("payment", "purchase"),
        "personal_data_read": ("email", "read"),
    }
    if body.tool not in tool_scope_map:
        return {"status": "BLOCKED", "reason_code": "UNKNOWN_TOOL", "tool": body.tool}
    res, act = tool_scope_map[body.tool]
    decision = evaluate_policy_deterministic(1, demo_rules, res, act)
    return {
        "status": "ALLOWED" if decision.decision == "ALLOW" else decision.decision,
        "reason_code": decision.reason_code,
        "policy_version": decision.policy_version,
        "message": decision.message,
    }


__all__ = ["app", "compute_delegated_scope"]
