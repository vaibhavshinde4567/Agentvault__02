"""Deterministic Policy Decision Service & Literal Delegation Firewall (Python Reference)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class PolicyRuleInput:
    id: str
    resource: str
    action: str
    effect: str  # ALLOW | DENY | APPROVAL_REQUIRED
    constraints: dict[str, Any]
    priority: int = 100
    expires_at: datetime | None = None


@dataclass(frozen=True)
class PolicyDecisionResult:
    decision: str
    reason_code: str
    policy_version: int | None
    matched_rule_id: str | None
    message: str


def evaluate_policy_deterministic(
    policy_version: int | None,
    rules: list[PolicyRuleInput],
    resource: str,
    action: str,
    amount_inr: float | None = None,
    daily_spend_inr: float = 0.0,
    merchant: str | None = None,
    now: datetime | None = None,
) -> PolicyDecisionResult:
    now_dt = now or datetime.now(timezone.utc)
    matching = [r for r in rules if r.resource == resource and r.action == action]
    if not matching:
        return PolicyDecisionResult(
            decision="DENY",
            reason_code="DEFAULT_DENY_NO_RULE",
            policy_version=policy_version,
            matched_rule_id=None,
            message=f"Default-deny: no explicit grant for {resource}:{action}.",
        )

    for r in matching:
        if r.effect == "DENY" and (r.expires_at is None or r.expires_at > now_dt):
            return PolicyDecisionResult(
                decision="DENY",
                reason_code="EXPLICIT_DENY_RULE",
                policy_version=policy_version,
                matched_rule_id=r.id,
                message=f"Explicit DENY rule blocks {resource}:{action}.",
            )

    for r in sorted(matching, key=lambda x: x.priority):
        if r.expires_at is not None and r.expires_at <= now_dt:
            continue
        c = r.constraints or {}
        allowed_merchants = c.get("allowed_merchants")
        if allowed_merchants and merchant and merchant not in allowed_merchants:
            return PolicyDecisionResult(
                decision="DENY",
                reason_code="MERCHANT_BLOCKED",
                policy_version=policy_version,
                matched_rule_id=r.id,
                message=f"Merchant '{merchant}' not allow-listed.",
            )
        max_amount = c.get("max_amount")
        if max_amount is not None and amount_inr is not None and amount_inr > float(max_amount):
            return PolicyDecisionResult(
                decision="DENY",
                reason_code="LIMIT_EXCEEDED",
                policy_version=policy_version,
                matched_rule_id=r.id,
                message=f"Amount INR {amount_inr} exceeds cap INR {max_amount}.",
            )
        max_daily = c.get("max_daily_amount")
        if max_daily is not None and amount_inr is not None and (daily_spend_inr + amount_inr) > float(max_daily):
            return PolicyDecisionResult(
                decision="DENY",
                reason_code="DAILY_LIMIT_EXCEEDED",
                policy_version=policy_version,
                matched_rule_id=r.id,
                message=f"Daily spend cap INR {max_daily} exceeded.",
            )
        approval_above = c.get("require_approval_above")
        if r.effect == "APPROVAL_REQUIRED" or (
            approval_above is not None and amount_inr is not None and amount_inr > float(approval_above)
        ):
            return PolicyDecisionResult(
                decision="APPROVAL_REQUIRED",
                reason_code="APPROVAL_REQUIRED_THRESHOLD",
                policy_version=policy_version,
                matched_rule_id=r.id,
                message=f"Human approval required for {resource}:{action}.",
            )
        return PolicyDecisionResult(
            decision="ALLOW",
            reason_code="POLICY_ALLOWED",
            policy_version=policy_version,
            matched_rule_id=r.id,
            message=f"Explicit ALLOW rule satisfied for {resource}:{action}.",
        )

    return PolicyDecisionResult(
        decision="DENY",
        reason_code="RULE_EXPIRED",
        policy_version=policy_version,
        matched_rule_id=None,
        message=f"All matching rules for {resource}:{action} expired.",
    )


def compute_delegated_scope(
    parent_effective_scope: set[str],
    explicit_delegated_scope: set[str],
    child_task_scope: set[str] | None = None,
) -> set[str]:
    result = parent_effective_scope.intersection(explicit_delegated_scope)
    if child_task_scope is not None:
        result = result.intersection(child_task_scope)
    return result
