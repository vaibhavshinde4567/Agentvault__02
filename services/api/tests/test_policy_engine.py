import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.policies.engine import PolicyRuleInput, compute_delegated_scope, evaluate_policy_deterministic


class TestPythonPolicyEngine(unittest.TestCase):
    def test_default_deny(self) -> None:
        res = evaluate_policy_deterministic(1, [], "catalog", "read")
        self.assertEqual(res.decision, "DENY")
        self.assertEqual(res.reason_code, "DEFAULT_DENY_NO_RULE")

    def test_explicit_deny_beats_allow(self) -> None:
        rules = [
            PolicyRuleInput(id="r1", resource="email", action="read", effect="ALLOW", constraints={}, priority=1),
            PolicyRuleInput(id="r2", resource="email", action="read", effect="DENY", constraints={}, priority=200),
        ]
        res = evaluate_policy_deterministic(1, rules, "email", "read")
        self.assertEqual(res.decision, "DENY")
        self.assertEqual(res.reason_code, "EXPLICIT_DENY_RULE")

    def test_delegation_intersection(self) -> None:
        eff = compute_delegated_scope(
            {"catalog:read", "cart:write", "agent:delegate"},
            {"catalog:read", "payment:purchase"},
            {"catalog:read"},
        )
        self.assertEqual(eff, {"catalog:read"})


if __name__ == "__main__":
    unittest.main()
