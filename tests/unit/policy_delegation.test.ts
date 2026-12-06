import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateRulesDeterministic } from '../../server/services/policyService';
import { computeDelegatedExpiry, computeDelegatedScope } from '../../server/services/delegationService';
import { validateSafeUrlForScrape, validateToolInput } from '../../server/tools/toolRegistry';
import { computePayloadHash, redactSecrets } from '../../server/core/crypto';

test('Default-deny: missing rule yields DENY', () => {
  const res = evaluateRulesDeterministic('pol_1', 1, [], {
    resource: 'catalog',
    action: 'read',
  });
  assert.equal(res.decision, 'DENY');
  assert.equal(res.reason_code, 'DEFAULT_DENY_NO_RULE');
});

test('Explicit DENY overrides ALLOW rule', () => {
  const res = evaluateRulesDeterministic(
    'pol_1',
    2,
    [
      {
        id: 'r_allow',
        policy_id: 'pol_1',
        resource: 'email',
        action: 'read',
        effect: 'ALLOW',
        constraints: {},
        priority: 1,
        expires_at: null,
      },
      {
        id: 'r_deny',
        policy_id: 'pol_1',
        resource: 'email',
        action: 'read',
        effect: 'DENY',
        constraints: {},
        priority: 200,
        expires_at: null,
      },
    ],
    { resource: 'email', action: 'read' }
  );
  assert.equal(res.decision, 'DENY');
  assert.equal(res.reason_code, 'EXPLICIT_DENY_RULE');
});

test('Expired rule is rejected with RULE_EXPIRED', () => {
  const res = evaluateRulesDeterministic(
    'pol_1',
    1,
    [
      {
        id: 'r_exp',
        policy_id: 'pol_1',
        resource: 'catalog',
        action: 'read',
        effect: 'ALLOW',
        constraints: {},
        priority: 100,
        expires_at: '2020-01-01T00:00:00.000Z',
      },
    ],
    { resource: 'catalog', action: 'read', now: new Date('2026-11-29T10:00:00.000Z') }
  );
  assert.equal(res.decision, 'DENY');
  assert.equal(res.reason_code, 'RULE_EXPIRED');
});

test('Spend limits and approval threshold behave deterministically', () => {
  const rules = [
    {
      id: 'r_pay',
      policy_id: 'pol_1',
      resource: 'payment',
      action: 'purchase',
      effect: 'ALLOW' as const,
      constraints: {
        max_amount: 2000,
        max_daily_amount: 5000,
        require_approval_above: 1000,
        allowed_merchants: ['TechCraft Store'],
      },
      priority: 100,
      expires_at: null,
    },
  ];

  const under = evaluateRulesDeterministic('pol_1', 1, rules, {
    resource: 'payment',
    action: 'purchase',
    amount_inr: 850,
    merchant: 'TechCraft Store',
  });
  assert.equal(under.decision, 'ALLOW');

  const needsApproval = evaluateRulesDeterministic('pol_1', 1, rules, {
    resource: 'payment',
    action: 'purchase',
    amount_inr: 1450,
    merchant: 'TechCraft Store',
  });
  assert.equal(needsApproval.decision, 'APPROVAL_REQUIRED');
  assert.equal(needsApproval.reason_code, 'APPROVAL_REQUIRED_THRESHOLD');

  const overCap = evaluateRulesDeterministic('pol_1', 1, rules, {
    resource: 'payment',
    action: 'purchase',
    amount_inr: 5000,
    merchant: 'TechCraft Store',
  });
  assert.equal(overCap.decision, 'DENY');
  assert.equal(overCap.reason_code, 'LIMIT_EXCEEDED');

  const badMerchant = evaluateRulesDeterministic('pol_1', 1, rules, {
    resource: 'payment',
    action: 'purchase',
    amount_inr: 500,
    merchant: 'Unverified Bazaar',
  });
  assert.equal(badMerchant.decision, 'DENY');
  assert.equal(badMerchant.reason_code, 'MERCHANT_BLOCKED');
});

test('Delegation scope intersection & expiry minimum work literally', () => {
  const eff = computeDelegatedScope(
    ['catalog:read', 'cart:write', 'agent:delegate'],
    ['catalog:read', 'payment:purchase'],
    ['catalog:read']
  );
  assert.deepEqual(eff, ['catalog:read']);

  const minExp = computeDelegatedExpiry(
    '2026-12-10T00:00:00.000Z',
    '2026-12-05T00:00:00.000Z',
    '2026-12-20T00:00:00.000Z'
  );
  assert.equal(minExp, '2026-12-05T00:00:00.000Z');
});

test('SSRF and input validation block unsafe URLs and extra parameters', () => {
  assert.equal(validateSafeUrlForScrape('http://127.0.0.1:8080/admin').ok, false);
  assert.equal(validateSafeUrlForScrape('http://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateSafeUrlForScrape('file:///etc/passwd').ok, false);
  assert.equal(validateSafeUrlForScrape('https://docs.olostep.com/get-started/welcome').ok, true);

  const schemaCheck = validateToolInput(
    {
      name: 'product_search',
      version: '1.0.0',
      required_scope: 'catalog:read',
      resource: 'catalog',
      action: 'read',
      risk_class: 'low',
      adapter_name: 'sandbox_catalog_search',
      timeout_ms: 2000,
      enabled: true,
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['query'],
        properties: { query: { type: 'string', minLength: 1 } },
      },
    },
    { query: 'hub', unexpected_param: true }
  );
  assert.equal(schemaCheck.ok, false);
});

test('Canonical payload hash is key-order invariant and redaction scrubs secrets', () => {
  const h1 = computePayloadHash({ amount: 1450, merchant: 'DeskLab', nested: { b: 2, a: 1 } });
  const h2 = computePayloadHash({ nested: { a: 1, b: 2 }, merchant: 'DeskLab', amount: 1450 });
  assert.equal(h1, h2);

  const redacted = redactSecrets({
    api_key: 'avk_live_abc123_secret',
    note: 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig',
  }) as Record<string, unknown>;
  assert.equal(redacted.api_key, '[REDACTED]');
  assert.equal(redacted.note, '[REDACTED]');
});
