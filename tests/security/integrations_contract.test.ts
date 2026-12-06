import test from 'node:test';
import assert from 'node:assert/strict';
import { getFreeDeliveryConfig } from '../../server/services/freeDeliveryService';
import { getGeminiRuntimeStatus } from '../../server/ai/modelConfig';

test('Resend and Textbelt canonical env vars resolve cleanly without .local sender poisoning', () => {
  const orig = {
    SMTP_FROM: process.env.SMTP_FROM,
    SMTP_USER: process.env.SMTP_USER,
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    RESEND_FROM: process.env.RESEND_FROM,
    TEXTBELT_API_KEY: process.env.TEXTBELT_API_KEY,
  };
  try {
    delete process.env.SMTP_FROM;
    delete process.env.SMTP_USER;
    delete process.env.RESEND_FROM;
    process.env.RESEND_API_KEY = 're_test_dummy_key';
    process.env.TEXTBELT_API_KEY = 'textbelt_test_key';

    const cfgDefault = getFreeDeliveryConfig();
    assert.equal(cfgDefault.resendConfigured, true);
    assert.equal(cfgDefault.resendFrom, 'AgentVault <onboarding@resend.dev>');
    assert.equal(cfgDefault.textbeltConfigured, true);
    assert.equal(cfgDefault.textbeltKey, 'textbelt_test_key');

    process.env.RESEND_FROM = 'AgentVault <alerts@verified-domain.example>';
    const cfgExplicit = getFreeDeliveryConfig();
    assert.equal(cfgExplicit.resendFrom, 'AgentVault <alerts@verified-domain.example>');
  } finally {
    for (const [k, v] of Object.entries(orig)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test('Gemini runtime status reports canonical models and honest AI unavailable when key unset', () => {
  const origKey = process.env.GEMINI_API_KEY;
  try {
    delete process.env.GEMINI_API_KEY;
    const unconf = getGeminiRuntimeStatus();
    assert.equal(unconf.configured, false);
    assert.equal(unconf.label, 'AI unavailable');
    assert.equal(unconf.planner_model, 'gemini-4-hydrogen');
    assert.equal(unconf.reader_model, 'gemini-3.5-flash-lite');

    process.env.GEMINI_API_KEY = 'AIzaSyDummyKeyForStatusUnitCheckOnly123456';
    const conf = getGeminiRuntimeStatus();
    assert.equal(conf.configured, true);
    assert.equal(conf.label, 'gemini-4-hydrogen');
  } finally {
    if (origKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = origKey;
  }
});
