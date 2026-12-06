import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createDatabase, seedDatabase } from '../../server/db/database';
import { createApiRouter } from '../../server/api/routes';
import { generateTotpToken } from '../../server/core/totp';

const ISOLATED_ENV_KEYS = [
  'RESEND_API_KEY',
  'SMTP_HOST',
  'SMTP_USER',
  'SMTP_PASS',
  'SUPABASE_URL',
  'SUPABASE_ANON_KEY',
  'SUPABASE_SERVICE_ROLE_KEY',
  'GOOGLE_OAUTH_CLIENT_ID',
  'GOOGLE_OAUTH_CLIENT_SECRET',
] as const;

async function startAuthFlowServer() {
  const prevEnv: Record<string, string | undefined> = {};
  for (const k of ISOLATED_ENV_KEYS) {
    prevEnv[k] = process.env[k];
    delete process.env[k];
  }

  const db = createDatabase(':memory:');
  seedDatabase(db);
  const app = express();
  app.use(express.json({ limit: '128kb' }));
  app.use(createApiRouter(db));
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    db,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
      for (const k of ISOLATED_ENV_KEYS) {
        if (prevEnv[k] === undefined) delete process.env[k];
        else process.env[k] = prevEnv[k];
      }
    },
  };
}

async function reqJson(
  baseUrl: string,
  path: string,
  options: { method?: string; token?: string; cookie?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'AgentVault-SPA',
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.cookie) headers.Cookie = options.cookie;

  const resp = await fetch(`${baseUrl}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await resp.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = {};
  }
  const setCookie = resp.headers.get('set-cookie');
  return { status: resp.status, json, rawText: text, setCookie };
}

async function signInWithEmailOtp(
  baseUrl: string,
  email: string,
  opts: { displayName?: string; rememberMe?: boolean } = {}
) {
  const send = await reqJson(baseUrl, '/v1/auth/email-otp/send', {
    method: 'POST',
    body: { email },
  });
  assert.equal(send.status, 200);
  assert.equal((send.json as Record<string, unknown>).otp_code, undefined);

  const mailbox = await reqJson(baseUrl, `/v1/dev/mailbox?target=${encodeURIComponent(email)}`);
  assert.equal(mailbox.status, 200);
  const otpMsg = (mailbox.json.messages as Array<{ channel: string; code: string | null }>).find(
    (m) => m.channel === 'email_otp' && Boolean(m.code)
  );
  assert.ok(otpMsg?.code && /^\d{6}$/.test(otpMsg.code));

  const verify = await reqJson(baseUrl, '/v1/auth/email-otp/verify', {
    method: 'POST',
    body: {
      email,
      token: otpMsg!.code,
      remember_me: opts.rememberMe ?? false,
      ...(opts.displayName ? { display_name: opts.displayName } : {}),
    },
  });
  assert.equal(verify.status, 200);
  return {
    token: String(verify.json.access_token),
    owner: verify.json.owner as Record<string, unknown>,
    cookiePair: verify.setCookie ? verify.setCookie.split(';')[0] : null,
    mfaRequired: Boolean(verify.json.mfa_required),
    otpCode: otpMsg!.code,
  };
}

test('Passwordless Email OTP Auth lifecycle E2E: workspace provisioning, logout revokes routes, re-login via OTP, and remembered session refresh', async () => {
  const srv = await startAuthFlowServer();
  try {
    const email = `lifecycle_${Date.now()}@example.org`;

    // 1. Unauthenticated protected endpoints fail closed
    const unauthMe = await reqJson(srv.baseUrl, '/v1/auth/me');
    assert.equal(unauthMe.status, 401);
    const unauthAgents = await reqJson(srv.baseUrl, '/v1/agents');
    assert.equal(unauthAgents.status, 401);

    // 2. First-time Email OTP creates owner workspace & provisions Sentinel + ShopBot
    const firstSignIn = await signInWithEmailOtp(srv.baseUrl, email, {
      displayName: 'Lifecycle Owner',
      rememberMe: true,
    });
    assert.equal(firstSignIn.owner.display_name, 'Lifecycle Owner');
    assert.ok(firstSignIn.cookiePair);

    const meBeforeLogout = await reqJson(srv.baseUrl, '/v1/auth/me', { token: firstSignIn.token });
    assert.equal(meBeforeLogout.status, 200);

    // Verify workspace agents were provisioned for passwordless owner
    const agentsFirst = await reqJson(srv.baseUrl, '/v1/agents', { token: firstSignIn.token });
    assert.equal(agentsFirst.status, 200);
    assert.equal((agentsFirst.json.agents as unknown[]).length, 2);

    // 3. Logout invalidates both Bearer session and cookie refresh
    const logout = await reqJson(srv.baseUrl, '/v1/auth/logout', {
      method: 'POST',
      token: firstSignIn.token,
      cookie: firstSignIn.cookiePair!,
      body: {},
    });
    assert.equal(logout.status, 200);

    const meAfterLogout = await reqJson(srv.baseUrl, '/v1/auth/me', { token: firstSignIn.token });
    assert.equal(meAfterLogout.status, 401);
    const agentsAfterLogout = await reqJson(srv.baseUrl, '/v1/agents', { token: firstSignIn.token });
    assert.equal(agentsAfterLogout.status, 401);
    const refreshAfterLogout = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: firstSignIn.cookiePair!,
      body: {},
    });
    assert.equal(refreshAfterLogout.status, 200);
    assert.equal(refreshAfterLogout.json.restored, false);
    assert.equal(refreshAfterLogout.json.access_token, null);

    // 4. Advance cooldown & re-login via fresh Email OTP establishes new session and persists across refresh
    srv.db
      .prepare("UPDATE auth_otp_challenges SET created_at = datetime('now', '-5 minutes') WHERE target = ?")
      .run(email);
    const secondSignIn = await signInWithEmailOtp(srv.baseUrl, email, { rememberMe: true });
    assert.ok(secondSignIn.cookiePair);

    const refreshRes = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: secondSignIn.cookiePair!,
      body: {},
    });
    assert.equal(refreshRes.status, 200);
    assert.equal((refreshRes.json.owner as Record<string, unknown>).email, email);

    const agentsAuthed = await reqJson(srv.baseUrl, '/v1/agents', { token: secondSignIn.token });
    assert.equal(agentsAuthed.status, 200);
  } finally {
    await srv.close();
  }
});

test('Disabled password auth endpoints return 410 AUTH_METHOD_DISABLED across login, register, forgot-password, and reset-password', async () => {
  const srv = await startAuthFlowServer();
  try {
    for (const path of [
      '/v1/auth/login',
      '/v1/auth/register',
      '/v1/auth/forgot-password',
      '/v1/auth/reset-password',
    ]) {
      const res = await reqJson(srv.baseUrl, path, {
        method: 'POST',
        body: { email: 'user@example.org', password: 'SomePassword#123' },
      });
      assert.equal(res.status, 410, `Expected 410 on disabled endpoint ${path}`);
      assert.equal(res.json.error, 'AUTH_METHOD_DISABLED');
    }

    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(methods.email_password.status, 'disabled');
    assert.equal(methods.email_password.operational, false);
    assert.equal(methods.password_reset.status, 'disabled');
    assert.equal(methods.password_reset.operational, false);
  } finally {
    await srv.close();
  }
});

test('Email OTP via dev_mailbox, step-up Email OTP, and TOTP MFA step-up work end-to-end without leaking secrets', async () => {
  const srv = await startAuthFlowServer();
  try {
    const email = `otp_mfa_${Date.now()}@example.org`;

    const signIn = await signInWithEmailOtp(srv.baseUrl, email, { displayName: 'OTP Owner' });
    const token = signIn.token;

    // Step-up Email OTP dispatches cleanly, enforces single-use replay rejection, and never leaks code in audit trail
    const stepUpSend = await reqJson(srv.baseUrl, '/v1/auth/reauthenticate/otp/send', {
      method: 'POST',
      token,
      body: {},
    });
    assert.equal(stepUpSend.status, 200);

    const stepUpMailbox = await reqJson(
      srv.baseUrl,
      `/v1/dev/mailbox?target=${encodeURIComponent(`stepup:${email}`)}`
    );
    const stepUpMsg = (stepUpMailbox.json.messages as Array<{ code: string | null }>).find((m) =>
      Boolean(m.code)
    );
    assert.ok(stepUpMsg?.code && /^\d{6}$/.test(stepUpMsg.code));

    const reauthOk = await reqJson(srv.baseUrl, '/v1/auth/reauthenticate', {
      method: 'POST',
      token,
      body: { otp_code: stepUpMsg!.code },
    });
    assert.equal(reauthOk.status, 200);

    const reauthReplay = await reqJson(srv.baseUrl, '/v1/auth/reauthenticate', {
      method: 'POST',
      token,
      body: { otp_code: stepUpMsg!.code },
    });
    assert.equal(reauthReplay.status, 401);

    // Enroll TOTP MFA and verify AAL2 upgrade
    const enroll = await reqJson(srv.baseUrl, '/v1/auth/mfa/enroll', { method: 'POST', token, body: {} });
    assert.equal(enroll.status, 200);
    const secret = String(enroll.json.secret);
    const confirmMfa = await reqJson(srv.baseUrl, '/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      token,
      body: { code: generateTotpToken(secret) },
    });
    assert.equal(confirmMfa.status, 200);
    const aal2Token = String(confirmMfa.json.access_token);
    const meAal2 = await reqJson(srv.baseUrl, '/v1/auth/me', { token: aal2Token });
    assert.equal(meAal2.status, 200);
    assert.equal((meAal2.json.owner as Record<string, unknown>).aal, 'aal2');

    // Audit trail must never record plaintext OTP codes
    const securityAuditRows = srv.db
      .prepare('SELECT detail FROM auth_security_events')
      .all() as Array<{ detail: string }>;
    for (const row of securityAuditRows) {
      assert.ok(!row.detail.includes(signIn.otpCode));
      assert.ok(!row.detail.includes(stepUpMsg!.code!));
    }
  } finally {
    await srv.close();
  }
});

test('Google OAuth reports honest unconfigured state and unconditionally rejects missing or tampered state', async () => {
  const srv = await startAuthFlowServer();
  try {
    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(methods.google_oauth.operational, false);
    assert.equal(caps.json.google_oauth_mode, 'disabled');

    // Missing state during direct code exchange must NEVER be bypassed
    process.env.GOOGLE_OAUTH_CLIENT_ID = 'test-client-id.apps.googleusercontent.com';
    process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'test-client-secret';

    const missingState = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
      method: 'POST',
      body: { provider: 'google', code: 'fake-google-code' },
    });
    assert.equal(missingState.status, 401);

    const tamperedState = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
      method: 'POST',
      body: { provider: 'google', code: 'fake-google-code', state: 'tampered.jwt.value' },
    });
    assert.equal(tamperedState.status, 401);

    // Direct Google OAuth URL embeds requested opener origin and nonce inside signed state
    const urlRes = await reqJson(
      srv.baseUrl,
      `/v1/auth/oauth/url?provider=google&opener_origin=${encodeURIComponent('http://127.0.0.1:3000')}`
    );
    assert.equal(urlRes.status, 200);
    const authUrl = new URL(String(urlRes.json.url));
    const stateParam = authUrl.searchParams.get('state') || '';
    assert.ok(stateParam.startsWith('google.'));
    const payloadJson = JSON.parse(
      Buffer.from(stateParam.slice('google.'.length).split('.')[1], 'base64url').toString('utf8')
    ) as Record<string, unknown>;
    assert.equal(payloadJson.o, 'http://127.0.0.1:3000');
    assert.ok(typeof payloadJson.n === 'string' && String(payloadJson.n).length >= 16);

    // Demo-session issues a working refresh cookie immediately
    const demoRes = await reqJson(srv.baseUrl, '/v1/auth/demo-session', {
      method: 'POST',
      body: { user_id: 'usr_alex' },
    });
    assert.equal(demoRes.status, 200);
    assert.ok(demoRes.setCookie && demoRes.setCookie.includes('av_session='));
    const demoCookie = demoRes.setCookie!.split(';')[0];
    const demoRefresh = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: demoCookie,
      body: {},
    });
    assert.equal(demoRefresh.status, 200);
    assert.equal(demoRefresh.json.restored, true);
    assert.ok(typeof demoRefresh.json.access_token === 'string');
  } finally {
    await srv.close();
  }
});
