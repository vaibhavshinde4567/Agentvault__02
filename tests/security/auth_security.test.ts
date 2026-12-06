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

async function startTestServer() {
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
  const json = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  const setCookie = resp.headers.get('set-cookie');
  return { status: resp.status, json, setCookie };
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
    session: (verify.json.session ?? {}) as Record<string, unknown>,
    mfaRequired: Boolean(verify.json.mfa_required),
    setCookie: verify.setCookie,
    otpCode: otpMsg!.code,
  };
}

test('First-time Email OTP provisions isolated org tenant from Judge Demo and sets HttpOnly cookie when remembered', async () => {
  const srv = await startTestServer();
  try {
    const signIn = await signInWithEmailOtp(srv.baseUrl, 'owner@acme-ai.io', {
      displayName: 'Acme Owner',
      rememberMe: true,
    });
    assert.equal(signIn.owner.role, 'owner');
    assert.equal(signIn.owner.is_demo, false);
    assert.ok(signIn.setCookie && signIn.setCookie.includes('av_session=') && signIn.setCookie.includes('HttpOnly'));

    // Tenant isolation: new passwordless owner receives only their own provisioned Sentinel + ShopBot (never usr_alex's demo agents)
    const agentsRes = await reqJson(srv.baseUrl, '/v1/agents', { token: signIn.token });
    assert.equal(agentsRes.status, 200);
    const ownerAgents = agentsRes.json.agents as Array<Record<string, unknown>>;
    assert.equal(ownerAgents.length, 2);
    assert.ok(ownerAgents.every((a) => a.owner_user_id === signIn.owner.auth_user_id));
    assert.deepEqual(
      ownerAgents.map((a) => a.name).sort(),
      ['Sentinel', 'ShopBot']
    );
    assert.equal(ownerAgents.some((a) => a.id === 'agt_product_research' || a.owner_user_id === 'usr_alex'), false);

    // Session refresh via remembered cookie works cleanly
    const cookiePair = signIn.setCookie!.split(';')[0];
    const refreshRes = await reqJson(srv.baseUrl, '/v1/auth/session/refresh', {
      method: 'POST',
      cookie: cookiePair,
      body: {},
    });
    assert.equal(refreshRes.status, 200);
    assert.equal((refreshRes.json.owner as Record<string, unknown>).email, 'owner@acme-ai.io');
  } finally {
    await srv.close();
  }
});

test('Email OTP brute-force protection (5 failed attempts lock challenge with 429) and single-use replay rejection', async () => {
  const srv = await startTestServer();
  try {
    const email = 'otplock@org.io';
    const send = await reqJson(srv.baseUrl, '/v1/auth/email-otp/send', {
      method: 'POST',
      body: { email },
    });
    assert.equal(send.status, 200);

    const mailbox = await reqJson(srv.baseUrl, `/v1/dev/mailbox?target=${encodeURIComponent(email)}`);
    const otpMsg = (mailbox.json.messages as Array<{ channel: string; code: string | null }>).find(
      (m) => m.channel === 'email_otp' && Boolean(m.code)
    );
    assert.ok(otpMsg?.code);
    const wrongOtp = otpMsg!.code === '000000' ? '111111' : '000000';

    // 5 invalid OTP guesses exhaust max_attempts -> 6th attempt returns 429 OTP_ATTEMPTS_EXCEEDED even with real code
    for (let i = 1; i <= 5; i++) {
      const fail = await reqJson(srv.baseUrl, '/v1/auth/email-otp/verify', {
        method: 'POST',
        body: { email, token: wrongOtp },
      });
      assert.equal(fail.status, 401);
    }

    const lockedAttempt = await reqJson(srv.baseUrl, '/v1/auth/email-otp/verify', {
      method: 'POST',
      body: { email, token: otpMsg!.code },
    });
    assert.equal(lockedAttempt.status, 429);
    assert.equal(lockedAttempt.json.error, 'OTP_ATTEMPTS_EXCEEDED');

    // Fresh OTP succeeds and cannot be replayed once consumed
    srv.db
      .prepare("UPDATE auth_otp_challenges SET created_at = datetime('now', '-5 minutes') WHERE target = ?")
      .run(email);
    const okLogin = await signInWithEmailOtp(srv.baseUrl, email, { displayName: 'OTP Lock Test' });

    const replayVerify = await reqJson(srv.baseUrl, '/v1/auth/email-otp/verify', {
      method: 'POST',
      body: { email, token: okLogin.otpCode },
    });
    assert.equal(replayVerify.status, 401);
  } finally {
    await srv.close();
  }
});

test('MFA AAL2 enforcement on sensitive admin endpoints, recovery code step-up, and immediate session revocation', async () => {
  const srv = await startTestServer();
  try {
    const firstSignIn = await signInWithEmailOtp(srv.baseUrl, 'mfaadmin@org.io', {
      displayName: 'MFA Admin',
    });
    const regToken = firstSignIn.token;

    const createdAgent = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: regToken,
      body: { name: 'Prod Procurement', purpose: 'Bounded supplier checkout' },
    });
    assert.equal(createdAgent.status, 201);
    const agentId = String((createdAgent.json.agent as Record<string, unknown>).id);

    // Enroll TOTP MFA
    const enroll = await reqJson(srv.baseUrl, '/v1/auth/mfa/enroll', { method: 'POST', token: regToken, body: {} });
    assert.equal(enroll.status, 200);
    const secret = String(enroll.json.secret);
    const verifyEnroll = await reqJson(srv.baseUrl, '/v1/auth/mfa/verify-enroll', {
      method: 'POST',
      token: regToken,
      body: { code: generateTotpToken(secret, Date.now() - 30_000) },
    });
    assert.equal(verifyEnroll.status, 200);
    const recoveryCodes = verifyEnroll.json.recovery_codes as string[];
    assert.equal(recoveryCodes.length, 8);

    // Fresh Email OTP login produces AAL1 token (mfa_required = true)
    srv.db
      .prepare("UPDATE auth_otp_challenges SET created_at = datetime('now', '-5 minutes') WHERE target = 'mfaadmin@org.io'")
      .run();
    const loginRes = await signInWithEmailOtp(srv.baseUrl, 'mfaadmin@org.io');
    assert.equal(loginRes.mfaRequired, true);
    const aal1Token = loginRes.token;

    // Sensitive admin action (rotate key) blocked at AAL1 with 403 MFA_REQUIRED
    const blockedRotate = await reqJson(srv.baseUrl, `/v1/agents/${agentId}/credentials/rotate`, {
      method: 'POST',
      token: aal1Token,
      body: {},
    });
    assert.equal(blockedRotate.status, 403);
    assert.equal(blockedRotate.json.error, 'MFA_REQUIRED');

    // Step up to AAL2 with fresh TOTP code -> rotation succeeds
    const stepUp = await reqJson(srv.baseUrl, '/v1/auth/mfa/verify', {
      method: 'POST',
      token: aal1Token,
      body: { code: generateTotpToken(secret, Date.now()) },
    });
    assert.equal(stepUp.status, 200);
    const aal2Token = String(stepUp.json.access_token);

    const allowedRotate = await reqJson(srv.baseUrl, `/v1/agents/${agentId}/credentials/rotate`, {
      method: 'POST',
      token: aal2Token,
      body: {},
    });
    assert.equal(allowedRotate.status, 200);
    assert.ok(allowedRotate.json.raw_api_key);

    // Logout / revoke session immediately revokes session on backend
    const sessionId = String(loginRes.session.session_id);
    const rev = await reqJson(srv.baseUrl, `/v1/auth/sessions/${sessionId}/revoke`, {
      method: 'POST',
      token: aal2Token,
      body: {},
    });
    assert.equal(rev.status, 200);

    const afterRevoke = await reqJson(srv.baseUrl, '/v1/agents', { token: aal2Token });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await srv.close();
  }
});

test('Backend RBAC enforces Owner vs Admin vs Member permissions with passwordless invites and reports disabled/unconfigured methods honestly', async () => {
  const srv = await startTestServer();
  try {
    const ownerSignIn = await signInWithEmailOtp(srv.baseUrl, 'ceo@rbac-org.io', {
      displayName: 'Org CEO',
    });
    const ownerToken = ownerSignIn.token;

    // Owner invites a Member and an Admin without passwords
    const invMember = await reqJson(srv.baseUrl, '/v1/auth/roles/invite', {
      method: 'POST',
      token: ownerToken,
      body: {
        email: 'analyst@rbac-org.io',
        display_name: 'Read Only Analyst',
        role: 'member',
      },
    });
    assert.equal(invMember.status, 201);
    const memberId = String((invMember.json.member as Record<string, unknown>).user_id);

    const invAdmin = await reqJson(srv.baseUrl, '/v1/auth/roles/invite', {
      method: 'POST',
      token: ownerToken,
      body: {
        email: 'secops@rbac-org.io',
        display_name: 'SecOps Admin',
        role: 'admin',
      },
    });
    assert.equal(invAdmin.status, 201);

    // Member Email OTP login: preserves invited org + read-only role, denies writes with 403 FORBIDDEN
    const memberLogin = await signInWithEmailOtp(srv.baseUrl, 'analyst@rbac-org.io');
    assert.equal(memberLogin.owner.role, 'member');
    const memberToken = memberLogin.token;

    const memberReadAgents = await reqJson(srv.baseUrl, '/v1/agents', { token: memberToken });
    assert.equal(memberReadAgents.status, 200);

    const memberCreateAgent = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: memberToken,
      body: { name: 'Unauthorized Agent', purpose: 'Should be rejected' },
    });
    assert.equal(memberCreateAgent.status, 403);
    assert.equal(memberCreateAgent.json.error, 'FORBIDDEN');

    const memberRolesView = await reqJson(srv.baseUrl, '/v1/auth/roles', { token: memberToken });
    assert.equal(memberRolesView.status, 403);

    // Admin Email OTP login: can register agents, cannot alter organization roles (owner-only)
    const adminLogin = await signInWithEmailOtp(srv.baseUrl, 'secops@rbac-org.io');
    assert.equal(adminLogin.owner.role, 'admin');
    const adminToken = adminLogin.token;

    const adminCreateAgent = await reqJson(srv.baseUrl, '/v1/agents', {
      method: 'POST',
      token: adminToken,
      body: { name: 'SecOps Monitor Bot', purpose: 'Read workspace telemetry' },
    });
    assert.equal(adminCreateAgent.status, 201);

    const adminUpdateRole = await reqJson(srv.baseUrl, '/v1/auth/roles/update', {
      method: 'POST',
      token: adminToken,
      body: { user_id: memberId, role: 'owner' },
    });
    assert.equal(adminUpdateRole.status, 403);

    // Owner updates member role successfully
    const ownerUpdateRole = await reqJson(srv.baseUrl, '/v1/auth/roles/update', {
      method: 'POST',
      token: ownerToken,
      body: { user_id: memberId, role: 'admin' },
    });
    assert.equal(ownerUpdateRole.status, 200);

    // Honest capabilities & unconfigured SMS/OAuth + disabled password auth
    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(methods.email_password.status, 'disabled');
    assert.equal(methods.email_password.operational, false);
    assert.equal(methods.email_otp.operational, true);
    assert.equal(methods.totp_mfa.operational, true);
    assert.equal(methods.phone_otp.operational, false);
    assert.equal(methods.google_oauth.operational, false);
    assert.equal(methods.github_oauth.operational, false);

    const smsSend = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/send', {
      method: 'POST',
      body: { phone: '+14155550199' },
    });
    assert.equal(smsSend.status, 503);
    assert.equal(smsSend.json.error, 'SMS_PROVIDER_NOT_CONFIGURED');
  } finally {
    await srv.close();
  }
});

test('Free SMS Gateway Webhook E2E (zero Twilio): sends hashed 6-digit OTP, enforces rate limit & replay protection, and verifies SSRF guards', async () => {
  const { validateSmsWebhookUrl, normalizeE164Phone } = await import('../../server/services/freeDeliveryService');

  const origTestAllow = process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK;
  const origNodeEnv = process.env.NODE_ENV;
  delete process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK;
  process.env.NODE_ENV = 'production';
  try {
    assert.equal(validateSmsWebhookUrl('http://169.254.169.254/latest/meta-data').valid, false);
    assert.equal(validateSmsWebhookUrl('https://127.0.0.1/sms').valid, false);
    assert.equal(validateSmsWebhookUrl('http://example.com/sms').valid, false);
    assert.equal(validateSmsWebhookUrl('https://api.textbee.dev/api/v1/gateway/devices/dev1/send-sms').valid, true);
  } finally {
    process.env.NODE_ENV = origNodeEnv;
  }

  assert.equal(normalizeE164Phone(' +1 (415) 555-0177 '), '+14155550177');

  const receivedSms: Array<{ to: string; message: string; tokenHeader: string | undefined }> = [];
  const smsHookServer = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
    });
    req.on('end', () => {
      const parsed = JSON.parse(raw) as { to: string; message: string };
      receivedSms.push({
        to: parsed.to,
        message: parsed.message,
        tokenHeader: req.headers['x-api-key'] as string | undefined,
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ queued: true }));
    });
  });
  await new Promise<void>((resolve) => smsHookServer.listen(0, '127.0.0.1', () => resolve()));
  const hookAddr = smsHookServer.address();
  if (!hookAddr || typeof hookAddr === 'string') throw new Error('Failed to bind mock SMS webhook');

  const prevWebhook = process.env.FREE_SMS_WEBHOOK_URL;
  const prevWebhookToken = process.env.FREE_SMS_WEBHOOK_TOKEN;
  process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK = '1';
  process.env.FREE_SMS_WEBHOOK_URL = `http://127.0.0.1:${hookAddr.port}/send-sms`;
  process.env.FREE_SMS_WEBHOOK_TOKEN = 'test_free_hook_secret';

  const srv = await startTestServer();
  try {
    const caps = await reqJson(srv.baseUrl, '/v1/auth/capabilities');
    assert.equal(caps.status, 200);
    const methods = caps.json.methods as Record<string, Record<string, unknown>>;
    assert.equal(methods.phone_otp.operational, true);

    const sendRes = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/send', {
      method: 'POST',
      body: { phone: '+1 (415) 555-0177' },
    });
    assert.equal(sendRes.status, 200);
    assert.equal(receivedSms.length, 1);
    assert.equal(receivedSms[0].to, '+14155550177');
    assert.equal(receivedSms[0].tokenHeader, 'test_free_hook_secret');

    const match = receivedSms[0].message.match(/\b(\d{6})\b/);
    assert.ok(match, 'SMS body must contain 6-digit OTP');
    const otpCode = match![1];

    const dbRow = srv.db
      .prepare("SELECT code_hash FROM auth_otp_challenges WHERE channel = 'phone_otp' AND target = '+14155550177'")
      .get() as { code_hash: string };
    assert.notEqual(dbRow.code_hash, otpCode);
    assert.ok(dbRow.code_hash.length >= 32);

    const sendAgain = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/send', {
      method: 'POST',
      body: { phone: '+14155550177' },
    });
    assert.equal(sendAgain.status, 429);
    assert.equal(sendAgain.json.error, 'OTP_RATE_LIMITED');

    const wrongVerify = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: { phone: '+14155550177', token: '000000' },
    });
    assert.equal(wrongVerify.status, 401);

    const okVerify = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: { phone: '+14155550177', token: otpCode, remember_me: true },
    });
    assert.equal(okVerify.status, 200);
    const verifiedOwner = okVerify.json.owner as Record<string, unknown>;
    assert.equal(verifiedOwner.phone, '+14155550177');
    assert.equal(verifiedOwner.phone_verified, true);

    const replayVerify = await reqJson(srv.baseUrl, '/v1/auth/phone-otp/verify', {
      method: 'POST',
      body: { phone: '+14155550177', token: otpCode },
    });
    assert.equal(replayVerify.status, 401);
  } finally {
    await srv.close();
    await new Promise<void>((resolve) => smsHookServer.close(() => resolve()));
    if (prevWebhook !== undefined) process.env.FREE_SMS_WEBHOOK_URL = prevWebhook;
    else delete process.env.FREE_SMS_WEBHOOK_URL;
    if (prevWebhookToken !== undefined) process.env.FREE_SMS_WEBHOOK_TOKEN = prevWebhookToken;
    else delete process.env.FREE_SMS_WEBHOOK_TOKEN;
    if (origTestAllow !== undefined) process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK = origTestAllow;
    else delete process.env.AGENTVAULT_ALLOW_LOCAL_SMS_WEBHOOK;
  }
});

test('Profile phone linking and Free Mobile-Number -> Linked-Email OTP stays enumeration-safe', async () => {
  const srv = await startTestServer();
  try {
    const signIn = await signInWithEmailOtp(srv.baseUrl, 'mobile-linked@org.io', {
      displayName: 'Mobile Linked Owner',
    });
    const token = signIn.token;

    const badPhone = await reqJson(srv.baseUrl, '/v1/auth/profile', {
      method: 'POST',
      token,
      body: { phone: 'not-a-phone' },
    });
    assert.equal(badPhone.status, 400);
    assert.equal(badPhone.json.error, 'INVALID_PHONE');

    const goodPhone = await reqJson(srv.baseUrl, '/v1/auth/profile', {
      method: 'POST',
      token,
      body: { phone: '+1 (415) 555-0188' },
    });
    assert.equal(goodPhone.status, 200);
    assert.equal((goodPhone.json.owner as Record<string, unknown>).phone, '+14155550188');

    const verifyMissing = await reqJson(srv.baseUrl, '/v1/auth/email-otp/verify', {
      method: 'POST',
      body: { identifier: '+14155559999', token: '123456' },
    });
    assert.equal(verifyMissing.status, 401);
  } finally {
    await srv.close();
  }
});

test('Direct Google Sign-In issues HMAC-signed state, rejects tampered state, and exchanges authorization code', async () => {
  const googleMock = http.createServer((req, res) => {
    if (req.url === '/token' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const params = new URLSearchParams(body);
        assert.equal(params.get('code'), 'mock_google_auth_code');
        assert.equal(params.get('client_id'), 'test_google_client_id');
        assert.equal(params.get('client_secret'), 'test_google_client_secret');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'mock_google_access_tok' }));
      });
      return;
    }
    if (req.url === '/userinfo' && req.method === 'GET') {
      assert.equal(req.headers.authorization, 'Bearer mock_google_access_tok');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          sub: '108899223344',
          email: 'google.owner@acme.io',
          email_verified: true,
          name: 'Google Owner',
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => googleMock.listen(0, '127.0.0.1', () => resolve()));
  const addr = googleMock.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind mock Google server');

  const prevTokenUrl = process.env.AGENTVAULT_GOOGLE_TOKEN_URL;
  const prevUserinfoUrl = process.env.AGENTVAULT_GOOGLE_USERINFO_URL;
  const srv = await startTestServer();
  process.env.GOOGLE_OAUTH_CLIENT_ID = 'test_google_client_id';
  process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'test_google_client_secret';
  process.env.AGENTVAULT_GOOGLE_TOKEN_URL = `http://127.0.0.1:${addr.port}/token`;
  process.env.AGENTVAULT_GOOGLE_USERINFO_URL = `http://127.0.0.1:${addr.port}/userinfo`;

  try {
    const urlRes = await reqJson(srv.baseUrl, '/v1/auth/oauth/url?provider=google');
    assert.equal(urlRes.status, 200);
    const authUrl = new URL(String(urlRes.json.url));
    assert.equal(authUrl.origin, 'https://accounts.google.com');
    const signedState = authUrl.searchParams.get('state') || '';
    assert.ok(signedState.startsWith('google.'));

    const badStateRes = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
      method: 'POST',
      body: { code: 'mock_google_auth_code', state: `${signedState}tamper`, provider: 'google' },
    });
    assert.equal(badStateRes.status, 401);
    assert.equal(badStateRes.json.error, 'INVALID_OAUTH_STATE');

    const okRes = await reqJson(srv.baseUrl, '/v1/auth/oauth/exchange', {
      method: 'POST',
      body: { code: 'mock_google_auth_code', state: signedState, provider: 'google' },
    });
    assert.equal(okRes.status, 200);
    const owner = okRes.json.owner as Record<string, unknown>;
    assert.equal(owner.email, 'google.owner@acme.io');
    assert.equal(owner.auth_provider, 'google');
    assert.equal(owner.is_demo, false);
  } finally {
    await srv.close();
    await new Promise<void>((resolve) => googleMock.close(() => resolve()));
    if (prevTokenUrl !== undefined) process.env.AGENTVAULT_GOOGLE_TOKEN_URL = prevTokenUrl;
    else delete process.env.AGENTVAULT_GOOGLE_TOKEN_URL;
    if (prevUserinfoUrl !== undefined) process.env.AGENTVAULT_GOOGLE_USERINFO_URL = prevUserinfoUrl;
    else delete process.env.AGENTVAULT_GOOGLE_USERINFO_URL;
  }
});
