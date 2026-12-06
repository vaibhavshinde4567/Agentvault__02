import express, { type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { getGeminiRuntimeStatus } from '../ai/modelConfig.ts';
import { runIsolatedReader } from '../ai/interactionsClient.ts';
import {
  listPatrolBriefings,
  getPatrolSettings,
  updatePatrolSettings,
  runDailyPatrolForUser,
  runScheduledPatrolSweep,
} from '../ai/patrolService.ts';
import {
  containsOrLeaksSecret,
  getDailyModelBudgetStatus,
  isKillSwitchActive,
  setGlobalKillSwitch,
} from '../ai/safetyRules.ts';
import {
  getSentinelRunSync,
  getSentinelRunWithSteps,
  listSentinelRuns,
  resumeSentinelRunAfterApproval,
  startSentinelRun,
  stopSentinelRun,
  subscribeSentinelRunEvents,
} from '../ai/sentinelEngine.ts';
import {
  appendMemoryEventAudit,
  collectOwnerSecretsForScrubbing,
  SENTINEL_ASK_TOOLS,
  SENTINEL_AUTO_TOOLS,
  SENTINEL_TOOL_SPECS,
  simulatePolicyWhatIf,
} from '../ai/sentinelToolsV2.ts';
import { runLiveShopBot } from '../ai/shopBot.ts';
import { generateId, signAgentToken } from '../core/crypto.ts';
import { getCleanEnv, getEffectiveAppUrl } from '../core/env.ts';
import type { AuthenticatedOwner, PolicyEffect, UserRole } from '../core/types.ts';
import { resetSyntheticDemoState } from '../db/database.ts';
import { checkSupabaseIntegrationStatus } from '../db/supabaseStatus.ts';
import {
  deleteSupabaseRows,
  hydrateOwnerWorkspaceFromSupabase,
  isSupabaseStoreConfigured,
  syncRowToSupabaseBg,
  syncSessionToSupabase,
} from '../db/supabaseStore.ts';
import { handleMcpRequest, type McpJsonRpcRequest } from '../mcp/mcpServer.ts';
import { appendAuditEvent, queryAuditEvents, verifyAuditHashChain } from '../services/auditService.ts';
import {
  beginTotpEnrollment,
  buildOAuthProviderUrl,
  completeOAuthHandshakeRecord,
  confirmTotpEnrollment,
  createOrInviteOrgMember,
  disableTotpMfa,
  dispatchEmailOtp,
  dispatchPhoneOtp,
  dispatchStepUpEmailOtp,
  exchangeDirectGoogleCode,
  finalizeSupabaseAccessTokenLogin,
  getOAuthHandshakeStatus,
  hasRequiredRole,
  listDevMailboxMessages,
  listOrganizationMembers,
  listOwnerSessions,
  listUserSecurityEvents,
  normalizeRole,
  refreshOwnerSessionFromCookie,
  refreshOwnerSessionFromCookieAsync,
  revokeAllOwnerSessions,
  revokeOwnerSession,
  updateOrganizationMemberRole,
  updateOwnerProfile,
  verifyEmailOtp,
  verifyMfaChallenge,
  verifyOwnerSessionToken,
  verifyOwnerSessionTokenAsync,
  verifyPhoneOtp,
} from '../services/authService.ts';
import {
  createDelegation,
  getAgentEffectiveScope,
  listOwnerDelegations,
  revokeAgentCascade,
} from '../services/delegationService.ts';
import { getDemoBankStatus, loginDemoBank, seedDemoBankCredential } from '../services/demoBankService.ts';
import { executeApprovedRequest, invokeToolThroughGateway } from '../services/gatewayService.ts';
import {
  exchangeAgentApiKeyForToken,
  getOwnerAgent,
  issueDemoOwnerSession,
  listOwnerAgents,
  registerAgent,
  rotateAgentCredential,
  transitionAgentStatus,
  verifyAgentCredentialOrToken,
} from '../services/identityService.ts';
import { runLiveIntegrationsVerification } from '../services/integrationVerificationService.ts';
import { acknowledgeAlert, listMonitoringAlerts } from '../services/monitoringService.ts';
import {
  buildActivityTimeline,
  buildIncidentCards,
  buildPlatformStatusReport,
  computeAgentHealthStatus,
} from '../services/monitoringUxService.ts';
import {
  cancelOrchestratorTask,
  listOrchestratorTasks,
  runBoundedOrchestratorTask,
} from '../services/orchestratorService.ts';
import {
  confirmAndSavePlainRule,
  listOwnerPlainRules,
  previewPlainRuleCompilation,
} from '../services/plainRuleCompiler.ts';
import {
  createNewPolicyVersion,
  evaluateRulesDeterministic,
  getActivePolicyForAgent,
  listOwnerPolicies,
} from '../services/policyService.ts';
import {
  syncAndListAgentReceipts,
  triggerOwnerPanicButton,
  undoAgentReceipt,
} from '../services/receiptService.ts';
import { applyCheckupFix, runSecurityCheckup } from '../services/securityCheckupService.ts';
import { runSecurityLabScenario, type LabScenarioId } from '../services/securityLabService.ts';
import {
  createSupabaseAnonClient,
  getAuthCapabilities,
  isDevMailboxEnabled,
  resolveGoogleOAuthMode,
} from '../services/supabaseAuthService.ts';
import { runCoreTestMatrixSuite } from '../services/testMatrixRunner.ts';
import {
  decideApproval,
  getAgentSpendTotals,
  getApprovalById,
  listOwnerApprovals,
  listOwnerCarts,
  listSpendLedger,
} from '../services/transactionService.ts';
import {
  createVaultItem,
  deleteVaultItem,
  getVaultItemHistory,
  hasRecentStepUpAuth,
  listVaultItems,
  listVaultReminders,
  revealVaultItemSecret,
  seedDemoVaultDataIfEmpty,
  updateVaultItem,
  verifyAndMarkSessionReauth,
  type VaultCategory,
} from '../services/vaultService.ts';
import { listRegisteredTools } from '../tools/toolRegistry.ts';

function rejectUnexpectedKeys(body: unknown, allowedKeys: string[]): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return 'Request body must be a JSON object.';
  }
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(body as Record<string, unknown>)) {
    if (!allowed.has(key)) {
      return `Unexpected property '${key}' rejected.`;
    }
  }
  return null;
}

interface AuthedRequest extends Request {
  owner?: AuthenticatedOwner;
  workspaceOwnerId?: string;
}

// Simple sliding-window in-memory rate limiter by key (owner, ip, or agent)
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (bucket.count >= maxRequests) {
    return false;
  }
  bucket.count += 1;
  return true;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || 'unknown';
}

function parseCookies(headerValue: string | undefined): Record<string, string> {
  if (!headerValue) return {};
  const out: Record<string, string> = {};
  for (const part of headerValue.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function getRequestProto(req?: Request): string {
  if (!req) return 'http';
  const raw = req.get('x-forwarded-proto') || req.protocol || 'http';
  return raw.split(',')[0].trim().toLowerCase() || 'http';
}

function shouldUsePartitionedNoneCookie(req?: Request): boolean {
  if (!req) return true;
  const host = ((req.headers['x-forwarded-host'] as string) || req.get('host') || '').toLowerCase();
  const isHttps = req.secure || getRequestProto(req) === 'https';
  return isHttps || host === 'localhost' || host.startsWith('localhost:');
}

function emitSessionCookie(
  res: Response,
  cookieToken: string | null,
  maxAgeSeconds: number,
  req?: Request
): void {
  if (!cookieToken) return;
  const parts = [
    `av_session=${encodeURIComponent(cookieToken)}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
  ];
  if (shouldUsePartitionedNoneCookie(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response, req?: Request): void {
  const suffix = shouldUsePartitionedNoneCookie(req)
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader('Set-Cookie', `av_session=; Path=/; Max-Age=0; ${suffix}`);
}

function resolveWorkspaceOwnerId(db: DatabaseSync, owner: AuthenticatedOwner): string {
  if (owner.is_demo || !owner.organization_id || owner.organization_id === 'org_default') {
    return owner.auth_user_id;
  }
  const org = db
    .prepare('SELECT owner_user_id, is_demo FROM organizations WHERE id = ?')
    .get(owner.organization_id) as { owner_user_id: string; is_demo: number } | undefined;
  if (!org || Number(org.is_demo) === 1) {
    return owner.auth_user_id;
  }
  return org.owner_user_id;
}

const hydratedWorkspaces = new Set<string>();

export function createApiRouter(db: DatabaseSync): express.Router {
  const router = express.Router();

  const requireOwner = async (req: AuthedRequest, res: Response, next: NextFunction) => {
    try {
      const auth = req.headers.authorization;
      if (!auth || !auth.startsWith('Bearer ')) {
        res.status(401).json({ error: 'UNAUTHORIZED', message: 'Missing Bearer owner token.' });
        return;
      }
      const owner = await verifyOwnerSessionTokenAsync(db, auth.slice(7).trim());
      if (!owner) {
        res.status(401).json({ error: 'UNAUTHORIZED', message: 'Invalid, expired, or revoked session token.' });
        return;
      }
      if (!checkRateLimit(`owner:${owner.auth_user_id}`, 240, 60_000)) {
        res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Owner rate limit exceeded.' });
        return;
      }
      req.owner = owner;
      req.workspaceOwnerId = resolveWorkspaceOwnerId(db, owner);
      if (!owner.is_demo && isSupabaseStoreConfigured() && !hydratedWorkspaces.has(req.workspaceOwnerId)) {
        hydratedWorkspaces.add(req.workspaceOwnerId);
        await hydrateOwnerWorkspaceFromSupabase(db, req.workspaceOwnerId);
      }
      next();
    } catch (err) {
      next(err);
    }
  };

  const requireRoles = (...allowedRoles: UserRole[]) => {
    return (req: AuthedRequest, res: Response, next: NextFunction) => {
      if (!req.owner) {
        res.status(401).json({ error: 'UNAUTHORIZED', message: 'Authentication required.' });
        return;
      }
      if (!hasRequiredRole(req.owner.role, allowedRoles)) {
        res.status(403).json({
          error: 'FORBIDDEN',
          message: `Role '${normalizeRole(req.owner.role)}' is not permitted for this operation. Required: ${allowedRoles.join(', ')}.`,
        });
        return;
      }
      next();
    };
  };

  const requireSensitiveMfa = (req: AuthedRequest, res: Response, next: NextFunction) => {
    if (!req.owner) {
      res.status(401).json({ error: 'UNAUTHORIZED', message: 'Authentication required.' });
      return;
    }
    if (req.owner.mfa_enabled && !req.owner.mfa_verified) {
      res.status(403).json({
        error: 'MFA_REQUIRED',
        message: 'Two-factor verification (AAL2) is required before executing this sensitive administrative action.',
      });
      return;
    }
    next();
  };

  // ── Health ────────────────────────────────────────────────────────────────
  router.get(['/health', '/api/health'], async (_req, res) => {
    try {
      const row = db.prepare('SELECT 1 as ok').get() as { ok: number };
      const [supabase, gemini] = await Promise.all([
        checkSupabaseIntegrationStatus(),
        Promise.resolve(getGeminiRuntimeStatus()),
      ]);
      res.json({
        status: row.ok === 1 ? 'ok' : 'degraded',
        service: 'agentvault-gateway',
        runtime: 'node-express-sqlite-supabase',
        database: 'connected',
        supabase_status: supabase.supabase_status,
        gemini,
        kill_switch: isKillSwitchActive(db),
        timestamp: new Date().toISOString(),
      });
    } catch {
      res.status(503).json({ status: 'error', database: 'unavailable' });
    }
  });

  // ── Auth Capabilities & Multi-Method Authentication ───────────────────────
  router.get('/v1/auth/capabilities', async (req, res) => {
    const proto = getRequestProto(req);
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const report = await getAuthCapabilities(origin);
    res.json(report);
  });

  router.post('/v1/auth/demo-session', (req, res) => {
    const userId = String(req.body?.user_id ?? 'usr_alex');
    const session = issueDemoOwnerSession(db, userId);
    if (!session) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Demo workspace user not found.' });
      return;
    }
    emitSessionCookie(res, session.refresh_cookie_token, session.expires_in, req);
    res.json({
      owner: session.owner,
      access_token: session.access_token,
      expires_in: session.expires_in,
    });
  });

  router.post('/v1/auth/login', (_req, res) => {
    res.status(410).json({
      error: 'AUTH_METHOD_DISABLED',
      message: 'Email and password login is disabled. Sign in with Google OAuth or a 6-digit Email OTP.',
    });
  });

  router.post('/v1/auth/register', (_req, res) => {
    res.status(410).json({
      error: 'AUTH_METHOD_DISABLED',
      message: 'Password registration is disabled. Sign in with Google OAuth or a 6-digit Email OTP to create your workspace.',
    });
  });

  router.post('/v1/auth/session/refresh', async (req, res) => {
    const origin = req.headers.origin;
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const hasCustomHeader = req.headers['x-requested-with'] === 'AgentVault-SPA';
    if (origin && host && !origin.includes(host) && !hasCustomHeader) {
      res.status(403).json({ error: 'CSRF_REJECTED', message: 'Cross-origin refresh rejected.' });
      return;
    }
    const cookies = parseCookies(req.headers.cookie);
    const rawCookie = cookies.av_session;
    if (!rawCookie) {
      res.json({ restored: false, owner: null, access_token: null });
      return;
    }
    const refreshed = await refreshOwnerSessionFromCookieAsync(db, rawCookie);
    if (!refreshed) {
      clearSessionCookie(res, req);
      res.json({ restored: false, owner: null, access_token: null });
      return;
    }
    res.json({ restored: true, ...refreshed });
  });

  router.post('/v1/auth/logout', (req: AuthedRequest, res) => {
    const auth = req.headers.authorization;
    if (auth && auth.startsWith('Bearer ')) {
      const owner = verifyOwnerSessionToken(db, auth.slice(7).trim());
      if (owner?.session_id) {
        revokeOwnerSession(db, owner.auth_user_id, owner.session_id);
      }
    }
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.av_session) {
      const refreshed = refreshOwnerSessionFromCookie(db, cookies.av_session);
      if (refreshed?.owner.session_id) {
        revokeOwnerSession(db, refreshed.owner.auth_user_id, refreshed.owner.session_id);
      }
    }
    clearSessionCookie(res, req);
    res.json({ logged_out: true });
  });

  router.get('/v1/auth/me', requireOwner, (req: AuthedRequest, res) => {
    const owner = req.owner!;
    const sessions = listOwnerSessions(db, owner.auth_user_id);
    const events = listUserSecurityEvents(db, owner.auth_user_id, 20);
    const members =
      owner.organization_id && hasRequiredRole(owner.role, ['owner', 'admin'])
        ? listOrganizationMembers(db, owner.organization_id)
        : [];
    res.json({ owner, sessions, security_events: events, members });
  });

  router.post('/v1/auth/profile', requireOwner, (req: AuthedRequest, res) => {
    const out = updateOwnerProfile(db, req.owner!.auth_user_id, {
      displayName: typeof req.body?.display_name === 'string' ? req.body.display_name : undefined,
      phone: req.body?.phone !== undefined ? (req.body.phone ? String(req.body.phone) : null) : undefined,
    });
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json({ owner: out.owner });
  });

  router.get('/v1/auth/sessions', requireOwner, (req: AuthedRequest, res) => {
    res.json({ sessions: listOwnerSessions(db, req.owner!.auth_user_id) });
  });

  router.post('/v1/auth/sessions/:sessionId/revoke', requireOwner, (req: AuthedRequest, res) => {
    const revoked = revokeOwnerSession(db, req.owner!.auth_user_id, String(req.params.sessionId));
    if (!revoked) {
      res.status(404).json({ error: 'SESSION_NOT_FOUND', message: 'Active session not found.' });
      return;
    }
    res.json({ revoked: true, session_id: String(req.params.sessionId) });
  });

  router.post('/v1/auth/sessions/revoke-all', requireOwner, requireSensitiveMfa, (req: AuthedRequest, res) => {
    const keepCurrent = req.body?.keep_current !== false;
    const count = revokeAllOwnerSessions(
      db,
      req.owner!.auth_user_id,
      keepCurrent ? req.owner!.session_id : undefined
    );
    if (!keepCurrent) {
      clearSessionCookie(res, req);
    }
    res.json({ revoked_count: count });
  });

  // Free Email & Mobile-Linked Email OTP
  router.post('/v1/auth/email-otp/send', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`otp-send:${ip}`, 15, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many OTP requests.' });
      return;
    }
    const identifier = String(req.body?.identifier ?? req.body?.email ?? '').trim();
    const out = await dispatchEmailOtp(db, identifier, ip);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/email-otp/verify', async (req, res) => {
    const ip = getClientIp(req);
    const identifier = String(req.body?.identifier ?? req.body?.email ?? '').trim();
    const token = String(req.body?.token ?? '').trim();
    const displayName =
      typeof req.body?.display_name === 'string' && req.body.display_name.trim()
        ? req.body.display_name.trim()
        : undefined;
    const rememberMe = Boolean(req.body?.remember_me);
    if (!identifier || !token) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Email or mobile number and 6-digit code are required.' });
      return;
    }
    const out = await verifyEmailOtp(db, {
      email: identifier,
      token,
      displayName,
      rememberMe,
      ipAddress: ip,
      userAgent: req.get('user-agent') ?? null,
    });
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    if (out.refresh_cookie_token) {
      emitSessionCookie(res, out.refresh_cookie_token, out.expires_in, req);
    }
    res.json({
      owner: out.owner,
      access_token: out.access_token,
      session: out.session,
      mfa_required: out.mfa_required,
      expires_in: out.expires_in,
    });
  });

  // Phone SMS OTP
  router.post('/v1/auth/phone-otp/send', async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`sms-send:${ip}`, 10, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many SMS OTP requests.' });
      return;
    }
    const phone = String(req.body?.phone ?? '').trim();
    const out = await dispatchPhoneOtp(db, phone, ip);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/phone-otp/verify', async (req, res) => {
    const ip = getClientIp(req);
    const phone = String(req.body?.phone ?? '').trim();
    const token = String(req.body?.token ?? '').trim();
    const rememberMe = Boolean(req.body?.remember_me);
    if (!phone || !token) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Phone number and OTP code are required.' });
      return;
    }
    const out = await verifyPhoneOtp(db, {
      phone,
      token,
      rememberMe,
      ipAddress: ip,
      userAgent: req.get('user-agent') ?? null,
    });
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    if (out.refresh_cookie_token) {
      emitSessionCookie(res, out.refresh_cookie_token, out.expires_in, req);
    }
    res.json({
      owner: out.owner,
      access_token: out.access_token,
      session: out.session,
      mfa_required: out.mfa_required,
      expires_in: out.expires_in,
    });
  });

  // Google & GitHub OAuth (Popup-based for iframe & COOP compatibility)
  router.get('/v1/auth/oauth/url', async (req, res) => {
    const provider = String(req.query.provider ?? '').toLowerCase();
    if (provider !== 'google' && provider !== 'github') {
      res.status(400).json({ error: 'INVALID_PROVIDER', message: 'Provider must be google or github.' });
      return;
    }
    const proto = getRequestProto(req);
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const openerOrigin =
      typeof req.query.opener_origin === 'string' && req.query.opener_origin
        ? req.query.opener_origin
        : typeof req.headers.origin === 'string'
          ? req.headers.origin
          : origin;
    const out = await buildOAuthProviderUrl(provider, origin, openerOrigin, db);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  const performOAuthExchange = async (
    req: Request,
    input: { code?: string; state?: string; access_token?: string; provider?: string }
  ) => {
    const ip = getClientIp(req);
    const accessToken = input.access_token || '';
    const code = input.code || '';
    const state = input.state || '';
    const provider = input.provider || 'oauth';

    const proto = getRequestProto(req);
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const effectiveAppUrl = getEffectiveAppUrl(origin);
    const fallbackRedirectUri = `${effectiveAppUrl}/auth/callback`;

    const googleMode = resolveGoogleOAuthMode({
      supabaseGoogleEnabled: Boolean(createSupabaseAnonClient()),
    });

    if (!accessToken && code && googleMode === 'direct_google' && (provider === 'google' || state.startsWith('google.'))) {
      const directRes = await exchangeDirectGoogleCode(db, {
        code,
        state: state || null,
        fallbackRedirectUri,
        ipAddress: ip,
        userAgent: req.get('user-agent') ?? null,
      });
      if (!directRes.ok) return directRes;
      if (directRes.session?.session_id && isSupabaseStoreConfigured()) {
        await syncSessionToSupabase(db, directRes.session.session_id);
      }
      return directRes;
    }

    if (!accessToken && code && provider === 'google' && googleMode !== 'supabase_oauth') {
      return {
        ok: false as const,
        status: 503,
        error: 'OAUTH_NOT_CONFIGURED',
        message: 'Google sign-in is not configured in this deployment.',
      };
    }

    let finalToken = accessToken;
    if (!finalToken && code) {
      const sb = createSupabaseAnonClient();
      if (!sb) {
        return {
          ok: false as const,
          status: 503,
          error: 'OAUTH_NOT_CONFIGURED',
          message: 'Sign-in session exchange is currently unavailable.',
        };
      }
      const ex = await sb.auth.exchangeCodeForSession(code);
      if (ex.error || !ex.data.session?.access_token) {
        return {
          ok: false as const,
          status: 401,
          error: 'OAUTH_EXCHANGE_FAILED',
          message: 'Unable to complete sign-in. Please try again.',
        };
      }
      finalToken = ex.data.session.access_token;
    }

    if (!finalToken) {
      return {
        ok: false as const,
        status: 400,
        error: 'BAD_REQUEST',
        message: 'Authorization token or code is required.',
      };
    }

    const finalized = await finalizeSupabaseAccessTokenLogin(
      db,
      finalToken,
      provider,
      ip,
      req.get('user-agent') ?? null
    );
    if (finalized.ok && finalized.session?.session_id && isSupabaseStoreConfigured()) {
      await syncSessionToSupabase(db, finalized.session.session_id);
    }
    return finalized;
  };

  router.post('/v1/auth/oauth/complete-popup', async (req, res) => {
    const nonce = req.body?.nonce ? String(req.body.nonce).trim() : '';
    const errText = req.body?.error ? String(req.body.error).trim() : '';
    if (!nonce) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Missing OAuth handshake nonce.' });
      return;
    }
    if (errText) {
      await completeOAuthHandshakeRecord(db, {
        nonce,
        status: 'ERROR',
        error_message: errText,
      });
      res.status(400).json({ ok: false, error: 'OAUTH_CALLBACK_ERROR', message: errText });
      return;
    }
    const exchanged = await performOAuthExchange(req, {
      code: req.body?.code ? String(req.body.code) : '',
      state: req.body?.state ? String(req.body.state) : '',
      access_token: req.body?.access_token ? String(req.body.access_token) : '',
      provider: req.body?.provider ? String(req.body.provider) : 'google',
    });
    if (!exchanged.ok) {
      await completeOAuthHandshakeRecord(db, {
        nonce,
        status: 'ERROR',
        error_message: exchanged.message,
      });
      res.status(exchanged.status).json(exchanged);
      return;
    }
    const saved = await completeOAuthHandshakeRecord(db, {
      nonce,
      status: 'COMPLETED',
      result: {
        owner: exchanged.owner,
        access_token: exchanged.access_token,
        refresh_cookie_token: exchanged.refresh_cookie_token,
        mfa_required: exchanged.mfa_required,
        expires_in: exchanged.expires_in,
      },
    });
    if (!saved) {
      res.status(404).json({ error: 'HANDSHAKE_NOT_FOUND', message: 'OAuth handshake expired or unknown.' });
      return;
    }
    res.json({ ok: true });
  });

  router.get('/v1/auth/oauth/status', async (req, res) => {
    const nonce = typeof req.query.nonce === 'string' ? req.query.nonce.trim() : '';
    const secret = typeof req.query.secret === 'string' ? req.query.secret.trim() : '';
    if (!nonce || !secret) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'nonce and secret are required.' });
      return;
    }
    const st = await getOAuthHandshakeStatus(db, nonce, secret);
    if (!st.ok) {
      res.status(st.status).json(st);
      return;
    }
    if (st.state === 'COMPLETED' && st.owner && st.access_token) {
      if (st.refresh_cookie_token) {
        emitSessionCookie(res, st.refresh_cookie_token, st.expires_in ?? 3600, req);
      }
      res.json({
        ok: true,
        state: 'COMPLETED',
        owner: st.owner,
        access_token: st.access_token,
        mfa_required: Boolean(st.mfa_required),
        expires_in: st.expires_in,
      });
      return;
    }
    res.json({
      ok: true,
      state: st.state,
      error_message: st.error_message ?? null,
    });
  });

  router.post('/v1/auth/oauth/exchange', async (req, res) => {
    const exchanged = await performOAuthExchange(req, {
      code: req.body?.code ? String(req.body.code) : '',
      state: req.body?.state ? String(req.body.state) : '',
      access_token: req.body?.access_token ? String(req.body.access_token) : '',
      provider: req.body?.provider ? String(req.body.provider) : 'oauth',
    });
    if (!exchanged.ok) {
      res.status(exchanged.status).json(exchanged);
      return;
    }
    if (exchanged.refresh_cookie_token) {
      emitSessionCookie(res, exchanged.refresh_cookie_token, exchanged.expires_in, req);
    }
    res.json({
      owner: exchanged.owner,
      access_token: exchanged.access_token,
      session: exchanged.session,
      mfa_required: exchanged.mfa_required,
      expires_in: exchanged.expires_in,
    });
  });

  // Password reset / password recovery disabled in passwordless mode
  router.post('/v1/auth/forgot-password', (_req, res) => {
    res.status(410).json({
      error: 'AUTH_METHOD_DISABLED',
      message: 'Password recovery is disabled because AgentVault uses passwordless Google OAuth and Email OTP.',
    });
  });

  router.post('/v1/auth/reset-password', (_req, res) => {
    res.status(410).json({
      error: 'AUTH_METHOD_DISABLED',
      message: 'Password reset is disabled because AgentVault uses passwordless Google OAuth and Email OTP.',
    });
  });

  // Non-production local Dev Mail Sink inspection endpoint (disabled in NODE_ENV=production)
  router.get('/v1/dev/mailbox', (req, res) => {
    if (process.env.NODE_ENV === 'production' || !isDevMailboxEnabled() || getCleanEnv('NODE_ENV') === 'production') {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Endpoint not available in production.' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    const channel = typeof req.query.channel === 'string' ? req.query.channel : undefined;
    const target = typeof req.query.target === 'string' ? req.query.target : undefined;
    const messages = listDevMailboxMessages(db, { channel, target, limit: 25 });
    res.json({ dev_mailbox_enabled: true, messages });
  });

  // TOTP Authenticator MFA (RFC 6238)
  router.post('/v1/auth/mfa/enroll', requireOwner, async (req: AuthedRequest, res) => {
    try {
      const setup = await beginTotpEnrollment(db, req.owner!.auth_user_id);
      res.json(setup);
    } catch (err) {
      res.status(400).json({
        error: 'MFA_ENROLL_ERROR',
        message: err instanceof Error ? err.message : 'Unable to start MFA enrollment.',
      });
    }
  });

  router.post('/v1/auth/mfa/verify-enroll', requireOwner, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const out = confirmTotpEnrollment(db, req.owner!.auth_user_id, req.owner!.session_id, code);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/mfa/verify', requireOwner, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const out = verifyMfaChallenge(db, req.owner!.auth_user_id, req.owner!.session_id, code);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json(out);
  });

  router.post('/v1/auth/mfa/disable', requireOwner, requireSensitiveMfa, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const out = disableTotpMfa(db, req.owner!.auth_user_id, code);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.json({ mfa_enabled: false });
  });

  // Organization RBAC (Owner / Admin / Member)
  router.get('/v1/auth/roles', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const orgId = req.owner!.organization_id ?? 'org_default';
    res.json({ organization_id: orgId, members: listOrganizationMembers(db, orgId) });
  });

  router.post(
    '/v1/auth/roles/invite',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const email = String(req.body?.email ?? '').trim();
      const displayName = String(req.body?.display_name ?? '').trim();
      const role = normalizeRole(req.body?.role ?? 'member');
      const out = createOrInviteOrgMember(db, req.owner!, { email, displayName, role });
      if (!out.ok) {
        res.status(out.status).json(out);
        return;
      }
      res.status(201).json({ member: out.member });
    }
  );

  router.post(
    '/v1/auth/roles/update',
    requireOwner,
    requireRoles('owner'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const userId = String(req.body?.user_id ?? '').trim();
      const role = normalizeRole(req.body?.role ?? 'member');
      if (!userId) {
        res.status(400).json({ error: 'BAD_REQUEST', message: 'user_id is required.' });
        return;
      }
      const out = updateOrganizationMemberRole(db, req.owner!, userId, role);
      if (!out.ok) {
        res.status(out.status).json(out);
        return;
      }
      res.json({ members: out.members });
    }
  );

  // ── Dashboard Overview Metrics ────────────────────────────────────────────
  router.get('/v1/dashboard/overview', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agents = listOwnerAgents(db, ownerId);
    const activeAgents = agents.filter((a) => a.status === 'ACTIVE').length;
    const revokedAgents = agents.filter((a) => a.status === 'REVOKED').length;

    const blockedRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? AND decision IN ('BLOCKED','REVOKED')`)
      .get(ownerId) as { cnt: number };
    const executedRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? AND decision = 'EXECUTED'`)
      .get(ownerId) as { cnt: number };
    const approvalReqRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? AND decision = 'APPROVAL_REQUIRED'`)
      .get(ownerId) as { cnt: number };
    const pendingApprovals = db
      .prepare(`SELECT COUNT(*) as cnt FROM approvals WHERE owner_user_id = ? AND decision = 'PENDING'`)
      .get(ownerId) as { cnt: number };
    const openAlerts = db
      .prepare(`SELECT COUNT(*) as cnt FROM monitoring_alerts WHERE owner_user_id = ? AND acknowledged = 0`)
      .get(ownerId) as { cnt: number };
    const totalSpendRow = db
      .prepare(`SELECT COALESCE(SUM(amount), 0) as total FROM spend_ledger WHERE owner_user_id = ? AND state = 'COMMITTED'`)
      .get(ownerId) as { total: number };

    const reasonRows = db
      .prepare(
        `SELECT reason_code, COUNT(*) as cnt FROM audit_events WHERE owner_user_id = ? GROUP BY reason_code ORDER BY cnt DESC LIMIT 6`
      )
      .all(ownerId) as Array<{ reason_code: string; cnt: number }>;

    const chain = verifyAuditHashChain(db);
    const supabase = await checkSupabaseIntegrationStatus();

    const runsTotalRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_runs WHERE owner_user_id = ?`)
      .get(ownerId) as { cnt: number };
    const runsDoneRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_runs WHERE owner_user_id = ? AND status = 'done'`)
      .get(ownerId) as { cnt: number };
    const runsWaitingRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM sentinel_runs WHERE owner_user_id = ? AND status = 'waiting_for_approval'`)
      .get(ownerId) as { cnt: number };

    const originHost = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const platformStatus = await buildPlatformStatusReport(
      db,
      originHost ? `${getRequestProto(req)}://${originHost}` : undefined
    );
    const agentHealthList = agents.map((a) => computeAgentHealthStatus(db, ownerId, a));
    const healthSummary = {
      healthy: agentHealthList.filter((h) => h.health_status === 'Healthy').length,
      needs_attention: agentHealthList.filter((h) => h.health_status === 'Needs Attention').length,
      restricted: agentHealthList.filter((h) => h.health_status === 'Restricted').length,
      suspended: agentHealthList.filter((h) => h.health_status === 'Suspended').length,
    };
    const incidents = buildIncidentCards(db, ownerId, 8);
    const recentActivity = buildActivityTimeline(db, ownerId, { limit: 12 });
    const gemini = getGeminiRuntimeStatus();
    const dailyBudget = getDailyModelBudgetStatus(db, ownerId);
    const killSwitch = isKillSwitchActive(db);

    res.json({
      counts: {
        total_agents: agents.length,
        active_agents: activeAgents,
        inactive_agents: Math.max(agents.length - activeAgents, 0),
        revoked_agents: revokedAgents,
        blocked_calls: blockedRow.cnt,
        executed_calls: executedRow.cnt,
        approval_required_calls: approvalReqRow.cnt,
        pending_approvals: pendingApprovals.cnt,
        security_alerts: openAlerts.cnt,
        committed_spend_inr: Number(totalSpendRow.total ?? 0),
      },
      health_summary: healthSummary,
      agents_needing_attention: agentHealthList.filter((h) => h.health_status !== 'Healthy'),
      incidents,
      recent_activity: recentActivity,
      platform_status: platformStatus,
      sentinel_metrics: {
        total_runs: runsTotalRow.cnt,
        completed_runs: runsDoneRow.cnt,
        waiting_for_approval: runsWaitingRow.cnt,
        gemini_configured: gemini.configured,
        model_label: gemini.label,
      },
      reason_distribution: reasonRows.map((r) => ({ reason_code: r.reason_code, count: Number(r.cnt) })),
      audit_chain: chain,
      supabase,
      gemini,
      daily_budget: dailyBudget,
      kill_switch: killSwitch,
      integrations: {
        gemini_configured: gemini.configured,
      },
    });
  });

  router.get('/v1/platform/status', requireOwner, async (req: AuthedRequest, res) => {
    const proto = getRequestProto(req);
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const components = await buildPlatformStatusReport(db, origin);
    res.json({ components, checked_at: new Date().toISOString() });
  });

  router.get('/v1/activity/timeline', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = typeof req.query.agent_id === 'string' && req.query.agent_id ? req.query.agent_id : undefined;
    const statusRaw = typeof req.query.status === 'string' ? req.query.status : undefined;
    const status =
      statusRaw === 'allowed' || statusRaw === 'blocked' || statusRaw === 'approval_required'
        ? statusRaw
        : undefined;
    const type = typeof req.query.type === 'string' && req.query.type ? req.query.type : undefined;
    const dateFrom = typeof req.query.date_from === 'string' && req.query.date_from ? req.query.date_from : undefined;
    const dateTo = typeof req.query.date_to === 'string' && req.query.date_to ? req.query.date_to : undefined;
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) || 40 : 40;
    const timeline = buildActivityTimeline(db, ownerId, {
      agent_id: agentId,
      status,
      type,
      date_from: dateFrom,
      date_to: dateTo,
      limit,
    });
    res.json({ timeline });
  });

  router.get('/v1/incidents', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const limit = typeof req.query.limit === 'string' ? Math.min(Math.max(Number(req.query.limit) || 20, 1), 50) : 20;
    res.json({ incidents: buildIncidentCards(db, ownerId, limit) });
  });

  // ── Agents & Credentials ──────────────────────────────────────────────────
  router.get('/v1/agents', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agents = listOwnerAgents(db, ownerId).map((a) => ({
      ...a,
      effective_scope: getAgentEffectiveScope(db, ownerId, a.id),
      spend_totals: getAgentSpendTotals(db, ownerId, a.id),
      health: computeAgentHealthStatus(db, ownerId, a),
    }));
    res.json({ agents });
  });

  router.get('/v1/agents/:id', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agent = getOwnerAgent(db, ownerId, String(req.params.id));
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found for owner.' });
      return;
    }
    res.json({
      agent,
      effective_scope: getAgentEffectiveScope(db, ownerId, agent.id),
      spend_totals: getAgentSpendTotals(db, ownerId, agent.id),
    });
  });

  router.post('/v1/agents', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const name = String(req.body?.name ?? '').trim();
    const purpose = String(req.body?.purpose ?? '').trim();
    const parentAgentId = req.body?.parent_agent_id ? String(req.body.parent_agent_id) : null;
    const ttlHours = typeof req.body?.ttl_hours === 'number' ? req.body.ttl_hours : 720;

    if (!name || !purpose) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Agent name and purpose are required.' });
      return;
    }
    try {
      const created = registerAgent(db, {
        owner_user_id: req.workspaceOwnerId!,
        name,
        purpose,
        parent_agent_id: parentAgentId,
        ttl_hours: ttlHours,
      });
      res.status(201).json(created);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Agent registration failed';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post(
    '/v1/agents/:id/credentials/rotate',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      try {
        const rotated = rotateAgentCredential(db, req.workspaceOwnerId!, String(req.params.id));
        if (!rotated) {
          res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found.' });
          return;
        }
        res.json(rotated);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Rotation failed';
        res.status(400).json({ error: msg, message: msg });
      }
    }
  );

  router.post('/v1/agents/:id/status', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const targetStatus = String(req.body?.status ?? '');
    if (targetStatus !== 'ACTIVE' && targetStatus !== 'SUSPENDED') {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Allowed status transitions here: ACTIVE or SUSPENDED. Use /revoke for terminal revocation.' });
      return;
    }
    const result = transitionAgentStatus(db, req.workspaceOwnerId!, String(req.params.id), targetStatus);
    if (!result.ok) {
      res.status(result.error === 'AGENT_NOT_FOUND' ? 404 : 400).json({ error: result.error, message: result.error });
      return;
    }
    res.json({ agent: result.agent });
  });

  router.post(
    '/v1/agents/:id/revoke',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const reason = req.body?.reason ? String(req.body.reason) : 'Emergency kill switch activated by owner';
      const result = revokeAgentCascade(db, req.workspaceOwnerId!, String(req.params.id), reason);
      if (!result) {
        res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found.' });
        return;
      }
      res.json(result);
    }
  );

  // Agent API-Key -> Short-Lived Scoped JWT Exchange (agent-facing route)
  router.post('/v1/agents/token', (req, res) => {
    const rawKey = String(req.body?.api_key ?? req.headers['x-agent-key'] ?? '').trim();
    const ttlSeconds = typeof req.body?.ttl_seconds === 'number' ? req.body.ttl_seconds : 900;
    if (!rawKey) {
      res.status(400).json({ error: 'CREDENTIAL_INVALID', message: 'api_key is required.' });
      return;
    }
    const result = exchangeAgentApiKeyForToken(db, rawKey, ttlSeconds);
    if (!result.ok) {
      res.status(401).json({ error: result.reason_code, message: result.message });
      return;
    }
    res.json(result);
  });

  // ── Policies ──────────────────────────────────────────────────────────────
  router.get('/v1/policies', requireOwner, (req: AuthedRequest, res) => {
    const policies = listOwnerPolicies(db, req.workspaceOwnerId!);
    res.json({ policies });
  });

  router.post('/v1/policies', requireOwner, requireRoles('owner', 'admin'), requireSensitiveMfa, (req: AuthedRequest, res) => {
    const subjectAgentId = String(req.body?.subject_agent_id ?? '').trim();
    const name = String(req.body?.name ?? '').trim();
    const rules = Array.isArray(req.body?.rules) ? req.body.rules : [];

    if (!subjectAgentId || !name) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'subject_agent_id and name are required.' });
      return;
    }

    try {
      const sanitizedRules = rules.map((r: Record<string, unknown>) => ({
        resource: String(r.resource ?? ''),
        action: String(r.action ?? ''),
        effect: (String(r.effect ?? 'DENY') as PolicyEffect),
        constraints: (r.constraints && typeof r.constraints === 'object' ? r.constraints : {}) as Record<string, unknown>,
        priority: typeof r.priority === 'number' ? r.priority : 100,
        expires_at: r.expires_at ? String(r.expires_at) : null,
      }));
      const policy = createNewPolicyVersion(db, {
        owner_user_id: req.workspaceOwnerId!,
        subject_agent_id: subjectAgentId,
        name,
        rules: sanitizedRules,
      });
      res.status(201).json({ policy });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Policy creation failed';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post('/v1/policies/evaluate-preview', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const resource = String(req.body?.resource ?? '');
    const action = String(req.body?.action ?? '');
    const amountInr = typeof req.body?.amount_inr === 'number' ? req.body.amount_inr : undefined;
    const merchant = req.body?.merchant ? String(req.body.merchant) : undefined;
    const taskScope = req.body?.task_scope ? String(req.body.task_scope) : undefined;

    const agent = getOwnerAgent(db, ownerId, agentId);
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found.' });
      return;
    }
    const pol = getActivePolicyForAgent(db, ownerId, agentId);
    const spend = getAgentSpendTotals(db, ownerId, agentId);
    const evaluation = evaluateRulesDeterministic(pol?.id ?? null, pol?.version ?? null, pol?.rules ?? [], {
      resource,
      action,
      amount_inr: amountInr,
      daily_spend_inr: spend.daily_spend_inr,
      monthly_spend_inr: spend.monthly_spend_inr,
      merchant,
      task_scope: taskScope,
    });
    res.json({ evaluation });
  });

  // Read-only Policy Simulator & What-If Security Analysis (never mutates active policies)
  router.post('/v1/policies/simulate', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '').trim();
    if (!agentId) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'agent_id is required.' });
      return;
    }
    const rawRules = Array.isArray(req.body?.proposed_rules) ? req.body.proposed_rules : [];
    const proposedRules = rawRules.map((r: Record<string, unknown>) => ({
      resource: String(r.resource ?? ''),
      action: String(r.action ?? ''),
      effect: String(r.effect ?? 'DENY') as PolicyEffect,
      constraints: (r.constraints && typeof r.constraints === 'object' ? r.constraints : {}) as Record<string, unknown>,
      priority: typeof r.priority === 'number' ? r.priority : 90,
    }));
    const whatIfGrantScope = req.body?.what_if_grant_scope ? String(req.body.what_if_grant_scope).trim() : undefined;

    try {
      const simulation = simulatePolicyWhatIf(db, {
        owner_user_id: ownerId,
        agent_id: agentId,
        proposed_rules: proposedRules,
        what_if_grant_scope: whatIfGrantScope,
      });
      res.json({ simulation });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Policy simulation failed';
      res.status(msg === 'AGENT_NOT_FOUND' ? 404 : 400).json({ error: msg, message: msg });
    }
  });

  // ── Delegations ───────────────────────────────────────────────────────────
  router.get('/v1/delegations', requireOwner, (req: AuthedRequest, res) => {
    const delegations = listOwnerDelegations(db, req.workspaceOwnerId!);
    res.json({ delegations });
  });

  router.post('/v1/delegations', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const parentAgentId = String(req.body?.parent_agent_id ?? '');
    const childAgentId = String(req.body?.child_agent_id ?? '');
    const scopes = Array.isArray(req.body?.requested_scopes) ? req.body.requested_scopes.map(String) : [];
    const purpose = String(req.body?.purpose ?? '').trim();
    const ttlHours = typeof req.body?.ttl_hours === 'number' ? req.body.ttl_hours : 24;

    if (!parentAgentId || !childAgentId || scopes.length === 0 || !purpose) {
      res.status(400).json({
        error: 'BAD_REQUEST',
        message: 'parent_agent_id, child_agent_id, requested_scopes[], and purpose are required.',
      });
      return;
    }

    const result = createDelegation(db, {
      owner_user_id: req.workspaceOwnerId!,
      parent_agent_id: parentAgentId,
      child_agent_id: childAgentId,
      requested_scopes: scopes,
      purpose,
      ttl_hours: ttlHours,
    });

    if (!result.ok) {
      res.status(403).json(result);
      return;
    }
    res.status(201).json(result);
  });

  // ── Runtime Security Gateway (Single Mandatory Execution Path) ────────────
  // Strictly authenticates the calling agent from its credential/token; never trusts body agent_id/owner_id.
  const handleAgentGatewayInvoke = async (req: Request, res: Response) => {
    const agentAuth = req.headers.authorization || String(req.headers['x-agent-key'] ?? '');
    const verified = verifyAgentCredentialOrToken(db, String(agentAuth));
    if (!verified.ok) {
      res.status(401).json({
        status: verified.reason_code === 'AGENT_REVOKED' ? 'REVOKED' : 'BLOCKED',
        reason_code: verified.reason_code,
        message: verified.message,
      });
      return;
    }

    if (!checkRateLimit(`agent:${verified.agent.id}`, 120, 60_000)) {
      res.status(429).json({
        status: 'BLOCKED',
        reason_code: 'RATE_LIMIT_EXCEEDED',
        message: 'Agent rate limit exceeded.',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    if (
      (typeof body.agent_id === 'string' && body.agent_id !== verified.agent.id) ||
      (typeof body.owner_id === 'string' && body.owner_id !== verified.agent.owner_user_id)
    ) {
      res.status(403).json({
        status: 'BLOCKED',
        reason_code: 'OWNER_MISMATCH',
        message: 'Forged agent_id or owner_id in request body rejected; credential identity is authoritative.',
      });
      return;
    }

    const gatewayRes = await invokeToolThroughGateway(db, {
      authenticated_agent_id: verified.agent.id,
      owner_user_id: verified.agent.owner_user_id,
      tool: String(body.tool ?? ''),
      action: body.action ? String(body.action) : undefined,
      resource: body.resource ? String(body.resource) : undefined,
      arguments: (body.arguments && typeof body.arguments === 'object' ? body.arguments : {}) as Record<string, unknown>,
      idempotency_key: body.idempotency_key ? String(body.idempotency_key) : undefined,
      task_scope: body.task_scope ? String(body.task_scope) : undefined,
      channel: 'REST',
    });

    const httpCode =
      gatewayRes.status === 'EXECUTED' || gatewayRes.status === 'ALLOWED'
        ? 200
        : gatewayRes.status === 'APPROVAL_REQUIRED'
          ? 202
          : gatewayRes.status === 'REVOKED'
            ? 401
            : 403;
    res.status(httpCode).json(gatewayRes);
  };

  router.post(['/v1/gateway/invoke', '/api/gateway/invoke'], handleAgentGatewayInvoke);

  // Owner-authenticated interactive simulator route for the Dashboard Workbench
  // (verifies owner owns the selected agent, then executes via the exact same RuntimeGateway)
  router.post('/v1/gateway/workbench-invoke', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const channel = req.body?.channel === 'MCP' ? 'MCP' : 'REST';
    const agent = getOwnerAgent(db, ownerId, agentId);
    if (!agent) {
      res.status(404).json({ error: 'AGENT_NOT_FOUND', message: 'Agent not found for authenticated owner.' });
      return;
    }

    if (!checkRateLimit(`agent:${agent.id}`, 120, 60_000)) {
      res.status(429).json({
        status: 'BLOCKED',
        reason_code: 'RATE_LIMIT_EXCEEDED',
        message: 'Agent rate limit exceeded.',
      });
      return;
    }

    if (channel === 'MCP') {
      const mcpTool = String(req.body?.tool ?? '').startsWith('agentvault.')
        ? String(req.body?.tool)
        : `agentvault.${String(req.body?.tool ?? '')}`;
      // Mint an ephemeral short-lived signed gateway JWT for the verified owner's agent
      const ephemeralJwt = signAgentToken(
        {
          sub: agent.id,
          owner_id: ownerId,
          token_version: agent.token_version,
          scopes: [],
        },
        300
      );
      const rpcRes = await handleMcpRequest(
        db,
        {
          jsonrpc: '2.0',
          id: 'workbench',
          method: 'tools/call',
          params: {
            name:
              mcpTool === 'agentvault.product_search'
                ? 'agentvault.search_products'
                : mcpTool === 'agentvault.product_compare'
                  ? 'agentvault.compare_products'
                  : mcpTool === 'agentvault.cart_add'
                    ? 'agentvault.add_to_cart'
                    : mcpTool === 'agentvault.personal_data_read'
                      ? 'agentvault.read_personal_data'
                      : mcpTool,
            arguments: (req.body?.arguments ?? {}) as Record<string, unknown>,
            idempotency_key: req.body?.idempotency_key ? String(req.body.idempotency_key) : undefined,
          },
        },
        `Bearer ${ephemeralJwt}`
      );
      const structured = (rpcRes.result as { structuredContent?: unknown } | undefined)?.structuredContent;
      if (structured) {
        res.json(structured);
        return;
      }
      res.status(401).json({
        request_id: 'mcp_auth_rejected',
        status: agent.status === 'REVOKED' ? 'REVOKED' : 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: agent.status === 'REVOKED' ? 'AGENT_REVOKED' : 'TOKEN_INVALID',
        message: (rpcRes.error as { message?: string } | undefined)?.message ?? 'MCP request rejected by gateway.',
        agent_id: agent.id,
        owner_user_id: ownerId,
        tool: String(req.body?.tool ?? ''),
        action: 'unknown',
        resource: 'unknown',
        policy_version: null,
        risk_flags: [],
        latency_ms: 0,
      });
      return;
    }

    const gatewayRes = await invokeToolThroughGateway(db, {
      authenticated_agent_id: agent.id,
      owner_user_id: ownerId,
      tool: String(req.body?.tool ?? ''),
      action: req.body?.action ? String(req.body.action) : undefined,
      resource: req.body?.resource ? String(req.body.resource) : undefined,
      arguments: (req.body?.arguments && typeof req.body.arguments === 'object' ? req.body.arguments : {}) as Record<
        string,
        unknown
      >,
      idempotency_key: req.body?.idempotency_key ? String(req.body.idempotency_key) : undefined,
      task_scope: req.body?.task_scope ? String(req.body.task_scope) : undefined,
      channel: 'REST',
    });
    res.json(gatewayRes);
  });

  // ── Approvals & Transactions ──────────────────────────────────────────────
  router.get('/v1/approvals', requireOwner, (req: AuthedRequest, res) => {
    res.json({ approvals: listOwnerApprovals(db, req.workspaceOwnerId!) });
  });

  const processApprovalDecision = async (
    req: AuthedRequest,
    res: Response,
    approvalId: string,
    decision: 'APPROVED' | 'REJECTED',
    autoExecute = true
  ) => {
    const ownerId = req.workspaceOwnerId!;
    const existing = getApprovalById(db, ownerId, approvalId);
    if (!existing) {
      res.status(404).json({ error: 'APPROVAL_NOT_FOUND', message: 'Approval request not found.' });
      return;
    }

    if (
      decision === 'APPROVED' &&
      existing.tool === 'revoke_agent' &&
      !req.owner?.is_demo &&
      !req.owner?.mfa_verified &&
      !hasRecentStepUpAuth(db, req.owner!)
    ) {
      res.status(403).json({
        error: 'STEP_UP_REQUIRED',
        message: 'Confirm a 6-digit email verification code or authenticator TOTP before approving a permanent agent revocation.',
      });
      return;
    }

    const decideRes = decideApproval(db, ownerId, approvalId, decision);
    if (!decideRes.ok) {
      res.status(400).json(decideRes);
      return;
    }

    let execRes = null;
    if (decision === 'APPROVED' && autoExecute) {
      execRes = await executeApprovedRequest(db, { owner_user_id: ownerId, approval_id: approvalId });
    }

    const resumedRun = await resumeSentinelRunAfterApproval(
      db,
      ownerId,
      approvalId,
      { decision, execution: execRes },
      { synchronous: Boolean(req.body?.synchronous) }
    );

    res.json({
      approval: getApprovalById(db, ownerId, approvalId) ?? decideRes.approval,
      execution: execRes,
      resumed_run: resumedRun,
    });
  };

  router.post(
    '/api/approvals/:id',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      const decision = String(req.body?.decision ?? '').toUpperCase();
      if (decision !== 'APPROVED' && decision !== 'REJECTED') {
        res.status(400).json({ error: 'VALIDATION_ERROR', message: "decision must be 'APPROVED' or 'REJECTED'." });
        return;
      }
      await processApprovalDecision(req, res, String(req.params.id), decision, req.body?.auto_execute !== false);
    }
  );

  router.post(
    '/v1/approvals/:id/approve',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      await processApprovalDecision(req, res, String(req.params.id), 'APPROVED', req.body?.auto_execute !== false);
    }
  );

  router.post('/v1/approvals/:id/reject', requireOwner, requireRoles('owner', 'admin'), async (req: AuthedRequest, res) => {
    await processApprovalDecision(req, res, String(req.params.id), 'REJECTED', false);
  });

  router.post(
    '/v1/approvals/:id/execute',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    async (req: AuthedRequest, res) => {
      const execRes = await executeApprovedRequest(db, {
        owner_user_id: req.workspaceOwnerId!,
        approval_id: String(req.params.id),
        override_amount_inr: typeof req.body?.override_amount_inr === 'number' ? req.body.override_amount_inr : undefined,
        override_merchant: req.body?.override_merchant ? String(req.body.override_merchant) : undefined,
      });
      res.status(execRes.status === 'EXECUTED' ? 200 : 403).json(execRes);
    }
  );

  router.get('/v1/transactions/ledger', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    res.json({
      ledger: listSpendLedger(db, ownerId),
      carts: listOwnerCarts(db, ownerId),
      catalogue: db.prepare('SELECT * FROM seeded_products ORDER BY price_inr ASC').all(),
    });
  });

  // ── Tool Registry ─────────────────────────────────────────────────────────
  router.get('/v1/tools', requireOwner, (_req, res) => {
    res.json({ tools: listRegisteredTools(db) });
  });

  // ── Bounded Orchestrator ──────────────────────────────────────────────────
  router.get('/v1/orchestrator/tasks', requireOwner, (req: AuthedRequest, res) => {
    res.json({ tasks: listOrchestratorTasks(db, req.workspaceOwnerId!) });
  });

  router.post('/v1/orchestrator/tasks', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const agentId = String(req.body?.agent_id ?? '');
    const goal = String(req.body?.goal ?? '').trim();
    if (!agentId || !goal) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'agent_id and goal are required.' });
      return;
    }
    try {
      const task = await runBoundedOrchestratorTask(db, {
        owner_user_id: ownerId,
        agent_id: agentId,
        goal,
        custom_steps: Array.isArray(req.body?.custom_steps) ? req.body.custom_steps : undefined,
        max_steps: typeof req.body?.max_steps === 'number' ? req.body.max_steps : 5,
        max_tool_calls: typeof req.body?.max_tool_calls === 'number' ? req.body.max_tool_calls : 5,
        use_model_planner: Boolean(req.body?.use_model_planner),
      });
      res.status(201).json({ task });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Orchestrator error';
      res.status(400).json({ error: msg, message: msg });
    }
  });

  router.post('/v1/orchestrator/tasks/:id/cancel', requireOwner, (req: AuthedRequest, res) => {
    const cancelled = cancelOrchestratorTask(db, req.workspaceOwnerId!, String(req.params.id));
    if (!cancelled) {
      res.status(404).json({ error: 'TASK_NOT_FOUND', message: 'Task not found.' });
      return;
    }
    res.json({ task: cancelled });
  });

  // ── Audit & Monitoring ────────────────────────────────────────────────────
  router.get('/v1/audit/events', requireOwner, (req: AuthedRequest, res) => {
    const events = queryAuditEvents(db, {
      owner_user_id: req.workspaceOwnerId!,
      actor: req.query.actor ? String(req.query.actor) : undefined,
      tool: req.query.tool ? String(req.query.tool) : undefined,
      decision: req.query.decision ? String(req.query.decision) : undefined,
      reason_code: req.query.reason_code ? String(req.query.reason_code) : undefined,
      search: req.query.search ? String(req.query.search) : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 250,
    });
    res.json({ events, integrity: verifyAuditHashChain(db) });
  });

  router.post('/v1/audit/summarize', requireOwner, async (req: AuthedRequest, res) => {
    const events = queryAuditEvents(db, { owner_user_id: req.workspaceOwnerId!, limit: 25 });
    const text = events
      .map((e) => `${e.timestamp} | actor=${e.actor} | tool=${e.tool} | decision=${e.decision} (${e.reason_code}) | ${e.result_summary}`)
      .join('\n');
    try {
      const readerOut = await runIsolatedReader({
        sourceLabel: 'Audit log summary',
        rawText: text.slice(0, 3500) || 'No audit events recorded yet.',
      });
      const summaryParts: string[] = [];
      if (readerOut.claims.length > 0) {
        summaryParts.push(readerOut.claims.join(' '));
      }
      if (readerOut.red_flags.length > 0) {
        summaryParts.push(`Red flags: ${readerOut.red_flags.join('; ')}`);
      }
      res.json({
        provider: readerOut.reader_model,
        summary: summaryParts.join('\n\n') || 'Audit trail reviewed with no notable anomalies.',
      });
    } catch {
      res.json({
        provider: 'AI unavailable',
        summary: 'AI unavailable for summary; inspect the structured audit events and hash-chain status directly.',
      });
    }
  });

  router.get(['/v1/audit/verify', '/api/audit/verify'], requireOwner, (_req, res) => {
    res.json({ integrity: verifyAuditHashChain(db) });
  });

  router.get('/v1/monitoring/alerts', requireOwner, (req: AuthedRequest, res) => {
    const severity = req.query.severity ? String(req.query.severity) : undefined;
    res.json({ alerts: listMonitoringAlerts(db, req.workspaceOwnerId!, severity) });
  });

  router.post('/v1/monitoring/alerts/:id/ack', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const ok = acknowledgeAlert(db, req.workspaceOwnerId!, String(req.params.id));
    res.json({ acknowledged: ok });
  });

  // ── Live Security Lab (Scenarios A-F) & System Health ─────────────────────
  router.post('/v1/lab/scenarios/:scenarioId', requireOwner, async (req: AuthedRequest, res) => {
    const rawId = String(req.params.scenarioId ?? '').toUpperCase();
    const allowed: LabScenarioId[] = ['A', 'B', 'C', 'C_APPROVAL', 'D', 'E', 'F', 'G'];
    if (!allowed.includes(rawId as LabScenarioId)) {
      res.status(400).json({
        error: 'INVALID_SCENARIO',
        message: `Scenario must be one of: ${allowed.join(', ')}`,
      });
      return;
    }
    const result = await runSecurityLabScenario(db, req.workspaceOwnerId!, rawId as LabScenarioId);
    res.json(result);
  });

  router.post('/v1/lab/reset', requireOwner, requireRoles('owner'), requireSensitiveMfa, (_req, res) => {
    resetSyntheticDemoState(db);
    res.json({ reset: true, message: 'Live Security Lab synthetic sandbox restored to clean initial seed state.' });
  });

  // ── Real Sentinel Autonomous Runs (Gemini Interactions API) ───────────────
  router.get('/api/sentinel/tools', requireOwner, (_req, res) => {
    res.json({
      tools: SENTINEL_TOOL_SPECS,
      auto_tools: Array.from(SENTINEL_AUTO_TOOLS),
      ask_tools: Array.from(SENTINEL_ASK_TOOLS),
      gemini: getGeminiRuntimeStatus(),
    });
  });

  router.get('/api/runs', requireOwner, (req: AuthedRequest, res) => {
    const limit = typeof req.query.limit === 'string' ? Math.min(Math.max(Number(req.query.limit) || 25, 1), 60) : 25;
    res.json({ runs: listSentinelRuns(db, req.workspaceOwnerId!, limit), gemini: getGeminiRuntimeStatus() });
  });

  router.post('/api/runs', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    if (!checkRateLimit(`sentinel-run:${ownerId}`, 25, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many Sentinel run requests. Wait a minute.' });
      return;
    }
    const rawGoal = typeof req.body?.goal === 'string' ? req.body.goal : '';
    if (!rawGoal.trim()) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Goal prompt is required.' });
      return;
    }
    if (rawGoal.length > 8000) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Goal prompt exceeds 8000 characters.' });
      return;
    }
    const run = await startSentinelRun(db, {
      owner_user_id: ownerId,
      goal: rawGoal,
      trigger_type: 'user',
      synchronous: Boolean(req.body?.synchronous),
    });
    res.status(201).json({ run });
  });

  router.get('/api/runs/:id', requireOwner, async (req: AuthedRequest, res) => {
    const run = await getSentinelRunWithSteps(db, req.workspaceOwnerId!, String(req.params.id));
    if (!run) {
      res.status(404).json({ error: 'RUN_NOT_FOUND', message: 'Sentinel run not found.' });
      return;
    }
    res.json({ run });
  });

  router.get('/api/runs/:id/stream', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const runId = String(req.params.id);
    const run = await getSentinelRunWithSteps(db, ownerId, runId);
    if (!run) {
      res.status(404).json({ error: 'RUN_NOT_FOUND', message: 'Sentinel run not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const writeEvent = (evt: unknown) => {
      if (!res.writableEnded) {
        res.write(`data: ${JSON.stringify(evt)}\n\n`);
      }
    };

    writeEvent({ type: 'started', run });
    for (const step of run.steps ?? []) {
      writeEvent({ type: 'step', run_id: run.id, step, status: run.status });
    }

    const emitTerminalAndClose = (curRun: typeof run) => {
      if (curRun.status === 'done') {
        writeEvent({ type: 'done', run: curRun });
      } else if (curRun.status === 'stopped') {
        writeEvent({ type: 'stopped', run: curRun });
      } else if (curRun.status === 'paused') {
        writeEvent({ type: 'paused', run: curRun });
      } else if (curRun.status === 'waiting_for_approval' && curRun.pending_approval_id) {
        writeEvent({ type: 'approval_wait', run: curRun, approval_id: curRun.pending_approval_id });
      } else if (curRun.status === 'failed') {
        writeEvent({ type: 'failed', run: curRun, message: curRun.error_message || 'Sentinel run failed.' });
      }
      if (!res.writableEnded) res.end();
    };

    if (run.status !== 'running' && run.status !== 'queued') {
      emitTerminalAndClose(run);
      return;
    }

    let unsubscribe: (() => void) | null = null;
    const heartbeat = setInterval(() => {
      if (!res.writableEnded) res.write(': keepalive\n\n');
    }, 15_000);

    const finishStream = () => {
      clearInterval(heartbeat);
      if (unsubscribe) {
        unsubscribe();
        unsubscribe = null;
      }
      if (!res.writableEnded) res.end();
    };

    unsubscribe = subscribeSentinelRunEvents(runId, (evt) => {
      writeEvent(evt);
      if (
        evt.type === 'done' ||
        evt.type === 'stopped' ||
        evt.type === 'paused' ||
        evt.type === 'failed' ||
        evt.type === 'approval_wait'
      ) {
        finishStream();
      }
    });

    const latest = getSentinelRunSync(db, ownerId, runId);
    if (latest && latest.status !== 'running' && latest.status !== 'queued') {
      emitTerminalAndClose(latest);
      clearInterval(heartbeat);
      if (unsubscribe) {
        unsubscribe();
        unsubscribe = null;
      }
      return;
    }

    req.on('close', finishStream);
  });

  router.post('/api/runs/:id/stop', requireOwner, (req: AuthedRequest, res) => {
    const run = stopSentinelRun(db, req.workspaceOwnerId!, String(req.params.id));
    if (!run) {
      res.status(404).json({ error: 'RUN_NOT_FOUND', message: 'Sentinel run not found.' });
      return;
    }
    res.json({ run });
  });

  // ── Daily Patrol & Patrol Settings ────────────────────────────────────────
  router.get('/api/settings/patrol', requireOwner, (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    res.json({
      settings: getPatrolSettings(db, ownerId),
      briefings: listPatrolBriefings(db, ownerId),
    });
  });

  router.post('/api/settings/patrol', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const settings = updatePatrolSettings(db, req.workspaceOwnerId!, {
      enabled: typeof req.body?.enabled === 'boolean' ? req.body.enabled : undefined,
      email_delivery: typeof req.body?.email_delivery === 'boolean' ? req.body.email_delivery : undefined,
    });
    res.json({ settings });
  });

  router.post('/api/patrol', async (req: AuthedRequest, res) => {
    const configuredCron = getCleanEnv('CRON_SECRET');
    const cronHeader = typeof req.headers['x-cron-secret'] === 'string' ? req.headers['x-cron-secret'].trim() : '';
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';

    if (cronHeader) {
      if (!configuredCron) {
        res.status(503).json({ error: 'CRON_NOT_CONFIGURED', message: 'CRON_SECRET is not configured.' });
        return;
      }
      const a = Buffer.from(cronHeader, 'utf8');
      const b = Buffer.from(configuredCron, 'utf8');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: 'INVALID_CRON_SECRET', message: 'Invalid CRON_SECRET.' });
        return;
      }
      const sweep = await runScheduledPatrolSweep(db);
      res.json({ ok: true, mode: 'scheduled_sweep', ...sweep });
      return;
    }

    if (configuredCron && authHeader.startsWith('Bearer ')) {
      const candidate = authHeader.slice(7).trim();
      const a = Buffer.from(candidate, 'utf8');
      const b = Buffer.from(configuredCron, 'utf8');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        const sweep = await runScheduledPatrolSweep(db);
        res.json({ ok: true, mode: 'scheduled_sweep', ...sweep });
        return;
      }
    }

    await requireOwner(req, res, async () => {
      const run = await runDailyPatrolForUser(db, req.workspaceOwnerId!, true);
      res.json({ ok: true, mode: 'manual', run });
    });
  });

  // ── Live ShopBot (Attack Lab) ─────────────────────────────────────────────
  router.post('/api/shopbot/run', requireOwner, async (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    if (!checkRateLimit(`shopbot:${ownerId}`, 20, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many ShopBot runs. Wait a minute.' });
      return;
    }
    const goal = typeof req.body?.goal === 'string' ? req.body.goal.trim() : '';
    if (!goal) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'goal is required for ShopBot.' });
      return;
    }
    const result = await runLiveShopBot(db, ownerId, goal);
    res.json(result);
  });

  // ── Labelled Demo Bank (Sandbox Credential Proxy Target) ──────────────────
  router.get('/api/demo-bank/status', requireOwner, (req: AuthedRequest, res) => {
    res.json(getDemoBankStatus(db, req.workspaceOwnerId!));
  });

  router.post('/api/demo-bank/seed', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const seeded = seedDemoBankCredential(
      db,
      req.workspaceOwnerId!,
      typeof req.body?.password === 'string' ? req.body.password : undefined
    );
    res.status(201).json({ ...seeded, status: getDemoBankStatus(db, req.workspaceOwnerId!) });
  });

  router.post('/api/demo-bank/login', requireOwner, (req: AuthedRequest, res) => {
    const username = String(req.body?.username ?? '').trim();
    const password = String(req.body?.password ?? '');
    const vaultItemId = typeof req.body?.vault_item_id === 'string' ? req.body.vault_item_id : undefined;
    if (!username || !password) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'username and password are required.' });
      return;
    }
    const result = loginDemoBank(db, req.workspaceOwnerId!, {
      actor: req.owner!.auth_user_id,
      username,
      password,
      vault_item_id: vaultItemId,
    });
    res.status(result.ok ? 200 : 401).json(result);
  });

  // ── Global Kill Switch & Sentinel Memory ──────────────────────────────────
  router.get('/api/kill-switch', requireOwner, (_req, res) => {
    res.json({ active: isKillSwitchActive(db) });
  });

  router.post('/api/kill-switch', requireOwner, requireRoles('owner', 'admin'), requireSensitiveMfa, (req: AuthedRequest, res) => {
    const active = Boolean(req.body?.active);
    setGlobalKillSwitch(db, active);
    appendAuditEvent(db, {
      request_id: generateId('req'),
      owner_user_id: req.workspaceOwnerId!,
      actor: req.owner!.auth_user_id,
      parent_chain: [],
      tool: 'kill_switch',
      action: active ? 'activate' : 'deactivate',
      resource: 'global_runtime',
      decision: 'EXECUTED',
      reason_code: active ? 'KILL_SWITCH_ACTIVE' : 'POLICY_ALLOWED',
      execution_status: 'SUCCEEDED',
      policy_version: null,
      channel: 'REST',
      result_summary: active
        ? 'Emergency global kill switch activated by owner; all autonomous agents stopped.'
        : 'Global kill switch cleared by owner.',
    });
    res.json({ active: isKillSwitchActive(db) });
  });

  router.get('/api/memory', requireOwner, (req: AuthedRequest, res) => {
    const rows = db
      .prepare('SELECT id, owner_user_id, source, category, fact, created_at FROM sentinel_memory WHERE owner_user_id = ? ORDER BY created_at DESC LIMIT 60')
      .all(req.workspaceOwnerId!) as Array<Record<string, unknown>>;
    res.json({
      memories: rows.map((r) => ({
        id: String(r.id),
        owner_user_id: String(r.owner_user_id),
        source: String(r.source),
        category: String(r.category),
        fact: String(r.fact),
        created_at: String(r.created_at),
      })),
    });
  });

  router.post('/api/memory', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const fact = typeof req.body?.fact === 'string' ? req.body.fact.trim().slice(0, 400) : '';
    const category = typeof req.body?.category === 'string' && req.body.category.trim() ? req.body.category.trim().slice(0, 40) : 'general';
    if (!fact) {
      res.status(400).json({ error: 'BAD_REQUEST', message: 'Memory fact is required.' });
      return;
    }
    const secrets = collectOwnerSecretsForScrubbing(db, ownerId);
    if (containsOrLeaksSecret(fact, secrets)) {
      res.status(400).json({ error: 'UNSAFE_INPUT_REJECTED', message: 'Passwords or secrets cannot be stored in Sentinel Memory.' });
      return;
    }
    const id = generateId('mem');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO sentinel_memory (id, owner_user_id, source, category, fact, created_at) VALUES (?, ?, 'user', ?, ?, ?)`
    ).run(id, ownerId, category, fact, now);
    syncRowToSupabaseBg('sentinel_memory', { id, owner_user_id: ownerId, source: 'user', category, fact, created_at: now }, 'id');
    appendMemoryEventAudit(db, ownerId, 'add_memory', id, `Owner added verified Sentinel memory entry (${category}).`);
    res.status(201).json({ memory: { id, owner_user_id: ownerId, source: 'user', category, fact, created_at: now } });
  });

  router.delete('/api/memory/:id', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const ownerId = req.workspaceOwnerId!;
    const memId = String(req.params.id);
    const existing = db
      .prepare('SELECT id FROM sentinel_memory WHERE id = ? AND owner_user_id = ?')
      .get(memId, ownerId) as { id: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Memory entry not found.' });
      return;
    }
    db.prepare('DELETE FROM sentinel_memory WHERE id = ? AND owner_user_id = ?').run(memId, ownerId);
    void deleteSupabaseRows('sentinel_memory', { id: memId, owner_user_id: ownerId });
    appendMemoryEventAudit(db, ownerId, 'delete_memory', memId, `Owner deleted Sentinel memory entry '${memId}'.`);
    res.json({ deleted: true, id: memId });
  });

  router.get('/v1/system/health', requireOwner, async (_req, res) => {
    const chain = verifyAuditHashChain(db);
    const supabase = await checkSupabaseIntegrationStatus();
    const gemini = getGeminiRuntimeStatus();
    const toolCountRow = db.prepare('SELECT COUNT(*) as cnt FROM tool_definitions WHERE enabled = 1').get() as {
      cnt: number;
    };
    res.json({
      status: 'ok',
      runtime: 'node-express-sqlite-wal',
      uptime_seconds: Math.round(process.uptime()),
      audit_chain: chain,
      enabled_tools_count: toolCountRow.cnt,
      rate_limiting: {
        owner_limit_per_min: 240,
        agent_limit_per_min: 120,
      },
      supabase,
      gemini,
      integrations: {
        olostep: {
          configured: Boolean(getCleanEnv('OLOSTEP_API_KEY')),
          env_var: 'OLOSTEP_API_KEY',
        },
        crustdata: {
          configured: Boolean(getCleanEnv('CRUSTDATA_API_KEY')),
          env_var: 'CRUSTDATA_API_KEY',
        },
        n8n: {
          configured: Boolean(getCleanEnv('N8N_WEBHOOK_URL')),
          signed_webhook: Boolean(getCleanEnv('N8N_WEBHOOK_SECRET')),
          env_var: 'N8N_WEBHOOK_URL',
        },
      },
      kill_switch: isKillSwitchActive(db),
      timestamp: new Date().toISOString(),
    });
  });

  router.post('/v1/system/integrations/verify', requireOwner, requireRoles('owner', 'admin'), async (req: AuthedRequest, res) => {
    const proto = getRequestProto(req);
    const host = (req.headers['x-forwarded-host'] as string) || req.get('host');
    const origin = host ? `${proto}://${host}` : undefined;
    const report = await runLiveIntegrationsVerification(origin);
    res.setHeader('Cache-Control', 'no-store');
    res.json(report);
  });

  // ── Core Test Matrix & Demo Sandbox Controls ──────────────────────────────
  router.post('/v1/test-matrix/run', requireOwner, async (_req, res) => {
    const report = await runCoreTestMatrixSuite();
    res.json(report);
  });

  router.post('/v1/demo/reset', requireOwner, (_req, res) => {
    resetSyntheticDemoState(db);
    res.json({
      reset: true,
      message: 'Synthetic Demo state reset cleanly. Real user accounts and production records were preserved.',
    });
  });

  // ── Personal Vault, Step-Up Auth, Checkup, Plain Rules, Panic, Receipts ───
  router.post('/v1/auth/reauthenticate/otp/send', requireOwner, async (req: AuthedRequest, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`reauth-otp-send:${req.owner!.auth_user_id}`, 8, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many verification code requests. Wait a minute.' });
      return;
    }
    const out = await dispatchStepUpEmailOtp(db, req.owner!, ip);
    if (!out.ok) {
      res.status(out.status).json(out);
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(out);
  });

  router.post('/v1/auth/reauthenticate', requireOwner, (req: AuthedRequest, res) => {
    if (!checkRateLimit(`reauth:${req.owner!.auth_user_id}`, 12, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many verification attempts. Wait a minute.' });
      return;
    }
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, ['otp_code', 'totp_code', 'confirm_demo']);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const result = verifyAndMarkSessionReauth(db, req.owner!, {
      otp_code: typeof req.body?.otp_code === 'string' ? req.body.otp_code : undefined,
      totp_code: typeof req.body?.totp_code === 'string' ? req.body.totp_code : undefined,
      confirm_demo: Boolean(req.body?.confirm_demo),
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error, message: result.message });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(result);
  });

  router.get('/v1/vault/items', requireOwner, (req: AuthedRequest, res) => {
    if (req.owner?.is_demo && req.workspaceOwnerId === 'usr_alex') {
      seedDemoVaultDataIfEmpty(db, 'usr_alex');
    }
    const category = typeof req.query.category === 'string' ? req.query.category : undefined;
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const items = listVaultItems(db, req.workspaceOwnerId!, { category, q });
    const reminders = listVaultReminders(db, req.workspaceOwnerId!);
    res.json({ items, reminders });
  });

  router.get('/v1/vault/reminders', requireOwner, (req: AuthedRequest, res) => {
    res.json({ reminders: listVaultReminders(db, req.workspaceOwnerId!) });
  });

  router.post('/v1/vault/items', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, [
      'category',
      'title',
      'subtitle',
      'username_or_ref',
      'secret',
      'notes',
      'attachment_name',
      'attachment_mime',
      'attachment_base64',
      'expires_at',
    ]);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    try {
      const created = createVaultItem(db, req.workspaceOwnerId!, {
        category: String(req.body.category ?? 'note') as VaultCategory,
        title: String(req.body.title ?? ''),
        subtitle: typeof req.body.subtitle === 'string' ? req.body.subtitle : undefined,
        username_or_ref:
          req.body.username_or_ref === null || typeof req.body.username_or_ref === 'string'
            ? req.body.username_or_ref
            : undefined,
        secret: req.body.secret === null || typeof req.body.secret === 'string' ? req.body.secret : undefined,
        notes: typeof req.body.notes === 'string' ? req.body.notes : undefined,
        attachment_name: typeof req.body.attachment_name === 'string' ? req.body.attachment_name : undefined,
        attachment_mime: typeof req.body.attachment_mime === 'string' ? req.body.attachment_mime : undefined,
        attachment_base64: typeof req.body.attachment_base64 === 'string' ? req.body.attachment_base64 : undefined,
        expires_at:
          req.body.expires_at === null || typeof req.body.expires_at === 'string' ? req.body.expires_at : undefined,
      });
      res.status(201).json({ item: created });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Unable to save vault item.';
      if (rawMsg.startsWith('VAULT_KEY_MISSING_IN_PRODUCTION')) {
        res.status(503).json({
          error: 'VAULT_KEY_MISSING_IN_PRODUCTION',
          message: 'Set AGENTVAULT_VAULT_KEY (>= 32 characters) in Secrets to store encrypted Personal Vault items in production.',
        });
        return;
      }
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: rawMsg,
      });
    }
  });

  router.patch('/v1/vault/items/:itemId', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, [
      'title',
      'subtitle',
      'username_or_ref',
      'secret',
      'notes',
      'expires_at',
      'rotate_recommended',
    ]);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    try {
      const updated = updateVaultItem(db, req.workspaceOwnerId!, String(req.params.itemId), {
        title: typeof req.body.title === 'string' ? req.body.title : undefined,
        subtitle: typeof req.body.subtitle === 'string' ? req.body.subtitle : undefined,
        username_or_ref:
          req.body.username_or_ref === null || typeof req.body.username_or_ref === 'string'
            ? req.body.username_or_ref
            : undefined,
        secret: req.body.secret === null || typeof req.body.secret === 'string' ? req.body.secret : undefined,
        notes: typeof req.body.notes === 'string' ? req.body.notes : undefined,
        expires_at:
          req.body.expires_at === null || typeof req.body.expires_at === 'string' ? req.body.expires_at : undefined,
        rotate_recommended:
          typeof req.body.rotate_recommended === 'boolean' ? req.body.rotate_recommended : undefined,
      });
      if (!updated) {
        res.status(404).json({ error: 'NOT_FOUND', message: 'Vault item not found.' });
        return;
      }
      res.json({ item: updated });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Unable to update vault item.';
      if (rawMsg.startsWith('VAULT_KEY_MISSING_IN_PRODUCTION')) {
        res.status(503).json({
          error: 'VAULT_KEY_MISSING_IN_PRODUCTION',
          message: 'Set AGENTVAULT_VAULT_KEY (>= 32 characters) in Secrets to update encrypted Personal Vault items in production.',
        });
        return;
      }
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: rawMsg,
      });
    }
  });

  router.delete('/v1/vault/items/:itemId', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const removed = deleteVaultItem(db, req.workspaceOwnerId!, String(req.params.itemId));
    if (!removed) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Vault item not found.' });
      return;
    }
    res.json({ deleted: true, item_id: String(req.params.itemId) });
  });

  router.post('/v1/vault/items/:itemId/reveal', requireOwner, (req: AuthedRequest, res) => {
    if (!checkRateLimit(`vault-reveal:${req.owner!.auth_user_id}`, 20, 60_000)) {
      res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Too many reveal requests.' });
      return;
    }
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, []);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const effectiveOwner: AuthenticatedOwner = {
      ...req.owner!,
      auth_user_id: req.workspaceOwnerId!,
    };
    const result = revealVaultItemSecret(db, effectiveOwner, String(req.params.itemId));
    res.setHeader('Cache-Control', 'no-store');
    if (!result.ok) {
      res.status(result.status).json({ error: result.error, message: result.message });
      return;
    }
    res.json(result);
  });

  router.get('/v1/security/checkup', requireOwner, (req: AuthedRequest, res) => {
    const report = runSecurityCheckup(db, req.workspaceOwnerId!);
    res.json(report);
  });

  router.post('/v1/security/checkup/fix/:findingId', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, []);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const result = applyCheckupFix(
      db,
      { ...req.owner!, auth_user_id: req.workspaceOwnerId! },
      String(req.params.findingId)
    );
    res.setHeader('Cache-Control', 'no-store');
    if (!result.ok) {
      res.status(result.status).json({ error: result.error, message: result.message });
      return;
    }
    res.json(result);
  });

  router.get('/v1/policies/plain', requireOwner, (req: AuthedRequest, res) => {
    const agentId = typeof req.query.agent_id === 'string' && req.query.agent_id ? req.query.agent_id : undefined;
    res.json({ rules: listOwnerPlainRules(db, req.workspaceOwnerId!, agentId) });
  });

  router.post('/v1/policies/plain/preview', requireOwner, (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, ['sentence']);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const sentence = String(req.body.sentence ?? '');
    const preview = previewPlainRuleCompilation(sentence);
    if (!preview.ok) {
      res.status(400).json(preview);
      return;
    }
    res.json(preview);
  });

  router.post('/v1/policies/plain/confirm', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body, ['agent_id', 'sentence']);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const saved = confirmAndSavePlainRule(db, req.workspaceOwnerId!, {
      agent_id: String(req.body.agent_id ?? ''),
      sentence: String(req.body.sentence ?? ''),
    });
    if (!saved.ok) {
      res.status(saved.status).json({
        error: saved.error,
        message: saved.message,
        examples: saved.examples,
      });
      return;
    }
    res.status(201).json(saved);
  });

  router.post(
    '/v1/security/panic',
    requireOwner,
    requireRoles('owner', 'admin'),
    requireSensitiveMfa,
    (req: AuthedRequest, res) => {
      const keyErr = rejectUnexpectedKeys(req.body ?? {}, ['reason']);
      if (keyErr) {
        res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
        return;
      }
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim().slice(0, 200)
          : undefined;
      const result = triggerOwnerPanicButton(
        db,
        { ...req.owner!, auth_user_id: req.workspaceOwnerId! },
        reason
      );
      res.json(result);
    }
  );

  router.get('/v1/activity/receipts', requireOwner, (req: AuthedRequest, res) => {
    const limit = typeof req.query.limit === 'string' ? Math.min(Math.max(Number(req.query.limit) || 40, 1), 100) : 40;
    res.json({ receipts: syncAndListAgentReceipts(db, req.workspaceOwnerId!, limit) });
  });

  router.post('/v1/activity/receipts/:receiptId/undo', requireOwner, requireRoles('owner', 'admin'), (req: AuthedRequest, res) => {
    const keyErr = rejectUnexpectedKeys(req.body ?? {}, []);
    if (keyErr) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: keyErr });
      return;
    }
    const undone = undoAgentReceipt(db, req.workspaceOwnerId!, String(req.params.receiptId));
    if (!undone.ok) {
      res.status(undone.status).json({ error: undone.error, message: undone.message });
      return;
    }
    res.json(undone);
  });

  router.get('/api/vault/history/:itemId', requireOwner, (req: AuthedRequest, res) => {
    const history = getVaultItemHistory(db, req.workspaceOwnerId!, String(req.params.itemId));
    if (history === null) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Vault item not found.' });
      return;
    }
    res.json({ history });
  });

  // ── MCP JSON-RPC 2.0 Endpoint (Same Runtime Gateway) ──────────────────────
  router.post('/mcp', async (req, res) => {
    const rpc = req.body as McpJsonRpcRequest;
    const authHeader = req.headers.authorization || (req.headers['x-agent-key'] ? String(req.headers['x-agent-key']) : undefined);
    const result = await handleMcpRequest(db, rpc, authHeader);
    res.json(result);
  });

  return router;
}
