import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import QRCode from 'qrcode';
import {
  decryptSecret,
  encryptSecret,
  generateId,
  hashOtpCode,
  hashPassword,
  redactSecrets,
  signJwt,
  signOwnerToken,
  validatePasswordPolicy,
  verifyJwt,
  verifyOtpCode,
  verifyPassword,
} from '../core/crypto.ts';
import {
  buildOtpAuthUri,
  generateRecoveryCodes,
  generateTotpSecret,
  verifyTotpToken,
} from '../core/totp.ts';
import { getCleanEnv, getEffectiveAppUrl, getGoogleOAuthCredentials } from '../core/env.ts';
import { ensureOwnerWorkspaceProvisioned } from '../db/database.ts';
import type { AuthAal, AuthenticatedOwner, UserRole } from '../core/types.ts';
import { verifyOwnerBearer } from './identityService.ts';
import {
  createSupabaseAdminClient,
  createSupabaseAnonClient,
  getAuthCapabilities,
  getSupabaseConfig,
  isDevMailboxEnabled,
  resolveGoogleOAuthMode,
} from './supabaseAuthService.ts';
import {
  getFreeDeliveryConfig,
  isValidE164Phone,
  normalizeE164Phone,
  sendDirectEmailOtp,
  sendDirectFreeSmsOtp,
  sendDirectPasswordResetEmail,
} from './freeDeliveryService.ts';
import {
  hydrateOAuthHandshakeFromSupabase,
  hydrateSessionFromSupabase,
  hydrateUserFromSupabase,
  isSupabaseStoreConfigured,
  syncOAuthHandshakeToSupabase,
  syncOtpChallengeToSupabase,
  syncSessionToSupabase,
  syncUserAndOrgToSupabase,
} from '../db/supabaseStore.ts';

export interface AuthSessionRecord {
  session_id: string;
  user_id: string;
  organization_id: string;
  role: UserRole;
  auth_method: string;
  aal: AuthAal;
  mfa_verified: boolean;
  remember_me: boolean;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  revoked_at: string | null;
}

export interface OrganizationMemberRecord {
  organization_id: string;
  user_id: string;
  email: string;
  display_name: string;
  role: UserRole;
  mfa_enabled: boolean;
  email_verified: boolean;
  is_demo: boolean;
  created_at: string;
}

const ROLE_RANK: Record<UserRole, number> = {
  member: 1,
  admin: 2,
  owner: 3,
};

export function normalizeRole(raw: unknown): UserRole {
  const s = String(raw ?? '').toLowerCase();
  if (s === 'owner' || s === 'admin' || s === 'member') return s;
  return 'member';
}

export function hasRequiredRole(actualRole: string | undefined, allowedRoles: UserRole[]): boolean {
  const normalized = normalizeRole(actualRole);
  return allowedRoles.includes(normalized);
}

export function recordAuthSecurityEvent(
  db: DatabaseSync,
  input: {
    user_id?: string | null;
    email_or_target: string;
    event_type: string;
    outcome: 'SUCCESS' | 'DENIED' | 'BLOCKED' | 'LOCKED';
    ip_address?: string | null;
    detail: string;
  }
): void {
  db.prepare(
    `INSERT INTO auth_security_events (id, user_id, email_or_target, event_type, outcome, ip_address, detail, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    generateId('ase'),
    input.user_id ?? null,
    input.email_or_target,
    input.event_type,
    input.outcome,
    input.ip_address ?? null,
    input.detail,
    new Date().toISOString()
  );
}

export function listUserSecurityEvents(db: DatabaseSync, userId: string, limit = 25) {
  return db
    .prepare(
      `SELECT id, user_id, email_or_target, event_type, outcome, ip_address, detail, created_at
       FROM auth_security_events
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(userId, limit);
}

function rowToAuthenticatedOwner(
  row: Record<string, unknown>,
  sessionInfo?: { session_id?: string; aal?: AuthAal; mfa_verified?: boolean }
): AuthenticatedOwner {
  const mfaEnabled = Number(row.mfa_enabled ?? 0) === 1;
  const mfaVerified = sessionInfo?.mfa_verified ?? false;
  return {
    auth_user_id: String(row.auth_user_id),
    email: String(row.email),
    display_name: String(row.display_name),
    role: normalizeRole(row.role),
    organization_id: String(row.organization_id ?? 'org_default'),
    session_id: sessionInfo?.session_id,
    aal: sessionInfo?.aal ?? (mfaVerified ? 'aal2' : 'aal1'),
    mfa_enabled: mfaEnabled,
    mfa_verified: mfaVerified,
    email_verified: Number(row.email_verified ?? 0) === 1,
    phone: row.phone ? String(row.phone) : null,
    phone_verified: Number(row.phone_verified ?? 0) === 1,
    is_demo: Number(row.is_demo ?? 0) === 1,
    auth_provider: String(row.auth_provider ?? 'password'),
  };
}

export function createOwnerSession(
  db: DatabaseSync,
  userRow: Record<string, unknown>,
  options: {
    authMethod: string;
    rememberMe?: boolean;
    mfaVerified?: boolean;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): {
  owner: AuthenticatedOwner;
  access_token: string;
  session: AuthSessionRecord;
  refresh_cookie_token: string | null;
  expires_in: number;
} {
  const sessionId = generateId('ses');
  const rememberMe = Boolean(options.rememberMe);
  const ttlSeconds = rememberMe ? 60 * 60 * 24 * 14 : 60 * 60 * 2; // 14d remembered vs 2h ephemeral
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  const mfaEnabled = Number(userRow.mfa_enabled ?? 0) === 1;
  const mfaVerified = Boolean(options.mfaVerified) || !mfaEnabled;
  const aal: AuthAal = Boolean(options.mfaVerified) && mfaEnabled ? 'aal2' : 'aal1';

  const rawRefresh = `avrt_${crypto.randomBytes(24).toString('base64url')}`;
  const refreshHash = hashOtpCode(rawRefresh);
  const orgId = String(userRow.organization_id ?? 'org_default');
  const role = normalizeRole(userRow.role);

  db.prepare(
    `INSERT INTO auth_sessions (
      session_id, user_id, organization_id, role, auth_method, aal,
      mfa_verified, remember_me, refresh_token_hash, ip_address, user_agent,
      created_at, expires_at, last_seen_at, revoked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
  ).run(
    sessionId,
    String(userRow.auth_user_id),
    orgId,
    role,
    options.authMethod,
    aal,
    options.mfaVerified ? 1 : 0,
    rememberMe ? 1 : 0,
    refreshHash,
    options.ipAddress ?? null,
    options.userAgent ? options.userAgent.slice(0, 200) : null,
    now.toISOString(),
    expiresAt,
    now.toISOString()
  );

  const owner = rowToAuthenticatedOwner(userRow, {
    session_id: sessionId,
    aal,
    mfa_verified: Boolean(options.mfaVerified),
  });
  const accessToken = signOwnerToken(owner, ttlSeconds);

  if (Number(userRow.is_demo ?? 0) === 0) {
    void syncSessionToSupabase(db, sessionId);
  }

  return {
    owner,
    access_token: accessToken,
    refresh_cookie_token: rawRefresh ? `${sessionId}.${rawRefresh}` : null,
    expires_in: ttlSeconds,
    session: {
      session_id: sessionId,
      user_id: owner.auth_user_id,
      organization_id: orgId,
      role,
      auth_method: options.authMethod,
      aal,
      mfa_verified: Boolean(options.mfaVerified),
      remember_me: rememberMe,
      ip_address: options.ipAddress ?? null,
      user_agent: options.userAgent ?? null,
      created_at: now.toISOString(),
      expires_at: expiresAt,
      last_seen_at: now.toISOString(),
      revoked_at: null,
    },
  };
}

export function verifyOwnerSessionToken(db: DatabaseSync, token: string): AuthenticatedOwner | null {
  const bearer = verifyOwnerBearer(token);
  if (!bearer) return null;

  if (!bearer.session_id) {
    return bearer;
  }

  const row = db
    .prepare(
      `SELECT s.*, u.auth_user_id, u.mfa_enabled, u.email_verified, u.phone, u.phone_verified, u.is_demo, u.auth_provider, u.display_name, u.email, u.role, u.organization_id
       FROM auth_sessions s
       JOIN users u ON u.auth_user_id = s.user_id
       WHERE s.session_id = ?`
    )
    .get(bearer.session_id) as Record<string, unknown> | undefined;

  if (!row) return null;
  if (row.revoked_at) return null;
  if (new Date(String(row.expires_at)).getTime() <= Date.now()) return null;

  db.prepare('UPDATE auth_sessions SET last_seen_at = ? WHERE session_id = ?').run(
    new Date().toISOString(),
    bearer.session_id
  );

  return rowToAuthenticatedOwner(row, {
    session_id: String(row.session_id),
    aal: String(row.aal) as AuthAal,
    mfa_verified: Number(row.mfa_verified) === 1,
  });
}

export async function verifyOwnerSessionTokenAsync(
  db: DatabaseSync,
  token: string
): Promise<AuthenticatedOwner | null> {
  const direct = verifyOwnerSessionToken(db, token);
  if (direct) return direct;

  const bearer = verifyOwnerBearer(token);
  if (!bearer?.session_id || !isSupabaseStoreConfigured()) return null;

  const hydrated = await hydrateSessionFromSupabase(db, bearer.session_id);
  if (!hydrated) return null;
  return verifyOwnerSessionToken(db, token);
}

export function refreshOwnerSessionFromCookie(
  db: DatabaseSync,
  cookieValue: string
): { owner: AuthenticatedOwner; access_token: string; expires_in: number } | null {
  const dotIdx = cookieValue.indexOf('.');
  if (dotIdx <= 0) return null;
  const sessionId = cookieValue.slice(0, dotIdx);
  const rawRefresh = cookieValue.slice(dotIdx + 1);
  if (!sessionId || !rawRefresh) return null;

  const row = db
    .prepare(
      `SELECT s.*, u.auth_user_id, u.mfa_enabled, u.email_verified, u.phone, u.phone_verified, u.is_demo, u.auth_provider, u.display_name, u.email, u.role, u.organization_id
       FROM auth_sessions s
       JOIN users u ON u.auth_user_id = s.user_id
       WHERE s.session_id = ?`
    )
    .get(sessionId) as Record<string, unknown> | undefined;

  if (!row || row.revoked_at || !row.refresh_token_hash) return null;
  if (new Date(String(row.expires_at)).getTime() <= Date.now()) return null;
  if (!verifyOtpCode(rawRefresh, String(row.refresh_token_hash))) return null;

  const owner = rowToAuthenticatedOwner(row, {
    session_id: String(row.session_id),
    aal: String(row.aal) as AuthAal,
    mfa_verified: Number(row.mfa_verified) === 1,
  });
  const remainingSeconds = Math.max(
    60,
    Math.floor((new Date(String(row.expires_at)).getTime() - Date.now()) / 1000)
  );
  db.prepare('UPDATE auth_sessions SET last_seen_at = ? WHERE session_id = ?').run(
    new Date().toISOString(),
    sessionId
  );

  return {
    owner,
    access_token: signOwnerToken(owner, Math.min(remainingSeconds, 60 * 60 * 12)),
    expires_in: Math.min(remainingSeconds, 60 * 60 * 12),
  };
}

export async function refreshOwnerSessionFromCookieAsync(
  db: DatabaseSync,
  cookieValue: string
): Promise<{ owner: AuthenticatedOwner; access_token: string; expires_in: number } | null> {
  const direct = refreshOwnerSessionFromCookie(db, cookieValue);
  if (direct) return direct;
  const dotIdx = cookieValue.indexOf('.');
  if (dotIdx <= 0 || !isSupabaseStoreConfigured()) return null;
  const sessionId = cookieValue.slice(0, dotIdx);
  const hydrated = await hydrateSessionFromSupabase(db, sessionId);
  if (!hydrated) return null;
  return refreshOwnerSessionFromCookie(db, cookieValue);
}

export function listOwnerSessions(db: DatabaseSync, userId: string): AuthSessionRecord[] {
  const rows = db
    .prepare(
      `SELECT session_id, user_id, organization_id, role, auth_method, aal, mfa_verified,
              remember_me, ip_address, user_agent, created_at, expires_at, last_seen_at, revoked_at
       FROM auth_sessions
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 30`
    )
    .all(userId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    session_id: String(r.session_id),
    user_id: String(r.user_id),
    organization_id: String(r.organization_id),
    role: normalizeRole(r.role),
    auth_method: String(r.auth_method),
    aal: String(r.aal) as AuthAal,
    mfa_verified: Number(r.mfa_verified) === 1,
    remember_me: Number(r.remember_me) === 1,
    ip_address: r.ip_address ? String(r.ip_address) : null,
    user_agent: r.user_agent ? String(r.user_agent) : null,
    created_at: String(r.created_at),
    expires_at: String(r.expires_at),
    last_seen_at: String(r.last_seen_at),
    revoked_at: r.revoked_at ? String(r.revoked_at) : null,
  }));
}

export function revokeOwnerSession(db: DatabaseSync, userId: string, sessionId: string): boolean {
  const res = db
    .prepare('UPDATE auth_sessions SET revoked_at = ? WHERE session_id = ? AND user_id = ? AND revoked_at IS NULL')
    .run(new Date().toISOString(), sessionId, userId);
  return Number(res.changes) > 0;
}

export function revokeAllOwnerSessions(
  db: DatabaseSync,
  userId: string,
  exceptSessionId?: string
): number {
  const now = new Date().toISOString();
  if (exceptSessionId) {
    const res = db
      .prepare(
        'UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND session_id != ? AND revoked_at IS NULL'
      )
      .run(now, userId, exceptSessionId);
    return Number(res.changes);
  }
  const res = db
    .prepare('UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
    .run(now, userId);
  return Number(res.changes);
}

export async function loginWithEmailPassword(
  db: DatabaseSync,
  input: {
    email: string;
    password: string;
    rememberMe?: boolean;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): Promise<
  | {
      ok: true;
      owner: AuthenticatedOwner;
      access_token: string;
      session: AuthSessionRecord;
      refresh_cookie_token: string | null;
      mfa_required: boolean;
      expires_in: number;
    }
  | { ok: false; status: number; error: string; message: string; locked_until?: string }
> {
  const normalizedEmail = input.email.trim().toLowerCase();
  const userRow = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
    .get(normalizedEmail) as Record<string, unknown> | undefined;

  if (userRow?.locked_until) {
    const lockMs = new Date(String(userRow.locked_until)).getTime();
    if (lockMs > Date.now()) {
      recordAuthSecurityEvent(db, {
        user_id: String(userRow.auth_user_id),
        email_or_target: normalizedEmail,
        event_type: 'LOGIN_PASSWORD',
        outcome: 'LOCKED',
        ip_address: input.ipAddress,
        detail: 'Sign-in attempt blocked during brute-force lockout window.',
      });
      return {
        ok: false,
        status: 423,
        error: 'ACCOUNT_LOCKED',
        message: 'Too many failed sign-in attempts. Account temporarily locked for security.',
        locked_until: String(userRow.locked_until),
      };
    }
  }

  // If Supabase Auth is configured and this is a non-demo user, also attempt Supabase Auth sign-in
  const supabase = createSupabaseAnonClient();
  let matchedUser = userRow;

  if (supabase && (!userRow || Number(userRow.is_demo ?? 0) === 0)) {
    const sbRes = await supabase.auth.signInWithPassword({
      email: normalizedEmail,
      password: input.password,
    });
    if (!sbRes.error && sbRes.data.user) {
      matchedUser = syncExternalUserIntoLocalDb(db, {
        supabaseUserId: sbRes.data.user.id,
        email: sbRes.data.user.email ?? normalizedEmail,
        displayName:
          String(sbRes.data.user.user_metadata?.display_name ?? sbRes.data.user.user_metadata?.full_name ?? normalizedEmail.split('@')[0]),
        emailVerified: Boolean(sbRes.data.user.email_confirmed_at),
        phone: sbRes.data.user.phone ?? null,
        phoneVerified: Boolean(sbRes.data.user.phone_confirmed_at),
        authProvider: 'password',
        passwordForSync: input.password,
      });
    } else if (sbRes.error) {
      const msg = (sbRes.error.message || '').toLowerCase();
      const explicitAuthRejection =
        sbRes.error.status === 400 ||
        msg.includes('invalid login credentials') ||
        msg.includes('email not confirmed');
      // When Supabase Auth is the authoritative store for this linked account and explicitly rejects credentials,
      // do not fall back to a stale local password hash.
      if (!matchedUser || (Boolean(matchedUser.supabase_user_id) && explicitAuthRejection)) {
        if (matchedUser) {
          const nextFails = Number(matchedUser.failed_login_attempts ?? 0) + 1;
          const shouldLock = nextFails >= 5;
          const lockUntil = shouldLock ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
          db.prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE auth_user_id = ?').run(
            nextFails,
            lockUntil,
            String(matchedUser.auth_user_id)
          );
          recordAuthSecurityEvent(db, {
            user_id: String(matchedUser.auth_user_id),
            email_or_target: normalizedEmail,
            event_type: 'LOGIN_PASSWORD',
            outcome: shouldLock ? 'LOCKED' : 'DENIED',
            ip_address: input.ipAddress,
            detail: 'Supabase Auth rejected password credentials.',
          });
          if (shouldLock) {
            return {
              ok: false,
              status: 423,
              error: 'ACCOUNT_LOCKED',
              message: 'Account temporarily locked after 5 failed attempts. Try again in 15 minutes or use Account Recovery.',
              locked_until: lockUntil!,
            };
          }
        }
        return {
          ok: false,
          status: 401,
          error: 'INVALID_CREDENTIALS',
          message: 'Invalid email or password.',
        };
      }
    }
  }

  if (!matchedUser || !verifyPassword(input.password, String(matchedUser.password_hash))) {
    if (matchedUser) {
      const nextFails = Number(matchedUser.failed_login_attempts ?? 0) + 1;
      const shouldLock = nextFails >= 5;
      const lockUntil = shouldLock ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
      db.prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE auth_user_id = ?').run(
        nextFails,
        lockUntil,
        String(matchedUser.auth_user_id)
      );
      recordAuthSecurityEvent(db, {
        user_id: String(matchedUser.auth_user_id),
        email_or_target: normalizedEmail,
        event_type: 'LOGIN_PASSWORD',
        outcome: shouldLock ? 'LOCKED' : 'DENIED',
        ip_address: input.ipAddress,
        detail: shouldLock
          ? '5 consecutive failed attempts triggered 15-minute lockout.'
          : `Failed password verification (${nextFails}/5 attempts).`,
      });
      if (shouldLock) {
        return {
          ok: false,
          status: 423,
          error: 'ACCOUNT_LOCKED',
          message: 'Account temporarily locked after 5 failed attempts. Try again in 15 minutes or use Account Recovery.',
          locked_until: lockUntil!,
        };
      }
    }
    return {
      ok: false,
      status: 401,
      error: 'INVALID_CREDENTIALS',
      message: 'Invalid email or password.',
    };
  }

  db.prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE auth_user_id = ?').run(
    String(matchedUser.auth_user_id)
  );

  const mfaEnabled = Number(matchedUser.mfa_enabled ?? 0) === 1;
  const created = createOwnerSession(db, matchedUser, {
    authMethod: 'password',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: created.owner.auth_user_id,
    email_or_target: created.owner.email,
    event_type: 'LOGIN_PASSWORD',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: mfaEnabled
      ? 'Password verified; awaiting TOTP MFA step-up (AAL2).'
      : 'Signed in with email and password.',
  });

  return {
    ok: true,
    ...created,
    mfa_required: mfaEnabled,
  };
}

export async function registerAccount(
  db: DatabaseSync,
  input: {
    email: string;
    displayName: string;
    password: string;
    phone?: string;
    rememberMe?: boolean;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): Promise<
  | {
      ok: true;
      owner: AuthenticatedOwner;
      access_token: string;
      session: AuthSessionRecord;
      refresh_cookie_token: string | null;
      expires_in: number;
      email_verification_sent: boolean;
      supabase_synced: boolean;
    }
  | { ok: false; status: number; error: string; message: string }
> {
  const email = input.email.trim().toLowerCase();
  const displayName = input.displayName.trim();
  const rawPhone = input.phone?.trim() || '';
  const phone = rawPhone ? normalizeE164Phone(rawPhone) : null;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { ok: false, status: 400, error: 'INVALID_EMAIL', message: 'Enter a valid email address.' };
  }
  if (phone && !isValidE164Phone(phone)) {
    return {
      ok: false,
      status: 400,
      error: 'INVALID_PHONE',
      message: 'Mobile number must be in international E.164 format (e.g. +14155550199).',
    };
  }
  if (phone) {
    const phoneInUse = db
      .prepare('SELECT auth_user_id FROM users WHERE phone = ? AND is_demo = 0')
      .get(phone);
    if (phoneInUse) {
      return {
        ok: false,
        status: 409,
        error: 'PHONE_ALREADY_REGISTERED',
        message: 'An account with this mobile number is already registered.',
      };
    }
  }
  if (displayName.length < 2) {
    return { ok: false, status: 400, error: 'INVALID_NAME', message: 'Display name must be at least 2 characters.' };
  }
  const policy = validatePasswordPolicy(input.password);
  if (!policy.valid) {
    return {
      ok: false,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const existing = db.prepare('SELECT auth_user_id FROM users WHERE LOWER(email) = LOWER(?)').get(email);
  if (existing) {
    return {
      ok: false,
      status: 409,
      error: 'EMAIL_ALREADY_REGISTERED',
      message: 'An account with this email already exists.',
    };
  }

  let supabaseUserId: string | null = null;
  let emailVerified = false;
  let emailVerificationSent = false;
  const supabase = createSupabaseAnonClient();
  const cfg = getSupabaseConfig();

  if (supabase) {
    const sbSignUp = await supabase.auth.signUp({
      email,
      password: input.password,
      options: {
        emailRedirectTo: `${cfg.appUrl}/auth/callback`,
        data: { display_name: displayName, role: 'owner' },
      },
    });
    if (sbSignUp.error) {
      return {
        ok: false,
        status: 400,
        error: 'SUPABASE_SIGNUP_ERROR',
        message: sbSignUp.error.message,
      };
    }
    supabaseUserId = sbSignUp.data.user?.id ?? null;
    emailVerified = Boolean(sbSignUp.data.user?.email_confirmed_at);
    emailVerificationSent = !emailVerified;
  }

  const userId = supabaseUserId ?? generateId('usr');
  const orgId = generateId('org');
  const now = new Date().toISOString();
  const pwHash = hashPassword(input.password);

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', ?, ?, 0, 0, 'password', ?, ?, 0, ?, 0, ?)`
    ).run(
      userId,
      email,
      displayName,
      pwHash,
      phone,
      emailVerified ? 1 : 0,
      supabaseUserId,
      orgId,
      now,
      now
    );

    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${displayName}'s Organization`, userId, now);

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    return {
      ok: false,
      status: 400,
      error: 'REGISTRATION_FAILED',
      message: err instanceof Error ? err.message : 'Unable to register account.',
    };
  }

  ensureOwnerWorkspaceProvisioned(db, userId);
  const userRow = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
  const created = createOwnerSession(db, userRow, {
    authMethod: 'password',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: email,
    event_type: 'REGISTER',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: 'Account registered and provisioned.',
  });

  return {
    ok: true,
    ...created,
    email_verification_sent: emailVerificationSent,
    supabase_synced: Boolean(supabaseUserId),
  };
}

export function syncExternalUserIntoLocalDb(
  db: DatabaseSync,
  input: {
    supabaseUserId: string;
    email: string;
    displayName: string;
    emailVerified: boolean;
    phone?: string | null;
    phoneVerified?: boolean;
    authProvider: string;
    passwordForSync?: string;
  }
): Record<string, unknown> {
  const email = input.email.trim().toLowerCase();
  const existing = db
    .prepare('SELECT * FROM users WHERE supabase_user_id = ? OR LOWER(email) = LOWER(?)')
    .get(input.supabaseUserId, email) as Record<string, unknown> | undefined;

  const now = new Date().toISOString();
  if (existing) {
    // Isolate demo users from external OAuth/Supabase users
    if (Number(existing.is_demo ?? 0) === 1) {
      throw new Error('DEMO_IDENTITY_ISOLATED');
    }
    if (input.passwordForSync) {
      db.prepare(
        `UPDATE users SET
           supabase_user_id = COALESCE(supabase_user_id, ?),
           email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
           phone = COALESCE(?, phone),
           phone_verified = CASE WHEN ? = 1 THEN 1 ELSE phone_verified END,
           auth_provider = ?,
           password_hash = ?,
           password_updated_at = ?
         WHERE auth_user_id = ?`
      ).run(
        input.supabaseUserId,
        input.emailVerified ? 1 : 0,
        input.phone ?? null,
        input.phoneVerified ? 1 : 0,
        input.authProvider,
        hashPassword(input.passwordForSync),
        now,
        String(existing.auth_user_id)
      );
    } else {
      db.prepare(
        `UPDATE users SET
           supabase_user_id = COALESCE(supabase_user_id, ?),
           email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
           phone = COALESCE(?, phone),
           phone_verified = CASE WHEN ? = 1 THEN 1 ELSE phone_verified END,
           auth_provider = ?
         WHERE auth_user_id = ?`
      ).run(
        input.supabaseUserId,
        input.emailVerified ? 1 : 0,
        input.phone ?? null,
        input.phoneVerified ? 1 : 0,
        input.authProvider,
        String(existing.auth_user_id)
      );
    }
    return db
      .prepare('SELECT * FROM users WHERE auth_user_id = ?')
      .get(String(existing.auth_user_id)) as Record<string, unknown>;
  }

  const userId = input.supabaseUserId || generateId('usr');
  const orgId = generateId('org');
  const placeholderPw = hashPassword(input.passwordForSync ?? crypto.randomBytes(24).toString('hex'));

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', ?, ?, ?, 0, ?, ?, ?, 0, ?, 0, ?)`
    ).run(
      userId,
      email,
      input.displayName,
      placeholderPw,
      input.phone ?? null,
      input.emailVerified ? 1 : 0,
      input.phoneVerified ? 1 : 0,
      input.authProvider,
      input.supabaseUserId,
      orgId,
      now,
      now
    );
    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${input.displayName}'s Organization`, userId, now);
    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  ensureOwnerWorkspaceProvisioned(db, userId);
  return db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
}

// ── TOTP Authenticator MFA (RFC 6238) ─────────────────────────────────────────

export async function beginTotpEnrollment(
  db: DatabaseSync,
  userId: string
): Promise<{ secret: string; otpauth_uri: string; qr_data_url: string }> {
  const row = db
    .prepare('SELECT auth_user_id, email, is_demo FROM users WHERE auth_user_id = ?')
    .get(userId) as Record<string, unknown> | undefined;
  if (!row) throw new Error('USER_NOT_FOUND');

  const secret = generateTotpSecret(20);
  const otpauthUri = buildOtpAuthUri({
    secret,
    accountEmail: String(row.email),
    issuer: 'AgentVault',
  });
  const qrDataUrl = await QRCode.toDataURL(otpauthUri, {
    width: 220,
    margin: 1,
    color: { dark: '#e2e8f0', light: '#070b14' },
  });

  db.prepare('UPDATE users SET mfa_secret_enc = ? WHERE auth_user_id = ?').run(
    encryptSecret(secret),
    userId
  );

  return { secret, otpauth_uri: otpauthUri, qr_data_url: qrDataUrl };
}

export function confirmTotpEnrollment(
  db: DatabaseSync,
  userId: string,
  sessionId: string | undefined,
  code: string
):
  | {
      ok: true;
      mfa_enabled: true;
      recovery_codes: string[];
      owner: AuthenticatedOwner;
      access_token: string;
    }
  | { ok: false; status: number; error: string; message: string } {
  const row = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
    | Record<string, unknown>
    | undefined;
  if (!row || !row.mfa_secret_enc) {
    return {
      ok: false,
      status: 400,
      error: 'MFA_NOT_INITIALIZED',
      message: 'Start authenticator setup before verifying a code.',
    };
  }

  const secret = decryptSecret(String(row.mfa_secret_enc));
  const lastStep = typeof row.mfa_last_totp_step === 'number' ? row.mfa_last_totp_step : null;
  const check = verifyTotpToken(secret, code, { windowSteps: 1, lastAcceptedStep: lastStep });
  if (!check.valid || check.matchedStep === null) {
    return {
      ok: false,
      status: 400,
      error: check.reason === 'REPLAY' ? 'TOTP_CODE_REPLAYED' : 'INVALID_TOTP_CODE',
      message:
        check.reason === 'REPLAY'
          ? 'This 6-digit code was already used. Wait for the next 30-second code.'
          : 'Invalid 6-digit authenticator code.',
    };
  }

  const recoveryCodes = generateRecoveryCodes(8);
  const recoveryHashes = recoveryCodes.map((rc) => hashOtpCode(rc));

  db.prepare(
    'UPDATE users SET mfa_enabled = 1, mfa_last_totp_step = ?, mfa_recovery_codes_json = ? WHERE auth_user_id = ?'
  ).run(check.matchedStep, JSON.stringify(recoveryHashes), userId);

  if (sessionId) {
    db.prepare('UPDATE auth_sessions SET aal = ?, mfa_verified = 1 WHERE session_id = ? AND user_id = ?').run(
      'aal2',
      sessionId,
      userId
    );
  }

  const updatedRow = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<
    string,
    unknown
  >;
  const owner = rowToAuthenticatedOwner(updatedRow, {
    session_id: sessionId,
    aal: 'aal2',
    mfa_verified: true,
  });

  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: owner.email,
    event_type: 'MFA_ENROLLED',
    outcome: 'SUCCESS',
    detail: 'Authenticator TOTP MFA activated and recovery codes issued.',
  });

  return {
    ok: true,
    mfa_enabled: true,
    recovery_codes: recoveryCodes,
    owner,
    access_token: signOwnerToken(owner),
  };
}

export function verifyMfaChallenge(
  db: DatabaseSync,
  userId: string,
  sessionId: string | undefined,
  codeOrRecovery: string
):
  | { ok: true; owner: AuthenticatedOwner; access_token: string; used_recovery_code: boolean }
  | { ok: false; status: number; error: string; message: string } {
  const row = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
    | Record<string, unknown>
    | undefined;
  if (!row || Number(row.mfa_enabled ?? 0) !== 1 || !row.mfa_secret_enc) {
    return {
      ok: false,
      status: 400,
      error: 'MFA_NOT_ENABLED',
      message: 'MFA is not enabled on this account.',
    };
  }

  const trimmed = codeOrRecovery.trim();
  let usedRecoveryCode = false;

  if (/^\d{6}$/.test(trimmed.replace(/\s+/g, ''))) {
    const secret = decryptSecret(String(row.mfa_secret_enc));
    const lastStep = typeof row.mfa_last_totp_step === 'number' ? row.mfa_last_totp_step : null;
    const check = verifyTotpToken(secret, trimmed, { windowSteps: 1, lastAcceptedStep: lastStep });
    if (!check.valid || check.matchedStep === null) {
      recordAuthSecurityEvent(db, {
        user_id: userId,
        email_or_target: String(row.email),
        event_type: 'MFA_VERIFY',
        outcome: 'DENIED',
        detail: check.reason === 'REPLAY' ? 'Rejected replayed TOTP token.' : 'Invalid TOTP verification code.',
      });
      return {
        ok: false,
        status: 401,
        error: check.reason === 'REPLAY' ? 'TOTP_CODE_REPLAYED' : 'INVALID_TOTP_CODE',
        message:
          check.reason === 'REPLAY'
            ? 'Code already used. Wait for the next 30-second code.'
            : 'Invalid 6-digit authenticator code.',
      };
    }
    db.prepare('UPDATE users SET mfa_last_totp_step = ? WHERE auth_user_id = ?').run(
      check.matchedStep,
      userId
    );
  } else {
    // Attempt one-time recovery code match
    const storedHashes: string[] = row.mfa_recovery_codes_json
      ? (JSON.parse(String(row.mfa_recovery_codes_json)) as string[])
      : [];
    const matchIdx = storedHashes.findIndex((h) => verifyOtpCode(trimmed, h));
    if (matchIdx === -1) {
      return {
        ok: false,
        status: 401,
        error: 'INVALID_MFA_CODE',
        message: 'Invalid 6-digit TOTP code or recovery code.',
      };
    }
    usedRecoveryCode = true;
    storedHashes.splice(matchIdx, 1);
    db.prepare('UPDATE users SET mfa_recovery_codes_json = ? WHERE auth_user_id = ?').run(
      JSON.stringify(storedHashes),
      userId
    );
  }

  if (sessionId) {
    db.prepare('UPDATE auth_sessions SET aal = ?, mfa_verified = 1 WHERE session_id = ? AND user_id = ?').run(
      'aal2',
      sessionId,
      userId
    );
  }

  const owner = rowToAuthenticatedOwner(row, {
    session_id: sessionId,
    aal: 'aal2',
    mfa_verified: true,
  });

  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: owner.email,
    event_type: 'MFA_VERIFY',
    outcome: 'SUCCESS',
    detail: usedRecoveryCode
      ? 'Session elevated to AAL2 using single-use recovery code.'
      : 'Session elevated to AAL2 via TOTP authenticator.',
  });

  return {
    ok: true,
    owner,
    access_token: signOwnerToken(owner),
    used_recovery_code: usedRecoveryCode,
  };
}

export function disableTotpMfa(
  db: DatabaseSync,
  userId: string,
  code: string
): { ok: true } | { ok: false; status: number; error: string; message: string } {
  const verified = verifyMfaChallenge(db, userId, undefined, code);
  if (!verified.ok) {
    return verified;
  }
  db.prepare(
    'UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_last_totp_step = NULL, mfa_recovery_codes_json = NULL WHERE auth_user_id = ?'
  ).run(userId);
  db.prepare('UPDATE auth_sessions SET aal = ?, mfa_verified = 0 WHERE user_id = ?').run('aal1', userId);
  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: verified.owner.email,
    event_type: 'MFA_DISABLED',
    outcome: 'SUCCESS',
    detail: 'TOTP MFA disabled after code confirmation.',
  });
  return { ok: true };
}

export async function recoverAccountWithRecoveryCode(
  db: DatabaseSync,
  input: { email: string; recoveryCode: string; newPassword: string; ipAddress?: string | null }
): Promise<{ ok: true; message: string } | { ok: false; status: number; error: string; message: string }> {
  const email = input.email.trim().toLowerCase();
  const policy = validatePasswordPolicy(input.newPassword);
  if (!policy.valid) {
    return {
      ok: false,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const row = db.prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)').get(email) as
    | Record<string, unknown>
    | undefined;
  if (!row || Number(row.is_demo ?? 0) === 1 || !row.mfa_recovery_codes_json) {
    return {
      ok: false,
      status: 401,
      error: 'RECOVERY_FAILED',
      message: 'Invalid email or recovery code.',
    };
  }

  const hashes = JSON.parse(String(row.mfa_recovery_codes_json)) as string[];
  const idx = hashes.findIndex((h) => verifyOtpCode(input.recoveryCode, h));
  if (idx === -1) {
    recordAuthSecurityEvent(db, {
      user_id: String(row.auth_user_id),
      email_or_target: email,
      event_type: 'ACCOUNT_RECOVERY',
      outcome: 'DENIED',
      ip_address: input.ipAddress,
      detail: 'Invalid recovery code submitted during account recovery.',
    });
    return {
      ok: false,
      status: 401,
      error: 'RECOVERY_FAILED',
      message: 'Invalid email or recovery code.',
    };
  }

  // Keep Supabase Auth synchronized when configured alongside a linked account
  if (row.supabase_user_id) {
    const admin = createSupabaseAdminClient();
    if (admin) {
      const upd = await admin.auth.admin.updateUserById(String(row.supabase_user_id), {
        password: input.newPassword,
      });
      if (upd.error) {
        return {
          ok: false,
          status: 502,
          error: 'SUPABASE_SYNC_FAILED',
          message: 'Unable to update upstream password store. Try email password reset instead.',
        };
      }
    }
  }

  hashes.splice(idx, 1);
  const now = new Date().toISOString();
  db.prepare(
    `UPDATE users SET
       password_hash = ?,
       mfa_recovery_codes_json = ?,
       failed_login_attempts = 0,
       locked_until = NULL,
       password_updated_at = ?
     WHERE auth_user_id = ?`
  ).run(hashPassword(input.newPassword), JSON.stringify(hashes), now, String(row.auth_user_id));

  // Revoke all existing sessions on recovery
  revokeAllOwnerSessions(db, String(row.auth_user_id));

  recordAuthSecurityEvent(db, {
    user_id: String(row.auth_user_id),
    email_or_target: email,
    event_type: 'ACCOUNT_RECOVERY',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: 'Password reset via recovery code and all active sessions revoked.',
  });

  return {
    ok: true,
    message: 'Password updated and all prior sessions revoked. Sign in with your new password.',
  };
}

export function verifyOwnerStepUpReauth(
  db: DatabaseSync,
  owner: AuthenticatedOwner,
  input: { password?: string; totp_code?: string }
): { ok: true; reauth_at: string } | { ok: false; status: number; error: string; message: string } {
  if (owner.is_demo) {
    const now = new Date().toISOString();
    if (owner.session_id) {
      db.prepare('UPDATE auth_sessions SET reauth_at = ? WHERE session_id = ?').run(now, owner.session_id);
    }
    return { ok: true, reauth_at: now };
  }
  const userRow = db
    .prepare('SELECT password_hash, mfa_enabled, mfa_secret_enc FROM users WHERE auth_user_id = ?')
    .get(owner.auth_user_id) as { password_hash: string; mfa_enabled: number; mfa_secret_enc: string | null } | undefined;
  if (!userRow) {
    return { ok: false, status: 404, error: 'NOT_FOUND', message: 'User account not found.' };
  }

  let verified = false;
  if (input.totp_code && Number(userRow.mfa_enabled) === 1 && userRow.mfa_secret_enc) {
    const secret = decryptSecret(userRow.mfa_secret_enc);
    const res = verifyTotpToken(secret, input.totp_code);
    verified = res.valid;
  } else if (input.password) {
    verified = verifyPassword(input.password, userRow.password_hash);
  }

  if (!verified) {
    recordAuthSecurityEvent(db, {
      user_id: owner.auth_user_id,
      email_or_target: owner.email,
      event_type: 'VAULT_REAUTH',
      outcome: 'DENIED',
      detail: 'Step-up reauthentication failed before secret reveal.',
    });
    return {
      ok: false,
      status: 401,
      error: 'REAUTH_FAILED',
      message: 'Verify your current password or 6-digit authenticator code to continue.',
    };
  }

  const now = new Date().toISOString();
  if (owner.session_id) {
    db.prepare('UPDATE auth_sessions SET reauth_at = ? WHERE session_id = ?').run(now, owner.session_id);
  }
  recordAuthSecurityEvent(db, {
    user_id: owner.auth_user_id,
    email_or_target: owner.email,
    event_type: 'VAULT_REAUTH',
    outcome: 'SUCCESS',
    detail: 'Completed step-up reauthentication for vault access.',
  });
  return { ok: true, reauth_at: now };
}

export function hasRecentOwnerReauth(db: DatabaseSync, sessionId: string, maxAgeSeconds = 300): boolean {
  const row = db
    .prepare('SELECT reauth_at FROM auth_sessions WHERE session_id = ? AND revoked_at IS NULL')
    .get(sessionId) as { reauth_at: string | null } | undefined;
  if (!row?.reauth_at) return false;
  const ageMs = Date.now() - Date.parse(row.reauth_at);
  return Number.isFinite(ageMs) && ageMs >= 0 && ageMs <= maxAgeSeconds * 1000;
}

// ── Organization RBAC Management (Owner / Admin / Member) ─────────────────────

export function listOrganizationMembers(
  db: DatabaseSync,
  organizationId: string
): OrganizationMemberRecord[] {
  const rows = db
    .prepare(
      `SELECT om.organization_id, om.user_id, u.email, u.display_name, om.role,
              u.mfa_enabled, u.email_verified, u.is_demo, om.created_at
       FROM organization_members om
       JOIN users u ON u.auth_user_id = om.user_id
       WHERE om.organization_id = ?
       ORDER BY CASE om.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, om.created_at ASC`
    )
    .all(organizationId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    organization_id: String(r.organization_id),
    user_id: String(r.user_id),
    email: String(r.email),
    display_name: String(r.display_name),
    role: normalizeRole(r.role),
    mfa_enabled: Number(r.mfa_enabled ?? 0) === 1,
    email_verified: Number(r.email_verified ?? 0) === 1,
    is_demo: Number(r.is_demo ?? 0) === 1,
    created_at: String(r.created_at),
  }));
}

export function createOrInviteOrgMember(
  db: DatabaseSync,
  actor: AuthenticatedOwner,
  input: { email: string; displayName: string; password: string; role: UserRole }
): { ok: true; member: OrganizationMemberRecord } | { ok: false; status: number; error: string; message: string } {
  const actorRole = normalizeRole(actor.role);
  if (ROLE_RANK[actorRole] < ROLE_RANK.admin) {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Only Owner or Admin roles can add organization members.',
    };
  }
  if (input.role === 'owner' && actorRole !== 'owner') {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Only an Owner can assign the Owner role.',
    };
  }
  const email = input.email.trim().toLowerCase();
  const policy = validatePasswordPolicy(input.password);
  if (!policy.valid) {
    return {
      ok: false,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const existing = db.prepare('SELECT auth_user_id FROM users WHERE LOWER(email) = LOWER(?)').get(email);
  if (existing) {
    return {
      ok: false,
      status: 409,
      error: 'EMAIL_ALREADY_REGISTERED',
      message: 'A user with this email is already registered.',
    };
  }

  const orgId = actor.organization_id ?? 'org_default';
  const userId = generateId('usr');
  const now = new Date().toISOString();

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, email_verified,
        auth_provider, organization_id, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, ?, 0, 'password', ?, ?, ?, ?)`
    ).run(
      userId,
      email,
      input.displayName.trim(),
      hashPassword(input.password),
      input.role,
      orgId,
      now,
      actor.is_demo ? 1 : 0,
      now
    );

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, input.role, actor.auth_user_id, now);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    return {
      ok: false,
      status: 400,
      error: 'INVITE_FAILED',
      message: err instanceof Error ? err.message : 'Unable to add member.',
    };
  }

  const member = listOrganizationMembers(db, orgId).find((m) => m.user_id === userId)!;
  return { ok: true, member };
}

export function updateOrganizationMemberRole(
  db: DatabaseSync,
  actor: AuthenticatedOwner,
  targetUserId: string,
  nextRole: UserRole
): { ok: true; members: OrganizationMemberRecord[] } | { ok: false; status: number; error: string; message: string } {
  if (normalizeRole(actor.role) !== 'owner') {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      message: 'Only an Organization Owner can modify member roles.',
    };
  }

  const orgId = actor.organization_id ?? 'org_default';
  const target = db
    .prepare('SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?')
    .get(orgId, targetUserId) as { role: string } | undefined;

  if (!target) {
    return { ok: false, status: 404, error: 'MEMBER_NOT_FOUND', message: 'Organization member not found.' };
  }

  if (target.role === 'owner' && nextRole !== 'owner') {
    const ownerCountRow = db
      .prepare("SELECT COUNT(*) as cnt FROM organization_members WHERE organization_id = ? AND role = 'owner'")
      .get(orgId) as { cnt: number };
    if (ownerCountRow.cnt <= 1) {
      return {
        ok: false,
        status: 400,
        error: 'LAST_OWNER_PROTECTED',
        message: 'Cannot demote the sole organization owner.',
      };
    }
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('UPDATE organization_members SET role = ? WHERE organization_id = ? AND user_id = ?').run(
      nextRole,
      orgId,
      targetUserId
    );
    db.prepare('UPDATE users SET role = ? WHERE auth_user_id = ?').run(nextRole, targetUserId);
    db.prepare('UPDATE auth_sessions SET role = ? WHERE user_id = ? AND revoked_at IS NULL').run(
      nextRole,
      targetUserId
    );
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    return {
      ok: false,
      status: 400,
      error: 'ROLE_UPDATE_FAILED',
      message: err instanceof Error ? err.message : 'Unable to update role.',
    };
  }

  recordAuthSecurityEvent(db, {
    user_id: actor.auth_user_id,
    email_or_target: targetUserId,
    event_type: 'ROLE_UPDATED',
    outcome: 'SUCCESS',
    detail: `Role updated to ${nextRole} by owner ${actor.email}.`,
  });

  return { ok: true, members: listOrganizationMembers(db, orgId) };
}

// ── Profile & Mobile Number Linking ───────────────────────────────────────────

export function updateOwnerProfile(
  db: DatabaseSync,
  userId: string,
  input: { displayName?: string; phone?: string | null }
): { ok: true; owner: AuthenticatedOwner } | { ok: false; status: number; error: string; message: string } {
  const current = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as
    | Record<string, unknown>
    | undefined;
  if (!current) {
    return { ok: false, status: 404, error: 'USER_NOT_FOUND', message: 'Account not found.' };
  }
  if (Number(current.is_demo ?? 0) === 1) {
    return {
      ok: false,
      status: 403,
      error: 'DEMO_PROFILE_LOCKED',
      message: 'Demo profiles are fixed; register an account to link a personal mobile number.',
    };
  }

  let nextName = String(current.display_name);
  if (typeof input.displayName === 'string') {
    const trimmed = input.displayName.trim();
    if (trimmed.length < 2) {
      return { ok: false, status: 400, error: 'INVALID_NAME', message: 'Display name must be at least 2 characters.' };
    }
    nextName = trimmed;
  }

  let nextPhone: string | null = current.phone ? String(current.phone) : null;
  if (input.phone !== undefined) {
    const raw = input.phone === null ? '' : String(input.phone).trim();
    if (!raw) {
      nextPhone = null;
    } else {
      const normalized = normalizeE164Phone(raw);
      if (!isValidE164Phone(normalized)) {
        return {
          ok: false,
          status: 400,
          error: 'INVALID_PHONE',
          message: 'Mobile number must be in E.164 format (e.g. +14155550199).',
        };
      }
      const conflict = db
        .prepare('SELECT auth_user_id FROM users WHERE phone = ? AND auth_user_id != ? AND is_demo = 0')
        .get(normalized, userId);
      if (conflict) {
        return {
          ok: false,
          status: 409,
          error: 'PHONE_ALREADY_REGISTERED',
          message: 'This mobile number is already linked to another account.',
        };
      }
      nextPhone = normalized;
    }
  }

  db.prepare('UPDATE users SET display_name = ?, phone = ? WHERE auth_user_id = ?').run(nextName, nextPhone, userId);
  const updated = db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
  recordAuthSecurityEvent(db, {
    user_id: userId,
    email_or_target: String(updated.email),
    event_type: 'PROFILE_UPDATED',
    outcome: 'SUCCESS',
    detail: nextPhone ? `Linked mobile number (${nextPhone}) for free OTP lookup.` : 'Updated profile details.',
  });
  return { ok: true, owner: rowToAuthenticatedOwner(updated) };
}

// ── OTP Rate Limiting & Free Email / Mobile / SMS OTP Dispatch ────────────────

export function checkOtpSendRateLimit(
  db: DatabaseSync,
  channel: 'email_otp' | 'phone_otp' | 'email_verify' | 'password_reset',
  target: string
): { allowed: true } | { allowed: false; retry_after_seconds: number; message: string } {
  const recent = db
    .prepare(
      `SELECT created_at FROM auth_otp_challenges
       WHERE channel = ? AND target = ?
       ORDER BY created_at DESC LIMIT 5`
    )
    .all(channel, target.toLowerCase()) as Array<{ created_at: string }>;

  const now = Date.now();
  if (recent.length > 0) {
    const lastMs = new Date(recent[0].created_at).getTime();
    const diffSec = Math.floor((now - lastMs) / 1000);
    if (diffSec < 60) {
      const wait = 60 - diffSec;
      return {
        allowed: false,
        retry_after_seconds: wait,
        message: `Please wait ${wait}s before requesting another code.`,
      };
    }
  }

  const fiveMinAgo = now - 5 * 60 * 1000;
  const recentWindowCount = recent.filter((r) => new Date(r.created_at).getTime() >= fiveMinAgo).length;
  if (recentWindowCount >= 3) {
    return {
      allowed: false,
      retry_after_seconds: 300,
      message: 'OTP rate limit reached (3 requests per 5 minutes). Try again shortly.',
    };
  }

  return { allowed: true };
}

function storeLocalOtpChallenge(
  db: DatabaseSync,
  input: {
    userId?: string | null;
    channel: 'email_otp' | 'phone_otp';
    target: string;
    otpCode: string;
    ttlSeconds: number;
  }
): void {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + input.ttlSeconds * 1000).toISOString();
  // Invalidate any older unconsumed challenge on same channel+target
  db.prepare(
    `UPDATE auth_otp_challenges SET consumed_at = ?
     WHERE channel = ? AND target = ? AND consumed_at IS NULL`
  ).run(now.toISOString(), input.channel, input.target.toLowerCase());

  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, 0, 5, ?, ?)`
  ).run(
    generateId('otp'),
    input.userId ?? null,
    input.channel,
    input.target.toLowerCase(),
    hashOtpCode(input.otpCode),
    expiresAt,
    now.toISOString()
  );
}

function verifyLocalOtpChallenge(
  db: DatabaseSync,
  channel: 'email_otp' | 'phone_otp',
  target: string,
  submittedCode: string
):
  | { mode: 'none' }
  | { mode: 'verified'; userId: string | null }
  | { mode: 'rejected'; status: number; error: string; message: string } {
  const row = db
    .prepare(
      `SELECT * FROM auth_otp_challenges
       WHERE channel = ? AND target = ? AND consumed_at IS NULL
       ORDER BY created_at DESC LIMIT 1`
    )
    .get(channel, target.toLowerCase()) as Record<string, unknown> | undefined;

  if (!row || String(row.code_hash) === 'supabase_managed') {
    return { mode: 'none' };
  }

  if (new Date(String(row.expires_at)).getTime() <= Date.now()) {
    return {
      mode: 'rejected',
      status: 401,
      error: 'OTP_EXPIRED',
      message: 'This verification code has expired. Request a new code.',
    };
  }

  const attempts = Number(row.attempts ?? 0);
  const maxAttempts = Number(row.max_attempts ?? 5);
  if (attempts >= maxAttempts) {
    return {
      mode: 'rejected',
      status: 429,
      error: 'OTP_ATTEMPTS_EXCEEDED',
      message: 'Too many invalid code attempts. Request a new verification code.',
    };
  }

  if (!verifyOtpCode(submittedCode.trim(), String(row.code_hash))) {
    db.prepare('UPDATE auth_otp_challenges SET attempts = attempts + 1 WHERE id = ?').run(String(row.id));
    return {
      mode: 'rejected',
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: 'Invalid verification code.',
    };
  }

  const nowIso = new Date().toISOString();
  const upd = db
    .prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
    .run(nowIso, String(row.id));

  if (Number(upd.changes) !== 1) {
    return {
      mode: 'rejected',
      status: 401,
      error: 'OTP_REPLAYED',
      message: 'This verification code has already been used.',
    };
  }

  return {
    mode: 'verified',
    userId: row.user_id ? String(row.user_id) : null,
  };
}

function upsertVerifiedLocalEmailUser(
  db: DatabaseSync,
  email: string,
  authProvider: string
): Record<string, unknown> {
  const normalized = email.trim().toLowerCase();
  const existing = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
    .get(normalized) as Record<string, unknown> | undefined;

  if (existing) {
    if (Number(existing.is_demo ?? 0) === 1) {
      throw new Error('DEMO_IDENTITY_ISOLATED');
    }
    db.prepare('UPDATE users SET email_verified = 1, auth_provider = ? WHERE auth_user_id = ?').run(
      authProvider,
      String(existing.auth_user_id)
    );
    return db
      .prepare('SELECT * FROM users WHERE auth_user_id = ?')
      .get(String(existing.auth_user_id)) as Record<string, unknown>;
  }

  const userId = generateId('usr');
  const orgId = generateId('org');
  const displayName = normalized.split('@')[0];
  const now = new Date().toISOString();
  const placeholderPw = hashPassword(crypto.randomBytes(24).toString('hex'));

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', NULL, 1, 0, 0, ?, NULL, ?, 0, ?, 0, ?)`
    ).run(userId, normalized, displayName, placeholderPw, authProvider, orgId, now, now);

    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${displayName}'s Organization`, userId, now);

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
}

function upsertVerifiedLocalPhoneUser(db: DatabaseSync, phone: string): Record<string, unknown> {
  const existing = db
    .prepare('SELECT * FROM users WHERE phone = ? AND is_demo = 0')
    .get(phone) as Record<string, unknown> | undefined;

  if (existing) {
    db.prepare('UPDATE users SET phone_verified = 1 WHERE auth_user_id = ?').run(String(existing.auth_user_id));
    return db
      .prepare('SELECT * FROM users WHERE auth_user_id = ?')
      .get(String(existing.auth_user_id)) as Record<string, unknown>;
  }

  const userId = generateId('usr');
  const orgId = generateId('org');
  const digits = phone.replace(/[^0-9]/g, '');
  const fallbackEmail = `${digits}@phone.agentvault.local`;
  const now = new Date().toISOString();
  const placeholderPw = hashPassword(crypto.randomBytes(24).toString('hex'));

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `INSERT INTO users (
        auth_user_id, email, display_name, password_hash, role, phone,
        email_verified, phone_verified, mfa_enabled, auth_provider, supabase_user_id,
        organization_id, failed_login_attempts, password_updated_at, is_demo, created_at
      ) VALUES (?, ?, ?, ?, 'owner', ?, 0, 1, 0, 'phone_otp', NULL, ?, 0, ?, 0, ?)`
    ).run(userId, fallbackEmail, phone, placeholderPw, phone, orgId, now, now);

    db.prepare(
      'INSERT INTO organizations (id, name, owner_user_id, is_demo, created_at) VALUES (?, ?, ?, 0, ?)'
    ).run(orgId, `${phone} Organization`, userId, now);

    db.prepare(
      'INSERT INTO organization_members (organization_id, user_id, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(orgId, userId, 'owner', userId, now);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return db.prepare('SELECT * FROM users WHERE auth_user_id = ?').get(userId) as Record<string, unknown>;
}

export async function dispatchEmailOtp(
  db: DatabaseSync,
  identifierOrEmail: string,
  ipAddress?: string | null
): Promise<
  | {
      ok: true;
      message: string;
      delivery_channel: 'email' | 'mobile_linked_email';
      delivery_engine: string;
      expires_in_seconds: number;
      cooldown_seconds: number;
    }
  | { ok: false; status: number; error: string; message: string; retry_after_seconds?: number }
> {
  const raw = identifierOrEmail.trim();
  const isEmail = raw.includes('@');
  let targetEmail = raw.toLowerCase();
  let mobileContext: string | null = null;

  if (isEmail) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail)) {
      return { ok: false, status: 400, error: 'INVALID_EMAIL', message: 'Enter a valid email address or E.164 mobile number.' };
    }
  } else {
    const normalizedPhone = normalizeE164Phone(raw);
    if (!isValidE164Phone(normalizedPhone)) {
      return {
        ok: false,
        status: 400,
        error: 'INVALID_IDENTIFIER',
        message: 'Enter a valid email address or international E.164 mobile number (e.g. +14155550199).',
      };
    }
    mobileContext = normalizedPhone;
  }

  const caps = await getAuthCapabilities();
  if (!caps.methods.email_otp.operational) {
    return {
      ok: false,
      status: 503,
      error: 'PROVIDER_NOT_CONFIGURED',
      message: caps.methods.email_otp.reason,
    };
  }

  // If mobile number was supplied, rate-limit on mobile target first and resolve linked account email without leaking existence
  if (mobileContext) {
    const mobileRl = checkOtpSendRateLimit(db, 'email_otp', `mobile:${mobileContext}`);
    if (!mobileRl.allowed) {
      return {
        ok: false,
        status: 429,
        error: 'OTP_RATE_LIMITED',
        message: mobileRl.message,
        retry_after_seconds: mobileRl.retry_after_seconds,
      };
    }

    const matchedUser = db
      .prepare('SELECT auth_user_id, email FROM users WHERE phone = ? AND is_demo = 0')
      .get(mobileContext) as { auth_user_id: string; email: string } | undefined;

    // Record rate-limit anchor under mobile key
    const now = new Date();
    db.prepare(
      `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
       VALUES (?, NULL, 'email_otp', ?, 'supabase_managed', 0, 5, ?, ?)`
    ).run(generateId('otp'), `mobile:${mobileContext}`, new Date(now.getTime() + 60_000).toISOString(), now.toISOString());

    if (!matchedUser || matchedUser.email.endsWith('@phone.agentvault.local')) {
      recordAuthSecurityEvent(db, {
        email_or_target: mobileContext,
        event_type: 'MOBILE_LINKED_OTP_SKIPPED',
        outcome: 'DENIED',
        ip_address: ipAddress,
        detail: 'No registered non-demo email-linked account found for submitted mobile number (neutral response returned).',
      });
      return {
        ok: true,
        delivery_channel: 'mobile_linked_email',
        delivery_engine: caps.free_otp.email_delivery_engine,
        message: 'If an AgentVault account is linked to this mobile number, a verification code has been sent.',
        expires_in_seconds: 600,
        cooldown_seconds: 60,
      };
    }
    targetEmail = matchedUser.email.toLowerCase();
  }

  const rl = checkOtpSendRateLimit(db, 'email_otp', targetEmail);
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      message: rl.message,
      retry_after_seconds: rl.retry_after_seconds,
    };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directEmailConfigured) {
    const otpCode = String(crypto.randomInt(100000, 1000000));
    const sent = await sendDirectEmailOtp({
      to: targetEmail,
      otpCode,
      ttlMinutes: 10,
      mobileContext,
    });
    if (!sent.ok) {
      const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
      recordAuthSecurityEvent(db, {
        email_or_target: mobileContext ?? targetEmail,
        event_type: 'EMAIL_OTP_FAILED',
        outcome: 'BLOCKED',
        ip_address: ipAddress,
        detail: safeDetail,
      });
      return {
        ok: false,
        status: 502,
        error: 'EMAIL_DELIVERY_FAILED',
        message: `Unable to send verification code: ${safeDetail}`,
      };
    }
    storeLocalOtpChallenge(db, {
      channel: 'email_otp',
      target: targetEmail,
      otpCode,
      ttlSeconds: 600,
    });
    recordAuthSecurityEvent(db, {
      email_or_target: mobileContext ?? targetEmail,
      event_type: mobileContext ? 'MOBILE_LINKED_EMAIL_OTP_SENT' : 'EMAIL_OTP_SENT',
      outcome: 'SUCCESS',
      ip_address: ipAddress,
      detail: 'Dispatched 6-digit AgentVault verification code.',
    });
    return {
      ok: true,
      delivery_channel: mobileContext ? 'mobile_linked_email' : 'email',
      delivery_engine: sent.provider,
      message: mobileContext
        ? 'If an AgentVault account is linked to this mobile number, a verification code has been sent.'
        : 'AgentVault has sent a verification code to your email address.',
      expires_in_seconds: 600,
      cooldown_seconds: 60,
    };
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    if (!isDevMailboxEnabled()) {
      return {
        ok: false,
        status: 503,
        error: 'PROVIDER_NOT_CONFIGURED',
        message: 'Verification code delivery is temporarily unavailable. Please sign in with password.',
      };
    }
    const otpCode = String(crypto.randomInt(100000, 1000000));
    storeLocalOtpChallenge(db, {
      channel: 'email_otp',
      target: targetEmail,
      otpCode,
      ttlSeconds: 600,
    });
    const now = new Date();
    db.prepare(
      `INSERT INTO dev_mailbox (id, channel, target, subject, body_text, action_url, code, expires_at, created_at)
       VALUES (?, 'email_otp', ?, ?, ?, NULL, ?, ?, ?)`
    ).run(
      generateId('mail'),
      targetEmail,
      'Your AgentVault Verification Code',
      `Your single-use 6-digit verification code is ${otpCode} (valid for 10 minutes).`,
      otpCode,
      new Date(now.getTime() + 600_000).toISOString(),
      now.toISOString()
    );
    recordAuthSecurityEvent(db, {
      email_or_target: mobileContext ?? targetEmail,
      event_type: mobileContext ? 'MOBILE_LINKED_EMAIL_OTP_SENT' : 'EMAIL_OTP_SENT',
      outcome: 'SUCCESS',
      ip_address: ipAddress,
      detail: 'Recorded 6-digit AgentVault verification code in local Dev Mail Sink.',
    });
    return {
      ok: true,
      delivery_channel: mobileContext ? 'mobile_linked_email' : 'email',
      delivery_engine: 'dev_mailbox',
      message: mobileContext
        ? 'If an AgentVault account is linked to this mobile number, a verification code has been sent.'
        : 'AgentVault has sent a verification code to your local dev mailbox.',
      expires_in_seconds: 600,
      cooldown_seconds: 60,
    };
  }

  const { error } = await supabase.auth.signInWithOtp({
    email: targetEmail,
    options: {
      shouldCreateUser: true,
      emailRedirectTo: caps.callback_urls.app_oauth_callback,
    },
  });

  if (error) {
    return { ok: false, status: 400, error: 'OTP_DISPATCH_ERROR', message: error.message };
  }

  const now = new Date();
  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
     VALUES (?, NULL, 'email_otp', ?, 'supabase_managed', 0, 5, ?, ?)`
  ).run(generateId('otp'), targetEmail, new Date(now.getTime() + 600_000).toISOString(), now.toISOString());

  recordAuthSecurityEvent(db, {
    email_or_target: mobileContext ?? targetEmail,
    event_type: mobileContext ? 'MOBILE_LINKED_EMAIL_OTP_SENT' : 'EMAIL_OTP_SENT',
    outcome: 'SUCCESS',
    ip_address: ipAddress,
    detail: 'Dispatched AgentVault verification email.',
  });

  return {
    ok: true,
    delivery_channel: mobileContext ? 'mobile_linked_email' : 'email',
    delivery_engine: 'supabase_email',
    message: mobileContext
      ? 'If an AgentVault account is linked to this mobile number, a verification code or sign-in link has been sent.'
      : 'AgentVault has sent a verification code or sign-in link to your email address.',
    expires_in_seconds: 600,
    cooldown_seconds: 60,
  };
}

export async function verifyEmailOtp(
  db: DatabaseSync,
  input: { email: string; token: string; rememberMe?: boolean; ipAddress?: string | null; userAgent?: string | null }
) {
  const raw = input.email.trim();
  let resolvedEmail = raw.toLowerCase();
  if (!raw.includes('@')) {
    const normalizedPhone = normalizeE164Phone(raw);
    if (!isValidE164Phone(normalizedPhone)) {
      return {
        ok: false as const,
        status: 400,
        error: 'INVALID_IDENTIFIER',
        message: 'Enter a valid email address or E.164 mobile number.',
      };
    }
    const matched = db
      .prepare('SELECT email FROM users WHERE phone = ? AND is_demo = 0')
      .get(normalizedPhone) as { email: string } | undefined;
    if (!matched) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_OR_EXPIRED_OTP',
        message: 'Invalid or expired verification code.',
      };
    }
    resolvedEmail = matched.email.toLowerCase();
  }

  const caps = await getAuthCapabilities();
  if (!caps.methods.email_otp.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'PROVIDER_NOT_CONFIGURED',
      message: caps.methods.email_otp.reason,
    };
  }

  // First check local SMTP/Resend challenge if present
  const localCheck = verifyLocalOtpChallenge(db, 'email_otp', resolvedEmail, input.token);
  if (localCheck.mode === 'rejected') {
    return {
      ok: false as const,
      status: localCheck.status,
      error: localCheck.error,
      message: localCheck.message,
    };
  }

  if (localCheck.mode === 'verified') {
    const userRow = upsertVerifiedLocalEmailUser(db, resolvedEmail, 'email_otp');
    const sessionRes = createOwnerSession(db, userRow, {
      authMethod: 'email_otp',
      rememberMe: input.rememberMe,
      mfaVerified: false,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });
    recordAuthSecurityEvent(db, {
      user_id: sessionRes.owner.auth_user_id,
      email_or_target: resolvedEmail,
      event_type: 'EMAIL_OTP_VERIFIED',
      outcome: 'SUCCESS',
      ip_address: input.ipAddress,
      detail: 'Verified free 6-digit Email OTP.',
    });
    return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directEmailConfigured || isDevMailboxEnabled()) {
    const supabaseFallback = createSupabaseAnonClient();
    if (!supabaseFallback || freeCfg.directEmailConfigured) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_OR_EXPIRED_OTP',
        message: 'Invalid, expired, or already used verification code. Request a new code.',
      };
    }
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: 'Invalid or expired verification code.',
    };
  }

  const res = await supabase.auth.verifyOtp({
    email: resolvedEmail,
    token: input.token.trim(),
    type: 'email',
  });

  if (res.error || !res.data.user) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: res.error?.message || 'Invalid or expired verification code.',
    };
  }

  const userRow = syncExternalUserIntoLocalDb(db, {
    supabaseUserId: res.data.user.id,
    email: res.data.user.email ?? resolvedEmail,
    displayName: String(res.data.user.user_metadata?.display_name ?? resolvedEmail.split('@')[0]),
    emailVerified: true,
    authProvider: 'email_otp',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: 'email_otp',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}

export async function completeOAuthHandshakeRecord(
  db: DatabaseSync,
  input: {
    nonce: string;
    status: 'COMPLETED' | 'ERROR';
    result?: {
      owner: AuthenticatedOwner;
      access_token: string;
      refresh_cookie_token: string | null;
      mfa_required: boolean;
      expires_in: number;
    };
    error_message?: string;
  }
): Promise<boolean> {
  if (!input.nonce) return false;
  let existing = db
    .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
    .get(input.nonce) as Record<string, unknown> | undefined;
  if (!existing && isSupabaseStoreConfigured()) {
    await hydrateOAuthHandshakeFromSupabase(db, input.nonce);
    existing = db
      .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
      .get(input.nonce) as Record<string, unknown> | undefined;
  }
  if (!existing) return false;
  if (Date.parse(String(existing.expires_at)) <= Date.now()) return false;

  const resultJson = input.result ? JSON.stringify(input.result) : null;
  const errMsg = input.error_message ?? null;
  db.prepare(
    `UPDATE oauth_handshakes SET status = ?, result_json = ?, error_message = ? WHERE nonce = ? AND status = 'PENDING'`
  ).run(input.status, resultJson, errMsg, input.nonce);

  if (isSupabaseStoreConfigured()) {
    await syncOAuthHandshakeToSupabase({
      nonce: input.nonce,
      poll_secret_hash: String(existing.poll_secret_hash),
      provider: String(existing.provider),
      status: input.status,
      result_json: input.result ?? null,
      error_message: errMsg,
      expires_at: String(existing.expires_at),
      created_at: String(existing.created_at),
    });
  }
  return true;
}

export async function getOAuthHandshakeStatus(
  db: DatabaseSync,
  nonce: string,
  pollSecret: string
): Promise<
  | { ok: false; status: number; error: string; message: string }
  | {
      ok: true;
      state: 'PENDING' | 'COMPLETED' | 'ERROR';
      error_message?: string | null;
      owner?: AuthenticatedOwner;
      access_token?: string;
      refresh_cookie_token?: string | null;
      mfa_required?: boolean;
      expires_in?: number;
    }
> {
  let row = db
    .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
    .get(nonce) as Record<string, unknown> | undefined;

  if ((!row || row.status === 'PENDING') && isSupabaseStoreConfigured()) {
    await hydrateOAuthHandshakeFromSupabase(db, nonce);
    row = db
      .prepare('SELECT * FROM oauth_handshakes WHERE nonce = ?')
      .get(nonce) as Record<string, unknown> | undefined;
  }

  if (!row) {
    return { ok: false, status: 404, error: 'HANDSHAKE_NOT_FOUND', message: 'OAuth sign-in session expired or not found.' };
  }
  if (!verifyOtpCode(pollSecret, String(row.poll_secret_hash))) {
    return { ok: false, status: 403, error: 'INVALID_HANDSHAKE_SECRET', message: 'Invalid handshake verification token.' };
  }
  if (Date.parse(String(row.expires_at)) <= Date.now()) {
    return { ok: false, status: 410, error: 'HANDSHAKE_EXPIRED', message: 'OAuth sign-in session expired.' };
  }

  const st = String(row.status) as 'PENDING' | 'COMPLETED' | 'ERROR';
  if (st === 'COMPLETED' && row.result_json) {
    const parsed = JSON.parse(String(row.result_json)) as {
      owner: AuthenticatedOwner;
      access_token: string;
      refresh_cookie_token?: string | null;
      mfa_required: boolean;
      expires_in: number;
    };
    return { ok: true, state: 'COMPLETED', ...parsed };
  }
  if (st === 'ERROR') {
    return { ok: true, state: 'ERROR', error_message: row.error_message ? String(row.error_message) : 'Sign-in failed.' };
  }
  return { ok: true, state: 'PENDING' };
}

export async function dispatchPhoneOtp(
  db: DatabaseSync,
  phone: string,
  ipAddress?: string | null
) {
  const normalized = normalizeE164Phone(phone);
  if (!isValidE164Phone(normalized)) {
    return {
      ok: false as const,
      status: 400,
      error: 'INVALID_PHONE',
      message: 'Enter mobile number in international E.164 format (e.g. +14155550100).',
    };
  }

  const caps = await getAuthCapabilities();
  if (!caps.methods.phone_otp.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: caps.sms_provider.detail,
      setup_steps: caps.methods.phone_otp.setup_steps,
    };
  }

  const rl = checkOtpSendRateLimit(db, 'phone_otp', normalized);
  if (!rl.allowed) {
    return {
      ok: false as const,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      message: rl.message,
      retry_after_seconds: rl.retry_after_seconds,
    };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directFreeSmsConfigured) {
    const otpCode = String(crypto.randomInt(100000, 1000000));
    const sent = await sendDirectFreeSmsOtp({
      phone: normalized,
      otpCode,
      ttlMinutes: 5,
    });
    if (!sent.ok) {
      const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
      recordAuthSecurityEvent(db, {
        email_or_target: normalized,
        event_type: 'FREE_SMS_OTP_FAILED',
        outcome: 'BLOCKED',
        ip_address: ipAddress,
        detail: safeDetail,
      });
      return {
        ok: false as const,
        status: 502,
        error: 'FREE_SMS_DELIVERY_FAILED',
        message: `Unable to deliver mobile verification code: ${safeDetail}`,
      };
    }

    storeLocalOtpChallenge(db, {
      channel: 'phone_otp',
      target: normalized,
      otpCode,
      ttlSeconds: 300,
    });

    recordAuthSecurityEvent(db, {
      email_or_target: normalized,
      event_type: 'FREE_SMS_OTP_SENT',
      outcome: 'SUCCESS',
      ip_address: ipAddress,
      detail: 'Dispatched 6-digit AgentVault mobile verification code.',
    });

    return {
      ok: true as const,
      message: 'AgentVault has sent a 6-digit verification code to your mobile number.',
      expires_in_seconds: 300,
      cooldown_seconds: 60,
    };
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: 'Direct mobile SMS verification is not available right now.',
    };
  }

  const { error } = await supabase.auth.signInWithOtp({ phone: normalized });
  if (error) {
    return { ok: false as const, status: 400, error: 'SMS_OTP_ERROR', message: error.message };
  }

  const now = new Date();
  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
     VALUES (?, NULL, 'phone_otp', ?, 'supabase_managed', 0, 5, ?, ?)`
  ).run(generateId('otp'), normalized, new Date(now.getTime() + 300_000).toISOString(), now.toISOString());

  recordAuthSecurityEvent(db, {
    email_or_target: normalized,
    event_type: 'SMS_OTP_SENT',
    outcome: 'SUCCESS',
    ip_address: ipAddress,
    detail: 'Dispatched AgentVault mobile verification code.',
  });

  return {
    ok: true as const,
    message: 'AgentVault has sent a 6-digit verification code to your mobile number.',
    expires_in_seconds: 300,
    cooldown_seconds: 60,
  };
}

export async function verifyPhoneOtp(
  db: DatabaseSync,
  input: { phone: string; token: string; rememberMe?: boolean; ipAddress?: string | null; userAgent?: string | null }
) {
  const normalized = normalizeE164Phone(input.phone);
  const caps = await getAuthCapabilities();
  if (!caps.methods.phone_otp.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: 'Direct mobile SMS verification is not available right now.',
    };
  }

  const localCheck = verifyLocalOtpChallenge(db, 'phone_otp', normalized, input.token);
  if (localCheck.mode === 'rejected') {
    return {
      ok: false as const,
      status: localCheck.status,
      error: localCheck.error,
      message: localCheck.message,
    };
  }

  if (localCheck.mode === 'verified') {
    const userRow = upsertVerifiedLocalPhoneUser(db, normalized);
    const sessionRes = createOwnerSession(db, userRow, {
      authMethod: 'phone_otp',
      rememberMe: input.rememberMe,
      mfaVerified: false,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });
    recordAuthSecurityEvent(db, {
      user_id: sessionRes.owner.auth_user_id,
      email_or_target: normalized,
      event_type: 'FREE_SMS_OTP_VERIFIED',
      outcome: 'SUCCESS',
      ip_address: input.ipAddress,
      detail: 'Signed in via zero-Twilio Free SMS OTP.',
    });
    return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
  }

  const freeCfg = getFreeDeliveryConfig();
  if (freeCfg.directFreeSmsConfigured) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: 'Invalid, expired, or already used SMS verification code. Request a new code.',
    };
  }

  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 503,
      error: 'SMS_PROVIDER_NOT_CONFIGURED',
      message: 'Supabase Auth client unavailable.',
    };
  }

  const res = await supabase.auth.verifyOtp({
    phone: normalized,
    token: input.token.trim(),
    type: 'sms',
  });

  if (res.error || !res.data.user) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OR_EXPIRED_OTP',
      message: res.error?.message || 'Invalid or expired SMS code.',
    };
  }

  const fallbackEmail = res.data.user.email ?? `${normalized.replace(/[^0-9]/g, '')}@phone.agentvault.local`;
  const userRow = syncExternalUserIntoLocalDb(db, {
    supabaseUserId: res.data.user.id,
    email: fallbackEmail,
    displayName: normalized,
    emailVerified: Boolean(res.data.user.email_confirmed_at),
    phone: normalized,
    phoneVerified: true,
    authProvider: 'phone_otp',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: 'phone_otp',
    rememberMe: input.rememberMe,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}

export function listDevMailboxMessages(
  db: DatabaseSync,
  filters?: { channel?: string; target?: string; limit?: number }
): Array<{
  id: string;
  channel: string;
  target: string;
  subject: string;
  body_text: string;
  action_url: string | null;
  code: string | null;
  expires_at: string;
  created_at: string;
}> {
  if (!isDevMailboxEnabled()) {
    return [];
  }
  const where: string[] = [];
  const params: Array<string | number> = [];
  if (filters?.channel) {
    where.push('channel = ?');
    params.push(filters.channel);
  }
  if (filters?.target) {
    where.push('LOWER(target) = LOWER(?)');
    params.push(filters.target.trim());
  }
  const limit = Math.min(Math.max(filters?.limit ?? 20, 1), 100);
  const sql = `
    SELECT id, channel, target, subject, body_text, action_url, code, expires_at, created_at
    FROM dev_mailbox
    ${where.length > 0 ? `WHERE ${where.join(' AND ')}` : ''}
    ORDER BY created_at DESC
    LIMIT ?
  `;
  params.push(limit);
  return db.prepare(sql).all(...params) as Array<{
    id: string;
    channel: string;
    target: string;
    subject: string;
    body_text: string;
    action_url: string | null;
    code: string | null;
    expires_at: string;
    created_at: string;
  }>;
}

function decodeJwtPayloadUnsafe(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function isSupabaseRecoveryJwt(token: string): boolean {
  const payload = decodeJwtPayloadUnsafe(token);
  if (!payload) return false;
  const amr = payload.amr;
  if (Array.isArray(amr)) {
    return amr.some((entry) => {
      if (typeof entry === 'string') return entry === 'recovery';
      if (entry && typeof entry === 'object') {
        return (entry as { method?: unknown }).method === 'recovery';
      }
      return false;
    });
  }
  return false;
}

export async function dispatchPasswordResetEmail(
  db: DatabaseSync,
  email: string,
  ipAddress?: string | null,
  requestOrigin?: string
) {
  const normalized = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
    return {
      ok: false as const,
      status: 400,
      error: 'INVALID_EMAIL',
      message: 'Enter a valid email address.',
    };
  }

  const caps = await getAuthCapabilities(requestOrigin);
  const neutralMsg =
    'If an account is associated with that email address, password reset instructions have been sent.';

  if (!caps.methods.password_reset.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'PROVIDER_NOT_CONFIGURED',
      message: caps.methods.password_reset.reason,
    };
  }

  const rl = checkOtpSendRateLimit(db, 'password_reset', normalized);
  if (!rl.allowed) {
    return {
      ok: false as const,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      message: rl.message,
      retry_after_seconds: rl.retry_after_seconds,
    };
  }

  const appUrl = getEffectiveAppUrl(requestOrigin);
  const recoveryCallbackUrl = `${appUrl}/auth/callback?flow=recovery`;
  let userRow = db
    .prepare('SELECT auth_user_id, email, supabase_user_id, is_demo FROM users WHERE LOWER(email) = LOWER(?) AND is_demo = 0')
    .get(normalized) as { auth_user_id: string; email: string; supabase_user_id: string | null; is_demo: number } | undefined;

  if (!userRow && isSupabaseStoreConfigured()) {
    await hydrateUserFromSupabase(db, { email: normalized });
    userRow = db
      .prepare('SELECT auth_user_id, email, supabase_user_id, is_demo FROM users WHERE LOWER(email) = LOWER(?) AND is_demo = 0')
      .get(normalized) as { auth_user_id: string; email: string; supabase_user_id: string | null; is_demo: number } | undefined;
  }

  const supabase = createSupabaseAnonClient();
  const freeCfg = getFreeDeliveryConfig();

  if (userRow && freeCfg.directEmailConfigured) {
    const now = new Date();
    const ttlMs = 900_000; // 15 minutes
    const expiresAt = new Date(now.getTime() + ttlMs).toISOString();
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const challengeId = generateId('pwr');
    const hashed = hashOtpCode(rawToken);
    db.prepare(
      `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
       VALUES (?, ?, 'password_reset', ?, ?, 0, 1, ?, ?)`
    ).run(challengeId, userRow.auth_user_id, normalized, hashed, expiresAt, now.toISOString());

    if (isSupabaseStoreConfigured()) {
      await syncUserAndOrgToSupabase(db, userRow.auth_user_id);
      await syncOtpChallengeToSupabase({
        id: challengeId,
        user_id: userRow.auth_user_id,
        channel: 'password_reset',
        target: normalized,
        code_hash: hashed,
        attempts: 0,
        max_attempts: 1,
        expires_at: expiresAt,
        consumed_at: null,
        created_at: now.toISOString(),
      });
    }

    const resetUrl = `${recoveryCallbackUrl}#recovery_token=${encodeURIComponent(rawToken)}`;
    const sent = await sendDirectPasswordResetEmail({
      to: normalized,
      resetUrl,
      ttlMinutes: 15,
    });
    if (!sent.ok) {
      const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
      const consumedIso = now.toISOString();
      db.prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ?').run(consumedIso, challengeId);
      if (isSupabaseStoreConfigured()) {
        await syncOtpChallengeToSupabase({
          id: challengeId,
          user_id: userRow.auth_user_id,
          channel: 'password_reset',
          target: normalized,
          code_hash: hashed,
          attempts: 0,
          max_attempts: 1,
          expires_at: expiresAt,
          consumed_at: consumedIso,
          created_at: now.toISOString(),
        });
      }
      recordAuthSecurityEvent(db, {
        user_id: userRow.auth_user_id,
        email_or_target: normalized,
        event_type: 'PASSWORD_RESET_FAILED',
        outcome: 'BLOCKED',
        ip_address: ipAddress,
        detail: safeDetail,
      });
      return {
        ok: false as const,
        status: 502,
        error: 'EMAIL_DELIVERY_FAILED',
        message: `Unable to send password reset instructions: ${safeDetail}`,
      };
    }
  } else if (supabase) {
    const { error: resetErr } = await supabase.auth.resetPasswordForEmail(normalized, {
      redirectTo: recoveryCallbackUrl,
    });
    if (resetErr) {
      const safeDetail = String(redactSecrets(resetErr.message || 'Supabase password reset dispatch failed.')).slice(0, 180);
      recordAuthSecurityEvent(db, {
        user_id: userRow?.auth_user_id ?? null,
        email_or_target: normalized,
        event_type: 'PASSWORD_RESET_FAILED',
        outcome: 'BLOCKED',
        ip_address: ipAddress,
        detail: safeDetail,
      });
      return {
        ok: false as const,
        status: resetErr.status === 429 ? 429 : 502,
        error: 'EMAIL_DELIVERY_FAILED',
        message: `Unable to send password reset instructions: ${safeDetail}`,
      };
    }
    const now = new Date();
    const challengeId = generateId('otp');
    const expiresAt = new Date(now.getTime() + 900_000).toISOString();
    db.prepare(
      `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
       VALUES (?, ?, 'password_reset', ?, 'supabase_managed', 0, 5, ?, ?)`
    ).run(challengeId, userRow?.auth_user_id ?? null, normalized, expiresAt, now.toISOString());
    if (isSupabaseStoreConfigured()) {
      await syncOtpChallengeToSupabase({
        id: challengeId,
        user_id: userRow?.auth_user_id ?? null,
        channel: 'password_reset',
        target: normalized,
        code_hash: 'supabase_managed',
        attempts: 0,
        max_attempts: 5,
        expires_at: expiresAt,
        consumed_at: null,
        created_at: now.toISOString(),
      });
    }
  } else {
    // Local mode (SMTP/Resend OR non-production Dev Mail Sink)
    const now = new Date();
    const ttlMs = 900_000; // 15 minutes
    const expiresAt = new Date(now.getTime() + ttlMs).toISOString();

    if (userRow) {
      const rawToken = crypto.randomBytes(32).toString('base64url');
      const challengeId = generateId('pwr');
      const hashed = hashOtpCode(rawToken);
      db.prepare(
        `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
         VALUES (?, ?, 'password_reset', ?, ?, 0, 1, ?, ?)`
      ).run(challengeId, userRow.auth_user_id, normalized, hashed, expiresAt, now.toISOString());

      if (isSupabaseStoreConfigured()) {
        await syncUserAndOrgToSupabase(db, userRow.auth_user_id);
        await syncOtpChallengeToSupabase({
          id: challengeId,
          user_id: userRow.auth_user_id,
          channel: 'password_reset',
          target: normalized,
          code_hash: hashed,
          attempts: 0,
          max_attempts: 1,
          expires_at: expiresAt,
          consumed_at: null,
          created_at: now.toISOString(),
        });
      }

      const resetUrl = `${recoveryCallbackUrl}#recovery_token=${encodeURIComponent(rawToken)}`;
      if (freeCfg.directEmailConfigured) {
        const sent = await sendDirectPasswordResetEmail({
          to: normalized,
          resetUrl,
          ttlMinutes: 15,
        });
        if (!sent.ok) {
          const safeDetail = String(redactSecrets(sent.message)).slice(0, 180);
          return {
            ok: false as const,
            status: 502,
            error: 'EMAIL_DELIVERY_FAILED',
            message: `Unable to send password reset instructions: ${safeDetail}`,
          };
        }
      } else if (isDevMailboxEnabled()) {
        db.prepare(
          `INSERT INTO dev_mailbox (id, channel, target, subject, body_text, action_url, code, expires_at, created_at)
           VALUES (?, 'password_reset', ?, ?, ?, ?, NULL, ?, ?)`
        ).run(
          generateId('mail'),
          normalized,
          'Reset your AgentVault password',
          `Open the single-use reset link within 15 minutes: ${resetUrl}`,
          resetUrl,
          expiresAt,
          now.toISOString()
        );
      }
    } else {
      db.prepare(
        `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, created_at)
         VALUES (?, NULL, 'password_reset', ?, 'unusable_anchor', 1, 1, ?, ?)`
      ).run(generateId('pwr'), normalized, new Date(now.getTime() + 60_000).toISOString(), now.toISOString());
    }
  }

  recordAuthSecurityEvent(db, {
    user_id: userRow?.auth_user_id ?? null,
    email_or_target: normalized,
    event_type: 'PASSWORD_RESET_REQUEST',
    outcome: 'SUCCESS',
    ip_address: ipAddress,
    detail: 'Password reset requested (neutral enumeration-safe response).',
  });

  return { ok: true as const, message: neutralMsg, cooldown_seconds: 60 };
}

export async function completePasswordReset(
  db: DatabaseSync,
  input: {
    recoveryToken?: string;
    recoveryCode?: string;
    recoveryRefreshToken?: string;
    newPassword: string;
    ipAddress?: string | null;
  }
) {
  const policy = validatePasswordPolicy(input.newPassword);
  if (!policy.valid) {
    return {
      ok: false as const,
      status: 400,
      error: 'WEAK_PASSWORD',
      message: `Password does not meet security policy: ${policy.errors.join(', ')}.`,
    };
  }

  const recoveryCode = input.recoveryCode?.trim() || '';
  const recoveryToken = input.recoveryToken?.trim() || '';
  const recoveryRefreshToken = input.recoveryRefreshToken?.trim() || '';
  const ip = input.ipAddress ?? null;

  if (!recoveryCode && !recoveryToken) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_RECOVERY_TOKEN',
      message: 'Password reset link is invalid or has expired.',
    };
  }

  const supabase = createSupabaseAnonClient();
  const admin = createSupabaseAdminClient();

  // 1. Handle Supabase PKCE recovery callback (?code=...&flow=recovery)
  if (recoveryCode) {
    if (!supabase) {
      return {
        ok: false as const,
        status: 503,
        error: 'PROVIDER_NOT_CONFIGURED',
        message: 'Recovery verification service is unavailable.',
      };
    }
    const ex = await supabase.auth.exchangeCodeForSession(recoveryCode);
    if (ex.error || !ex.data?.session?.access_token) {
      recordAuthSecurityEvent(db, {
        email_or_target: 'recovery_pkce',
        event_type: 'PASSWORD_RESET_COMPLETED',
        outcome: 'DENIED',
        ip_address: ip,
        detail: 'Rejected invalid or expired PKCE password reset code.',
      });
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link is invalid, expired, or has already been used.',
      };
    }
    const sbUser = ex.data.user ?? ex.data.session.user;
    if (!sbUser) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link is invalid or has expired.',
      };
    }

    if (admin) {
      const upd = await admin.auth.admin.updateUserById(sbUser.id, { password: input.newPassword });
      if (upd.error) {
        return { ok: false as const, status: 400, error: 'PASSWORD_UPDATE_FAILED', message: 'Unable to update password.' };
      }
    } else {
      await supabase.auth.setSession({
        access_token: ex.data.session.access_token,
        refresh_token: ex.data.session.refresh_token,
      });
      const upd = await supabase.auth.updateUser({ password: input.newPassword });
      if (upd.error) {
        return { ok: false as const, status: 400, error: 'PASSWORD_UPDATE_FAILED', message: 'Unable to update password.' };
      }
    }

    const email = (sbUser.email ?? '').toLowerCase();
    const localUser = db
      .prepare('SELECT auth_user_id FROM users WHERE supabase_user_id = ? OR LOWER(email) = LOWER(?)')
      .get(sbUser.id, email) as { auth_user_id: string } | undefined;

    if (localUser) {
      const now = new Date().toISOString();
      db.prepare(
        'UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, password_updated_at = ? WHERE auth_user_id = ?'
      ).run(hashPassword(input.newPassword), now, localUser.auth_user_id);
      revokeAllOwnerSessions(db, localUser.auth_user_id);
    }

    recordAuthSecurityEvent(db, {
      user_id: localUser?.auth_user_id ?? null,
      email_or_target: email || 'recovery_pkce',
      event_type: 'PASSWORD_RESET_COMPLETED',
      outcome: 'SUCCESS',
      ip_address: ip,
      detail: 'Password reset completed via PKCE recovery and all active sessions revoked.',
    });
    return { ok: true as const, message: 'Password updated and all prior sessions revoked. Sign in with your new password.' };
  }

  // 2. Check local SQLite single-use cryptographic reset token first (hydrate from Supabase if container restarted)
  let activeLocalChallenges = db
    .prepare(
      `SELECT id, user_id, target, code_hash, expires_at
       FROM auth_otp_challenges
       WHERE channel = 'password_reset'
         AND code_hash NOT IN ('supabase_managed', 'unusable_anchor')
         AND consumed_at IS NULL`
    )
    .all() as Array<{ id: string; user_id: string | null; target: string; code_hash: string; expires_at: string }>;

  let matchedLocal = activeLocalChallenges.find((ch) => verifyOtpCode(recoveryToken, ch.code_hash));
  if (!matchedLocal && admin) {
    const { data: sbChallenges } = await admin
      .from('auth_otp_challenges')
      .select('id, user_id, target, code_hash, expires_at, attempts, max_attempts, created_at')
      .eq('channel', 'password_reset')
      .is('consumed_at', null)
      .order('created_at', { ascending: false })
      .limit(50);
    if (Array.isArray(sbChallenges)) {
      for (const sbCh of sbChallenges as Array<Record<string, unknown>>) {
        const hashStr = String(sbCh.code_hash ?? '');
        if (!hashStr || hashStr === 'supabase_managed' || hashStr === 'unusable_anchor') continue;
        if (verifyOtpCode(recoveryToken, hashStr)) {
          if (sbCh.user_id) {
            await hydrateUserFromSupabase(db, { userId: String(sbCh.user_id) });
          }
          db.prepare(
            `INSERT OR IGNORE INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, consumed_at, created_at)
             VALUES (?, ?, 'password_reset', ?, ?, ?, ?, ?, NULL, ?)`
          ).run(
            String(sbCh.id),
            sbCh.user_id ? String(sbCh.user_id) : null,
            String(sbCh.target),
            hashStr,
            Number(sbCh.attempts ?? 0),
            Number(sbCh.max_attempts ?? 1),
            String(sbCh.expires_at),
            String(sbCh.created_at)
          );
          matchedLocal = {
            id: String(sbCh.id),
            user_id: sbCh.user_id ? String(sbCh.user_id) : null,
            target: String(sbCh.target),
            code_hash: hashStr,
            expires_at: String(sbCh.expires_at),
          };
          break;
        }
      }
    }
  }
  if (matchedLocal) {
    if (Date.parse(matchedLocal.expires_at) <= Date.now() || !matchedLocal.user_id) {
      const nowIso = new Date().toISOString();
      db.prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ?').run(nowIso, matchedLocal.id);
      if (admin) {
        await admin.from('auth_otp_challenges').update({ consumed_at: nowIso }).eq('id', matchedLocal.id);
      }
      recordAuthSecurityEvent(db, {
        user_id: matchedLocal.user_id,
        email_or_target: matchedLocal.target,
        event_type: 'PASSWORD_RESET_COMPLETED',
        outcome: 'DENIED',
        ip_address: ip,
        detail: 'Rejected expired local password reset token.',
      });
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link is invalid, expired, or has already been used.',
      };
    }

    const now = new Date().toISOString();
    if (admin) {
      const { data: updatedSb } = await admin
        .from('auth_otp_challenges')
        .update({ consumed_at: now })
        .eq('id', matchedLocal.id)
        .is('consumed_at', null)
        .select('id');
      if (Array.isArray(updatedSb) && updatedSb.length === 0) {
        // Check if it was genuinely already consumed in Supabase
        const { data: existingSb } = await admin
          .from('auth_otp_challenges')
          .select('consumed_at')
          .eq('id', matchedLocal.id)
          .maybeSingle();
        if (existingSb?.consumed_at) {
          return {
            ok: false as const,
            status: 401,
            error: 'INVALID_RECOVERY_TOKEN',
            message: 'Password reset link has already been used.',
          };
        }
      }
    }
    const consumeRes = db
      .prepare('UPDATE auth_otp_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
      .run(now, matchedLocal.id);
    if (Number(consumeRes.changes ?? 0) !== 1) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link has already been used.',
      };
    }

    let userRow = db
      .prepare('SELECT auth_user_id, email, supabase_user_id FROM users WHERE auth_user_id = ? AND is_demo = 0')
      .get(matchedLocal.user_id) as { auth_user_id: string; email: string; supabase_user_id: string | null } | undefined;

    if (!userRow && admin) {
      await hydrateUserFromSupabase(db, { userId: matchedLocal.user_id });
      userRow = db
        .prepare('SELECT auth_user_id, email, supabase_user_id FROM users WHERE auth_user_id = ? AND is_demo = 0')
        .get(matchedLocal.user_id) as { auth_user_id: string; email: string; supabase_user_id: string | null } | undefined;
    }

    if (!userRow) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Password reset link is invalid or has expired.',
      };
    }

    if (userRow.supabase_user_id && admin) {
      const upd = await admin.auth.admin.updateUserById(userRow.supabase_user_id, {
        password: input.newPassword,
      });
      if (upd.error) {
        return { ok: false as const, status: 502, error: 'PASSWORD_UPDATE_FAILED', message: 'Unable to update upstream password.' };
      }
    }

    db.prepare(
      'UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, password_updated_at = ? WHERE auth_user_id = ?'
    ).run(hashPassword(input.newPassword), now, userRow.auth_user_id);
    revokeAllOwnerSessions(db, userRow.auth_user_id);
    if (admin) {
      await syncUserAndOrgToSupabase(db, userRow.auth_user_id);
      await admin.from('auth_sessions').update({ revoked_at: now }).eq('user_id', userRow.auth_user_id).is('revoked_at', null);
    }

    recordAuthSecurityEvent(db, {
      user_id: userRow.auth_user_id,
      email_or_target: userRow.email,
      event_type: 'PASSWORD_RESET_COMPLETED',
      outcome: 'SUCCESS',
      ip_address: ip,
      detail: 'Password reset completed via single-use recovery token and all sessions revoked.',
    });

    return { ok: true as const, message: 'Password updated and all prior sessions revoked. Sign in with your new password.' };
  }

  // 3. Otherwise treat as Supabase recovery access_token JWT (never accept normal non-recovery login JWTs)
  if (!supabase || !isSupabaseRecoveryJwt(recoveryToken)) {
    recordAuthSecurityEvent(db, {
      email_or_target: 'recovery_token',
      event_type: 'PASSWORD_RESET_COMPLETED',
      outcome: 'DENIED',
      ip_address: ip,
      detail: 'Rejected invalid, reused, or non-recovery password reset token.',
    });
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_RECOVERY_TOKEN',
      message: 'Password reset link is invalid, expired, or has already been used.',
    };
  }

  const tokenFingerprint = `sb_used:${crypto.createHash('sha256').update(recoveryToken).digest('hex')}`;
  const alreadyConsumed = db
    .prepare(
      `SELECT id FROM auth_otp_challenges WHERE channel = 'password_reset' AND target = ? AND consumed_at IS NOT NULL LIMIT 1`
    )
    .get(tokenFingerprint) as { id: string } | undefined;
  if (alreadyConsumed) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_RECOVERY_TOKEN',
      message: 'This password reset link has already been used.',
    };
  }

  const userRes = await supabase.auth.getUser(recoveryToken);
  if (userRes.error || !userRes.data.user) {
    recordAuthSecurityEvent(db, {
      email_or_target: 'recovery_jwt',
      event_type: 'PASSWORD_RESET_COMPLETED',
      outcome: 'DENIED',
      ip_address: ip,
      detail: 'Supabase rejected password recovery token.',
    });
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_RECOVERY_TOKEN',
      message: 'Password reset link is invalid or has expired.',
    };
  }

  if (admin) {
    const upd = await admin.auth.admin.updateUserById(userRes.data.user.id, { password: input.newPassword });
    if (upd.error) {
      return { ok: false as const, status: 400, error: 'PASSWORD_UPDATE_FAILED', message: 'Unable to update password.' };
    }
  } else {
    if (!recoveryRefreshToken) {
      return {
        ok: false as const,
        status: 503,
        error: 'SERVICE_ROLE_REQUIRED',
        message: 'Supabase password reset requires either PKCE recovery flow, a recovery refresh token, or SUPABASE_SERVICE_ROLE_KEY.',
      };
    }
    const sessRes = await supabase.auth.setSession({
      access_token: recoveryToken,
      refresh_token: recoveryRefreshToken,
    });
    if (sessRes.error) {
      return {
        ok: false as const,
        status: 401,
        error: 'INVALID_RECOVERY_TOKEN',
        message: 'Recovery session expired. Request a fresh password reset link.',
      };
    }
    const upd = await supabase.auth.updateUser({ password: input.newPassword });
    if (upd.error) {
      return { ok: false as const, status: 400, error: 'PASSWORD_UPDATE_FAILED', message: 'Unable to update password.' };
    }
  }

  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO auth_otp_challenges (id, user_id, channel, target, code_hash, attempts, max_attempts, expires_at, consumed_at, created_at)
     VALUES (?, NULL, 'password_reset', ?, 'consumed_supabase_jwt', 1, 1, ?, ?, ?)`
  ).run(generateId('pwr'), tokenFingerprint, new Date(Date.now() + 3600_000).toISOString(), now, now);

  const email = (userRes.data.user.email ?? '').toLowerCase();
  const localUser = db
    .prepare('SELECT auth_user_id FROM users WHERE supabase_user_id = ? OR LOWER(email) = LOWER(?)')
    .get(userRes.data.user.id, email) as { auth_user_id: string } | undefined;

  if (localUser) {
    db.prepare(
      'UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, password_updated_at = ? WHERE auth_user_id = ?'
    ).run(hashPassword(input.newPassword), now, localUser.auth_user_id);
    revokeAllOwnerSessions(db, localUser.auth_user_id);
  }

  recordAuthSecurityEvent(db, {
    user_id: localUser?.auth_user_id ?? null,
    email_or_target: email || 'recovery_jwt',
    event_type: 'PASSWORD_RESET_COMPLETED',
    outcome: 'SUCCESS',
    ip_address: ip,
    detail: 'Password reset completed via Supabase recovery token and all sessions revoked.',
  });

  return { ok: true as const, message: 'Password reset completed and prior sessions revoked. Sign in with your new password.' };
}

export async function completePasswordResetWithSupabaseToken(
  db: DatabaseSync,
  supabaseAccessToken: string,
  newPassword: string,
  ipAddress?: string | null
) {
  return completePasswordReset(db, {
    recoveryToken: supabaseAccessToken,
    newPassword,
    ipAddress,
  });
}

export async function createOAuthHandshakeRecord(
  db: DatabaseSync | undefined,
  provider: 'google' | 'github'
): Promise<{ nonce: string; poll_secret: string } | null> {
  if (!db) return null;
  const nonce = crypto.randomBytes(16).toString('base64url');
  const pollSecret = crypto.randomBytes(24).toString('base64url');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 10 * 60_000).toISOString();
  const row = {
    nonce,
    poll_secret_hash: hashOtpCode(pollSecret),
    provider,
    status: 'PENDING',
    result_json: null,
    error_message: null,
    expires_at: expiresAt,
    created_at: now.toISOString(),
  };
  db.prepare(
    `INSERT INTO oauth_handshakes (nonce, poll_secret_hash, provider, status, result_json, error_message, expires_at, created_at)
     VALUES (?, ?, ?, 'PENDING', NULL, NULL, ?, ?)`
  ).run(row.nonce, row.poll_secret_hash, row.provider, row.expires_at, row.created_at);
  if (isSupabaseStoreConfigured()) {
    await syncOAuthHandshakeToSupabase(row);
  }
  return { nonce, poll_secret: pollSecret };
}

export async function buildOAuthProviderUrl(
  provider: 'google' | 'github',
  requestOrigin?: string,
  openerOrigin?: string,
  db?: DatabaseSync
) {
  const caps = await getAuthCapabilities(requestOrigin);
  const cap = provider === 'google' ? caps.methods.google_oauth : caps.methods.github_oauth;

  if (!cap.operational) {
    return {
      ok: false as const,
      status: 503,
      error: 'OAUTH_NOT_CONFIGURED',
      message: `${provider === 'google' ? 'Google' : 'Social'} sign-in is currently unavailable.`,
      callback_urls: caps.callback_urls,
      setup_steps: cap.setup_steps ?? [],
    };
  }

  let safeOpenerOrigin = '';
  if (openerOrigin && /^https?:\/\/[^/\s?#]+$/i.test(openerOrigin.trim())) {
    try {
      safeOpenerOrigin = new URL(openerOrigin.trim()).origin;
    } catch {
      safeOpenerOrigin = '';
    }
  }
  if (!safeOpenerOrigin && requestOrigin && /^https?:\/\//i.test(requestOrigin)) {
    try {
      safeOpenerOrigin = new URL(requestOrigin).origin;
    } catch {
      safeOpenerOrigin = '';
    }
  }

  if (provider === 'google') {
    const mode = resolveGoogleOAuthMode({
      supabaseGoogleEnabled: caps.google_oauth_mode === 'supabase_oauth',
    });

    if (mode === 'direct_google') {
      const { clientId: googleClientId } = getGoogleOAuthCredentials();
      const handshake = await createOAuthHandshakeRecord(db, 'google');
      const callbackNonce = handshake?.nonce ?? crypto.randomBytes(12).toString('hex');
      const stateJwt = signJwt(
        {
          iss: 'agentvault-google-state',
          aud: 'google',
          r: caps.callback_urls.app_oauth_callback,
          o: safeOpenerOrigin || caps.app_url,
          n: callbackNonce,
        },
        600
      );
      const params = new URLSearchParams({
        client_id: googleClientId,
        redirect_uri: caps.callback_urls.app_oauth_callback,
        response_type: 'code',
        scope: 'openid email profile',
        access_type: 'offline',
        prompt: 'select_account',
        state: `google.${stateJwt}`,
      });
      return {
        ok: true as const,
        url: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
        callback_url: caps.callback_urls.app_oauth_callback,
        nonce: handshake?.nonce,
        poll_secret: handshake?.poll_secret,
      };
    }

    if (mode === 'supabase_oauth') {
      const supabase = createSupabaseAnonClient();
      if (supabase) {
        const handshake = await createOAuthHandshakeRecord(db, 'google');
        const { data, error } = await supabase.auth.signInWithOAuth({
          provider: 'google',
          options: {
            redirectTo: caps.callback_urls.app_oauth_callback,
            skipBrowserRedirect: true,
          },
        });
        if (error || !data?.url) {
          return {
            ok: false as const,
            status: 400,
            error: 'OAUTH_URL_ERROR',
            message: 'Unable to start Google sign-in right now. Please try email or OTP sign-in.',
          };
        }
        return {
          ok: true as const,
          url: data.url,
          callback_url: caps.callback_urls.app_oauth_callback,
          nonce: handshake?.nonce,
          poll_secret: handshake?.poll_secret,
        };
      }
    }

    return {
      ok: false as const,
      status: 503,
      error: 'OAUTH_NOT_CONFIGURED',
      message: 'Google sign-in is not configured.',
      callback_urls: caps.callback_urls,
      setup_steps: cap.setup_steps ?? [],
    };
  }

  const supabase = createSupabaseAnonClient();
  if (supabase) {
    const { data, error } = await supabase.auth.signInWithOAuth({
      provider,
      options: {
        redirectTo: caps.callback_urls.app_oauth_callback,
        skipBrowserRedirect: true,
      },
    });
    if (error || !data?.url) {
      return {
        ok: false as const,
        status: 400,
        error: 'OAUTH_URL_ERROR',
        message: 'Unable to start sign-in right now. Please try email or OTP sign-in.',
      };
    }
    return { ok: true as const, url: data.url, callback_url: caps.callback_urls.app_oauth_callback };
  }

  const githubClientId = getCleanEnv('GITHUB_OAUTH_CLIENT_ID');
  if (githubClientId) {
    const params = new URLSearchParams({
      client_id: githubClientId,
      redirect_uri: caps.callback_urls.app_oauth_callback,
      scope: 'read:user user:email',
      state: `github:${crypto.randomBytes(12).toString('hex')}`,
    });
    return {
      ok: true as const,
      url: `https://github.com/login/oauth/authorize?${params.toString()}`,
      callback_url: caps.callback_urls.app_oauth_callback,
    };
  }

  return {
    ok: false as const,
    status: 503,
    error: 'OAUTH_NOT_CONFIGURED',
    message: 'Sign-in provider is currently unavailable.',
    callback_urls: caps.callback_urls,
    setup_steps: cap.setup_steps ?? [],
  };
}

export async function exchangeDirectGoogleCode(
  db: DatabaseSync,
  input: {
    code: string;
    state?: string | null;
    fallbackRedirectUri: string;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
) {
  const { clientId, clientSecret } = getGoogleOAuthCredentials();
  if (!clientId || !clientSecret) {
    return {
      ok: false as const,
      status: 503,
      error: 'OAUTH_NOT_CONFIGURED',
      message: 'Google sign-in is currently unavailable.',
    };
  }

  if (!input.state || !input.state.startsWith('google.')) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OAUTH_STATE',
      message: 'Missing or invalid Google sign-in state parameter. Please try again.',
    };
  }

  const verified = verifyJwt<{ r?: string }>(
    input.state.slice('google.'.length),
    'agentvault-google-state',
    'google'
  );
  if (!verified.valid) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_OAUTH_STATE',
      message: 'Google sign-in session expired or could not be verified. Please try again.',
    };
  }
  const redirectUri = verified.payload.r || input.fallbackRedirectUri;

  const tokenEndpoint = process.env.AGENTVAULT_GOOGLE_TOKEN_URL?.trim() || 'https://oauth2.googleapis.com/token';
  const userinfoEndpoint =
    process.env.AGENTVAULT_GOOGLE_USERINFO_URL?.trim() || 'https://openidconnect.googleapis.com/v1/userinfo';

  const bodyParams = new URLSearchParams({
    code: input.code,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
  });

  const tokenResp = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: bodyParams.toString(),
  });
  const tokenJson = (await tokenResp.json().catch(() => ({}))) as {
    access_token?: string;
    error?: string;
    error_description?: string;
  };
  if (!tokenResp.ok || !tokenJson.access_token) {
    return {
      ok: false as const,
      status: 401,
      error: 'OAUTH_EXCHANGE_FAILED',
      message: 'Unable to complete Google sign-in. Please try again.',
    };
  }

  const userResp = await fetch(userinfoEndpoint, {
    headers: { Authorization: `Bearer ${tokenJson.access_token}` },
  });
  const profile = (await userResp.json().catch(() => ({}))) as {
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
  };
  if (!userResp.ok || !profile.email || !profile.sub) {
    return {
      ok: false as const,
      status: 401,
      error: 'OAUTH_USERINFO_FAILED',
      message: 'Could not read your verified Google email profile.',
    };
  }

  const userRow = syncExternalUserIntoLocalDb(db, {
    supabaseUserId: `google:${profile.sub}`,
    email: profile.email,
    displayName: profile.name?.trim() || profile.email.split('@')[0],
    emailVerified: profile.email_verified !== false,
    authProvider: 'google',
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: 'google',
    rememberMe: true,
    mfaVerified: false,
    ipAddress: input.ipAddress,
    userAgent: input.userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: sessionRes.owner.auth_user_id,
    email_or_target: sessionRes.owner.email,
    event_type: 'GOOGLE_SIGNIN',
    outcome: 'SUCCESS',
    ip_address: input.ipAddress,
    detail: 'Signed in to AgentVault with Google.',
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}

export async function finalizeSupabaseAccessTokenLogin(
  db: DatabaseSync,
  accessToken: string,
  providerHint: string,
  ipAddress?: string | null,
  userAgent?: string | null
) {
  const supabase = createSupabaseAnonClient();
  if (!supabase) {
    return {
      ok: false as const,
      status: 503,
      error: 'AUTH_NOT_CONFIGURED',
      message: 'Sign-in session verification is currently unavailable.',
    };
  }
  const userRes = await supabase.auth.getUser(accessToken);
  if (userRes.error || !userRes.data.user) {
    return {
      ok: false as const,
      status: 401,
      error: 'INVALID_SESSION_TOKEN',
      message: 'Sign-in link or session token is invalid or has expired.',
    };
  }
  const sbUser = userRes.data.user;
  const email = sbUser.email ?? `${sbUser.id}@oauth.agentvault.local`;
  const displayName = String(
    sbUser.user_metadata?.full_name ??
      sbUser.user_metadata?.name ??
      sbUser.user_metadata?.user_name ??
      email.split('@')[0]
  );

  const userRow = syncExternalUserIntoLocalDb(db, {
    supabaseUserId: sbUser.id,
    email,
    displayName,
    emailVerified: Boolean(sbUser.email_confirmed_at),
    phone: sbUser.phone ?? null,
    phoneVerified: Boolean(sbUser.phone_confirmed_at),
    authProvider: providerHint || String(sbUser.app_metadata?.provider ?? 'email_otp'),
  });

  const sessionRes = createOwnerSession(db, userRow, {
    authMethod: providerHint || String(sbUser.app_metadata?.provider ?? 'email_otp'),
    rememberMe: true,
    mfaVerified: false,
    ipAddress,
    userAgent,
  });

  recordAuthSecurityEvent(db, {
    user_id: sessionRes.owner.auth_user_id,
    email_or_target: sessionRes.owner.email,
    event_type: 'SOCIAL_OR_LINK_SIGNIN',
    outcome: 'SUCCESS',
    ip_address: ipAddress,
    detail: 'Signed in to AgentVault.',
  });

  return { ok: true as const, ...sessionRes, mfa_required: Number(userRow.mfa_enabled ?? 0) === 1 };
}
