import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { getCleanEnv, getEffectiveAppUrl, getGoogleOAuthCredentials } from '../core/env.ts';
import { getFreeDeliveryConfig } from './freeDeliveryService.ts';

export type MethodCapabilityStatus =
  | 'operational'
  | 'requires_credentials'
  | 'requires_provider_config'
  | 'disabled';

export type GoogleOAuthMode = 'direct_google' | 'supabase_oauth' | 'disabled';

export interface AuthMethodCapability {
  id:
    | 'email_password'
    | 'email_otp'
    | 'phone_otp'
    | 'google_oauth'
    | 'github_oauth'
    | 'password_reset'
    | 'email_verification'
    | 'totp_mfa'
    | 'judge_demo';
  label: string;
  provider: string;
  status: MethodCapabilityStatus;
  operational: boolean;
  reason: string;
  missing_env?: string[];
  setup_steps?: string[];
}

export interface AuthCapabilitiesReport {
  supabase_url: string;
  supabase_auth_configured: boolean;
  supabase_service_role_configured: boolean;
  supabase_reachable: boolean;
  supabase_key_invalid?: boolean;
  active_auth_backend: 'supabase_auth_and_sqlite' | 'standalone_sqlite_with_totp';
  google_oauth_mode: GoogleOAuthMode;
  app_url: string;
  callback_urls: {
    app_oauth_callback: string;
    supabase_oauth_callback: string;
  };
  free_otp: {
    email_otp_free_ready: boolean;
    mobile_linked_email_otp_ready: boolean;
    email_delivery_engine: 'resend' | 'smtp' | 'supabase_email' | 'dev_mailbox' | 'unconfigured';
    free_sms_gateway_ready: boolean;
    free_sms_engine: 'free_sms_webhook' | 'textbelt' | 'supabase_phone' | 'none';
  };
  sms_provider: {
    configured: boolean;
    selected_provider: string | null;
    supported_providers: string[];
    detail: string;
  };
  methods: Record<AuthMethodCapability['id'], AuthMethodCapability>;
  checked_at: string;
}

const SUPPORTED_FREE_SMS_PROVIDERS = [
  'Mobile-Linked Free Email OTP ($0)',
  'Free Android SMS Gateway (FREE_SMS_WEBHOOK_URL)',
  'Supabase Free Test Phone Numbers',
  'Textbelt Free Daily SMS (TEXTBELT_API_KEY=textbelt)',
];

export function isDevMailboxEnabled(): boolean {
  if (process.env.NODE_ENV === 'production') {
    return false;
  }
  const flag = getCleanEnv('DEV_MAILBOX_ENABLED').toLowerCase();
  return flag !== 'false' && flag !== '0';
}

export function getSupabaseConfig() {
  const url = getCleanEnv('SUPABASE_URL').replace(/\/+$/, '');
  const hasExplicitUrl = Boolean(url);
  const anonKey = getCleanEnv('SUPABASE_ANON_KEY');
  const serviceRoleKey = getCleanEnv('SUPABASE_SERVICE_ROLE_KEY');
  const appUrl = getEffectiveAppUrl();
  return {
    url,
    hasExplicitUrl,
    anonKey,
    serviceRoleKey,
    appUrl,
    configured: Boolean(url && anonKey),
  };
}

export function resolveGoogleOAuthMode(opts?: {
  supabaseGoogleEnabled?: boolean;
}): GoogleOAuthMode {
  const { clientId, clientSecret } = getGoogleOAuthCredentials();
  if (clientId && clientSecret) {
    return 'direct_google';
  }
  if (opts?.supabaseGoogleEnabled) {
    return 'supabase_oauth';
  }
  return 'disabled';
}

export function createSupabaseAnonClient(): SupabaseClient | null {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) return null;
  return createClient(cfg.url, cfg.anonKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

export function createSupabaseAdminClient(): SupabaseClient | null {
  const cfg = getSupabaseConfig();
  if (!cfg.url || !cfg.serviceRoleKey) return null;
  return createClient(cfg.url, cfg.serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

interface SupabaseAuthSettingsResponse {
  external?: {
    email?: boolean;
    phone?: boolean;
    google?: boolean;
    github?: boolean;
  };
  disable_signup?: boolean;
  mailer_autoconfirm?: boolean;
  phone_autoconfirm?: boolean;
}

async function fetchSupabaseAuthSettings(url: string, anonKey: string): Promise<{
  reachable: boolean;
  keyInvalid: boolean;
  settings: SupabaseAuthSettingsResponse | null;
}> {
  if (!url || !anonKey) {
    return { reachable: false, keyInvalid: false, settings: null };
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const resp = await fetch(`${url}/auth/v1/settings`, {
      method: 'GET',
      headers: { apikey: anonKey },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (resp.status === 401 || resp.status === 403) {
      return { reachable: false, keyInvalid: true, settings: null };
    }
    if (!resp.ok) {
      return { reachable: false, keyInvalid: false, settings: null };
    }
    const settings = (await resp.json()) as SupabaseAuthSettingsResponse;
    return { reachable: true, keyInvalid: false, settings };
  } catch {
    return { reachable: false, keyInvalid: false, settings: null };
  }
}

export async function getAuthCapabilities(requestOrigin?: string): Promise<AuthCapabilitiesReport> {
  const cfg = getSupabaseConfig();
  const freeCfg = getFreeDeliveryConfig();
  const effectiveAppUrl = getEffectiveAppUrl(requestOrigin);
  const appCallback = `${effectiveAppUrl}/auth/callback`;
  const supabaseCallback = cfg.url ? `${cfg.url}/auth/v1/callback` : 'https://<your-project-ref>.supabase.co/auth/v1/callback';

  const { reachable, keyInvalid, settings } = await fetchSupabaseAuthSettings(cfg.url, cfg.anonKey);

  const supabasePhoneEnabled = Boolean(cfg.configured && reachable && settings?.external?.phone);
  const directFreeSmsReady = freeCfg.directFreeSmsConfigured;
  const smsConfigured = Boolean(directFreeSmsReady || supabasePhoneEnabled);

  const freeSmsEngine: AuthCapabilitiesReport['free_otp']['free_sms_engine'] = freeCfg.webhookSmsConfigured
    ? 'free_sms_webhook'
    : freeCfg.textbeltConfigured
      ? 'textbelt'
      : supabasePhoneEnabled
        ? 'supabase_phone'
        : 'none';

  const selectedSmsLabel =
    freeSmsEngine === 'free_sms_webhook'
      ? 'Free Android SMS Gateway (Webhook)'
      : freeSmsEngine === 'textbelt'
        ? 'Textbelt Free SMS'
        : supabasePhoneEnabled
          ? 'Supabase Free Phone Auth'
          : null;

  const supabaseGoogleEnabled = Boolean(cfg.configured && reachable && settings?.external?.google);
  const googleOAuthMode = resolveGoogleOAuthMode({ supabaseGoogleEnabled });
  const googleOperational = googleOAuthMode !== 'disabled';

  const githubDirect = Boolean(getCleanEnv('GITHUB_OAUTH_CLIENT_ID') && getCleanEnv('GITHUB_OAUTH_CLIENT_SECRET'));
  const supabaseGithubEnabled = Boolean(cfg.configured && reachable && settings?.external?.github);

  const emailDeliveryViaSupabase = Boolean(cfg.configured && reachable && settings?.external?.email !== false);
  const devMailboxActive = isDevMailboxEnabled();
  const emailOtpOperational = Boolean(freeCfg.directEmailConfigured || emailDeliveryViaSupabase || devMailboxActive);
  const emailDeliveryEngine: AuthCapabilitiesReport['free_otp']['email_delivery_engine'] = freeCfg.resendConfigured
    ? 'resend'
    : freeCfg.smtpConfigured
      ? 'smtp'
      : emailDeliveryViaSupabase
        ? 'supabase_email'
        : devMailboxActive
          ? 'dev_mailbox'
          : 'unconfigured';

  const emailVerificationOperational = Boolean(
    freeCfg.directEmailConfigured || emailDeliveryViaSupabase || devMailboxActive
  );

  const missingSupabaseEnv: string[] = [];
  if (!cfg.hasExplicitUrl) missingSupabaseEnv.push('SUPABASE_URL');
  if (!cfg.anonKey || keyInvalid) missingSupabaseEnv.push('SUPABASE_ANON_KEY');

  return {
    supabase_url: cfg.url,
    supabase_auth_configured: cfg.configured && !keyInvalid,
    supabase_service_role_configured: Boolean(cfg.serviceRoleKey),
    supabase_reachable: reachable,
    supabase_key_invalid: keyInvalid,
    active_auth_backend: cfg.configured && reachable ? 'supabase_auth_and_sqlite' : 'standalone_sqlite_with_totp',
    google_oauth_mode: googleOAuthMode,
    app_url: effectiveAppUrl,
    callback_urls: {
      app_oauth_callback: appCallback,
      supabase_oauth_callback: supabaseCallback,
    },
    free_otp: {
      email_otp_free_ready: emailOtpOperational,
      mobile_linked_email_otp_ready: emailOtpOperational,
      email_delivery_engine: emailDeliveryEngine,
      free_sms_gateway_ready: smsConfigured,
      free_sms_engine: freeSmsEngine,
    },
    sms_provider: {
      configured: smsConfigured,
      selected_provider: selectedSmsLabel,
      supported_providers: SUPPORTED_FREE_SMS_PROVIDERS,
      detail: smsConfigured
        ? `Free SMS OTP active via ${selectedSmsLabel} (zero paid Twilio required).`
        : 'Direct SMS requires a free SMS gateway (FREE_SMS_WEBHOOK_URL, TEXTBELT_API_KEY, or Supabase Phone Auth).',
    },
    methods: {
      email_password: {
        id: 'email_password',
        label: 'Email & Password (Disabled)',
        provider: 'Disabled by security policy',
        status: 'disabled',
        operational: false,
        reason: 'Password login and registration are disabled. Sign in with Google OAuth or a 6-digit Email OTP.',
      },
      email_otp: {
        id: 'email_otp',
        label: 'Email OTP',
        provider:
          emailDeliveryEngine === 'resend'
            ? 'Resend Email OTP (6-digit)'
            : emailDeliveryEngine === 'smtp'
              ? 'SMTP Email OTP (6-digit)'
              : emailDeliveryEngine === 'supabase_email'
                ? 'Supabase Email OTP'
                : emailDeliveryEngine === 'dev_mailbox'
                  ? 'Local Dev Mail Sink (non-production)'
                  : 'Email OTP (Unconfigured)',
        status: emailOtpOperational ? 'operational' : 'requires_credentials',
        operational: emailOtpOperational,
        reason:
          emailDeliveryEngine === 'smtp' || emailDeliveryEngine === 'resend'
            ? `Operational via ${emailDeliveryEngine.toUpperCase()} 6-digit single-use OTPs.`
            : emailDeliveryEngine === 'supabase_email'
              ? 'Operational via Supabase Auth Email OTP.'
              : emailDeliveryEngine === 'dev_mailbox'
                ? 'Operational locally via non-production Dev Mail Sink (/v1/dev/mailbox). Configure SMTP or Resend for real email delivery.'
                : 'Requires SMTP (SMTP_HOST, SMTP_USER, SMTP_PASS), RESEND_API_KEY, or Supabase Auth.',
        missing_env: emailOtpOperational ? [] : ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS'],
        setup_steps: [
          'For free 6-digit Email OTPs: set SMTP_HOST=smtp.gmail.com, SMTP_PORT=465, SMTP_USER, and a Gmail App Password in SMTP_PASS (or set RESEND_API_KEY).',
          'Or configure Supabase Auth Email in your own Supabase project.',
        ],
      },
      phone_otp: {
        id: 'phone_otp',
        label: 'Mobile SMS OTP',
        provider: selectedSmsLabel ?? 'Not configured',
        status: smsConfigured ? 'operational' : 'requires_provider_config',
        operational: smsConfigured,
        reason: smsConfigured
          ? `Operational via ${selectedSmsLabel}.`
          : 'Not configured. Set FREE_SMS_WEBHOOK_URL, TEXTBELT_API_KEY, or Supabase Phone Auth.',
        missing_env: smsConfigured ? [] : ['FREE_SMS_WEBHOOK_URL'],
      },
      google_oauth: {
        id: 'google_oauth',
        label: 'Google OAuth',
        provider:
          googleOAuthMode === 'direct_google'
            ? 'Google OAuth 2.0 (Direct Server Mode)'
            : googleOAuthMode === 'supabase_oauth'
              ? 'Supabase Google OAuth (Managed Mode)'
              : 'Not configured',
        status: googleOperational ? 'operational' : 'requires_credentials',
        operational: googleOperational,
        reason:
          googleOAuthMode === 'direct_google'
            ? `Authoritative Direct Google OAuth active (callback: ${appCallback}).`
            : googleOAuthMode === 'supabase_oauth'
              ? `Authoritative Supabase-managed Google OAuth active (Google callback: ${supabaseCallback}, app callback: ${appCallback}).`
              : 'Google Sign-In is disabled until you configure GOOGLE_OAUTH_CLIENT_ID & GOOGLE_OAUTH_CLIENT_SECRET (direct mode) OR enable Google in your Supabase Auth project.',
        missing_env: googleOperational
          ? []
          : ['GOOGLE_OAUTH_CLIENT_ID', 'GOOGLE_OAUTH_CLIENT_SECRET'],
        setup_steps: [
          'Option A (Direct Google OAuth — recommended for standalone local/Node deployments): Create a Web OAuth 2.0 Client in Google Cloud Console, add Authorized JavaScript Origin ' +
            effectiveAppUrl +
            ', and add Authorized Redirect URI ' +
            appCallback +
            '. Set GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET in .env.',
          'Option B (Supabase-Managed OAuth): Leave GOOGLE_OAUTH_* blank, configure your own SUPABASE_URL + SUPABASE_ANON_KEY, add ' +
            supabaseCallback +
            ' in Google Cloud Console, enable Google under Supabase Authentication -> Providers, and add ' +
            appCallback +
            ' to Supabase Redirect URLs.',
          'Note: Google blocks OAuth inside embedded iframes (disallowed_useragent); open AgentVault directly in a normal browser tab when signing in with Google.',
        ],
      },
      github_oauth: {
        id: 'github_oauth',
        label: 'GitHub OAuth',
        provider: supabaseGithubEnabled ? 'Supabase GitHub OAuth' : githubDirect ? 'GitHub OAuth' : 'Not configured',
        status: supabaseGithubEnabled || githubDirect ? 'operational' : 'requires_credentials',
        operational: supabaseGithubEnabled || githubDirect,
        reason:
          supabaseGithubEnabled || githubDirect
            ? 'GitHub OAuth callback configured.'
            : 'Requires GitHub OAuth Client ID & Secret.',
        missing_env:
          supabaseGithubEnabled || githubDirect
            ? []
            : ['GITHUB_OAUTH_CLIENT_ID', 'GITHUB_OAUTH_CLIENT_SECRET'],
      },
      password_reset: {
        id: 'password_reset',
        label: 'Password Reset (Disabled)',
        provider: 'Disabled by security policy',
        status: 'disabled',
        operational: false,
        reason: 'Passwordless mode is active; use Google OAuth or 6-digit Email OTP to sign in.',
      },
      email_verification: {
        id: 'email_verification',
        label: 'Email Verification',
        provider: emailDeliveryViaSupabase
          ? 'Supabase Verification Email'
          : freeCfg.directEmailConfigured
            ? 'Direct Email Verification'
            : devMailboxActive
              ? 'Local Dev Mail Sink'
              : 'Not configured',
        status: emailVerificationOperational ? 'operational' : 'requires_credentials',
        operational: emailVerificationOperational,
        reason: emailVerificationOperational
          ? 'Email verification dispatch ready.'
          : 'Requires SMTP, Resend, or Supabase Auth.',
        missing_env: emailVerificationOperational ? [] : [...missingSupabaseEnv, 'SMTP_HOST'],
      },
      totp_mfa: {
        id: 'totp_mfa',
        label: 'Authenticator App MFA (TOTP)',
        provider: cfg.configured && reachable ? 'RFC 6238 TOTP + Supabase' : 'RFC 6238 TOTP (Server Cryptographic Engine)',
        status: 'operational',
        operational: true,
        reason: 'Operational with QR provisioning, 6-digit TOTP codes, replay protection, and single-use recovery codes.',
      },
      judge_demo: {
        id: 'judge_demo',
        label: 'Isolated Demo Sandbox',
        provider: 'AgentVault Demo Sandbox (Isolated)',
        status: 'operational',
        operational: true,
        reason: '1-click isolated evaluation workspace (usr_alex), strictly separated from registered user accounts.',
      },
    },
    checked_at: new Date().toISOString(),
  };
}
