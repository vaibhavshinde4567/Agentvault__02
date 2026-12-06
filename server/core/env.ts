const KNOWN_PLACEHOLDER_PATTERNS = [
  /^MY_GEMINI_API_KEY$/i,
  /^MY_APP_URL$/i,
  /^REPLACE_WITH_/i,
  /^YOUR_SUPABASE_/i,
  /^YOUR_GOOGLE_/i,
  /^YOUR_GEMINI_/i,
  /^CHANGEME$/i,
];

export function isPlaceholderEnvValue(raw: string | undefined | null): boolean {
  if (!raw) return false;
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) return false;
  return KNOWN_PLACEHOLDER_PATTERNS.some((re) => re.test(trimmed));
}

export function getCleanEnv(name: string): string {
  const raw = process.env[name];
  if (!raw) return '';
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed || isPlaceholderEnvValue(trimmed)) {
    return '';
  }
  return trimmed;
}

function isLocalOrigin(urlStr: string): boolean {
  try {
    const host = new URL(urlStr).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0';
  } catch {
    return false;
  }
}

export function getEffectiveAppUrl(requestOrigin?: string): string {
  const configured = getCleanEnv('APP_URL');
  const validConfigured = configured && /^https?:\/\//i.test(configured) ? configured.replace(/\/+$/, '') : '';
  const validRequest = requestOrigin && /^https?:\/\//i.test(requestOrigin) ? requestOrigin.replace(/\/+$/, '') : '';

  if (validRequest && (!validConfigured || (isLocalOrigin(validConfigured) && !isLocalOrigin(validRequest)))) {
    return validRequest;
  }
  if (validRequest && validConfigured && isLocalOrigin(validConfigured) && isLocalOrigin(validRequest)) {
    return validRequest;
  }
  if (validConfigured) {
    return validConfigured;
  }
  if (validRequest) {
    return validRequest;
  }
  return 'http://localhost:3000';
}

export function getGoogleOAuthCredentials(): { clientId: string; clientSecret: string } {
  const clientId = getCleanEnv('GOOGLE_OAUTH_CLIENT_ID');
  const clientSecret = getCleanEnv('GOOGLE_OAUTH_CLIENT_SECRET');
  return { clientId, clientSecret };
}

export interface RuntimeEnvValidation {
  ok: boolean;
  nodeVersion: string;
  isProduction: boolean;
  warnings: string[];
  fatalErrors: string[];
  vaultConfigured: boolean;
}

export function checkMinimumNodeVersion(): { ok: boolean; version: string; message?: string } {
  const version = process.versions.node || '0.0.0';
  const [majorStr, minorStr] = version.split('.');
  const major = Number(majorStr || 0);
  const minor = Number(minorStr || 0);
  if (major < 22 || (major === 22 && minor < 18)) {
    return {
      ok: false,
      version,
      message: `AgentVault requires Node.js >= 22.18.0 (found v${version}) for native TypeScript execution and node:sqlite.`,
    };
  }
  return { ok: true, version };
}

export function validateRuntimeEnv(): RuntimeEnvValidation {
  const nodeCheck = checkMinimumNodeVersion();
  const isProduction = process.env.NODE_ENV === 'production';
  const warnings: string[] = [];
  const fatalErrors: string[] = [];

  if (!nodeCheck.ok && nodeCheck.message) {
    fatalErrors.push(nodeCheck.message);
  }

  for (const key of [
    'GEMINI_API_KEY',
    'APP_URL',
    'SESSION_SECRET',
    'AGENTVAULT_VAULT_KEY',
    'CRON_SECRET',
    'SUPABASE_URL',
    'SUPABASE_ANON_KEY',
    'SUPABASE_SERVICE_ROLE_KEY',
  ]) {
    if (isPlaceholderEnvValue(process.env[key])) {
      warnings.push(`${key} contains an unreplaced template placeholder and has been ignored.`);
    }
  }

  const sessionSecret = getCleanEnv('SESSION_SECRET');
  const vaultSecret = getCleanEnv('AGENTVAULT_VAULT_KEY');
  const hasServiceRoleFallback = Boolean(getCleanEnv('SUPABASE_SERVICE_ROLE_KEY'));
  const strictProdEnv = getCleanEnv('AGENTVAULT_STRICT_PROD_ENV').toLowerCase() === 'true';

  if (isProduction) {
    if (!sessionSecret || sessionSecret.length < 32) {
      if (strictProdEnv) {
        fatalErrors.push(
          'SESSION_SECRET is required in production when AGENTVAULT_STRICT_PROD_ENV=true and must be at least 32 characters.'
        );
      } else if (!hasServiceRoleFallback) {
        warnings.push(
          'SESSION_SECRET is unset or shorter than 32 characters in production; using an ephemeral per-instance random secret (sessions reset on restart). Set SESSION_SECRET in Secrets.'
        );
      } else {
        warnings.push(
          'SESSION_SECRET is unset or shorter than 32 characters in production; deriving deterministic signing key from SUPABASE_SERVICE_ROLE_KEY. Set SESSION_SECRET explicitly for key separation.'
        );
      }
    }
    if (!vaultSecret || vaultSecret.length < 32) {
      warnings.push(
        'AGENTVAULT_VAULT_KEY is missing or shorter than 32 characters in production; Personal Vault encryption refuses to run until configured (fail-closed).'
      );
    }
  } else if (!sessionSecret || sessionSecret.length < 16) {
    warnings.push(
      hasServiceRoleFallback
        ? 'SESSION_SECRET is unset; using deterministic key derived from SUPABASE_SERVICE_ROLE_KEY.'
        : 'SESSION_SECRET is unset; using an ephemeral per-boot dev secret (sessions reset on server restart).'
    );
  }

  const vaultConfigured = isProduction ? vaultSecret.length >= 32 : true;

  return {
    ok: fatalErrors.length === 0,
    nodeVersion: nodeCheck.version,
    isProduction,
    warnings,
    fatalErrors,
    vaultConfigured,
  };
}
