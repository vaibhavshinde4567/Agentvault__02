import { useState } from 'react';
import { Check, ChevronDown, Copy, ExternalLink } from 'lucide-react';
import type { AuthCapabilitiesReport, AuthPageId, OwnerProfile } from '../../types/agentvault';
import { OtpSignInPanel } from './AuthOtpMfaPages';

export function GoogleLogoIcon() {
  return (
    <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#EA4335"
        d="M12 5.04c1.64 0 3.12.56 4.28 1.66l3.2-3.2C17.53 1.69 14.97.6 12 .6 7.42.6 3.47 3.23 1.54 7.06l3.73 2.9C6.15 7.26 8.84 5.04 12 5.04z"
      />
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.55-.2-2.27H12v4.51h6.45c-.28 1.49-1.12 2.75-2.38 3.6l3.67 2.85c2.14-1.97 3.75-4.88 3.75-8.69z"
      />
      <path
        fill="#FBBC05"
        d="M5.27 14.04A7.13 7.13 0 0 1 4.9 12c0-.71.13-1.4.37-2.04l-3.73-2.9A11.37 11.37 0 0 0 .6 12c0 1.84.44 3.58 1.24 5.14l3.43-3.1z"
      />
      <path
        fill="#34A853"
        d="M12 23.4c3.24 0 5.96-1.07 7.95-2.91l-3.67-2.85c-1.08.72-2.46 1.15-4.28 1.15-3.16 0-5.85-2.22-6.73-5.15l-3.43 3.1C3.78 20.77 7.6 23.4 12 23.4z"
      />
    </svg>
  );
}

interface CredentialsPageProps {
  capabilities: AuthCapabilitiesReport | null;
  onNavigate?: (page: AuthPageId) => void;
  onAuthenticated: (
    owner: OwnerProfile,
    token: string,
    opts?: { mfaRequired?: boolean; summaryMessage?: string; emailVerificationSent?: boolean }
  ) => void;
  onLaunchGoogle: () => Promise<void>;
  googleBusy: boolean;
  googleFallbackUrl?: string | null;
}

function GoogleButtonBlock({
  capabilities,
  googleBusy,
  googleFallbackUrl,
  label,
  onLaunchGoogle,
}: {
  capabilities: AuthCapabilitiesReport | null;
  googleBusy: boolean;
  googleFallbackUrl?: string | null;
  label: string;
  onLaunchGoogle: () => Promise<void>;
}) {
  const [showSetupDetails, setShowSetupDetails] = useState(false);
  const [copiedUri, setCopiedUri] = useState(false);
  const [showRedirectHelp, setShowRedirectHelp] = useState(false);
  const googleCap = capabilities?.methods.google_oauth;
  const configured = googleCap ? googleCap.operational : true;

  if (googleCap && !configured) {
    return (
      <div className="rounded-md border border-slate-800 bg-[#070B14] px-3.5 py-2.5 space-y-2">
        <div className="flex items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-slate-400">
            <GoogleLogoIcon />
            <span>Google Sign-In is not configured</span>
          </div>
          <button
            type="button"
            onClick={() => setShowSetupDetails((prev) => !prev)}
            className="inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white"
          >
            <span>Details</span>
            <ChevronDown className={`w-3 h-3 transition-transform ${showSetupDetails ? 'rotate-180' : ''}`} aria-hidden="true" />
          </button>
        </div>
        {showSetupDetails && (
          <div className="border-t border-slate-800/80 pt-2 text-[11px] text-slate-400 space-y-1.5">
            <p>{googleCap.reason}</p>
            {googleCap.setup_steps?.map((step, i) => (
              <p key={i} className="text-slate-500">
                {i + 1}. {step}
              </p>
            ))}
          </div>
        )}
      </div>
    );
  }

  const activeRedirectUri =
    capabilities?.google_oauth_mode === 'supabase_oauth'
      ? capabilities?.callback_urls.supabase_oauth_callback
      : capabilities?.callback_urls.app_oauth_callback;

  const copyRedirectUri = () => {
    if (!activeRedirectUri || !navigator.clipboard) return;
    void navigator.clipboard.writeText(activeRedirectUri);
    setCopiedUri(true);
    window.setTimeout(() => setCopiedUri(false), 1800);
  };

  return (
    <div className="space-y-2">
      <button
        type="button"
        disabled={googleBusy}
        onClick={() => void onLaunchGoogle()}
        className="w-full min-h-[44px] inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-xs font-medium rounded-md border border-slate-700 bg-[#070B14] text-slate-100 hover:border-slate-500 hover:bg-[#0D1424] disabled:opacity-60 transition-colors whitespace-nowrap"
      >
        <GoogleLogoIcon />
        <span>{googleBusy ? 'Waiting for Google Sign-In...' : label}</span>
      </button>

      {googleFallbackUrl && (
        <div className="rounded-md border border-cyan-500/40 bg-cyan-950/30 p-3 text-xs space-y-2">
          <p className="text-cyan-100">
            Embedded browser blocked the pop-up. Continue Google Sign-In in a new tab — this page will complete automatically once authorized:
          </p>
          <a
            href={googleFallbackUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-blue-600 text-white font-semibold hover:bg-blue-500"
          >
            <span>Open Google Sign-In in New Tab</span>
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
          </a>
        </div>
      )}

      {activeRedirectUri && (
        <div className="flex flex-col items-end">
          <button
            type="button"
            onClick={() => setShowRedirectHelp((prev) => !prev)}
            className="text-[11px] text-slate-500 hover:text-slate-300 transition-colors"
          >
            {showRedirectHelp ? 'Hide Google redirect URI' : 'Need Authorized Redirect URI?'}
          </button>
          {showRedirectHelp && (
            <div className="mt-1.5 w-full rounded-md border border-slate-800 bg-[#070B14] p-2.5 text-[11px] text-slate-400 space-y-1.5">
              <p>
                Add this exact Authorized Redirect URI in Google Cloud Console for your OAuth Client ID to prevent <code className="text-slate-200">redirect_uri_mismatch</code>:
              </p>
              <div className="flex items-center justify-between gap-2 rounded bg-[#0A101F] border border-slate-800 px-2 py-1.5">
                <code className="text-[10px] font-mono text-cyan-300 break-all">{activeRedirectUri}</code>
                <button
                  type="button"
                  onClick={copyRedirectUri}
                  aria-label="Copy Google Redirect URI"
                  className="shrink-0 inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 text-[10px] text-slate-200 hover:border-cyan-500/50"
                >
                  {copiedUri ? <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
                  <span>{copiedUri ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function SignInPage({
  capabilities,
  onAuthenticated,
  onLaunchGoogle,
  googleBusy,
  googleFallbackUrl,
}: CredentialsPageProps) {
  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-100">Sign in to AgentVault</h2>
        <p className="text-xs text-slate-400 mt-1">
          Sign in or create your workspace with Google or a one-time 6-digit email verification code.
        </p>
      </div>

      <GoogleButtonBlock
        capabilities={capabilities}
        googleBusy={googleBusy}
        googleFallbackUrl={googleFallbackUrl}
        label="Continue with Google"
        onLaunchGoogle={onLaunchGoogle}
      />

      <div className="relative flex items-center py-0.5">
        <div className="flex-grow border-t border-slate-800" />
        <span className="shrink-0 px-3 text-[11px] text-slate-500">or continue with Email OTP</span>
        <div className="flex-grow border-t border-slate-800" />
      </div>

      <OtpSignInPanel capabilities={capabilities} onAuthenticated={onAuthenticated} />
    </div>
  );
}
