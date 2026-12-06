import { useEffect, useState, type FormEvent } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  MailCheck,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api, setOwnerToken } from '../../api/client';
import type { AuthCapabilitiesReport, AuthPageId, OwnerProfile } from '../../types/agentvault';

interface OtpMfaProps {
  capabilities: AuthCapabilitiesReport | null;
  pendingOwner: OwnerProfile | null;
  successSummary?: string | null;
  emailVerificationSent?: boolean;
  onNavigate: (page: AuthPageId) => void;
  onAuthenticated: (
    owner: OwnerProfile,
    token: string,
    opts?: { mfaRequired?: boolean; summaryMessage?: string; emailVerificationSent?: boolean }
  ) => void;
  onEnterConsole: () => void;
  onSignOut: () => Promise<void>;
}

function formatSecondsMmSs(totalSec: number): string {
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export function OtpSignInPanel({
  capabilities,
  onAuthenticated,
}: {
  capabilities?: AuthCapabilitiesReport | null;
  onAuthenticated: OtpMfaProps['onAuthenticated'];
}) {
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [codeSent, setCodeSent] = useState(false);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [expiresCountdown, setExpiresCountdown] = useState(0);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const devMailboxActive = capabilities?.free_otp?.email_delivery_engine === 'dev_mailbox';

  useEffect(() => {
    if (resendCooldown <= 0 && expiresCountdown <= 0) return;
    const id = window.setInterval(() => {
      setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0));
      setExpiresCountdown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(id);
  }, [resendCooldown, expiresCountdown]);

  const handleSendCode = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    const trimmed = email.trim();
    if (!trimmed) return;

    setBusy(true);
    try {
      const res = await api.sendEmailOtp(trimmed);
      setCodeSent(true);
      setResendCooldown(res.cooldown_seconds || 60);
      setExpiresCountdown(res.expires_in_seconds || 600);
      setStatusMsg(res.message || 'Verification code sent from AgentVault. Check your inbox.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to send verification code right now.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyCode = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (codeSent && expiresCountdown <= 0) {
      setErrorMsg('This verification code has expired. Please request a new code.');
      return;
    }
    setBusy(true);
    try {
      const res = await api.verifyEmailOtp(email.trim(), otpCode.trim(), rememberMe, displayName.trim() || undefined);
      setOwnerToken(res.access_token);
      onAuthenticated(res.owner, res.access_token, {
        mfaRequired: Boolean(res.mfa_required),
        summaryMessage: `Signed in to AgentVault as ${res.owner.display_name}.`,
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Invalid or expired verification code.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      {statusMsg && (
        <div role="status" className="px-3.5 py-2.5 rounded-md bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200 space-y-1">
          <div>{statusMsg}</div>
          {devMailboxActive && (
            <div className="text-[11px] text-emerald-300/90">
              Local dev mailbox active: inspect the issued code at <span className="font-mono">/v1/dev/mailbox</span>.
            </div>
          )}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="px-3.5 py-2.5 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      <form onSubmit={handleSendCode} className="space-y-3">
        <div>
          <label htmlFor="otp-identifier" className="block text-xs font-medium text-slate-300 mb-1.5">
            Email Address
          </label>
          <input
            id="otp-identifier"
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="name@company.com"
            className="w-full px-3 py-2.5 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <p className="text-[11px] text-slate-500 mt-1">
            Enter your email to sign in or create a new AgentVault workspace with a 6-digit code.
          </p>
        </div>

        <button
          type="submit"
          disabled={busy || resendCooldown > 0}
          aria-busy={busy}
          className="w-full min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 transition-colors ops-focus-glow whitespace-nowrap"
        >
          <MailCheck className="w-3.5 h-3.5" aria-hidden="true" />
          <span>
            {busy
              ? 'Sending Code...'
              : resendCooldown > 0
                ? `Resend Code in ${resendCooldown}s`
                : codeSent
                  ? 'Resend Verification Code'
                  : 'Send 6-Digit Email Code'}
          </span>
        </button>
      </form>

      <form onSubmit={handleVerifyCode} className="border-t border-slate-800 pt-4 space-y-3">
        <div className="flex items-center justify-between text-xs">
          <label htmlFor="otp-code-input" className="font-medium text-slate-300">
            6-Digit Verification Code
          </label>
          {codeSent && (
            <span
              className={`inline-flex items-center gap-1 font-mono text-[11px] tabular-nums ${
                expiresCountdown > 0 ? 'text-cyan-300' : 'text-rose-400'
              }`}
            >
              <Clock className="w-3 h-3" aria-hidden="true" />
              {expiresCountdown > 0 ? `Expires in ${formatSecondsMmSs(expiresCountdown)}` : 'Code expired'}
            </span>
          )}
        </div>
        <input
          id="otp-code-input"
          type="text"
          inputMode="numeric"
          maxLength={6}
          required
          value={otpCode}
          onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
          placeholder="000000"
          className="w-full px-3 py-2.5 text-sm font-mono tracking-[0.35em] text-center border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
        />

        <div>
          <label htmlFor="otp-display-name" className="block text-[11px] font-medium text-slate-400 mb-1">
            Your Name (optional for new accounts)
          </label>
          <input
            id="otp-display-name"
            type="text"
            autoComplete="name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Maya Lin"
            className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={rememberMe}
            onChange={(e) => setRememberMe(e.target.checked)}
            className="rounded border-slate-600 bg-[#070B14]"
          />
          <span>Keep me signed in</span>
        </label>

        <button
          type="submit"
          disabled={busy || otpCode.length !== 6}
          className="w-full min-h-[42px] px-4 py-2.5 text-xs font-medium text-slate-100 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap"
        >
          Verify &amp; Sign In
        </button>
      </form>
    </div>
  );
}

export function MfaVerificationPage({
  pendingOwner,
  onNavigate,
  onAuthenticated,
}: Pick<OtpMfaProps, 'pendingOwner' | 'onNavigate' | 'onAuthenticated'>) {
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await api.verifyMfaChallenge(code.trim());
      setOwnerToken(res.access_token);
      onAuthenticated(res.owner, res.access_token, {
        mfaRequired: false,
        summaryMessage: res.used_recovery_code
          ? 'Signed in using a single-use recovery code.'
          : 'Two-step verification completed.',
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Invalid verification code.');
    } finally {
      setSubmitting(false);
    }
  };

  if (!pendingOwner) {
    return (
      <div className="space-y-4">
        <h2 className="text-xl font-semibold text-slate-100">Two-Step Verification</h2>
        <p className="text-xs text-slate-400 leading-relaxed">
          Sign in to your AgentVault account first to complete two-step verification.
        </p>
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500"
        >
          Back to Sign In
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-100">Two-Step Verification</h2>
        <p className="text-xs text-slate-400 mt-1">
          Enter the 6-digit code from your authenticator app or a single-use recovery code for{' '}
          <span className="font-mono text-cyan-300">{pendingOwner.email}</span>.
        </p>
      </div>

      {errorMsg && (
        <div role="alert" className="px-3.5 py-2.5 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200 flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="mfa-page-code" className="block text-xs font-medium text-slate-300 mb-1.5">
            Authenticator or Recovery Code
          </label>
          <input
            id="mfa-page-code"
            type="text"
            required
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="123456 or ABCD-1234"
            className="w-full px-3 py-2.5 text-sm font-mono tracking-widest text-center border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <button
          type="submit"
          disabled={submitting || code.trim().length < 6}
          aria-busy={submitting}
          className="w-full min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-60 transition-colors ops-focus-glow whitespace-nowrap"
        >
          <ShieldCheck className="w-4 h-4" aria-hidden="true" />
          <span>{submitting ? 'Verifying...' : 'Verify & Continue'}</span>
        </button>
      </form>

      <div className="border-t border-slate-800 pt-3 flex items-center justify-between text-xs">
        <span className="text-slate-500">Single-use recovery codes (ABCD-1234) accepted above</span>
        <button type="button" onClick={() => onNavigate('sign-in')} className="text-slate-300 hover:text-white shrink-0">
          Switch Account
        </button>
      </div>
    </div>
  );
}

export function AuthSuccessPage({
  pendingOwner,
  successSummary,
  emailVerificationSent,
  onNavigate,
  onEnterConsole,
  onSignOut,
}: Pick<
  OtpMfaProps,
  | 'pendingOwner'
  | 'successSummary'
  | 'emailVerificationSent'
  | 'onNavigate'
  | 'onEnterConsole'
  | 'onSignOut'
>) {
  if (!pendingOwner) {
    return (
      <div className="space-y-4">
        <h2 className="text-xl font-semibold text-slate-100">Signed Out</h2>
        <p className="text-xs text-slate-400">
          Sign in with Google or Email OTP to access your AgentVault workspace.
        </p>
        <button
          type="button"
          onClick={() => onNavigate('sign-in')}
          className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500"
        >
          Go to Sign In
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex items-start gap-3">
        <CheckCircle2 className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div>
          <h2 className="text-xl font-semibold text-slate-100">Welcome to AgentVault</h2>
          <p className="text-xs text-slate-300 mt-1">
            {successSummary ?? `Signed in as ${pendingOwner.display_name}.`}
          </p>
        </div>
      </div>

      {emailVerificationSent && (
        <div className="px-3.5 py-2.5 rounded-md bg-cyan-950/40 border border-cyan-500/40 text-xs text-cyan-200">
          A verification email has been sent to {pendingOwner.email}.
        </div>
      )}

      <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-4 rounded-md bg-[#070B14] border border-slate-800 text-xs">
        <div>
          <dt className="text-slate-500 text-[11px]">Name</dt>
          <dd className="text-slate-100 font-medium mt-0.5">{pendingOwner.display_name}</dd>
        </div>
        <div>
          <dt className="text-slate-500 text-[11px]">Email</dt>
          <dd className="text-slate-200 font-mono text-[11px] mt-0.5 break-all">{pendingOwner.email}</dd>
        </div>
        <div>
          <dt className="text-slate-500 text-[11px]">Role</dt>
          <dd className="text-cyan-300 font-medium capitalize mt-0.5">{pendingOwner.role}</dd>
        </div>
        <div>
          <dt className="text-slate-500 text-[11px]">Account Security</dt>
          <dd className="text-emerald-300 font-medium mt-0.5">
            {pendingOwner.mfa_enabled ? 'Two-step verification on' : 'Standard protection'}
          </dd>
        </div>
      </dl>

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={onEnterConsole}
          className="min-h-[42px] inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors ops-focus-glow whitespace-nowrap"
        >
          <span>Continue to AgentVault</span>
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          onClick={() => void onSignOut()}
          className="min-h-[42px] px-4 py-2.5 text-xs font-medium text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap"
        >
          Sign Out
        </button>
      </div>
    </div>
  );
}

interface MfaStepUpModalProps {
  open: boolean;
  ownerEmail: string;
  onClose: () => void;
  onVerified: (owner: OwnerProfile, token: string) => void;
}

export function MfaStepUpModal({ open, ownerEmail, onClose, onVerified }: MfaStepUpModalProps) {
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  if (!open) return null;

  const handleVerify = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await api.verifyMfaChallenge(code.trim());
      setOwnerToken(res.access_token);
      setCode('');
      onVerified(res.owner, res.access_token);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Invalid verification code');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="mfa-stepup-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-xs"
    >
      <div className="w-full max-w-md ops-surface rounded-lg p-6 space-y-4 border border-cyan-500/40">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0" aria-hidden="true" />
            <div>
              <h2 id="mfa-stepup-title" className="text-base font-semibold text-slate-100">
                Verification Required
              </h2>
              <p className="text-xs text-slate-400">
                Confirm your identity for <span className="font-mono text-cyan-300">{ownerEmail}</span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close verification dialog"
            className="p-1 text-slate-400 hover:text-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {errorMsg && (
          <div role="alert" className="px-3 py-2 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
            {errorMsg}
          </div>
        )}

        <form onSubmit={handleVerify} className="space-y-4">
          <div>
            <label htmlFor="modal-mfa-code" className="block text-xs font-medium text-slate-300 mb-1.5">
              6-Digit Authenticator Code or Recovery Code
            </label>
            <input
              id="modal-mfa-code"
              type="text"
              required
              autoFocus
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="123456"
              className="w-full px-3 py-2.5 text-sm font-mono tracking-widest text-center border border-slate-700 rounded-md bg-[#070B14] text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy || code.trim().length < 6}
              className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50"
            >
              {busy ? 'Verifying...' : 'Confirm'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
