import { useEffect, useState, type FormEvent } from 'react';
import { Clock, KeyRound, MailCheck, ShieldCheck, X } from 'lucide-react';
import { api } from '../../api/client';
import type { OwnerProfile } from '../../types/agentvault';

interface StepUpVerifyModalProps {
  open: boolean;
  owner: OwnerProfile | null;
  title?: string;
  description?: string;
  confirmLabel?: string;
  onClose: () => void;
  onVerified: () => Promise<void> | void;
}

export function StepUpVerifyModal({
  open,
  owner,
  title = "Verify it's you",
  description = 'Confirm your identity with a fresh 6-digit verification code to continue.',
  confirmLabel = 'Verify & Continue',
  onClose,
  onVerified,
}: StepUpVerifyModalProps) {
  const [method, setMethod] = useState<'totp' | 'email_otp'>(owner?.mfa_enabled ? 'totp' : 'email_otp');
  const [totpCode, setTotpCode] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [codeSent, setCodeSent] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sendingOtp, setSendingOtp] = useState(false);

  useEffect(() => {
    if (open) {
      setMethod(owner?.mfa_enabled ? 'totp' : 'email_otp');
      setTotpCode('');
      setOtpCode('');
      setErrorMsg(null);
      setStatusMsg(null);
    }
  }, [open, owner?.mfa_enabled]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const id = window.setInterval(() => {
      setCooldown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(id);
  }, [cooldown]);

  if (!open) return null;

  const handleSendEmailCode = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    setSendingOtp(true);
    try {
      const res = await api.sendStepUpOtp();
      setCodeSent(true);
      setCooldown(res.cooldown_seconds || 45);
      setStatusMsg(res.message || `6-digit verification code sent to ${owner?.email ?? 'your email'}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to send verification code.');
    } finally {
      setSendingOtp(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setBusy(true);
    try {
      if (owner?.is_demo) {
        await api.reauthenticateSession({ confirm_demo: true });
      } else if (method === 'totp' && owner?.mfa_enabled) {
        await api.reauthenticateSession({ totp_code: totpCode.trim() });
      } else {
        await api.reauthenticateSession({ otp_code: otpCode.trim() });
      }
      setTotpCode('');
      setOtpCode('');
      await onVerified();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="stepup-modal-title"
    >
      <div className="w-full max-w-md ops-surface rounded-lg p-6 border border-cyan-500/40 space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-cyan-400 shrink-0" aria-hidden="true" />
            <div>
              <h2 id="stepup-modal-title" className="text-base font-semibold text-slate-100">
                {title}
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">{description}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close verification modal"
            className="p-1 text-slate-400 hover:text-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {statusMsg && (
          <div role="status" className="px-3 py-2 rounded bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200">
            {statusMsg}
          </div>
        )}
        {errorMsg && (
          <div role="alert" className="px-3 py-2 rounded bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
            {errorMsg}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {owner?.is_demo ? (
            <p className="text-xs text-cyan-200 leading-relaxed">
              Confirm step-up verification in this Demo sandbox workspace to proceed.
            </p>
          ) : (
            <div className="space-y-3">
              {owner?.mfa_enabled && (
                <div className="grid grid-cols-2 gap-1 p-1 rounded bg-[#070B14] border border-slate-800 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setErrorMsg(null);
                      setMethod('totp');
                    }}
                    className={`py-1.5 rounded font-medium ${
                      method === 'totp'
                        ? 'bg-blue-600/25 text-cyan-200 border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    Authenticator App
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setErrorMsg(null);
                      setMethod('email_otp');
                    }}
                    className={`py-1.5 rounded font-medium ${
                      method === 'email_otp'
                        ? 'bg-blue-600/25 text-cyan-200 border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    Email OTP
                  </button>
                </div>
              )}

              {method === 'totp' && owner?.mfa_enabled ? (
                <div className="space-y-1.5">
                  <label htmlFor="stepup-totp-input" className="block text-xs font-medium text-slate-300">
                    6-Digit Authenticator Code
                  </label>
                  <div className="relative">
                    <ShieldCheck className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
                    <input
                      id="stepup-totp-input"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      required
                      autoFocus
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="123456"
                      className="w-full pl-9 pr-3 py-2 text-sm font-mono tracking-[0.3em] text-center border border-slate-700 rounded bg-[#070B14] text-slate-100 focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="p-3 rounded bg-[#070B14] border border-slate-800 space-y-2 text-xs">
                    <div className="text-slate-300">
                      Send a one-time 6-digit code to <span className="font-mono text-cyan-300">{owner?.email}</span>
                    </div>
                    <button
                      type="button"
                      disabled={sendingOtp || cooldown > 0}
                      onClick={() => void handleSendEmailCode()}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:border-cyan-400 disabled:opacity-50"
                    >
                      {cooldown > 0 ? (
                        <>
                          <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Resend in {cooldown}s</span>
                        </>
                      ) : (
                        <>
                          <MailCheck className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>{sendingOtp ? 'Sending Code...' : codeSent ? 'Resend Email Code' : 'Send 6-Digit Email Code'}</span>
                        </>
                      )}
                    </button>
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="stepup-otp-input" className="block text-xs font-medium text-slate-300">
                      6-Digit Email Verification Code
                    </label>
                    <input
                      id="stepup-otp-input"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      required
                      value={otpCode}
                      onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="000000"
                      className="w-full px-3 py-2 text-sm font-mono tracking-[0.35em] text-center border border-slate-700 rounded bg-[#070B14] text-slate-100 focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-2 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={
                busy ||
                (!owner?.is_demo &&
                  ((method === 'totp' && owner?.mfa_enabled && totpCode.trim().length !== 6) ||
                    ((method === 'email_otp' || !owner?.mfa_enabled) && otpCode.trim().length !== 6)))
              }
              className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
            >
              {busy ? 'Verifying...' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
