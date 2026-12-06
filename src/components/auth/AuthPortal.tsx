import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowLeft, Compass, Shield } from 'lucide-react';
import { api, setOwnerToken } from '../../api/client';
import type { AuthCapabilitiesReport, AuthPageId, OwnerProfile } from '../../types/agentvault';
import { SignInPage } from './AuthCredentialsPages';
import { AuthSuccessPage, MfaVerificationPage } from './AuthOtpMfaPages';

interface AuthPortalProps {
  initialPage?: AuthPageId;
  navNonce?: number;
  initialError?: string | null;
  activeOwner: OwnerProfile | null;
  onSessionEstablished: (owner: OwnerProfile, token: string, navigateToConsole: boolean) => Promise<void>;
  onLaunchDemo: () => Promise<void>;
  onSignOut: () => Promise<void>;
  onReturnToConsole?: () => void;
}

export function AuthPortal({
  initialPage = 'sign-in',
  navNonce = 0,
  initialError = null,
  activeOwner,
  onSessionEstablished,
  onLaunchDemo,
  onSignOut,
  onReturnToConsole,
}: AuthPortalProps) {
  const [page, setPage] = useState<AuthPageId>(initialPage);
  const [capabilities, setCapabilities] = useState<AuthCapabilitiesReport | null>(null);
  const [pendingOwner, setPendingOwner] = useState<OwnerProfile | null>(activeOwner);
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [successSummary, setSuccessSummary] = useState<string | null>(null);
  const [emailVerificationSent, setEmailVerificationSent] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [googleFallbackUrl, setGoogleFallbackUrl] = useState<string | null>(null);
  const [portalError, setPortalError] = useState<string | null>(initialError);
  const oauthPopupRef = useRef<Window | null>(null);
  const pendingHandshakeRef = useRef<{ nonce: string; secret: string } | null>(null);
  const processedNoncesRef = useRef<Set<string>>(new Set());
  const authChannelRef = useRef<BroadcastChannel | null>(null);

  useEffect(() => {
    setPage(initialPage);
  }, [initialPage, navNonce]);

  useEffect(() => {
    let cancelled = false;
    api
      .authCapabilities()
      .then((report) => {
        if (!cancelled) setCapabilities(report);
      })
      .catch(() => {
        // Ignore transient readiness check errors
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const sendOAuthAck = useCallback(
    (
      callbackNonce: string | undefined,
      ok: boolean,
      errorMsg: string | null,
      replyTarget?: { source: Window | null; origin: string }
    ) => {
      const ack = {
        type: 'AGENTVAULT_OAUTH_ACK',
        callback_nonce: callbackNonce || null,
        ok,
        error: errorMsg,
      };
      try {
        if (replyTarget?.source && replyTarget.origin && replyTarget.origin !== 'null') {
          replyTarget.source.postMessage(ack, replyTarget.origin);
        } else if (oauthPopupRef.current && !oauthPopupRef.current.closed) {
          oauthPopupRef.current.postMessage(ack, window.location.origin);
        }
      } catch {
        // Cross-window postMessage fallback handled via BroadcastChannel
      }
      try {
        authChannelRef.current?.postMessage(ack);
      } catch {
        // BroadcastChannel unavailable
      }
    },
    []
  );

  const adoptCompletedSession = useCallback(
    async (res: { owner: OwnerProfile; access_token: string; mfa_required?: boolean }) => {
      pendingHandshakeRef.current = null;
      setGoogleBusy(false);
      setGoogleFallbackUrl(null);
      setOwnerToken(res.access_token);
      setPendingOwner(res.owner);
      setPendingToken(res.access_token);
      setPortalError(null);
      if (res.mfa_required) {
        setPage('mfa-verify');
      } else {
        setSuccessSummary(`Signed in as ${res.owner.display_name}.`);
        setPage('auth-success');
        await onSessionEstablished(res.owner, res.access_token, true);
      }
    },
    [onSessionEstablished]
  );

  const pollHandshakeOnce = useCallback(async (): Promise<boolean> => {
    const hs = pendingHandshakeRef.current;
    if (!hs) return false;
    try {
      const st = await api.getOAuthHandshakeStatus(hs.nonce, hs.secret);
      if (st.state === 'COMPLETED' && st.owner && st.access_token) {
        if (processedNoncesRef.current.has(hs.nonce)) return true;
        processedNoncesRef.current.add(hs.nonce);
        await adoptCompletedSession({
          owner: st.owner,
          access_token: st.access_token,
          mfa_required: st.mfa_required,
        });
        try {
          if (oauthPopupRef.current && !oauthPopupRef.current.closed) {
            oauthPopupRef.current.close();
          }
        } catch {
          // Ignore popup close failure
        }
        return true;
      }
      if (st.state === 'ERROR') {
        pendingHandshakeRef.current = null;
        setGoogleBusy(false);
        setGoogleFallbackUrl(null);
        setPortalError(st.error_message || 'Google sign-in did not complete. Please try again.');
        return true;
      }
    } catch {
      // Ignore transient poll errors while popup is active
    }
    return false;
  }, [adoptCompletedSession]);

  const processCallbackPayload = useCallback(
    async (
      data: {
        type?: string;
        callback_nonce?: string | null;
        handshake_completed?: boolean;
        code?: string | null;
        state?: string | null;
        access_token?: string | null;
        provider?: string;
        error?: string | null;
      },
      replyTarget?: { source: Window | null; origin: string }
    ) => {
      if (!data || data.type !== 'AGENTVAULT_OAUTH_CALLBACK') return;

      const nonceKey =
        data.callback_nonce ||
        (data.code ? `code:${data.code}` : data.access_token ? `tok:${data.access_token.slice(0, 16)}` : null);
      if (nonceKey && processedNoncesRef.current.has(nonceKey)) return;

      if (data.error) {
        if (nonceKey) processedNoncesRef.current.add(nonceKey);
        pendingHandshakeRef.current = null;
        setGoogleBusy(false);
        setGoogleFallbackUrl(null);
        setPortalError(data.error);
        sendOAuthAck(data.callback_nonce ?? undefined, false, data.error, replyTarget);
        return;
      }
      if (data.handshake_completed && pendingHandshakeRef.current) {
        const done = await pollHandshakeOnce();
        if (done) {
          sendOAuthAck(data.callback_nonce ?? undefined, true, null, replyTarget);
          return;
        }
      }
      if (data.code || data.access_token) {
        if (nonceKey) processedNoncesRef.current.add(nonceKey);
        try {
          const res = await api.exchangeOAuthCallback({
            code: data.code,
            state: data.state,
            access_token: data.access_token,
            provider: data.provider || 'google',
          });
          sendOAuthAck(data.callback_nonce ?? undefined, true, null, replyTarget);
          await adoptCompletedSession(res);
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Unable to complete sign-in. Please try again.';
          setGoogleBusy(false);
          setPortalError(msg);
          sendOAuthAck(data.callback_nonce ?? undefined, false, msg, replyTarget);
        }
      }
    },
    [adoptCompletedSession, pollHandshakeOnce, sendOAuthAck]
  );

  useEffect(() => {
    const trustedOrigins = new Set<string>([window.location.origin]);
    if (capabilities?.app_url) {
      try {
        trustedOrigins.add(new URL(capabilities.app_url).origin);
      } catch {
        // Ignore malformed app_url
      }
    }

    const onMessage = (event: MessageEvent) => {
      if (!trustedOrigins.has(event.origin)) return;
      const sourceWin =
        event.source && typeof (event.source as Window).postMessage === 'function'
          ? (event.source as Window)
          : null;
      void processCallbackPayload(event.data, { source: sourceWin, origin: event.origin });
    };
    window.addEventListener('message', onMessage);

    let channel: BroadcastChannel | null = null;
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        channel = new BroadcastChannel('agentvault_auth');
        authChannelRef.current = channel;
        channel.onmessage = (event) => {
          void processCallbackPayload(event.data);
        };
      }
    } catch {
      // BroadcastChannel unavailable in restricted contexts
    }

    return () => {
      window.removeEventListener('message', onMessage);
      authChannelRef.current = null;
      channel?.close();
    };
  }, [capabilities?.app_url, processCallbackPayload]);

  const handleAuthenticated = async (
    owner: OwnerProfile,
    token: string,
    opts?: { mfaRequired?: boolean; summaryMessage?: string; emailVerificationSent?: boolean }
  ) => {
    setPortalError(null);
    setPendingOwner(owner);
    setPendingToken(token);
    setSuccessSummary(opts?.summaryMessage ?? null);
    setEmailVerificationSent(Boolean(opts?.emailVerificationSent));

    if (opts?.mfaRequired) {
      setPage('mfa-verify');
      return;
    }

    setPage('auth-success');
    await onSessionEstablished(owner, token, false);
  };

  useEffect(() => {
    if (!googleBusy && !googleFallbackUrl) return;
    let active = true;
    const timer = window.setInterval(async () => {
      if (!active) return;
      const done = await pollHandshakeOnce();
      if (done || !active) return;
      if (oauthPopupRef.current && oauthPopupRef.current.closed) {
        oauthPopupRef.current = null;
        const finalDone = await pollHandshakeOnce();
        if (!finalDone && active) {
          pendingHandshakeRef.current = null;
          setGoogleBusy(false);
        }
      }
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [googleBusy, googleFallbackUrl, pollHandshakeOnce]);

  const handleLaunchGoogle = async () => {
    if (capabilities && !capabilities.methods.google_oauth.operational) {
      setPortalError(capabilities.methods.google_oauth.reason);
      return;
    }
    setPortalError(null);
    setGoogleFallbackUrl(null);
    setGoogleBusy(true);
    try {
      const res = await api.getOAuthUrl('google');
      if (res.nonce && res.poll_secret) {
        pendingHandshakeRef.current = { nonce: res.nonce, secret: res.poll_secret };
        try {
          window.localStorage.setItem('agentvault_pending_oauth_nonce', res.nonce);
        } catch {
          // Ignore storage access restriction in sandboxed iframes
        }
      } else {
        pendingHandshakeRef.current = null;
      }
      const inIframe = typeof window !== 'undefined' && window.self !== window.top;
      const popup = window.open(
        res.url,
        'agentvault_google_signin',
        'width=520,height=660,resizable=yes,scrollbars=yes'
      );
      if (!popup) {
        if (!inIframe) {
          window.location.assign(res.url);
          return;
        }
        // Keep pendingHandshakeRef active so clicking the new-tab link auto-completes this session
        setGoogleBusy(false);
        setGoogleFallbackUrl(res.url);
        return;
      }
      oauthPopupRef.current = popup;
    } catch (err) {
      pendingHandshakeRef.current = null;
      setGoogleBusy(false);
      setPortalError(err instanceof Error ? err.message : 'Google sign-in is currently unavailable.');
    }
  };

  const effectivePage: AuthPageId = page === 'email-otp' ? 'sign-in' : page;

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex flex-col">
      {/* Clean 3-Zone Top Bar */}
      <header className="border-b border-slate-800/90 bg-[#0A101F]/95 px-4 sm:px-8 py-3.5 flex items-center justify-between gap-6">
        <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
          <div className="w-8 h-8 rounded-md bg-blue-600/20 border border-cyan-400/40 text-cyan-300 flex items-center justify-center font-mono font-semibold text-xs">
            AV
          </div>
          <span className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap">
            AgentVault
          </span>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {onReturnToConsole && activeOwner && (
            <button
              type="button"
              onClick={onReturnToConsole}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap"
            >
              <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Back to Console</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => void onLaunchDemo()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors ops-focus-glow whitespace-nowrap"
          >
            <Compass className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Try Live Demo</span>
          </button>
        </div>
      </header>

      {/* Main Centered Split Layout */}
      <main className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-8 py-8 sm:py-12 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
        {/* Left Clean Brand Overview */}
        <section
          aria-label="AgentVault Access Overview"
          className="lg:col-span-5 order-2 lg:order-1 space-y-5"
        >
          <div className="space-y-3">
            <div className="inline-flex items-center gap-2 text-xs font-medium text-cyan-400">
              <Shield className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Trust Every Agent. Control Every Action.</span>
            </div>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100 [text-wrap:balance]">
              AgentVault is the safe vault for your digital life — and the only way an AI agent ever touches it.
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Keep your own passwords, notes, and expiry reminders safe, and let assistants help only under clear rules you control.
            </p>
          </div>

          <ul className="space-y-2.5 text-xs text-slate-300 border-t border-slate-800/80 pt-4">
            <li>• Private encrypted vault that works even with zero AI agents</li>
            <li>• Passwordless Google OAuth and Email OTP authentication</li>
            <li>• Built-in authenticator MFA, hash-chained audit ledger, and one-tap kill switch</li>
          </ul>
        </section>

        {/* Right Clean Auth Card */}
        <section className="lg:col-span-7 order-1 lg:order-2 w-full max-w-[480px] mx-auto space-y-4">
          {portalError && (
            <div role="alert" className="px-4 py-3 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
              {portalError}
            </div>
          )}

          <div className="ops-surface rounded-lg p-6 sm:p-7">
            {effectivePage === 'sign-in' && (
              <SignInPage
                capabilities={capabilities}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onAuthenticated={handleAuthenticated}
                onLaunchGoogle={handleLaunchGoogle}
                googleBusy={googleBusy}
                googleFallbackUrl={googleFallbackUrl}
              />
            )}
            {effectivePage === 'mfa-verify' && (
              <MfaVerificationPage
                pendingOwner={pendingOwner}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onAuthenticated={handleAuthenticated}
              />
            )}
            {effectivePage === 'auth-success' && (
              <AuthSuccessPage
                pendingOwner={pendingOwner}
                successSummary={successSummary}
                emailVerificationSent={emailVerificationSent}
                onNavigate={(next) => {
                  setPortalError(null);
                  setPage(next);
                }}
                onEnterConsole={() => {
                  if (pendingOwner && pendingToken) {
                    void onSessionEstablished(pendingOwner, pendingToken, true);
                  } else if (onReturnToConsole) {
                    onReturnToConsole();
                  }
                }}
                onSignOut={async () => {
                  setPendingOwner(null);
                  setPendingToken(null);
                  await onSignOut();
                  setPage('sign-in');
                }}
              />
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
