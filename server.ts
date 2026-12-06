import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { probeGeminiModelsOnStartup } from './server/ai/modelConfig.ts';
import { createApiRouter } from './server/api/routes.ts';
import { verifyJwt } from './server/core/crypto.ts';
import { validateRuntimeEnv } from './server/core/env.ts';
import { getDb } from './server/db/database.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const envCheck = validateRuntimeEnv();
  for (const warning of envCheck.warnings) {
    console.warn(`[AgentVault Config] ${warning}`);
  }
  if (!envCheck.ok) {
    for (const err of envCheck.fatalErrors) {
      console.error(`[AgentVault Startup Error] ${err}`);
    }
    process.exit(1);
  }

  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  app.set('trust proxy', 1);

  // Enforce bounded JSON body size (128KB) to prevent oversized payload abuse
  app.use(express.json({ limit: '128kb' }));

  // Basic security headers (no X-Frame-Options so embedded workspace previews function cleanly)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Sign-in & password recovery callback handler (uses verified opener origin + bidirectional ACK handshake)
  app.get(['/auth/callback', '/auth/callback/'], (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');

    const rawState = typeof req.query.state === 'string' ? req.query.state : '';
    const hostHeader = req.get('host');
    const requestProto = (req.get('x-forwarded-proto') || req.protocol || 'http').split(',')[0].trim();
    const requestOrigin = hostHeader ? `${requestProto}://${hostHeader}` : '';

    let trustedOpenerOrigin = requestOrigin;
    let stateNonce = '';

    if (rawState.startsWith('google.')) {
      const verified = verifyJwt<{ o?: string; n?: string }>(
        rawState.slice('google.'.length),
        'agentvault-google-state',
        'google'
      );
      if (verified.valid) {
        if (typeof verified.payload.o === 'string' && /^https?:\/\/[^/\s?#]+$/i.test(verified.payload.o)) {
          trustedOpenerOrigin = verified.payload.o;
        }
        if (typeof verified.payload.n === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(verified.payload.n)) {
          stateNonce = verified.payload.n;
        }
      }
    }

    res.send(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>AgentVault Sign-In</title>
  </head>
  <body style="background:#060a13;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px;">
    <div style="text-align:center;max-width:420px;width:100%;padding:24px;border:1px solid #1e293b;border-radius:8px;background:#0a101f;">
      <p id="status-title" style="margin:0 0 8px;font-weight:600;font-size:15px;">Completing AgentVault sign-in...</p>
      <p id="status-detail" style="margin:0;font-size:13px;color:#94a3b8;line-height:1.5;">Verifying session with the main AgentVault window.</p>
      <div id="error-box" style="display:none;margin-top:16px;padding:12px;border-radius:6px;background:rgba(136,19,55,0.45);border:1px solid rgba(244,63,94,0.45);color:#fecdd3;font-size:12px;line-height:1.5;text-align:left;word-break:break-word;"></div>
      <div id="actions" style="display:none;margin-top:16px;gap:8px;justify-content:center;flex-wrap:wrap;">
        <button id="fallback-btn" type="button" style="display:none;padding:8px 14px;border-radius:6px;border:none;background:#2563eb;color:#ffffff;font-size:12px;font-weight:600;cursor:pointer;">Continue Here</button>
        <button id="close-btn" type="button" style="padding:8px 14px;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:12px;font-weight:500;cursor:pointer;">Close Window</button>
      </div>
    </div>
    <script>
      (function () {
        var TRUSTED_OPENER_ORIGIN = ${JSON.stringify(trustedOpenerOrigin)};
        var STATE_NONCE = ${JSON.stringify(stateNonce)};
        var search = new URLSearchParams(window.location.search);
        var hash = new URLSearchParams((window.location.hash || '').replace(/^#/, ''));
        var stateVal = search.get('state') || hash.get('state') || null;
        var providerVal = search.get('provider') || (stateVal && stateVal.indexOf('google.') === 0 ? 'google' : 'oauth');
        var oauthToken = hash.get('access_token') || null;
        var flowVal = search.get('flow') || hash.get('type') || 'oauth';
        function safeGetPendingNonce() {
          try {
            return window.localStorage.getItem('agentvault_pending_oauth_nonce') || '';
          } catch (_) {
            return '';
          }
        }
        function safeClearPendingNonce() {
          try {
            window.localStorage.removeItem('agentvault_pending_oauth_nonce');
          } catch (_) {}
        }

        var callbackNonce = STATE_NONCE || search.get('av_nonce') || safeGetPendingNonce() || '';
        var payload = {
          type: 'AGENTVAULT_OAUTH_CALLBACK',
          callback_nonce: callbackNonce || null,
          handshake_completed: false,
          code: search.get('code') || null,
          state: stateVal,
          access_token: oauthToken || search.get('access_token') || null,
          refresh_token: hash.get('refresh_token') || null,
          flow: flowVal,
          provider: providerVal,
          error: search.get('error_description') || search.get('error') || hash.get('error_description') || hash.get('error') || null
        };

        var titleEl = document.getElementById('status-title');
        var detailEl = document.getElementById('status-detail');
        var errorBox = document.getElementById('error-box');
        var actionsEl = document.getElementById('actions');
        var closeBtn = document.getElementById('close-btn');
        var fallbackBtn = document.getElementById('fallback-btn');

        function buildRedirectDest() {
          var nextParams = new URLSearchParams();
          var hashParams = new URLSearchParams();
          if (payload.error) {
            nextParams.set('auth_error', payload.error);
          } else if (payload.access_token || payload.code) {
            nextParams.set('auth_page', 'sign-in');
            if (payload.access_token) hashParams.set('auth_access_token', payload.access_token);
            if (payload.code) hashParams.set('auth_code', payload.code);
            if (payload.state) hashParams.set('auth_state', payload.state);
            if (payload.provider) hashParams.set('auth_provider', payload.provider);
          }
          return '/' + (nextParams.toString() ? '?' + nextParams.toString() : '') + (hashParams.toString() ? '#' + hashParams.toString() : '');
        }

        function showPopupError(heading, msg, allowFallback) {
          if (titleEl) titleEl.textContent = heading;
          if (detailEl) detailEl.textContent = 'Review the error below before closing this window.';
          if (errorBox) {
            errorBox.textContent = msg;
            errorBox.style.display = 'block';
          }
          if (actionsEl) actionsEl.style.display = 'flex';
          if (fallbackBtn && allowFallback) {
            fallbackBtn.style.display = 'inline-block';
          }
        }

        function finishPopupSuccess() {
          safeClearPendingNonce();
          if (titleEl) titleEl.textContent = 'Sign-in confirmed';
          if (detailEl) detailEl.textContent = 'Returning to AgentVault...';
          try { window.close(); } catch (_) {}
          window.setTimeout(function () {
            if (actionsEl) actionsEl.style.display = 'flex';
          }, 500);
        }

        if (closeBtn) {
          closeBtn.addEventListener('click', function () {
            window.close();
          });
        }
        if (fallbackBtn) {
          fallbackBtn.addEventListener('click', function () {
            window.location.replace(buildRedirectDest());
          });
        }

        var ackChannel = null;
        try {
          if (typeof BroadcastChannel !== 'undefined') {
            ackChannel = new BroadcastChannel('agentvault_auth');
          }
        } catch (_) {}

        function dispatchToOpener() {
          var targets = [];
          if (TRUSTED_OPENER_ORIGIN) targets.push(TRUSTED_OPENER_ORIGIN);
          if (window.location.origin && targets.indexOf(window.location.origin) === -1) {
            targets.push(window.location.origin);
          }
          if (window.opener) {
            for (var i = 0; i < targets.length; i += 1) {
              try {
                window.opener.postMessage(payload, targets[i]);
              } catch (_) {}
            }
          }
          try {
            if (ackChannel) ackChannel.postMessage(payload);
          } catch (_) {}
        }

        // Primary path for OAuth login popups (works even when COOP/iframe severs window.opener)
        if (callbackNonce && !isRecoveryFlow && (payload.code || payload.access_token || payload.error)) {
          fetch('/v1/auth/oauth/complete-popup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              nonce: callbackNonce,
              code: payload.code,
              state: payload.state,
              access_token: payload.access_token,
              provider: payload.provider,
              error: payload.error
            })
          })
            .then(function (r) {
              return r.json().catch(function () { return {}; }).then(function (j) {
                return { ok: r.ok, body: j };
              });
            })
            .then(function (res) {
              if (res.ok && res.body && res.body.ok) {
                payload.handshake_completed = true;
                dispatchToOpener();
                finishPopupSuccess();
              } else if (payload.error || (res.body && res.body.message)) {
                dispatchToOpener();
                showPopupError('Google sign-in failed', payload.error || res.body.message || 'Sign-in did not complete.', false);
              } else {
                showPopupError('Sign-in did not complete', 'Please close this window and try again.', false);
              }
            })
            .catch(function () {
              if (window.opener) {
                dispatchToOpener();
              } else {
                window.location.replace(buildRedirectDest());
              }
            });
          return;
        }

        if (!window.opener) {
          window.location.replace(buildRedirectDest());
          return;
        }

        var settled = false;
        var ackTimeoutId = null;

        function handleAck(ackData) {
          if (!ackData || ackData.type !== 'AGENTVAULT_OAUTH_ACK' || settled) return;
          if (ackData.callback_nonce && callbackNonce && ackData.callback_nonce !== callbackNonce) return;
          settled = true;
          if (ackTimeoutId) clearTimeout(ackTimeoutId);
          try { if (ackChannel) ackChannel.close(); } catch (_) {}
          if (ackData.ok) {
            finishPopupSuccess();
          } else {
            showPopupError(
              'Sign-in did not complete',
              ackData.error || 'AgentVault could not verify your sign-in session. Please close this window and try again.',
              false
            );
          }
        }

        window.addEventListener('message', function (ev) {
          var allowed = ev.origin === window.location.origin || (TRUSTED_OPENER_ORIGIN && ev.origin === TRUSTED_OPENER_ORIGIN);
          if (!allowed) return;
          handleAck(ev.data);
        });

        if (ackChannel) {
          ackChannel.onmessage = function (ev) {
            handleAck(ev.data);
          };
        }

        if (payload.error) {
          dispatchToOpener();
          showPopupError('Google sign-in failed', payload.error, false);
          return;
        }

        if (!payload.code && !payload.access_token) {
          showPopupError(
            'Missing sign-in response',
            'No authorization code or recovery token was returned in the callback URL.',
            false
          );
          return;
        }

        dispatchToOpener();
        ackTimeoutId = window.setTimeout(function () {
          if (settled) return;
          settled = true;
          try { if (ackChannel) ackChannel.close(); } catch (_) {}
          showPopupError(
            'Waiting on main window',
            'The original AgentVault window did not confirm this login in time. Click Continue Here to finish signing in directly in this window.',
            true
          );
        }, 5000);
      })();
    </script>
  </body>
</html>`);
  });

  const db = getDb();
  app.use(createApiRouter(db));

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AgentVault Runtime Gateway & Console listening on http://localhost:${PORT}`);
    void probeGeminiModelsOnStartup().then((probe) => {
      if (probe.probe_status === 'rejected') {
        console.warn(`[AgentVault AI Probe] ${probe.error}`);
      }
    });
  });
}

startServer();
