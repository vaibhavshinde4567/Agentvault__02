import { useEffect, useMemo, useState } from 'react';
import { Check, Clock, ShieldCheck, ShoppingCart, X } from 'lucide-react';
import { api, type ApiClientError } from '../../api/client';
import type {
  AgentItem,
  ApprovalItem,
  CartSummaryItem,
  GatewayResult,
  OwnerProfile,
  SpendLedgerItem,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';
import { StepUpVerifyModal } from '../auth/StepUpVerifyModal';

interface ApprovalsViewProps {
  owner: OwnerProfile | null;
  agents: AgentItem[];
  approvals: ApprovalItem[];
  ledger: SpendLedgerItem[];
  carts: CartSummaryItem[];
  onRefresh: () => Promise<void>;
}

function formatExpiryRemaining(expiresAt: string, nowMs: number): { label: string; expired: boolean } {
  const diff = new Date(expiresAt).getTime() - nowMs;
  if (Number.isNaN(diff) || diff <= 0) {
    return { label: 'Expired', expired: true };
  }
  const mins = Math.floor(diff / 60_000);
  const secs = Math.floor((diff % 60_000) / 1000);
  return { label: `${mins}m ${String(secs).padStart(2, '0')}s left`, expired: false };
}

function plainReasonForApproval(apr: ApprovalItem): string {
  if (apr.tool === 'generate_and_save_password') {
    return 'Save a newly generated strong password into your vault (keeps old version for undo).';
  }
  if (apr.tool === 'use_credential') {
    return 'Sign in server-side to Demo Bank (Sandbox) without exposing the password to the model.';
  }
  if (apr.tool === 'change_policy') {
    return 'Publish an updated permission policy rule on the security gateway.';
  }
  if (apr.tool === 'pause_agent') {
    return 'Temporarily suspend an AI agent so its credentials stop working until reactivated.';
  }
  if (apr.tool === 'revoke_agent') {
    return 'Permanently revoke an AI agent and invalidate its keys (requires re-login).';
  }
  if (apr.tool === 'purchase_simulated') {
    return `Complete sandbox checkout of ₹${apr.amount_inr.toLocaleString('en-IN')} at ${apr.merchant ?? 'merchant'} (above ₹1,000 threshold).`;
  }
  return `Execute ${apr.tool} (${apr.action} on ${apr.resource}).`;
}

export function ApprovalsView({
  owner,
  agents,
  approvals,
  ledger,
  carts,
  onRefresh,
}: ApprovalsViewProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busyId, setBusyId] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastExec, setLastExec] = useState<GatewayResult | null>(null);

  const [stepUpApprovalId, setStepUpApprovalId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const agentNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of agents) map.set(a.id, a.name);
    return map;
  }, [agents]);

  const pendingApprovals = useMemo(
    () => approvals.filter((a) => a.decision === 'PENDING'),
    [approvals]
  );
  const historyApprovals = useMemo(
    () => approvals.filter((a) => a.decision !== 'PENDING'),
    [approvals]
  );

  const handleDecision = async (aprId: string, decision: 'APPROVED' | 'REJECTED') => {
    setBusyId(aprId);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.decideApproval(aprId, decision, true);
      if (res.execution) setLastExec(res.execution);
      setStatusMsg(
        decision === 'APPROVED'
          ? `Approved ${aprId}${res.resumed_run ? ' and resumed Sentinel run' : ''}.`
          : `Rejected ${aprId}.`
      );
      await onRefresh();
    } catch (err) {
      const apiErr = err as ApiClientError;
      if (apiErr.code === 'STEP_UP_REQUIRED') {
        setStepUpApprovalId(aprId);
      } else {
        setErrorMsg(apiErr.message || 'Approval decision failed.');
      }
    } finally {
      setBusyId(null);
    }
  };

  const committedTotal = ledger
    .filter((l) => l.state === 'COMMITTED' || l.state === 'RESERVED')
    .reduce((sum, l) => sum + l.amount, 0);

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-800 pb-5">
        <p className="text-xs font-medium text-cyan-400">Human-in-the-Loop Gate</p>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100 mt-1">Approvals</h1>
        <p className="text-sm text-slate-400 mt-1">
          Every risky action pauses here with its exact request data, SHA-256 hash lock, and 10-minute expiration. Approving automatically resumes any waiting Sentinel run.
        </p>
      </div>

      {statusMsg && (
        <div role="status" className="px-4 py-3 bg-emerald-950/50 border border-emerald-500/40 rounded-md text-xs text-emerald-200">
          {statusMsg}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {lastExec && (
        <div className="ops-surface rounded-lg p-4 border border-cyan-500/35 text-xs space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-cyan-300">Latest Execution Result</span>
            <StatusLabel value={lastExec.status} />
          </div>
          <p className="text-slate-200">{lastExec.message}</p>
        </div>
      )}

      {/* Pending Approvals Cards */}
      <section aria-label="Pending Approvals" className="space-y-3">
        <h2 className="text-base font-semibold text-slate-100">
          Pending Review ({pendingApprovals.length})
        </h2>

        {pendingApprovals.length === 0 ? (
          <div className="ops-surface rounded-lg p-6 text-xs text-slate-400 flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
            <span>No pending approvals right now. Risky tool calls from Sentinel or ShopBot will appear here automatically.</span>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {pendingApprovals.map((apr) => {
              const countdown = formatExpiryRemaining(apr.expires_at, nowMs);
              const busy = busyId === apr.id;
              return (
                <article
                  key={apr.id}
                  className="ops-surface rounded-lg p-5 border border-amber-500/40 space-y-3"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <StatusLabel value={countdown.expired ? 'EXPIRED' : 'PENDING'} />
                        <span className="font-mono text-slate-400">{apr.id}</span>
                      </div>
                      <h3 className="text-sm font-semibold text-slate-100 mt-1">
                        {agentNameById.get(apr.agent_id) ?? apr.agent_id} →{' '}
                        <code className="font-mono text-cyan-300">{apr.tool}</code>
                      </h3>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1 font-mono text-[11px] tabular-nums shrink-0 ${
                        countdown.expired ? 'text-rose-300' : 'text-amber-300'
                      }`}
                    >
                      <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{countdown.label}</span>
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">{plainReasonForApproval(apr)}</p>

                  <div className="p-3 rounded bg-[#070B14] border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                    <div>
                      action: <span className="text-slate-100">{apr.resource}:{apr.action}</span> · policy v{apr.policy_version}
                    </div>
                    {apr.amount_inr > 0 && (
                      <div>
                        amount: <span className="text-amber-300">₹{apr.amount_inr.toLocaleString('en-IN')}</span>{' '}
                        {apr.merchant ? `· merchant: ${apr.merchant}` : ''}
                      </div>
                    )}
                    <div className="truncate">
                      sha256_hash: <span className="text-cyan-300">{apr.payload_hash}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <button
                      type="button"
                      disabled={busy || countdown.expired}
                      onClick={() => void handleDecision(apr.id, 'APPROVED')}
                      className="min-h-[40px] inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-emerald-600 rounded-md hover:bg-emerald-500 disabled:opacity-50"
                    >
                      <Check className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{busy ? 'Working...' : 'Approve & Execute'}</span>
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleDecision(apr.id, 'REJECTED')}
                      className="min-h-[40px] inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-rose-200 bg-rose-950/60 border border-rose-500/40 rounded-md hover:bg-rose-900/60 disabled:opacity-50"
                    >
                      <X className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Reject</span>
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Past Decisions */}
      <section aria-label="Approval History" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800">
          <h2 className="text-base font-semibold text-slate-100">
            Past Decisions ({historyApprovals.length})
          </h2>
        </div>
        {historyApprovals.length === 0 ? (
          <div className="p-6 text-xs text-slate-400">No decided approvals yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-3 px-4 font-medium">Approval ID</th>
                  <th className="py-3 px-4 font-medium">Agent &amp; Tool</th>
                  <th className="py-3 px-4 font-medium">Action / Amount</th>
                  <th className="py-3 px-4 font-medium">Decision</th>
                  <th className="py-3 px-4 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {historyApprovals.slice(0, 25).map((apr) => (
                  <tr key={apr.id}>
                    <td className="py-3 px-4 font-mono text-slate-300">{apr.id}</td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100">
                        {agentNameById.get(apr.agent_id) ?? apr.agent_id}
                      </div>
                      <div className="font-mono text-[11px] text-cyan-300">{apr.tool}</div>
                    </td>
                    <td className="py-3 px-4 text-slate-300 tabular-nums">
                      {apr.amount_inr > 0
                        ? `₹${apr.amount_inr.toLocaleString('en-IN')} · ${apr.merchant ?? 'Sandbox'}`
                        : `${apr.resource}:${apr.action}`}
                    </td>
                    <td className="py-3 px-4">
                      <StatusLabel value={apr.decision} />
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-400 tabular-nums">
                      {(apr.decided_at ?? apr.created_at).slice(0, 19).replace('T', ' ')} UTC
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Sandbox Spend Ledger Summary */}
      <section aria-label="Sandbox Spend Ledger" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShoppingCart className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Sandbox Spend Ledger</h2>
          </div>
          <span className="font-mono text-xs text-slate-300 tabular-nums">
            Committed: ₹{committedTotal.toLocaleString('en-IN')} · Open Carts: {carts.filter((c) => c.status === 'OPEN').length}
          </span>
        </div>
        {ledger.length === 0 ? (
          <div className="p-6 text-xs text-slate-400">No simulated ledger entries recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Entry</th>
                  <th className="py-2.5 px-4 font-medium">Merchant</th>
                  <th className="py-2.5 px-4 font-medium">Amount</th>
                  <th className="py-2.5 px-4 font-medium">State</th>
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {ledger.slice(0, 15).map((entry) => (
                  <tr key={entry.id}>
                    <td className="py-2.5 px-4 font-mono text-slate-300">{entry.id}</td>
                    <td className="py-2.5 px-4 text-slate-200">{entry.merchant}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-100 tabular-nums">
                      ₹{entry.amount.toLocaleString('en-IN')}
                    </td>
                    <td className="py-2.5 px-4">
                      <StatusLabel value={entry.state} />
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400 tabular-nums">
                      {entry.created_at.slice(0, 19).replace('T', ' ')} UTC
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <StepUpVerifyModal
        open={Boolean(stepUpApprovalId)}
        owner={owner}
        title="Confirm Identity to Approve Revocation"
        description="Permanently revoking an agent requires confirming a 6-digit Email OTP or Authenticator code."
        confirmLabel="Verify & Approve"
        onClose={() => setStepUpApprovalId(null)}
        onVerified={async () => {
          const id = stepUpApprovalId;
          setStepUpApprovalId(null);
          if (id) {
            await handleDecision(id, 'APPROVED');
          }
        }}
      />
    </div>
  );
}
