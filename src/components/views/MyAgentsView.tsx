import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Check,
  Code2,
  Copy,
  PauseCircle,
  PlayCircle,
  Plus,
  RotateCw,
  ShieldOff,
  Sparkles,
} from 'lucide-react';
import { api, type ApiClientError } from '../../api/client';
import type {
  AgentItem,
  CompiledPlainRuleSpec,
  DelegationItem,
  PlainRuleRecord,
  PolicyItem,
  PolicySimulationResult,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface MyAgentsViewProps {
  agents: AgentItem[];
  policies: PolicyItem[];
  delegations: DelegationItem[];
  onRefresh: () => Promise<void>;
}

const PLAIN_EXAMPLES = [
  'Never spend over ₹500',
  'Require approval for payment over ₹200',
  'Allow Gmail vault use for 1 hour',
  'Never read personal email data',
];

export function MyAgentsView({
  agents,
  policies,
  delegations,
  onRefresh,
}: MyAgentsViewProps) {
  const defaultAgentId = agents.find((a) => !a.parent_agent_id && a.status === 'ACTIVE')?.id ?? agents[0]?.id ?? '';

  // Register Agent
  const [name, setName] = useState('');
  const [purpose, setPurpose] = useState('');
  const [parentAgentId, setParentAgentId] = useState('');
  const [ttlHours, setTtlHours] = useState(720);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [showIntegrationHelp, setShowIntegrationHelp] = useState(false);

  const [oneTimeSecret, setOneTimeSecret] = useState<{
    agentName: string;
    keyPrefix: string;
    rawKey: string;
    copied?: boolean;
  } | null>(null);

  // Plain-English rules
  const [plainAgentId, setPlainAgentId] = useState(defaultAgentId);
  const [plainSentence, setPlainSentence] = useState('Never spend over ₹500');
  const [plainPreview, setPlainPreview] = useState<CompiledPlainRuleSpec | null>(null);
  const [plainBusy, setPlainBusy] = useState(false);
  const [plainRules, setPlainRules] = useState<PlainRuleRecord[]>([]);

  // What-If Policy Simulator
  const [simAgentId, setSimAgentId] = useState(defaultAgentId);
  const [simResource, setSimResource] = useState('payment');
  const [simAction, setSimAction] = useState('purchase');
  const [simEffect, setSimEffect] = useState<'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED'>('ALLOW');
  const [simMaxAmount, setSimMaxAmount] = useState('1500');
  const [simBusy, setSimBusy] = useState(false);
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);

  // Delegation
  const [delParentId, setDelParentId] = useState('');
  const [delChildId, setDelChildId] = useState('');
  const [delScope, setDelScope] = useState('catalog:read');
  const [delPurpose, setDelPurpose] = useState('Read-only product catalog verification');
  const [delBusy, setDelBusy] = useState(false);

  const loadPlainRules = useCallback(async () => {
    try {
      const res = await api.listPlainRules();
      setPlainRules(res.rules);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadPlainRules();
  }, [loadPlainRules]);

  useEffect(() => {
    if (agents.length === 0) return;
    if (!agents.some((a) => a.id === plainAgentId)) setPlainAgentId(defaultAgentId);
    if (!agents.some((a) => a.id === simAgentId)) setSimAgentId(defaultAgentId);
    if (!delParentId) setDelParentId(defaultAgentId);
    if (!delChildId && agents.length > 1) {
      setDelChildId(agents.find((a) => a.id !== defaultAgentId)?.id ?? defaultAgentId);
    }
  }, [agents, defaultAgentId, plainAgentId, simAgentId, delParentId, delChildId]);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.registerAgent({
        name,
        purpose,
        parent_agent_id: parentAgentId || null,
        ttl_hours: ttlHours,
      });
      setOneTimeSecret({
        agentName: res.agent.name,
        keyPrefix: res.key_prefix,
        rawKey: res.raw_api_key,
      });
      setName('');
      setPurpose('');
      setParentAgentId('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register agent.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRotate = async (agent: AgentItem) => {
    setError(null);
    try {
      const res = await api.rotateCredential(agent.id);
      setOneTimeSecret({
        agentName: agent.name,
        keyPrefix: res.key_prefix,
        rawKey: res.raw_api_key,
      });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key rotation failed.');
    }
  };

  const handleToggleSuspend = async (agent: AgentItem) => {
    setError(null);
    try {
      const next = agent.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
      await api.transitionAgentStatus(agent.id, next);
      setStatusMsg(`${agent.name} is now ${next}.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status transition failed.');
    }
  };

  const handleRevoke = async (agent: AgentItem) => {
    setError(null);
    try {
      await api.revokeAgent(agent.id, `Revoked by owner from My Agents`);
      setStatusMsg(`Permanently revoked ${agent.name} and cascaded to descendants.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed.');
    }
  };

  const handlePreviewPlain = async (e: FormEvent) => {
    e.preventDefault();
    setPlainBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.previewPlainRule(plainSentence);
      setPlainPreview(res.compiled_rule);
    } catch (err) {
      const apiErr = err as ApiClientError;
      setError(String(apiErr.payload?.explanation || apiErr.message || 'Could not compile plain-English rule.'));
    } finally {
      setPlainBusy(false);
    }
  };

  const handleConfirmPlain = async () => {
    if (!plainAgentId || !plainPreview) return;
    setPlainBusy(true);
    setError(null);
    try {
      const res = await api.confirmPlainRule(plainAgentId, plainSentence);
      setStatusMsg(res.message);
      setPlainPreview(null);
      await loadPlainRules();
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save rule.');
    } finally {
      setPlainBusy(false);
    }
  };

  const handleSimulate = async (e: FormEvent) => {
    e.preventDefault();
    setSimBusy(true);
    setError(null);
    try {
      const res = await api.simulatePolicyWhatIf({
        agent_id: simAgentId,
        proposed_rules: [
          {
            resource: simResource,
            action: simAction,
            effect: simEffect,
            constraints: simResource === 'payment' && simMaxAmount ? { max_amount: Number(simMaxAmount) } : {},
            priority: simEffect === 'DENY' ? 10 : 90,
          },
        ],
      });
      setSimResult(res.simulation);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Simulation failed.');
    } finally {
      setSimBusy(false);
    }
  };

  const handleDelegate = async (e: FormEvent) => {
    e.preventDefault();
    setDelBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const scopes = delScope.split(',').map((s) => s.trim()).filter(Boolean);
      const res = await api.createDelegation({
        parent_agent_id: delParentId,
        child_agent_id: delChildId,
        requested_scopes: scopes,
        purpose: delPurpose,
        ttl_hours: 24,
      });
      if (!res.ok) {
        setError(res.message || 'Delegation blocked.');
      } else {
        setStatusMsg(`Delegation granted for [${res.effective_scope.join(', ')}].`);
        await onRefresh();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delegation denied by gateway.');
    } finally {
      setDelBusy(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-800 pb-5 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <p className="text-xs font-medium text-cyan-400">Supervision, Keys &amp; Plain-English Guardrails</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">My Agents</h1>
          <p className="text-sm text-slate-400">
            Manage connected AI agents, rotate scoped credentials, write plain-English spending or access rules, and suspend or revoke any agent instantly.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowIntegrationHelp((s) => !s)}
          className="min-h-[38px] inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400 whitespace-nowrap"
        >
          <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{showIntegrationHelp ? 'Hide REST / MCP Setup' : 'Connect External Agent (REST / MCP)'}</span>
        </button>
      </div>

      {statusMsg && (
        <div role="status" className="px-4 py-3 bg-emerald-950/50 border border-emerald-500/40 rounded-md text-xs text-emerald-200">
          {statusMsg}
        </div>
      )}
      {error && (
        <div role="alert" className="px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200">
          {error}
        </div>
      )}

      {showIntegrationHelp && (
        <section className="ops-surface rounded-lg p-5 border border-cyan-500/35 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-slate-100">Connect Any External Agent via REST or Stateless MCP (2026-07-28)</h2>
          <p className="text-slate-400">
            Use an agent&apos;s API key (<code className="font-mono text-cyan-300">avk_live_...</code>) or exchange it via <code className="font-mono">POST /v1/agents/token</code> for a short-lived JWT, then invoke protected tools through <code className="font-mono">POST /api/gateway/invoke</code> or <code className="font-mono">POST /mcp</code>.
          </p>
          <pre className="p-3 rounded bg-[#060A13] border border-slate-800 font-mono text-[11px] text-slate-200 overflow-x-auto">{`curl -X POST http://localhost:3000/api/gateway/invoke \\
  -H "Authorization: Bearer <AGENT_API_KEY>" \\
  -H "Content-Type: application/json" \\
  -d '{"tool":"product_search","arguments":{"query":"keyboard"}}'`}</pre>
        </section>
      )}

      {oneTimeSecret && (
        <div className="bg-[#050811] border border-cyan-500/40 rounded-lg p-5 space-y-3 ops-focus-glow">
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-xs font-medium text-cyan-400">One-Time API Key Reveal</p>
              <p className="text-sm font-semibold text-slate-100">
                Save this API key for {oneTimeSecret.agentName} now — it is hashed at rest and won&apos;t be shown again.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setOneTimeSecret(null)}
              className="px-3 py-1.5 text-xs text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
            >
              Dismiss
            </button>
          </div>
          <div className="flex items-center justify-between gap-3 bg-[#090F1E] border border-slate-800 rounded-md px-4 py-2.5">
            <code className="text-xs font-mono text-emerald-300 break-all">{oneTimeSecret.rawKey}</code>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(oneTimeSecret.rawKey);
                setOneTimeSecret({ ...oneTimeSecret, copied: true });
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 rounded text-white shrink-0"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{oneTimeSecret.copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      )}

      {/* Connected Agents Table */}
      <section aria-label="Registered Agents" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">Connected Agents ({agents.length})</h2>
        </div>
        {agents.length === 0 ? (
          <div className="p-6 text-xs text-slate-400">No agents registered yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-3 px-4 font-medium">Agent</th>
                  <th className="py-3 px-4 font-medium">Credential &amp; Spend</th>
                  <th className="py-3 px-4 font-medium">Effective Scope</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {agents.map((a) => {
                  const activeCred = a.credentials?.find((c) => c.revoked_at === null);
                  const isRevoked = a.status === 'REVOKED';
                  return (
                    <tr key={a.id} className="hover:bg-slate-800/30">
                      <td className="py-3 px-4 align-top">
                        <div className="font-semibold text-slate-100">{a.name}</div>
                        <div className="font-mono text-[11px] text-slate-400">{a.id}</div>
                        <p className="text-slate-400 mt-1 max-w-xs">{a.purpose}</p>
                      </td>
                      <td className="py-3 px-4 align-top font-mono text-[11px] text-slate-300 space-y-1 tabular-nums">
                        <div>{activeCred ? `${activeCred.key_prefix}*** (v${a.token_version})` : 'No active key'}</div>
                        <div className="text-slate-400">
                          Today: ₹{(a.spend_totals?.daily_spend_inr ?? 0).toLocaleString('en-IN')} · Month: ₹{(a.spend_totals?.monthly_spend_inr ?? 0).toLocaleString('en-IN')}
                        </div>
                      </td>
                      <td className="py-3 px-4 align-top font-mono text-[11px] text-cyan-300 max-w-[220px]">
                        {a.effective_scope?.effective_scope.length
                          ? a.effective_scope.effective_scope.join(', ')
                          : 'NONE (default-deny)'}
                      </td>
                      <td className="py-3 px-4 align-top">
                        <StatusLabel value={a.status} />
                      </td>
                      <td className="py-3 px-4 align-top text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => void handleRotate(a)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 disabled:opacity-40"
                          >
                            <RotateCw className="w-3 h-3" aria-hidden="true" />
                            <span>Rotate Key</span>
                          </button>
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => void handleToggleSuspend(a)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 disabled:opacity-40"
                          >
                            {a.status === 'ACTIVE' ? (
                              <>
                                <PauseCircle className="w-3 h-3" aria-hidden="true" />
                                <span>Pause</span>
                              </>
                            ) : (
                              <>
                                <PlayCircle className="w-3 h-3" aria-hidden="true" />
                                <span>Activate</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => void handleRevoke(a)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-rose-300 bg-rose-950/40 border border-rose-500/40 rounded hover:bg-rose-900/50 disabled:opacity-40"
                          >
                            <ShieldOff className="w-3 h-3" aria-hidden="true" />
                            <span>Revoke</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Plain-English Rule Builder */}
      <section aria-label="Plain-English Rules" className="ops-surface rounded-lg p-6 space-y-4 border border-cyan-500/30">
        <div className="flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-cyan-400" aria-hidden="true" />
          <h2 className="text-base font-semibold text-slate-100">Plain-English Guardrail Rules</h2>
        </div>

        <form onSubmit={handlePreviewPlain} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end text-xs">
          <div className="md:col-span-3">
            <label className="block text-slate-400 mb-1">Agent</label>
            <select
              value={plainAgentId}
              onChange={(e) => setPlainAgentId(e.target.value)}
              className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            >
              {agents.map((a) => (
                <option key={a.id} value={a.id}>{a.name}</option>
              ))}
            </select>
          </div>
          <div className="md:col-span-7">
            <label className="block text-slate-400 mb-1">Rule in plain English</label>
            <input
              type="text"
              required
              value={plainSentence}
              onChange={(e) => setPlainSentence(e.target.value)}
              className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            />
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={plainBusy}
              className="w-full py-2 px-3 font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
            >
              {plainBusy ? 'Checking...' : 'Preview Rule'}
            </button>
          </div>
        </form>

        <div className="flex flex-wrap gap-2">
          {PLAIN_EXAMPLES.map((ex) => (
            <button
              key={ex}
              type="button"
              onClick={() => setPlainSentence(ex)}
              className="px-2.5 py-1 text-[11px] text-slate-300 bg-[#070B14] border border-slate-800 rounded hover:border-cyan-500/40"
            >
              {ex}
            </button>
          ))}
        </div>

        {plainPreview && (
          <div className="p-4 rounded bg-[#070B14] border border-cyan-500/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
            <div className="space-y-1">
              <div className="text-cyan-300 font-semibold">{plainPreview.plain_summary}</div>
              <div className="font-mono text-[11px] text-slate-400">
                {plainPreview.resource}:{plainPreview.action} → {plainPreview.effect}
              </div>
            </div>
            <button
              type="button"
              disabled={plainBusy}
              onClick={() => void handleConfirmPlain()}
              className="inline-flex items-center gap-1.5 px-4 py-2 font-semibold text-white bg-emerald-600 rounded hover:bg-emerald-500 shrink-0"
            >
              <Check className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Save Rule to Gateway</span>
            </button>
          </div>
        )}

        {plainRules.length > 0 && (
          <div className="divide-y divide-slate-800/80 border-t border-slate-800 pt-2 text-xs">
            {plainRules.slice(0, 6).map((r) => (
              <div key={r.id} className="py-2 flex items-center justify-between gap-3">
                <span className="text-slate-200">&quot;{r.original_sentence}&quot;</span>
                <span className="font-mono text-[11px] text-slate-400">{r.subject_agent_id} · {r.status}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Register Agent + Delegation + Policy What-If Simulator */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleRegister} className="ops-surface rounded-lg p-5 space-y-3 text-xs">
          <h2 className="text-base font-semibold text-slate-100">Register New Agent</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Agent Name"
              className="px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            />
            <select
              value={parentAgentId}
              onChange={(e) => setParentAgentId(e.target.value)}
              className="px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            >
              <option value="">Root Agent (no parent)</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>Child of {a.name}</option>
              ))}
            </select>
            <input
              type="text"
              required
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              placeholder="Purpose (e.g. Compare keyboards within ₹2,000 budget)"
              className="sm:col-span-2 px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            />
            <input
              type="number"
              min={1}
              max={8760}
              value={ttlHours}
              onChange={(e) => setTtlHours(Number(e.target.value))}
              aria-label="Key lifetime hours"
              className="px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100 font-mono"
            />
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{submitting ? 'Creating...' : 'Register & Issue Key'}</span>
            </button>
          </div>
        </form>

        <form onSubmit={handleSimulate} className="ops-surface rounded-lg p-5 space-y-3 text-xs">
          <h2 className="text-base font-semibold text-slate-100">Read-Only Policy What-If Simulator</h2>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <select
              value={simAgentId}
              onChange={(e) => setSimAgentId(e.target.value)}
              className="px-2.5 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            >
              {agents.map((a) => (
                <option key={a.id} value={a.id}>{a.name}</option>
              ))}
            </select>
            <select
              value={simResource}
              onChange={(e) => setSimResource(e.target.value)}
              className="px-2.5 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100 font-mono"
            >
              <option value="payment">payment</option>
              <option value="catalog">catalog</option>
              <option value="email">email</option>
              <option value="vault">vault</option>
            </select>
            <select
              value={simAction}
              onChange={(e) => setSimAction(e.target.value)}
              className="px-2.5 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100 font-mono"
            >
              <option value="purchase">purchase</option>
              <option value="read">read</option>
              <option value="write">write</option>
            </select>
            <select
              value={simEffect}
              onChange={(e) => setSimEffect(e.target.value as 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED')}
              className="px-2.5 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100 font-mono"
            >
              <option value="ALLOW">ALLOW</option>
              <option value="DENY">DENY</option>
              <option value="APPROVAL_REQUIRED">ASK</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <input
              type="number"
              value={simMaxAmount}
              onChange={(e) => setSimMaxAmount(e.target.value)}
              placeholder="Max INR cap"
              className="w-32 px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100 font-mono"
            />
            <button
              type="submit"
              disabled={simBusy}
              className="px-4 py-2 font-semibold text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:border-cyan-400 disabled:opacity-50"
            >
              {simBusy ? 'Simulating...' : 'Simulate Impact'}
            </button>
          </div>
          {simResult && (
            <div className="p-3 rounded bg-[#070B14] border border-slate-800 space-y-1 font-mono text-[11px] text-slate-300">
              {simResult.differences.filter((d) => d.changed).length === 0 ? (
                <div>No decision changes on standard probes (active policies untouched).</div>
              ) : (
                simResult.differences
                  .filter((d) => d.changed)
                  .slice(0, 4)
                  .map((d, i) => (
                    <div key={i}>
                      {d.probe_label}: {d.existing_decision} &rarr; <span className="text-cyan-300">{d.proposed_decision}</span>
                    </div>
                  ))
              )}
            </div>
          )}
        </form>
      </div>

      {/* Delegation & Active Policies Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
        <form onSubmit={handleDelegate} className="ops-surface rounded-lg p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-100">Bounded Delegation Grant</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <select
              value={delParentId}
              onChange={(e) => setDelParentId(e.target.value)}
              className="px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            >
              {agents.map((a) => (
                <option key={a.id} value={a.id}>Parent: {a.name}</option>
              ))}
            </select>
            <select
              value={delChildId}
              onChange={(e) => setDelChildId(e.target.value)}
              className="px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
            >
              {agents.map((a) => (
                <option key={a.id} value={a.id}>Child: {a.name}</option>
              ))}
            </select>
            <input
              type="text"
              value={delScope}
              onChange={(e) => setDelScope(e.target.value)}
              placeholder="catalog:read"
              className="px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100 font-mono"
            />
            <button
              type="submit"
              disabled={delBusy}
              className="px-4 py-2 font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
            >
              {delBusy ? 'Checking...' : 'Issue Delegation'}
            </button>
          </div>
          {delegations.length > 0 && (
            <div className="divide-y divide-slate-800/80 pt-2">
              {delegations.slice(0, 4).map((d) => (
                <div key={d.id} className="py-1.5 flex items-center justify-between gap-2 font-mono text-[11px]">
                  <span className="text-slate-300">{d.parent_agent_id} &rarr; {d.child_agent_id} ({d.scope.join(', ')})</span>
                  <StatusLabel value={d.status} />
                </div>
              ))}
            </div>
          )}
        </form>

        <section className="ops-surface rounded-lg p-5 space-y-2.5">
          <h2 className="text-base font-semibold text-slate-100">Active Gateway Policies ({policies.length})</h2>
          <div className="divide-y divide-slate-800/80 max-h-56 overflow-y-auto">
            {policies.map((p) => (
              <div key={p.id} className="py-2 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-slate-100">{p.name}</div>
                  <div className="font-mono text-[11px] text-slate-400">
                    {p.subject_agent_id} · v{p.version} · {p.rules.length} rule(s)
                  </div>
                </div>
                <StatusLabel value={p.status} />
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
