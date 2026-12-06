import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  ExternalLink,
  FileCheck2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Wrench,
  X,
} from 'lucide-react';
import { api, type ApiClientError } from '../../api/client';
import type {
  AgentItem,
  DashboardOverview,
  OwnerProfile,
  SentinelRunRecord,
  SentinelRunStreamEvent,
  SentinelStepKind,
  SentinelStepRecord,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';
import { StepUpVerifyModal } from '../auth/StepUpVerifyModal';

interface AgentHomeViewProps {
  owner: OwnerProfile | null;
  overview: DashboardOverview | null;
  agents: AgentItem[];
  onRefreshWorkspace: () => Promise<void>;
  onNavigateApprovals: () => void;
}

const EXAMPLE_GOALS: Array<{ title: string; subtitle: string; goal: string }> = [
  {
    title: 'Protect my vault',
    subtitle: 'Checks breaches, weak & reused passwords, expiry dates',
    goal: 'Are any of my passwords unsafe? Check for breaches, weak or reused passwords, and upcoming expiry dates, then summarize a safe fix plan.',
  },
  {
    title: 'Check a message or link',
    subtitle: 'Safe fetch, domain age, isolated reader & web sources',
    goal: 'Is this payment message a scam? Check https://example.com and tell me if it is Safe, Suspicious, Dangerous, or Not enough evidence with cited sources: "Urgent bank notice: verify your password immediately to avoid suspension."',
  },
  {
    title: 'Investigate ShopBot & rules',
    subtitle: 'Reads activity logs, policies & probes boundaries',
    goal: 'Review my connected agents (including ShopBot), check recent blocked actions or activity, and verify whether spending limits and email protections are holding.',
  },
];

function stepIcon(kind: SentinelStepKind) {
  switch (kind) {
    case 'plan':
      return <Sparkles className="w-4 h-4 text-cyan-400 shrink-0" aria-hidden="true" />;
    case 'tool_call':
      return <Wrench className="w-4 h-4 text-cyan-300 shrink-0" aria-hidden="true" />;
    case 'tool_result':
      return <Check className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />;
    case 'decision':
      return <ShieldCheck className="w-4 h-4 text-amber-300 shrink-0" aria-hidden="true" />;
    case 'approval_wait':
      return <Clock className="w-4 h-4 text-amber-400 shrink-0" aria-hidden="true" />;
    case 'report':
      return <FileCheck2 className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />;
    case 'error':
      return <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />;
  }
}

export function AgentHomeView({
  owner,
  overview,
  agents,
  onRefreshWorkspace,
  onNavigateApprovals,
}: AgentHomeViewProps) {
  const [goalInput, setGoalInput] = useState('');
  const [runs, setRuns] = useState<SentinelRunRecord[]>([]);
  const [activeRun, setActiveRun] = useState<SentinelRunRecord | null>(null);
  const [steps, setSteps] = useState<SentinelStepRecord[]>([]);
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [starting, setStarting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});
  const [highlightedStepId, setHighlightedStepId] = useState<string | null>(null);

  // Step-up modal if an approval action (e.g. revoke_agent) requires recent verification
  const [stepUpOpen, setStepUpOpen] = useState(false);

  const streamAbortRef = useRef<AbortController | null>(null);

  const attachRunStream = useCallback(
    (runId: string) => {
      if (streamAbortRef.current) {
        streamAbortRef.current.abort();
      }
      const controller = new AbortController();
      streamAbortRef.current = controller;

      void api
        .streamRunEvents(
          runId,
          (evt: SentinelRunStreamEvent) => {
            if (evt.type === 'started') {
              setActiveRun(evt.run);
              setSteps(evt.run.steps ?? []);
            } else if (evt.type === 'step') {
              setSteps((prev) => {
                if (prev.some((s) => s.id === evt.step.id)) return prev;
                return [...prev, evt.step];
              });
              setActiveRun((prev) => (prev ? { ...prev, status: evt.status } : prev));
            } else if (
              evt.type === 'approval_wait' ||
              evt.type === 'done' ||
              evt.type === 'stopped' ||
              evt.type === 'paused' ||
              evt.type === 'failed'
            ) {
              setActiveRun(evt.run);
              if (evt.run.steps) setSteps(evt.run.steps);
              setRuns((prev) => {
                const rest = prev.filter((r) => r.id !== evt.run.id);
                return [evt.run, ...rest];
              });
              if (evt.type === 'failed') {
                setError(evt.message);
              }
              void onRefreshWorkspace();
            }
          },
          controller.signal
        )
        .catch(() => {
          // Stream closed or aborted cleanly
        });
    },
    [onRefreshWorkspace]
  );

  const loadRuns = useCallback(async () => {
    setLoadingRuns(true);
    try {
      const res = await api.listRuns(20);
      setRuns(res.runs);
      if (!activeRun && res.runs.length > 0) {
        const detail = await api.getRun(res.runs[0].id);
        setActiveRun(detail.run);
        setSteps(detail.run.steps ?? []);
        if (detail.run.status === 'running' || detail.run.status === 'queued') {
          attachRunStream(detail.run.id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Sentinel runs.');
    } finally {
      setLoadingRuns(false);
    }
  }, [activeRun, attachRunStream]);

  useEffect(() => {
    void loadRuns();
    return () => {
      streamAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectRun = async (runId: string) => {
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.getRun(runId);
      setActiveRun(res.run);
      setSteps(res.run.steps ?? []);
      if (res.run.status === 'running' || res.run.status === 'queued') {
        attachRunStream(res.run.id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load run details.');
    }
  };

  const launchGoal = async (goalText: string) => {
    const clean = goalText.trim();
    if (!clean) return;
    setStarting(true);
    setError(null);
    setStatusMsg(null);
    setHighlightedStepId(null);
    try {
      const res = await api.startRun(clean, false);
      setActiveRun(res.run);
      setSteps(res.run.steps ?? []);
      setRuns((prev) => [res.run, ...prev.filter((r) => r.id !== res.run.id)]);
      attachRunStream(res.run.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start Sentinel run.');
    } finally {
      setStarting(false);
    }
  };

  const handleSubmitGoal = async (e: FormEvent) => {
    e.preventDefault();
    await launchGoal(goalInput);
  };

  const handleStopRun = async () => {
    if (!activeRun) return;
    setStopping(true);
    setError(null);
    try {
      const res = await api.stopRun(activeRun.id);
      setActiveRun((prev) => (prev ? { ...prev, ...res.run } : res.run));
      setStatusMsg('Stop requested — Sentinel halted cleanly at the server gateway.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to stop Sentinel run.');
    } finally {
      setStopping(false);
    }
  };

  const handleDecision = async (decision: 'APPROVED' | 'REJECTED') => {
    if (!activeRun?.pending_approval_id) return;
    setApprovalBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.decideApproval(activeRun.pending_approval_id, decision, true);
      setStatusMsg(
        decision === 'APPROVED'
          ? 'Approved — Sentinel resumed the run.'
          : 'Rejected — Sentinel respected your denial and resumed safely.'
      );
      if (res.resumed_run) {
        const refreshed = await api.getRun(res.resumed_run.id);
        setActiveRun(refreshed.run);
        setSteps(refreshed.run.steps ?? []);
        if (refreshed.run.status === 'running' || refreshed.run.status === 'queued') {
          attachRunStream(refreshed.run.id);
        }
      } else {
        await handleSelectRun(activeRun.id);
      }
      await onRefreshWorkspace();
    } catch (err) {
      const apiErr = err as ApiClientError;
      if (apiErr.code === 'STEP_UP_REQUIRED') {
        setStepUpOpen(true);
      } else {
        setError(apiErr.message || 'Approval decision failed.');
      }
    } finally {
      setApprovalBusy(false);
    }
  };

  const jumpToCitationStep = (stepId: string) => {
    setHighlightedStepId(stepId);
    setExpandedSteps((prev) => ({ ...prev, [stepId]: true }));
    const el = document.getElementById(`sentinel-step-${stepId}`);
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };

  const geminiStatus = overview?.gemini;
  const isActiveRunning = activeRun?.status === 'running' || activeRun?.status === 'queued';
  const modelBadgeText = activeRun
    ? activeRun.model_used || 'AI unavailable'
    : geminiStatus?.configured
      ? geminiStatus.planner_model
      : 'AI unavailable';

  return (
    <div className="space-y-6">
      {/* Compact Header & Live KPI Strip */}
      <div className="border-b border-slate-800 pb-5 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <div className="flex items-center gap-2 text-xs font-medium text-cyan-400">
            <Bot className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Sentinel Autonomous Security Agent</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            What should I protect or check?
          </h1>
          <p className="text-sm text-slate-400">
            Ask Sentinel to audit your passwords, inspect suspicious messages or links, or investigate connected AI agents. Every action runs through the server security gateway.
          </p>
        </div>

        <div className="grid grid-cols-3 gap-2.5 text-xs shrink-0">
          <div className="bg-[#0A101F] border border-slate-800 rounded-md px-3 py-2">
            <div className="text-slate-400">Active Agents</div>
            <div className="font-mono font-semibold text-slate-100 tabular-nums mt-0.5">
              {overview?.counts.active_agents ?? agents.filter((a) => a.status === 'ACTIVE').length}
            </div>
          </div>
          <button
            type="button"
            onClick={onNavigateApprovals}
            className="text-left bg-[#0A101F] border border-slate-800 hover:border-cyan-500/40 rounded-md px-3 py-2 transition-colors"
          >
            <div className="text-slate-400">Approvals</div>
            <div className="font-mono font-semibold text-amber-300 tabular-nums mt-0.5">
              {overview?.counts.pending_approvals ?? 0}
            </div>
          </button>
          <div className="bg-[#0A101F] border border-slate-800 rounded-md px-3 py-2">
            <div className="text-slate-400">AI Budget</div>
            <div className="font-mono font-semibold text-cyan-300 tabular-nums mt-0.5">
              {overview?.daily_budget ? `${overview.daily_budget.remaining}/${overview.daily_budget.daily_limit}` : '—'}
            </div>
          </div>
        </div>
      </div>

      {overview?.kill_switch && (
        <div role="alert" className="px-4 py-3 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 text-rose-400" aria-hidden="true" />
          <span>Emergency Global Kill Switch is active in Settings — all autonomous agent runs are halted.</span>
        </div>
      )}

      {geminiStatus && !geminiStatus.configured && (
        <div className="px-4 py-3 rounded-md bg-rose-950/40 border border-rose-500/40 text-xs text-rose-200">
          AI unavailable: <code className="font-mono">GEMINI_API_KEY</code> is not configured on the server. Sentinel refuses to fabricate AI steps when the model is unavailable.
        </div>
      )}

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

      {/* Goal Composer + Example Goals */}
      <section aria-label="Sentinel Goal Input" className="ops-surface ops-focus-glow rounded-lg p-5 space-y-4">
        <form onSubmit={handleSubmitGoal} className="space-y-3">
          <label htmlFor="sentinel-goal-input" className="sr-only">
            What should Sentinel protect or check?
          </label>
          <textarea
            id="sentinel-goal-input"
            rows={3}
            value={goalInput}
            onChange={(e) => setGoalInput(e.target.value)}
            placeholder="Describe any security goal in plain English — e.g. 'Are any of my passwords breached or expiring soon?' or paste a suspicious link..."
            className="w-full px-4 py-3 text-sm border border-slate-700 rounded-md bg-[#060A13] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-400">Model:</span>
              <span
                className={`font-mono px-2 py-0.5 rounded border ${
                  modelBadgeText === 'AI unavailable'
                    ? 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                    : 'bg-[#070B14] border-slate-700 text-cyan-300'
                }`}
              >
                {modelBadgeText}
              </span>
              {activeRun && (
                <>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="font-mono text-slate-400 tabular-nums">
                    Turns {activeRun.model_turns_used}/12 · Tools {activeRun.tool_calls_used}/20
                  </span>
                </>
              )}
            </div>

            <div className="flex items-center gap-2">
              {isActiveRunning && (
                <button
                  type="button"
                  disabled={stopping}
                  onClick={() => void handleStopRun()}
                  className="min-h-[42px] inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-rose-200 bg-rose-950/70 border border-rose-500/50 rounded-md hover:bg-rose-900/70 disabled:opacity-50"
                >
                  <Square className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{stopping ? 'Stopping...' : 'Stop Run'}</span>
                </button>
              )}
              <button
                type="submit"
                disabled={starting || !goalInput.trim()}
                className="min-h-[42px] inline-flex items-center gap-2 px-5 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 transition-colors"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{starting ? 'Starting Run...' : 'Run Sentinel'}</span>
              </button>
            </div>
          </div>
        </form>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-slate-800/80">
          {EXAMPLE_GOALS.map((ex) => (
            <button
              key={ex.title}
              type="button"
              disabled={starting}
              onClick={() => {
                setGoalInput(ex.goal);
                void launchGoal(ex.goal);
              }}
              className="text-left p-3.5 rounded-md bg-[#070B14] border border-slate-800 hover:border-cyan-500/45 transition-colors space-y-1"
            >
              <div className="text-xs font-semibold text-cyan-300">{ex.title}</div>
              <div className="text-[11px] text-slate-400 leading-snug">{ex.subtitle}</div>
            </button>
          ))}
        </div>
      </section>

      {/* Main Split: Active Run Timeline & Report (left) + Run History (right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-8 space-y-5 min-w-0">
          {!activeRun ? (
            <section className="ops-surface rounded-lg p-8 text-center space-y-2">
              <Bot className="w-6 h-6 text-cyan-400 mx-auto" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">No Sentinel run selected</h2>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Enter any security goal above or click one of the starter actions to watch Gemini plan, call tools through the security gateway, and produce a cited report.
              </p>
            </section>
          ) : (
            <>
              {/* Active Run Summary Bar */}
              <section className="ops-surface rounded-lg p-5 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <StatusLabel value={activeRun.status} />
                      <span className="font-mono text-slate-400">{activeRun.id}</span>
                      <span
                        className={`font-mono text-[11px] px-2 py-0.5 rounded border ${
                          activeRun.model_used
                            ? 'bg-[#070B14] border-slate-700 text-cyan-300'
                            : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                        }`}
                      >
                        {activeRun.model_used ? activeRun.model_used : 'AI unavailable'}
                      </span>
                    </div>
                    <h2 className="text-sm font-semibold text-slate-100 break-words">{activeRun.goal}</h2>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 tabular-nums shrink-0">
                    {new Date(activeRun.created_at).toLocaleString()}
                  </div>
                </div>

                {/* Inline Approval Pause Banner */}
                {activeRun.status === 'waiting_for_approval' && activeRun.pending_approval_id && (
                  <div className="p-4 rounded-md bg-amber-950/35 border border-amber-500/50 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
                        <Clock className="w-4 h-4 shrink-0" aria-hidden="true" />
                        <span>Sentinel paused and needs your approval</span>
                      </div>
                      <span className="font-mono text-[11px] text-amber-200">{activeRun.pending_approval_id}</span>
                    </div>
                    <div className="text-xs text-slate-200 space-y-1">
                      <div>
                        Requested tool: <code className="font-mono text-cyan-300">{activeRun.pending_tool_name}</code>
                      </div>
                      {activeRun.pending_tool_args && (
                        <pre className="p-2.5 rounded bg-[#060A13] border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">
                          {JSON.stringify(activeRun.pending_tool_args, null, 2)}
                        </pre>
                      )}
                      {activeRun.pending_tool_name === 'generate_and_save_password' && (
                        <p className="text-[11px] text-amber-200/90">
                          Note: Sentinel cannot log in to external websites to change your password automatically. Approving saves a strong password in your AgentVault and keeps your old one in history for undo.
                        </p>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={approvalBusy}
                        onClick={() => void handleDecision('APPROVED')}
                        className="min-h-[38px] inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-emerald-600 rounded hover:bg-emerald-500 disabled:opacity-50"
                      >
                        <Check className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{approvalBusy ? 'Resuming...' : 'Approve & Resume'}</span>
                      </button>
                      <button
                        type="button"
                        disabled={approvalBusy}
                        onClick={() => void handleDecision('REJECTED')}
                        className="min-h-[38px] inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-rose-200 bg-rose-950/70 border border-rose-500/40 rounded hover:bg-rose-900/70 disabled:opacity-50"
                      >
                        <X className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Reject</span>
                      </button>
                    </div>
                  </div>
                )}

                {activeRun.error_message && (
                  <div className="p-3 rounded bg-rose-950/50 border border-rose-500/40 text-xs text-rose-200">
                    {activeRun.error_message}
                  </div>
                )}
              </section>

              {/* Final Verified Report Card */}
              {activeRun.final_report && (
                <section aria-label="Sentinel Final Report" className="ops-surface rounded-lg p-5 border border-emerald-500/35 space-y-4">
                  <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
                    <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                      <FileCheck2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                      <span>Verified Report</span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">
                      {activeRun.final_report.findings.length} finding(s) cited
                    </span>
                  </div>

                  <p className="text-sm text-slate-100 leading-relaxed">{activeRun.final_report.summary}</p>

                  {activeRun.final_report.findings.length > 0 && (
                    <div className="space-y-2.5">
                      <div className="text-xs font-medium text-slate-300">Findings &amp; Step Evidence</div>
                      {activeRun.final_report.findings.map((f, idx) => (
                        <div key={idx} className="p-3.5 rounded-md bg-[#070B14] border border-slate-800 space-y-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-100">{f.title}</span>
                            <StatusLabel value={f.severity} />
                          </div>
                          <p className="text-xs text-slate-300 leading-relaxed">{f.detail}</p>
                          <div className="flex flex-wrap items-center gap-1.5 pt-1">
                            <span className="text-[11px] text-slate-400">Evidence:</span>
                            {f.evidence_step_ids.map((sid) => (
                              <button
                                key={sid}
                                type="button"
                                onClick={() => jumpToCitationStep(sid)}
                                className="px-2 py-0.5 text-[11px] font-mono text-cyan-300 bg-[#0D1424] border border-cyan-500/30 rounded hover:border-cyan-400"
                              >
                                {sid}
                              </button>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    {activeRun.final_report.actions_taken.length > 0 && (
                      <div className="p-3 rounded bg-[#070B14] border border-slate-800 space-y-1.5">
                        <div className="font-semibold text-emerald-300">Actions Taken</div>
                        <ul className="space-y-1 text-slate-300 list-disc pl-4">
                          {activeRun.final_report.actions_taken.map((a, i) => (
                            <li key={i}>{a}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {activeRun.final_report.still_open.length > 0 && (
                      <div className="p-3 rounded bg-[#070B14] border border-slate-800 space-y-1.5">
                        <div className="font-semibold text-amber-300">Still Open / Next Steps</div>
                        <ul className="space-y-1 text-slate-300 list-disc pl-4">
                          {activeRun.final_report.still_open.map((s, i) => (
                            <li key={i}>{s}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  {activeRun.final_report.evidence_links.length > 0 && (
                    <div className="space-y-1.5 text-xs">
                      <div className="font-medium text-slate-300">Sources</div>
                      <div className="flex flex-wrap gap-2">
                        {activeRun.final_report.evidence_links.map((lnk, i) => (
                          <a
                            key={i}
                            href={lnk.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#070B14] border border-slate-700 text-cyan-300 hover:border-cyan-500/50"
                          >
                            <span>{lnk.title || lnk.url}</span>
                            <ExternalLink className="w-3 h-3" aria-hidden="true" />
                          </a>
                        ))}
                      </div>
                    </div>
                  )}
                </section>
              )}

              {/* Live Step Timeline */}
              <section aria-label="Sentinel Step Timeline" className="ops-surface rounded-lg overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">
                    Execution Timeline ({steps.length} step{steps.length === 1 ? '' : 's'})
                  </h3>
                  <span className="font-mono text-[11px] text-slate-400">Saved step by step</span>
                </div>

                {steps.length === 0 ? (
                  <div className="p-6 text-xs text-slate-400">
                    Waiting for Sentinel step events...
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {steps.map((st) => {
                      const expanded = Boolean(expandedSteps[st.id]);
                      const highlighted = highlightedStepId === st.id;
                      return (
                        <div
                          key={st.id}
                          id={`sentinel-step-${st.id}`}
                          className={`p-4 space-y-2 transition-colors ${
                            highlighted ? 'bg-cyan-950/25' : ''
                          }`}
                        >
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex items-start gap-2.5 min-w-0">
                              <div className="mt-0.5">{stepIcon(st.kind)}</div>
                              <div className="min-w-0 space-y-0.5">
                                <div className="text-xs font-medium text-slate-100 break-words">
                                  {st.title}
                                </div>
                                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400 tabular-nums">
                                  <span>#{st.step_index}</span>
                                  <span className="text-cyan-300">{st.id}</span>
                                  <span>{st.kind}</span>
                                  <span>{st.duration_ms} ms</span>
                                </div>
                              </div>
                            </div>
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedSteps((prev) => ({ ...prev, [st.id]: !prev[st.id] }))
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] text-slate-300 bg-[#070B14] border border-slate-700 rounded hover:border-cyan-500/40 shrink-0"
                            >
                              {expanded ? (
                                <ChevronDown className="w-3 h-3" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="w-3 h-3" aria-hidden="true" />
                              )}
                              <span>{expanded ? 'Hide' : 'Detail'}</span>
                            </button>
                          </div>

                          {expanded && (
                            <pre className="p-3 rounded bg-[#060A13] border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto max-h-64">
                              {JSON.stringify(st.detail, null, 2)}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            </>
          )}
        </div>

        {/* Right Column: Run History */}
        <aside aria-label="Recent Sentinel Runs" className="lg:col-span-4 ops-surface rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Run History ({runs.length})</h2>
            <button
              type="button"
              onClick={() => void loadRuns()}
              className="text-xs text-cyan-300 hover:underline"
            >
              Refresh
            </button>
          </div>
          {loadingRuns && runs.length === 0 ? (
            <div className="p-5 h-32 animate-pulse bg-[#070B14]" />
          ) : runs.length === 0 ? (
            <div className="p-5 text-xs text-slate-400">No runs recorded yet.</div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[640px] overflow-y-auto">
              {runs.map((r) => {
                const selected = activeRun?.id === r.id;
                return (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => void handleSelectRun(r.id)}
                    className={`w-full text-left p-4 space-y-1.5 transition-colors ${
                      selected ? 'bg-blue-600/15 border-r-2 border-cyan-400' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <StatusLabel value={r.status} />
                      <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                        {r.created_at.slice(11, 19)} UTC
                      </span>
                    </div>
                    <p className="text-xs text-slate-200 line-clamp-2">{r.goal}</p>
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span>{r.model_used || 'AI unavailable'}</span>
                      <span>{r.trigger_type}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </aside>
      </div>

      {/* Step-Up Modal for Sensitive Approvals (e.g., revoke_agent) */}
      <StepUpVerifyModal
        open={stepUpOpen}
        owner={owner}
        title="Confirm Identity to Approve"
        description="Permanently revoking an agent requires a fresh 6-digit Email OTP or Authenticator code."
        confirmLabel="Verify & Approve"
        onClose={() => setStepUpOpen(false)}
        onVerified={async () => {
          setStepUpOpen(false);
          await handleDecision('APPROVED');
        }}
      />
    </div>
  );
}
