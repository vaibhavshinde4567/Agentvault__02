import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  Info,
  MinusCircle,
  XCircle,
} from 'lucide-react';
import type { LabScenarioResult, LifecycleStageStep } from '../types/agentvault';

interface LifecycleVisualizerProps {
  result: LabScenarioResult | null;
}

const DEFAULT_STAGES: LifecycleStageStep[] = [
  { stage: 'Agent', status: 'INFO', detail: 'Agent prepares protected tool invocation.' },
  { stage: 'Identity Validation', status: 'INFO', detail: 'Backend verifies owner-isolated active agent record.' },
  { stage: 'Credential Validation', status: 'INFO', detail: 'API key HMAC digest or scoped JWT & token_version checked.' },
  { stage: 'Policy Evaluation', status: 'INFO', detail: 'Default-deny rule engine evaluates resource, action, and constraints.' },
  { stage: 'Delegation Validation', status: 'INFO', detail: 'Parent ancestry & literal scope intersection verified.' },
  { stage: 'Transaction Controls', status: 'INFO', detail: 'Server recomputes totals and checks atomic budget caps.' },
  { stage: 'Decision', status: 'INFO', detail: 'Deterministic ALLOW, DENY, or APPROVAL REQUIRED issued.' },
  { stage: 'Execution', status: 'INFO', detail: 'Adapter executes only if explicitly allowed.' },
  { stage: 'Audit', status: 'INFO', detail: 'Hash-chained event appended with redacted parameters.' },
];

function stageStyles(status: LifecycleStageStep['status'], selected: boolean) {
  const ring = selected ? 'ring-1 ring-cyan-400/70' : '';
  switch (status) {
    case 'PASS':
      return `bg-emerald-950/35 border-emerald-500/40 text-emerald-300 ${ring}`;
    case 'BLOCKED':
      return `bg-rose-950/40 border-rose-500/50 text-rose-300 ${ring}`;
    case 'APPROVAL_REQUIRED':
      return `bg-amber-950/40 border-amber-500/50 text-amber-300 ${ring}`;
    case 'SKIPPED':
      return `bg-slate-900/60 border-slate-800 text-slate-500 ${ring}`;
    default:
      return `bg-slate-900/80 border-slate-700/80 text-slate-300 ${ring}`;
  }
}

function StageIcon({ status }: { status: LifecycleStageStep['status'] }) {
  switch (status) {
    case 'PASS':
      return <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />;
    case 'BLOCKED':
      return <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" aria-hidden="true" />;
    case 'APPROVAL_REQUIRED':
      return <Clock className="w-3.5 h-3.5 text-amber-400 shrink-0" aria-hidden="true" />;
    case 'SKIPPED':
      return <MinusCircle className="w-3.5 h-3.5 text-slate-500 shrink-0" aria-hidden="true" />;
    default:
      return <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0" aria-hidden="true" />;
  }
}

export function LifecycleVisualizer({ result }: LifecycleVisualizerProps) {
  const [selectedIdx, setSelectedIdx] = useState<number>(6);
  const steps = result?.lifecycle_trace ?? DEFAULT_STAGES;
  const activeStep = steps[selectedIdx] ?? steps[0];

  return (
    <div className="ops-surface ops-focus-glow rounded-lg p-6 space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <p className="text-xs font-medium text-cyan-400">
            Mandatory Gateway Pipeline
          </p>
          <h2 className="text-base font-semibold text-slate-100 mt-0.5">
            {result ? result.title : '9-Stage Deterministic Request Lifecycle'}
          </h2>
        </div>

        {result ? (
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span
              className={`font-mono font-semibold px-2.5 py-1 rounded border ${
                result.decision_badge === 'ALLOW'
                  ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
                  : result.decision_badge === 'APPROVAL_REQUIRED'
                    ? 'bg-amber-950/60 border-amber-500/40 text-amber-300'
                    : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
              }`}
            >
              {result.decision_badge === 'APPROVAL_REQUIRED' ? 'APPROVAL REQUIRED' : result.decision_badge}
            </span>
            <span className="font-mono text-cyan-300">{result.reason_code}</span>
            <span className="text-slate-500" aria-hidden="true">·</span>
            <span className="font-mono text-slate-400 tabular-nums">{result.latency_ms} ms</span>
          </div>
        ) : (
          <span className="text-xs text-slate-400">
            Run any scenario below to trace live backend enforcement across all 9 stages.
          </span>
        )}
      </div>

      {/* 9-Stage Horizontal / Responsive Flow */}
      <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-9 gap-2 items-stretch">
        {steps.map((step, idx) => (
          <div key={step.stage} className="flex items-stretch gap-1.5">
            <button
              type="button"
              onClick={() => setSelectedIdx(idx)}
              className={`flex-1 text-left rounded-md border p-3 transition-colors flex flex-col justify-between gap-2 ${stageStyles(
                step.status,
                selectedIdx === idx
              )} hover:border-cyan-400/50`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="font-mono text-[10px] text-slate-400 tabular-nums">0{idx + 1}</span>
                <StageIcon status={step.status} />
              </div>
              <div className="text-xs font-medium leading-snug text-slate-100">{step.stage}</div>
            </button>
            {idx < steps.length - 1 && (
              <div className="hidden lg:flex items-center text-slate-600 shrink-0" aria-hidden="true">
                <ArrowRight className="w-3 h-3" />
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Selected Stage & Real Backend Evidence Strip */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 bg-[#070B14] border border-slate-800 rounded-md p-4 text-xs">
        <div className="lg:col-span-7 space-y-1.5">
          <div className="flex items-center gap-2 text-cyan-300 font-medium">
            <StageIcon status={activeStep.status} />
            <span>Stage: {activeStep.stage}</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono text-[11px] text-slate-400">{activeStep.status}</span>
          </div>
          <p className="text-slate-200 leading-relaxed">{activeStep.detail}</p>
          {result && (
            <p className="text-slate-400 pt-1">
              Outcome: <span className="text-slate-200">{result.message}</span>
            </p>
          )}
        </div>

        <div className="lg:col-span-5 border-t lg:border-t-0 lg:border-l border-slate-800 pt-3 lg:pt-0 lg:pl-4 space-y-1 font-mono text-[11px] text-slate-400">
          <div>
            agent_id: <span className="text-slate-200">{result?.agent_id ?? '—'}</span>
          </div>
          <div>
            action: <span className="text-slate-200">{result?.requested_action ?? '—'}</span>
          </div>
          <div>
            policy_version:{' '}
            <span className="text-slate-200">
              {result?.policy_version !== null && result?.policy_version !== undefined ? `v${result.policy_version}` : 'N/A'}
            </span>
          </div>
          <div>
            audit_event:{' '}
            <span className="text-cyan-300">
              {result?.audit_event ? `#${result.audit_event.seq} (${result.audit_event.event_id})` : '—'}
            </span>
          </div>
          <div className="truncate">
            sha256_hash:{' '}
            <span className="text-emerald-400">
              {result?.audit_event ? result.audit_event.event_hash : '—'}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
