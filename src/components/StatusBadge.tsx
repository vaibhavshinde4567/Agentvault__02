import { AlertTriangle, CheckCircle2, Clock, Loader2, ShieldOff, XCircle } from 'lucide-react';

interface StatusLabelProps {
  value: string;
}

export function StatusLabel({ value }: StatusLabelProps) {
  const upper = value.toUpperCase();

  if (
    upper === 'ACTIVE' ||
    upper === 'ALLOW' ||
    upper === 'ALLOWED' ||
    upper === 'EXECUTED' ||
    upper === 'SUCCEEDED' ||
    upper === 'COMMITTED' ||
    upper === 'PASS' ||
    upper === 'DONE' ||
    upper === 'VERIFIED' ||
    upper === 'CONNECTED_VERIFIED'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  if (upper === 'RUNNING' || upper === 'QUEUED') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300 whitespace-nowrap">
        <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  if (
    upper === 'APPROVAL_REQUIRED' ||
    upper === 'WAITING_FOR_APPROVAL' ||
    upper === 'PENDING' ||
    upper === 'SUSPENDED' ||
    upper === 'PAUSED' ||
    upper === 'APPROVED' ||
    upper === 'MEDIUM' ||
    upper === 'AWAITING_SERVER_CREDENTIALS' ||
    upper === 'REQUIRES_CREDENTIALS' ||
    upper === 'REQUIRES_PROVIDER_CONFIG' ||
    upper === 'NEEDS SETUP'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
        <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper.replace(/_/g, ' ')}</span>
      </span>
    );
  }

  if (upper === 'REVOKED' || upper === 'STOPPED') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400 whitespace-nowrap">
        <ShieldOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  if (
    upper === 'BLOCKED' ||
    upper === 'DENY' ||
    upper === 'REJECTED' ||
    upper === 'FAILED' ||
    upper === 'EXPIRED' ||
    upper === 'HIGH' ||
    upper === 'CRITICAL' ||
    upper === 'BROKEN' ||
    upper === 'CONNECTION_ERROR' ||
    upper === 'AI UNAVAILABLE'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
        <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 whitespace-nowrap">
      <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{upper}</span>
    </span>
  );
}
