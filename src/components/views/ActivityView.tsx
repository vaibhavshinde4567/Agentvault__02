import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  FileSearch,
  History,
  Radar,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api } from '../../api/client';
import type {
  ActivityTimelineEntry,
  AgentItem,
  AgentReceiptRecord,
  AlertItem,
  AuditChainVerification,
  AuditEventItem,
  OwnerProfile,
  PatrolBriefingRecord,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface ActivityViewProps {
  owner: OwnerProfile | null;
  agents: AgentItem[];
  auditEvents: AuditEventItem[];
  auditIntegrity: AuditChainVerification | null;
  alerts: AlertItem[];
  onRefreshWorkspace: () => Promise<void>;
}

export function ActivityView({
  owner,
  agents,
  auditEvents,
  auditIntegrity,
  alerts,
  onRefreshWorkspace,
}: ActivityViewProps) {
  const [receipts, setReceipts] = useState<AgentReceiptRecord[]>([]);
  const [timeline, setTimeline] = useState<ActivityTimelineEntry[]>([]);
  const [briefings, setBriefings] = useState<PatrolBriefingRecord[]>([]);
  const [chainState, setChainState] = useState<AuditChainVerification | null>(auditIntegrity);
  const [filteredEvents, setFilteredEvents] = useState<AuditEventItem[]>(auditEvents);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [undoBusyId, setUndoBusyId] = useState<string | null>(null);
  const [ackBusyId, setAckBusyId] = useState<string | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [summarizing, setSummarizing] = useState(false);
  const [auditSummary, setAuditSummary] = useState<{ provider: string; summary: string } | null>(null);

  const [agentFilter, setAgentFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [daysFilter, setDaysFilter] = useState('all');
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const [auditSearch, setAuditSearch] = useState('');

  useEffect(() => {
    setChainState(auditIntegrity);
  }, [auditIntegrity]);

  useEffect(() => {
    setFilteredEvents(auditEvents);
  }, [auditEvents]);

  const loadActivity = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const dateFrom =
        daysFilter === '1'
          ? new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
          : daysFilter === '7'
            ? new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString()
            : undefined;
      const [recRes, tlRes, patrolRes] = await Promise.all([
        api.listActivityReceipts(40),
        api.activityTimeline({
          agent_id: agentFilter || undefined,
          status: statusFilter || undefined,
          type: typeFilter !== 'all' ? typeFilter : undefined,
          date_from: dateFrom,
          limit: 50,
        }),
        api.getPatrolSettings().catch(() => ({ briefings: [] as PatrolBriefingRecord[] })),
      ]);
      setReceipts(recRes.receipts);
      setTimeline(tlRes.timeline);
      setBriefings(patrolRes.briefings);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load activity log.');
    } finally {
      setLoading(false);
    }
  }, [agentFilter, statusFilter, typeFilter, daysFilter]);

  useEffect(() => {
    void loadActivity();
  }, [loadActivity]);

  const handleUndo = async (receiptId: string) => {
    setUndoBusyId(receiptId);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.undoActivityReceipt(receiptId);
      setStatusMsg(res.message);
      await loadActivity();
      await onRefreshWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to undo this action.');
    } finally {
      setUndoBusyId(null);
    }
  };

  const handleAcknowledgeAlert = async (alertId: string) => {
    setAckBusyId(alertId);
    setError(null);
    try {
      await api.acknowledgeAlert(alertId);
      setStatusMsg(`Acknowledged alert ${alertId}.`);
      await onRefreshWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to acknowledge alert.');
    } finally {
      setAckBusyId(null);
    }
  };

  const handleVerifyAuditChain = async () => {
    setVerifyingChain(true);
    setError(null);
    try {
      const res = await api.verifyAuditChain();
      setChainState(res.integrity);
      setStatusMsg(
        res.integrity.valid
          ? `Audit hash chain verified (${res.integrity.hashes_recomputed} events checked).`
          : `Audit chain integrity alert: ${res.integrity.failure_reason ?? 'mismatch detected'}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Audit verification failed.');
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleSummarizeAudit = async () => {
    setSummarizing(true);
    setError(null);
    try {
      const res = await api.summarizeAudit();
      setAuditSummary(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to summarize audit trail.');
    } finally {
      setSummarizing(false);
    }
  };

  const handleSearchAudit = async (query: string) => {
    setAuditSearch(query);
    try {
      const res = await api.listAuditEvents(query.trim() ? { search: query.trim() } : undefined);
      setFilteredEvents(res.events);
      setChainState(res.integrity);
    } catch {
      // Keep current list on transient filter error
    }
  };

  const canAct = String(owner?.role ?? 'owner').toLowerCase() !== 'member';
  const openAlerts = alerts.filter((a) => !a.acknowledged);

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-800 pb-5 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-cyan-400">History, Briefings &amp; Tamper-Evident Audit</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100 mt-1">Activity</h1>
          <p className="text-sm text-slate-400 mt-1">
            Review every agent receipt with one-click Undo, inspect patrol briefings, and verify the SHA-256 audit hash chain.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadActivity()}
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/40 shrink-0"
        >
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Refresh Activity</span>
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

      {/* Action Receipts with Undo */}
      <section aria-label="Action Receipts" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <History className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Action Receipts ({receipts.length})</h2>
          </div>
          <span className="text-xs text-slate-400">Reversible vault &amp; rule actions can be undone</span>
        </div>

        {loading && receipts.length === 0 ? (
          <div className="p-6 h-28 animate-pulse bg-[#070B14]" />
        ) : receipts.length === 0 ? (
          <div className="p-6 text-xs text-slate-400">
            No agent actions recorded yet. When Sentinel or another agent executes an action, a receipt appears here.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80 max-h-[380px] overflow-y-auto">
            {receipts.map((rec) => (
              <div key={rec.id} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                <div className="min-w-0 space-y-1">
                  <p className="text-sm text-slate-100">{rec.plain_sentence}</p>
                  <div className="text-[11px] text-slate-400 tabular-nums">
                    {rec.created_at.slice(0, 19).replace('T', ' ')} UTC · {rec.agent_name}
                  </div>
                </div>
                <div className="shrink-0 flex items-center gap-2">
                  {rec.reversible && !rec.undone_at && canAct ? (
                    <button
                      type="button"
                      disabled={undoBusyId === rec.id}
                      onClick={() => void handleUndo(rec.id)}
                      className="min-h-[38px] inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400 disabled:opacity-50 whitespace-nowrap"
                    >
                      <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{undoBusyId === rec.id ? 'Undoing...' : 'Undo'}</span>
                    </button>
                  ) : rec.undone_at ? (
                    <span className="text-xs font-medium text-emerald-400 whitespace-nowrap">Undone</span>
                  ) : (
                    <span className="text-xs text-slate-500 whitespace-nowrap">Recorded</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Open Security Alerts + Daily Patrol Briefings */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section aria-label="Security Alerts" className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-amber-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                Security Alerts ({openAlerts.length} open)
              </h2>
            </div>
          </div>
          {alerts.length === 0 ? (
            <div className="p-6 text-xs text-slate-400">No security alerts raised.</div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[300px] overflow-y-auto">
              {alerts.slice(0, 15).map((al) => (
                <div key={al.id} className="px-5 py-3.5 flex items-start justify-between gap-3 text-xs">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusLabel value={al.severity} />
                      <span className="font-mono text-slate-400">{al.alert_type}</span>
                    </div>
                    <p className="text-slate-200 leading-relaxed">{al.message}</p>
                    <p className="font-mono text-[11px] text-slate-500">
                      {al.created_at.slice(0, 19).replace('T', ' ')} UTC
                    </p>
                  </div>
                  {!al.acknowledged && canAct ? (
                    <button
                      type="button"
                      disabled={ackBusyId === al.id}
                      onClick={() => void handleAcknowledgeAlert(al.id)}
                      className="px-2.5 py-1.5 text-[11px] font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:border-cyan-400 shrink-0"
                    >
                      {ackBusyId === al.id ? 'Saving...' : 'Acknowledge'}
                    </button>
                  ) : (
                    <span className="text-[11px] text-emerald-400 shrink-0">Acked</span>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        <section aria-label="Daily Patrol Briefings" className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Radar className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                Daily Patrol Briefings ({briefings.length})
              </h2>
            </div>
            <span className="text-[11px] text-slate-400">Configure in Settings</span>
          </div>
          {briefings.length === 0 ? (
            <div className="p-6 text-xs text-slate-400">
              No patrol briefings yet. Enable Daily Patrol or run one manually in Settings.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[300px] overflow-y-auto">
              {briefings.map((b) => (
                <div key={b.id} className="px-5 py-3.5 space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-slate-400">
                    <span>{b.created_at.slice(0, 19).replace('T', ' ')} UTC</span>
                    <span className={b.emailed ? 'text-emerald-400' : 'text-slate-400'}>
                      {b.emailed ? 'Emailed to owner' : 'In-app briefing'}
                    </span>
                  </div>
                  <p className="text-slate-200 leading-relaxed">{b.summary}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Filterable Activity Timeline */}
      <section aria-label="Filterable Activity Timeline" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Filterable Activity Log ({timeline.length})</h2>
            <p className="text-xs text-slate-400">Filter by agent, outcome, category, or time window.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label="Filter activity by agent"
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              className="min-h-[38px] px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-slate-200"
            >
              <option value="">All agents</option>
              {agents.map((ag) => (
                <option key={ag.id} value={ag.id}>
                  {ag.name}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter activity by outcome"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="min-h-[38px] px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-slate-200"
            >
              <option value="">All outcomes</option>
              <option value="allowed">Allowed</option>
              <option value="blocked">Blocked</option>
              <option value="approval_required">Approval Required</option>
            </select>
            <select
              aria-label="Filter activity by category"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="min-h-[38px] px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-slate-200"
            >
              <option value="all">All categories</option>
              <option value="tool">Tool actions</option>
              <option value="security">Security &amp; Blocks</option>
              <option value="vault">Vault access</option>
              <option value="auth">Authentication</option>
            </select>
            <select
              aria-label="Filter activity by date"
              value={daysFilter}
              onChange={(e) => setDaysFilter(e.target.value)}
              className="min-h-[38px] px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-slate-200"
            >
              <option value="all">All dates</option>
              <option value="1">Last 24 hours</option>
              <option value="7">Last 7 days</option>
            </select>
          </div>
        </div>

        {timeline.length === 0 ? (
          <div className="p-6 text-xs text-slate-400">No events match your current filters.</div>
        ) : (
          <div className="divide-y divide-slate-800/80 max-h-[380px] overflow-y-auto">
            {timeline.map((item) => {
              const expanded = expandedEventId === item.event_id;
              return (
                <div key={item.event_id} className="px-6 py-3.5 space-y-2 text-xs">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <p className="text-slate-100">{item.sentence}</p>
                      <p className="text-[11px] text-slate-400 tabular-nums">
                        {item.timestamp.slice(0, 19).replace('T', ' ')} UTC · {item.agent_name} · #{item.seq}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <StatusLabel value={item.decision} />
                      <button
                        type="button"
                        onClick={() => setExpandedEventId(expanded ? null : item.event_id)}
                        className="min-h-[32px] px-2.5 py-1 text-[11px] font-medium text-cyan-300 bg-[#0D1424] border border-slate-700 rounded hover:border-cyan-500/50"
                      >
                        {expanded ? 'Hide' : 'Details'}
                      </button>
                    </div>
                  </div>
                  {expanded && (
                    <div className="p-3 rounded bg-[#070B14] border border-slate-800 font-mono text-[11px] text-slate-300 space-y-0.5">
                      <div>Event: {item.event_id} · Request: {item.request_id} · Channel: {item.channel}</div>
                      <div>Tool: {item.tool}.{item.action} · Resource: {item.resource}</div>
                      <div>Reason Code: {item.reason_code} · SHA-256 Prefix: {item.event_hash_prefix}</div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Tamper-Evident SHA-256 Audit Chain Verification */}
      <section aria-label="Audit Chain Integrity" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            {chainState?.valid !== false ? (
              <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" aria-hidden="true" />
            )}
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Tamper-Evident SHA-256 Audit Chain
              </h2>
              <p className="text-xs text-slate-400">
                Each audit entry hashes the previous entry so silent tampering is immediately detectable.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={verifyingChain}
              onClick={() => void handleVerifyAuditChain()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50"
            >
              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{verifyingChain ? 'Verifying...' : 'Verify Audit Hash Chain'}</span>
            </button>
            <button
              type="button"
              disabled={summarizing}
              onClick={() => void handleSummarizeAudit()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400 disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{summarizing ? 'Summarizing...' : 'AI Audit Summary'}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
          <div className="p-3 rounded bg-[#070B14] border border-slate-800">
            <div className="text-slate-400">Chain Integrity</div>
            <div className={`mt-1 font-semibold ${chainState?.valid ? 'text-emerald-400' : 'text-rose-400'}`}>
              {chainState ? (chainState.valid ? 'VERIFIED VALID' : 'INTEGRITY ALERT') : 'UNKNOWN'}
            </div>
          </div>
          <div className="p-3 rounded bg-[#070B14] border border-slate-800">
            <div className="text-slate-400">Hashes Recomputed</div>
            <div className="mt-1 text-slate-100 tabular-nums">{chainState?.hashes_recomputed ?? 0}</div>
          </div>
          <div className="p-3 rounded bg-[#070B14] border border-slate-800 truncate">
            <div className="text-slate-400">Head Hash</div>
            <div className="mt-1 text-cyan-300 truncate">{chainState?.head_hash ?? '—'}</div>
          </div>
        </div>

        {auditSummary && (
          <div className="p-4 rounded-md bg-[#070B14] border border-cyan-500/35 text-xs space-y-1.5">
            <div className="font-mono text-[11px] text-cyan-300">
              Source: {auditSummary.provider}
            </div>
            <p className="text-slate-200 leading-relaxed whitespace-pre-wrap">{auditSummary.summary}</p>
          </div>
        )}

        <div className="space-y-2 pt-2">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
              <FileSearch className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              <span>Raw Audit Events ({filteredEvents.length})</span>
            </div>
            <input
              type="search"
              aria-label="Search audit events"
              value={auditSearch}
              onChange={(e) => void handleSearchAudit(e.target.value)}
              placeholder="Search tool, decision, reason code..."
              className="w-64 px-3 py-1.5 text-xs bg-[#070B14] border border-slate-700 rounded text-slate-100"
            />
          </div>
          <div className="overflow-x-auto border border-slate-800 rounded-md max-h-[280px] overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2 px-3 font-medium">Seq</th>
                  <th className="py-2 px-3 font-medium">Actor</th>
                  <th className="py-2 px-3 font-medium">Tool</th>
                  <th className="py-2 px-3 font-medium">Decision</th>
                  <th className="py-2 px-3 font-medium">Reason</th>
                  <th className="py-2 px-3 font-medium">Hash Prefix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                {filteredEvents.slice(0, 30).map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="py-2 px-3 text-slate-400 tabular-nums">#{ev.seq}</td>
                    <td className="py-2 px-3 text-slate-200">{ev.actor}</td>
                    <td className="py-2 px-3 text-cyan-300">{ev.tool}</td>
                    <td className="py-2 px-3">
                      <StatusLabel value={ev.decision} />
                    </td>
                    <td className="py-2 px-3 text-slate-300">{ev.reason_code}</td>
                    <td className="py-2 px-3 text-slate-400">{ev.event_hash.slice(0, 14)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}
