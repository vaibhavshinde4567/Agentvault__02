import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Brain,
  Copy,
  Database,
  KeyRound,
  LogOut,
  MonitorSmartphone,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react';
import { api, setOwnerToken } from '../../api/client';
import type {
  AuthCapabilitiesReport,
  AuthSecurityEventItem,
  AuthSessionItem,
  DashboardOverview,
  OrganizationMemberItem,
  OwnerProfile,
  PatrolBriefingRecord,
  PatrolSettingsRecord,
  ProviderProbeResult,
  SentinelMemoryItem,
  SystemHealthReport,
  UserRole,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface SettingsViewProps {
  owner: OwnerProfile | null;
  overview: DashboardOverview | null;
  onOwnerChanged: (owner: OwnerProfile) => Promise<void>;
  onResetComplete: () => Promise<void>;
  onOpenAuthPortal: () => void;
  onSignOut: () => Promise<void>;
}

export function SettingsView({
  owner,
  overview,
  onOwnerChanged,
  onResetComplete,
  onOpenAuthPortal,
  onSignOut,
}: SettingsViewProps) {
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [healthReport, setHealthReport] = useState<SystemHealthReport | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);

  const [capabilities, setCapabilities] = useState<AuthCapabilitiesReport | null>(null);
  const [sessions, setSessions] = useState<AuthSessionItem[]>([]);
  const [securityEvents, setSecurityEvents] = useState<AuthSecurityEventItem[]>([]);
  const [members, setMembers] = useState<OrganizationMemberItem[]>([]);

  // Patrol, Memory, Kill Switch & Integration Probes
  const [killSwitchActive, setKillSwitchActive] = useState(false);
  const [killSwitchBusy, setKillSwitchBusy] = useState(false);
  const [patrolSettings, setPatrolSettings] = useState<PatrolSettingsRecord | null>(null);
  const [patrolBriefings, setPatrolBriefings] = useState<PatrolBriefingRecord[]>([]);
  const [patrolBusy, setPatrolBusy] = useState(false);
  const [memories, setMemories] = useState<SentinelMemoryItem[]>([]);
  const [newMemoryFact, setNewMemoryFact] = useState('');
  const [newMemoryCategory, setNewMemoryCategory] = useState('preference');
  const [memoryBusy, setMemoryBusy] = useState(false);
  const [integrationProbes, setIntegrationProbes] = useState<ProviderProbeResult[]>([]);
  const [probingIntegrations, setProbingIntegrations] = useState(false);

  // TOTP MFA enrollment state
  const [mfaEnrollData, setMfaEnrollData] = useState<{
    secret: string;
    otpauth_uri: string;
    qr_data_url: string;
  } | null>(null);
  const [mfaEnrollCode, setMfaEnrollCode] = useState('');
  const [issuedRecoveryCodes, setIssuedRecoveryCodes] = useState<string[]>([]);
  const [mfaStepUpCode, setMfaStepUpCode] = useState('');
  const [mfaDisableCode, setMfaDisableCode] = useState('');

  // Invite organization member state (passwordless: invited member signs in via Google or Email OTP)
  const [inviteName, setInviteName] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('member');

  // Profile state
  const [profileName, setProfileName] = useState(owner?.display_name ?? '');
  const [savingProfile, setSavingProfile] = useState(false);

  useEffect(() => {
    setProfileName(owner?.display_name ?? '');
  }, [owner?.auth_user_id, owner?.display_name]);

  const loadSettingsState = useCallback(async () => {
    try {
      const [capRes, meRes, ksRes, patrolRes, memRes] = await Promise.all([
        api.authCapabilities(),
        api.authMe(),
        api.getKillSwitch().catch(() => ({ active: false })),
        api.getPatrolSettings().catch(() => ({ settings: null, briefings: [] })),
        api.listMemories().catch(() => ({ memories: [] })),
      ]);
      setCapabilities(capRes);
      setSessions(meRes.sessions);
      setSecurityEvents(meRes.security_events);
      setMembers(meRes.members);
      setKillSwitchActive(ksRes.active);
      setPatrolSettings(patrolRes.settings);
      setPatrolBriefings(patrolRes.briefings);
      setMemories(memRes.memories);
    } catch {
      // ignore transient error
    }
  }, []);

  const loadSystemHealth = useCallback(async () => {
    setCheckingHealth(true);
    try {
      const res = await api.systemHealth();
      setHealthReport(res);
      setKillSwitchActive(res.kill_switch);
    } catch {
      // ignore transient error
    } finally {
      setCheckingHealth(false);
    }
  }, []);

  useEffect(() => {
    void loadSystemHealth();
    void loadSettingsState();
  }, [loadSystemHealth, loadSettingsState, owner?.auth_user_id, owner?.aal, owner?.mfa_enabled]);

  const handleToggleKillSwitch = async () => {
    setKillSwitchBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.setKillSwitch(!killSwitchActive);
      setKillSwitchActive(res.active);
      await onResetComplete();
      setStatusMsg(
        res.active
          ? 'Emergency Global Kill Switch ACTIVATED — all agent tools and runs are halted.'
          : 'Emergency Global Kill Switch deactivated.'
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to toggle kill switch.');
    } finally {
      setKillSwitchBusy(false);
    }
  };

  const handleUpdatePatrol = async (patch: { enabled?: boolean; email_delivery?: boolean }) => {
    setPatrolBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.updatePatrolSettings(patch);
      setPatrolSettings(res.settings);
      setStatusMsg('Daily Patrol preferences saved.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to update patrol settings.');
    } finally {
      setPatrolBusy(false);
    }
  };

  const handleTriggerPatrolNow = async () => {
    setPatrolBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.triggerPatrolNow();
      await loadSettingsState();
      await onResetComplete();
      setStatusMsg(`Daily Patrol run ${res.run.id} completed (${res.run.status}).`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to run Daily Patrol.');
    } finally {
      setPatrolBusy(false);
    }
  };

  const handleAddMemory = async (e: FormEvent) => {
    e.preventDefault();
    if (!newMemoryFact.trim()) return;
    setMemoryBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.addMemory(newMemoryFact.trim(), newMemoryCategory);
      setMemories((prev) => [res.memory, ...prev]);
      setNewMemoryFact('');
      setStatusMsg('Verified user fact saved to Sentinel memory.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to save memory.');
    } finally {
      setMemoryBusy(false);
    }
  };

  const handleDeleteMemory = async (id: string) => {
    setErrorMsg(null);
    try {
      await api.deleteMemory(id);
      setMemories((prev) => prev.filter((m) => m.id !== id));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to delete memory.');
    }
  };

  const handleProbeIntegrations = async () => {
    setProbingIntegrations(true);
    setErrorMsg(null);
    try {
      const res = await api.verifyIntegrations();
      setIntegrationProbes(res.results);
      setStatusMsg('Live server integration checks completed.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Integration probe failed.');
    } finally {
      setProbingIntegrations(false);
    }
  };

  const switchDemoOwner = async (userId: 'usr_alex' | 'usr_blair') => {
    setErrorMsg(null);
    setStatusMsg(null);
    setMfaEnrollData(null);
    setIssuedRecoveryCodes([]);
    const res = await api.demoSession(userId);
    setOwnerToken(res.access_token);
    await onOwnerChanged(res.owner);
    setStatusMsg(`Switched authenticated owner session to ${res.owner.display_name} (${res.owner.auth_user_id}).`);
  };

  const handleResetDemo = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    await api.resetDemo();
    await onResetComplete();
    await loadSystemHealth();
    await loadSettingsState();
    setStatusMsg('Sandbox database reset to clean synthetic seed state.');
  };

  const handleBeginMfaEnroll = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const data = await api.beginTotpEnrollment();
      setMfaEnrollData(data);
      setIssuedRecoveryCodes([]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to start MFA enrollment');
    }
  };

  const handleConfirmMfaEnroll = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.confirmTotpEnrollment(mfaEnrollCode.trim());
      setOwnerToken(res.access_token);
      setIssuedRecoveryCodes(res.recovery_codes);
      setMfaEnrollData(null);
      setMfaEnrollCode('');
      await onOwnerChanged(res.owner);
      await loadSettingsState();
      setStatusMsg('TOTP Authenticator MFA enabled and session elevated to AAL2. Save your recovery codes below.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Invalid TOTP confirmation code');
    }
  };

  const handleStepUpVerify = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.verifyMfaChallenge(mfaStepUpCode.trim());
      setOwnerToken(res.access_token);
      setMfaStepUpCode('');
      await onOwnerChanged(res.owner);
      await loadSettingsState();
      setStatusMsg('Session elevated to AAL2.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to verify MFA code');
    }
  };

  const handleDisableMfa = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      await api.disableTotpMfa(mfaDisableCode.trim());
      setMfaDisableCode('');
      setIssuedRecoveryCodes([]);
      const me = await api.authMe();
      await onOwnerChanged(me.owner);
      await loadSettingsState();
      setStatusMsg('Authenticator App MFA disabled.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to disable MFA');
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      await api.revokeSession(sessionId);
      if (sessionId === owner?.session_id) {
        await onSignOut();
        return;
      }
      await loadSettingsState();
      setStatusMsg(`Revoked session ${sessionId}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to revoke session');
    }
  };

  const handleRevokeOtherSessions = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.revokeAllOtherSessions(true);
      await loadSettingsState();
      setStatusMsg(`Revoked ${res.revoked_count} other active session(s).`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to revoke sessions');
    }
  };

  const handleInviteMember = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.inviteOrgMember({
        email: inviteEmail.trim(),
        display_name: inviteName.trim(),
        role: inviteRole,
      });
      setInviteName('');
      setInviteEmail('');
      await loadSettingsState();
      setStatusMsg(
        `Added ${res.member.display_name} (${res.member.role}) to organization ${res.member.organization_id}. They can sign in with Google or Email OTP.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to invite member');
    }
  };

  const handleRoleChange = async (userId: string, nextRole: UserRole) => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.updateOrgMemberRole(userId, nextRole);
      setMembers(res.members);
      setStatusMsg(`Updated member role to ${nextRole}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to update role');
    }
  };

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    setSavingProfile(true);
    try {
      const res = await api.updateProfile({ display_name: profileName.trim() });
      await onOwnerChanged(res.owner);
      await loadSettingsState();
      setStatusMsg('Profile updated.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to save profile');
    } finally {
      setSavingProfile(false);
    }
  };

  const copyText = (text: string, label: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
      setStatusMsg(`Copied ${label} to clipboard.`);
    }
  };

  const geminiStatus = healthReport?.gemini ?? overview?.gemini;
  const supabaseStatus = healthReport?.supabase ?? overview?.supabase;
  const normalizedRole = String(owner?.role ?? 'owner').toLowerCase();
  const canManageMembers = normalizedRole === 'owner' || normalizedRole === 'admin';
  const canUpdateRoles = normalizedRole === 'owner';

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-800 pb-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-cyan-400">Safety Controls, Auth &amp; Integrations</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100 mt-1">Settings</h1>
          <p className="text-sm text-slate-400 mt-1">
            Control the emergency Kill Switch, Daily Patrol schedule, Sentinel memory, MFA, sessions, and server health.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onOpenAuthPortal}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-300 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:bg-blue-600/15 whitespace-nowrap"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Open Sign-In Portal</span>
          </button>
          <button
            type="button"
            onClick={() => void onSignOut()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/60 whitespace-nowrap"
          >
            <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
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

      {/* Emergency Global Kill Switch */}
      <section
        aria-label="Emergency Global Kill Switch"
        className={`ops-surface rounded-lg p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
          killSwitchActive ? 'border border-rose-500/60 bg-rose-950/20' : ''
        }`}
      >
        <div className="flex items-start gap-3">
          <ShieldAlert
            className={`w-5 h-5 mt-0.5 shrink-0 ${killSwitchActive ? 'text-rose-400' : 'text-amber-400'}`}
            aria-hidden="true"
          />
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h2 className="text-base font-semibold text-slate-100">Emergency Global Kill Switch</h2>
              <StatusLabel value={killSwitchActive ? 'ACTIVE' : 'OFF'} />
            </div>
            <p className="text-xs text-slate-400">
              Immediately halts all Sentinel autonomous runs, ShopBot runs, and gateway tool executions across the server.
            </p>
          </div>
        </div>
        {canManageMembers && (
          <button
            type="button"
            disabled={killSwitchBusy}
            onClick={() => void handleToggleKillSwitch()}
            className={`px-4 py-2 text-xs font-semibold rounded-md whitespace-nowrap shrink-0 ${
              killSwitchActive
                ? 'bg-emerald-600 text-white hover:bg-emerald-500'
                : 'bg-rose-600 text-white hover:bg-rose-500'
            } disabled:opacity-50`}
          >
            {killSwitchBusy
              ? 'Updating...'
              : killSwitchActive
                ? 'Deactivate Kill Switch'
                : 'Activate Kill Switch'}
          </button>
        )}
      </section>

      {/* Daily Patrol & Sentinel Memory */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section aria-label="Daily Patrol Settings" className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Radar className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">Daily Patrol</h2>
            </div>
            {canManageMembers && (
              <button
                type="button"
                disabled={patrolBusy}
                onClick={() => void handleTriggerPatrolNow()}
                className="px-3 py-1.5 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
              >
                {patrolBusy ? 'Running...' : 'Run Patrol Now'}
              </button>
            )}
          </div>
          <p className="text-xs text-slate-400">
            Runs a scheduled vault, password-expiry, and agent-activity sweep every 24 hours and summarizes changes.
          </p>

          <div className="space-y-3 text-xs">
            <label className="flex items-center justify-between p-3 rounded bg-[#070B14] border border-slate-800 cursor-pointer">
              <div>
                <div className="font-medium text-slate-100">Enable 24-hour Automated Patrol</div>
                <div className="text-[11px] text-slate-400">Allows CRON_SECRET patrol sweeps for this workspace</div>
              </div>
              <input
                type="checkbox"
                disabled={!canManageMembers || patrolBusy}
                checked={Boolean(patrolSettings?.enabled)}
                onChange={(e) => void handleUpdatePatrol({ enabled: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <label className="flex items-center justify-between p-3 rounded bg-[#070B14] border border-slate-800 cursor-pointer">
              <div>
                <div className="font-medium text-slate-100">Email Briefing to Owner Only</div>
                <div className="text-[11px] text-slate-400">Opt-in summary sent exclusively to {owner?.email}</div>
              </div>
              <input
                type="checkbox"
                disabled={!canManageMembers || patrolBusy}
                checked={Boolean(patrolSettings?.email_delivery)}
                onChange={(e) => void handleUpdatePatrol({ email_delivery: e.target.checked })}
                className="w-4 h-4 accent-cyan-400"
              />
            </label>

            <div className="text-[11px] font-mono text-slate-400">
              Last Patrol Run:{' '}
              {patrolSettings?.last_run_at
                ? new Date(patrolSettings.last_run_at).toLocaleString()
                : 'Not yet run'}{' '}
              · Briefings stored: {patrolBriefings.length}
            </div>
          </div>
        </section>

        <section aria-label="Sentinel Memory" className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Brain className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Sentinel Memory ({memories.length})</h2>
          </div>
          <p className="text-xs text-slate-400">
            Stores verified owner preferences and confirmed security findings. Untrusted fetched web pages are never written to memory.
          </p>

          {canManageMembers && (
            <form onSubmit={handleAddMemory} className="flex flex-col sm:flex-row gap-2">
              <select
                aria-label="Memory category"
                value={newMemoryCategory}
                onChange={(e) => setNewMemoryCategory(e.target.value)}
                className="px-2.5 py-2 text-xs bg-[#070B14] border border-slate-700 rounded text-slate-200 font-mono"
              >
                <option value="preference">preference</option>
                <option value="security">security</option>
                <option value="general">general</option>
              </select>
              <input
                type="text"
                aria-label="New verified memory fact"
                value={newMemoryFact}
                onChange={(e) => setNewMemoryFact(e.target.value)}
                placeholder="e.g. Always treat Flipkart purchases over ₹1,000 as approval-required"
                className="flex-1 px-3 py-2 text-xs bg-[#070B14] border border-slate-700 rounded text-slate-100"
              />
              <button
                type="submit"
                disabled={memoryBusy || !newMemoryFact.trim()}
                className="inline-flex items-center justify-center gap-1 px-3 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50 shrink-0"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Add</span>
              </button>
            </form>
          )}

          <div className="space-y-2 max-h-[210px] overflow-y-auto">
            {memories.length === 0 ? (
              <div className="p-3 rounded bg-[#070B14] border border-slate-800 text-xs text-slate-400">
                No memory facts recorded yet.
              </div>
            ) : (
              memories.map((mem) => (
                <div
                  key={mem.id}
                  className="p-3 rounded bg-[#070B14] border border-slate-800 flex items-start justify-between gap-2 text-xs"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                      <span className="text-cyan-300">{mem.source}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-slate-400">{mem.category}</span>
                    </div>
                    <p className="text-slate-200">{mem.fact}</p>
                  </div>
                  {canManageMembers && (
                    <button
                      type="button"
                      aria-label={`Delete memory ${mem.id}`}
                      onClick={() => void handleDeleteMemory(mem.id)}
                      className="p-1.5 text-slate-400 hover:text-rose-300 shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Account Profile */}
      <section aria-label="Account Profile" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Account Profile</h2>
            <p className="text-xs text-slate-400">
              Manage your workspace display name and view your registered sign-in email.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400">{owner?.email}</span>
        </div>

        {owner?.is_demo ? (
          <div className="p-3 rounded-md bg-[#070B14] border border-slate-800 text-xs text-slate-300">
            Currently viewing isolated Demo workspace (<span className="font-mono text-cyan-300">{owner.auth_user_id}</span>). Open the Auth Portal to sign in to your own account.
          </div>
        ) : (
          <form onSubmit={handleSaveProfile} className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
            <div>
              <label htmlFor="profile-display-name" className="block text-[11px] text-slate-400 mb-1">
                Display Name
              </label>
              <input
                id="profile-display-name"
                type="text"
                required
                minLength={2}
                value={profileName}
                onChange={(e) => setProfileName(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded bg-[#070B14] text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={savingProfile}
              className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap sm:justify-self-start"
            >
              {savingProfile ? 'Saving...' : 'Save Profile'}
            </button>
          </form>
        )}
      </section>

      {/* TOTP Authenticator MFA */}
      <section aria-label="Authenticator App MFA" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">Authenticator App MFA (TOTP · RFC 6238)</h2>
              <p className="text-xs text-slate-400">
                When enabled, sensitive admin actions (Kill Switch, policy publishing, role updates, and session revocation) enforce AAL2 verification.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className={owner?.mfa_enabled ? 'text-emerald-400' : 'text-amber-300'}>
              MFA: {owner?.mfa_enabled ? 'ENABLED' : 'NOT ENROLLED'}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className={owner?.aal === 'aal2' ? 'text-emerald-400' : 'text-slate-300'}>
              {String(owner?.aal ?? 'aal1').toUpperCase()}
            </span>
          </div>
        </div>

        {!owner?.mfa_enabled ? (
          <div className="space-y-4">
            {!mfaEnrollData ? (
              <button
                type="button"
                onClick={() => void handleBeginMfaEnroll()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 ops-focus-glow"
              >
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Enable Authenticator TOTP MFA</span>
              </button>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-12 gap-5 p-4 rounded-md bg-[#070B14] border border-slate-800">
                <div className="md:col-span-4 flex flex-col items-center justify-center bg-[#060A13] border border-slate-800 rounded-md p-4">
                  <img src={mfaEnrollData.qr_data_url} alt="AgentVault TOTP QR Code" className="w-44 h-44 rounded" />
                  <span className="text-[11px] text-slate-400 mt-2 text-center">
                    Scan with Google Authenticator, 1Password, or Authy
                  </span>
                </div>
                <div className="md:col-span-8 space-y-3">
                  <div>
                    <div className="text-xs font-medium text-slate-300 mb-1">Manual Setup Secret (Base32)</div>
                    <div className="flex items-center gap-2">
                      <code className="flex-1 px-3 py-2 text-xs font-mono bg-[#0A101F] border border-slate-800 rounded text-cyan-300 break-all">
                        {mfaEnrollData.secret}
                      </code>
                      <button
                        type="button"
                        onClick={() => copyText(mfaEnrollData.secret, 'TOTP secret')}
                        aria-label="Copy TOTP secret"
                        className="px-2.5 py-2 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <form onSubmit={handleConfirmMfaEnroll} className="space-y-3">
                    <div>
                      <label htmlFor="enroll-totp-code" className="block text-xs font-medium text-slate-300 mb-1">
                        Enter 6-Digit Code to Activate
                      </label>
                      <input
                        id="enroll-totp-code"
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        required
                        value={mfaEnrollCode}
                        onChange={(e) => setMfaEnrollCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="123456"
                        className="w-full sm:w-48 px-3 py-2 text-sm font-mono tracking-widest border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="submit"
                        disabled={mfaEnrollCode.length !== 6}
                        className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50"
                      >
                        Verify &amp; Activate MFA
                      </button>
                      <button
                        type="button"
                        onClick={() => setMfaEnrollData(null)}
                        className="px-3 py-2 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {!owner.mfa_verified && (
              <form onSubmit={handleStepUpVerify} className="p-4 rounded-md bg-[#070B14] border border-amber-500/40 space-y-3">
                <div className="text-xs font-semibold text-amber-300">
                  Current session is AAL1 — Step up to AAL2 for sensitive actions
                </div>
                <div className="flex items-center gap-2">
                  <input
                    aria-label="AAL2 verification code"
                    type="text"
                    required
                    value={mfaStepUpCode}
                    onChange={(e) => setMfaStepUpCode(e.target.value)}
                    placeholder="6-digit TOTP or recovery code"
                    className="flex-1 px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
                  />
                  <button
                    type="submit"
                    className="px-3 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap"
                  >
                    Elevate AAL2
                  </button>
                </div>
              </form>
            )}

            <form onSubmit={handleDisableMfa} className="p-4 rounded-md bg-[#070B14] border border-slate-800 space-y-3">
              <div className="text-xs font-medium text-slate-300">Disable TOTP MFA</div>
              <div className="flex items-center gap-2">
                <input
                  aria-label="TOTP code to disable MFA"
                  type="text"
                  required
                  value={mfaDisableCode}
                  onChange={(e) => setMfaDisableCode(e.target.value)}
                  placeholder="6-digit TOTP or recovery code"
                  className="flex-1 px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#0A101F] text-slate-100"
                />
                <button
                  type="submit"
                  className="px-3 py-2 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/60 whitespace-nowrap"
                >
                  Disable MFA
                </button>
              </div>
            </form>
          </div>
        )}

        {issuedRecoveryCodes.length > 0 && (
          <div className="p-4 rounded-md bg-emerald-950/30 border border-emerald-500/40 space-y-2">
            <div className="text-xs font-semibold text-emerald-300">
              One-Time Account Recovery Codes (Save securely — shown once)
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-xs text-slate-100">
              {issuedRecoveryCodes.map((rc) => (
                <div key={rc} className="px-2.5 py-1.5 rounded bg-[#070B14] border border-slate-800 text-center">
                  {rc}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Active Sessions */}
      <section aria-label="Active Sessions" className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <MonitorSmartphone className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">Active Sessions &amp; Revocation</h2>
              <p className="text-xs text-slate-400">Server-tracked sessions support immediate revocation across devices.</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleRevokeOtherSessions()}
            className="px-3 py-1.5 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/60 whitespace-nowrap shrink-0"
          >
            Revoke All Other Sessions
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                <th className="py-2.5 px-4 font-medium">Session ID</th>
                <th className="py-2.5 px-4 font-medium">Method / AAL</th>
                <th className="py-2.5 px-4 font-medium">Last Seen</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {sessions.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-4 px-4 text-slate-400">No active session records found.</td>
                </tr>
              ) : (
                sessions.slice(0, 8).map((ses) => {
                  const isCurrent = ses.session_id === owner?.session_id;
                  const isRevoked = Boolean(ses.revoked_at);
                  return (
                    <tr key={ses.session_id}>
                      <td className="py-2.5 px-4 font-mono text-slate-200">
                        {ses.session_id}
                        {isCurrent && <span className="ml-2 text-cyan-300 text-[11px]">(current)</span>}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 uppercase">
                        {ses.auth_method} · {ses.aal}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                        {new Date(ses.last_seen_at).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusLabel value={isRevoked ? 'REVOKED' : 'ACTIVE'} />
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {!isRevoked && (
                          <button
                            type="button"
                            onClick={() => void handleRevokeSession(ses.session_id)}
                            className="px-2.5 py-1 text-[11px] font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded hover:border-rose-500/60"
                          >
                            {isCurrent ? 'Revoke & Sign Out' : 'Revoke'}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Organization RBAC */}
      <section aria-label="Organization RBAC" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Organization Members &amp; Roles</h2>
          </div>
          <div className="font-mono text-xs text-cyan-300">
            Org: {owner?.organization_id ?? 'org_default'} · Role: {normalizedRole.toUpperCase()}
          </div>
        </div>

        {canManageMembers ? (
          <div className="space-y-4">
            <div className="overflow-x-auto border border-slate-800 rounded-md">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Member</th>
                    <th className="py-2.5 px-4 font-medium">Email</th>
                    <th className="py-2.5 px-4 font-medium">MFA</th>
                    <th className="py-2.5 px-4 font-medium">Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {members.map((m) => (
                    <tr key={m.user_id}>
                      <td className="py-2.5 px-4 font-medium text-slate-100">{m.display_name}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-300">{m.email}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                        {m.mfa_enabled ? 'TOTP ON' : 'OFF'}
                      </td>
                      <td className="py-2.5 px-4">
                        {canUpdateRoles ? (
                          <select
                            aria-label={`Role for ${m.email}`}
                            value={m.role}
                            onChange={(e) => void handleRoleChange(m.user_id, e.target.value as UserRole)}
                            className="px-2 py-1 text-xs font-mono rounded bg-[#070B14] border border-slate-700 text-cyan-300"
                          >
                            <option value="owner">owner</option>
                            <option value="admin">admin</option>
                            <option value="member">member</option>
                          </select>
                        ) : (
                          <span className="font-mono uppercase text-cyan-300">{m.role}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <form
              onSubmit={handleInviteMember}
              className="p-4 rounded-md bg-[#070B14] border border-slate-800 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end"
            >
              <div>
                <label htmlFor="invite-name" className="block text-[11px] text-slate-400 mb-1">Member Name</label>
                <input
                  id="invite-name"
                  type="text"
                  required
                  value={inviteName}
                  onChange={(e) => setInviteName(e.target.value)}
                  placeholder="Morgan Lin"
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="invite-email" className="block text-[11px] text-slate-400 mb-1">Member Email</label>
                <input
                  id="invite-email"
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="morgan@org.io"
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="invite-role" className="block text-[11px] text-slate-400 mb-1">Role</label>
                <select
                  id="invite-role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as UserRole)}
                  className="w-full px-2.5 py-2 text-xs border border-slate-700 rounded bg-[#0A101F] text-slate-100 font-mono"
                >
                  <option value="member">member (read-only)</option>
                  <option value="admin">admin</option>
                  {canUpdateRoles && <option value="owner">owner</option>}
                </select>
              </div>
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 whitespace-nowrap"
              >
                <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Add Member</span>
              </button>
            </form>
          </div>
        ) : (
          <div className="p-3 rounded bg-[#070B14] border border-slate-800 text-xs text-slate-300">
            Signed in as <span className="font-mono text-cyan-300">member</span> (read-only governance access).
          </div>
        )}
      </section>

      {/* AI, Persistence & Live Integration Probes */}
      <section aria-label="AI and Persistence Status" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Database className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                AI Models, Supabase Persistence &amp; Integrations
              </h2>
              <p className="text-xs text-slate-400">
                Reports real server-side Gemini, Supabase PostgreSQL, and auth delivery status.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <button
              type="button"
              disabled={checkingHealth}
              onClick={() => void loadSystemHealth()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checkingHealth ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>Re-verify Health</span>
            </button>
            {canManageMembers && (
              <button
                type="button"
                disabled={probingIntegrations}
                onClick={() => void handleProbeIntegrations()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50"
              >
                <span>{probingIntegrations ? 'Probing...' : 'Verify Live Integrations'}</span>
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="bg-[#070B14] border border-slate-800 rounded-md p-4 space-y-2 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Gemini Interactions Runtime</span>
              <StatusLabel value={geminiStatus?.configured ? 'OPERATIONAL' : 'AI UNAVAILABLE'} />
            </div>
            <div className="font-mono text-cyan-300 break-words">
              Planner: {geminiStatus?.planner_model ?? 'gemini-4-hydrogen'} · Reader: {geminiStatus?.reader_model ?? 'gemini-3.5-flash-lite'}
            </div>
            <div className="font-mono text-[11px] text-slate-400">
              Fallback reader: {geminiStatus?.reader_fallback_model ?? 'gemini-3.1-flash-lite'} · Status: {geminiStatus?.label ?? 'Checking...'}
            </div>
            <div className="font-mono text-[11px] text-emerald-400">
              Audit Chain:{' '}
              {healthReport
                ? `${healthReport.audit_chain.valid ? 'VERIFIED' : 'INTEGRITY ALERT'} (${healthReport.audit_chain.hashes_recomputed} events)`
                : 'Checking...'}
            </div>
          </div>

          <div className="bg-[#070B14] border border-slate-800 rounded-md p-4 space-y-2 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Supabase PostgreSQL Target</span>
              {supabaseStatus && <StatusLabel value={supabaseStatus.supabase_status} />}
            </div>
            <div className="font-mono text-cyan-300 break-all">
              {supabaseStatus?.project_url || 'Local SQLite fallback mode'}
            </div>
            <p className="text-slate-300 leading-relaxed break-words">
              {supabaseStatus?.detail ?? 'Checking server-side Supabase environment configuration...'}
            </p>
            <div className="font-mono text-[11px] text-slate-400 break-all">
              Latest Migration: 0006_sentinel_real_agent_and_demobank.sql
            </div>
          </div>
        </div>

        {integrationProbes.length > 0 && (
          <div className="overflow-x-auto border border-slate-800 rounded-md">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2 px-3 font-medium">Provider</th>
                  <th className="py-2 px-3 font-medium">Status</th>
                  <th className="py-2 px-3 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {integrationProbes.map((pr) => (
                  <tr key={pr.provider}>
                    <td className="py-2 px-3 font-mono text-slate-100">{pr.provider}</td>
                    <td className="py-2 px-3">
                      <StatusLabel value={pr.status} />
                    </td>
                    <td className="py-2 px-3 text-slate-300">{pr.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Isolated Demo Switcher */}
      <section aria-label="Demo Workspace Switcher" className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Demo Sandbox Switcher</h2>
            <p className="text-xs text-slate-400">
              Active principal:{' '}
              <span className="font-mono text-cyan-300">
                {owner?.display_name} ({owner?.auth_user_id})
              </span>
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void switchDemoOwner('usr_alex')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap ${
                owner?.auth_user_id === 'usr_alex'
                  ? 'bg-blue-600 text-white border-blue-500'
                  : 'bg-[#0D1424] text-slate-200 border-slate-700 hover:border-slate-500'
              }`}
            >
              Demo Tenant A (Alex)
            </button>
            <button
              type="button"
              onClick={() => void switchDemoOwner('usr_blair')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap ${
                owner?.auth_user_id === 'usr_blair'
                  ? 'bg-blue-600 text-white border-blue-500'
                  : 'bg-[#0D1424] text-slate-200 border-slate-700 hover:border-slate-500'
              }`}
            >
              Demo Tenant B (Blair)
            </button>
            <button
              type="button"
              onClick={() => void handleResetDemo()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Reset Sandbox Seed</span>
            </button>
          </div>
        </div>
      </section>

      {/* Sign-In Methods & Auth Events */}
      {capabilities && (
        <section aria-label="Sign-In Methods" className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-slate-100">Supported Sign-In Methods</h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-800/80 text-xs">
            <div className="p-4 space-y-1">
              <div className="font-medium text-slate-100">Google Sign-In</div>
              <div className="text-slate-400">OAuth popup, new-tab polling, and same-tab fallback</div>
            </div>
            <div className="p-4 space-y-1">
              <div className="font-medium text-slate-100">Email OTP (6-digit)</div>
              <div className="text-slate-400">Passwordless sign-in &amp; step-up verification via email code</div>
            </div>
            <div className="p-4 space-y-1">
              <div className="font-medium text-slate-100">Authenticator MFA (TOTP)</div>
              <div className="text-slate-400">Optional RFC 6238 two-step verification for AAL2 actions</div>
            </div>
          </div>
        </section>
      )}

      {securityEvents.length > 0 && (
        <section aria-label="Authentication Security Events" className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-slate-100">Recent Authentication Events</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Event</th>
                  <th className="py-2.5 px-4 font-medium">Outcome</th>
                  <th className="py-2.5 px-4 font-medium">Detail</th>
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {securityEvents.slice(0, 10).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2.5 px-4 font-mono text-cyan-300">{ev.event_type}</td>
                    <td className="py-2.5 px-4">
                      <StatusLabel value={ev.outcome === 'SUCCESS' ? 'VERIFIED' : ev.outcome} />
                    </td>
                    <td className="py-2.5 px-4 text-slate-300">{ev.detail}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                      {new Date(ev.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
