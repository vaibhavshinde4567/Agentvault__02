import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  CheckCircle2,
  FlaskConical,
  KeyRound,
  Lock,
  LogOut,
  Menu,
  RotateCcw,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api, setMfaRequiredHandler, setOnTokenRefreshedHandler, setOwnerToken } from './api/client';
import { MfaStepUpModal } from './components/auth/AuthOtpMfaPages';
import { AuthPortal } from './components/auth/AuthPortal';
import { ActivityView } from './components/views/ActivityView';
import { AgentHomeView } from './components/views/AgentHomeView';
import { ApprovalsView } from './components/views/ApprovalsView';
import { AttackLabView } from './components/views/AttackLabView';
import { MyAgentsView } from './components/views/MyAgentsView';
import { SettingsView } from './components/views/SettingsView';
import { VaultView } from './components/views/VaultView';
import type {
  AgentItem,
  AlertItem,
  ApprovalItem,
  AuditChainVerification,
  AuditEventItem,
  AuthPageId,
  CartSummaryItem,
  DashboardOverview,
  DelegationItem,
  NavSection,
  OwnerProfile,
  PolicyItem,
  SecurityCheckupReport,
  SpendLedgerItem,
} from './types/agentvault';

const PRIMARY_NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof Bot }> = [
  { id: 'agent', label: 'Agent', icon: Bot },
  { id: 'approvals', label: 'Approvals', icon: CheckCircle2 },
  { id: 'vault', label: 'Vault', icon: Lock },
  { id: 'agents', label: 'My Agents', icon: Shield },
  { id: 'activity', label: 'Activity', icon: Activity },
  { id: 'lab', label: 'Attack Lab', icon: FlaskConical },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const PATH_TO_SECTION: Record<string, NavSection> = {
  '/': 'agent',
  '/agent': 'agent',
  '/approvals': 'approvals',
  '/vault': 'vault',
  '/agents': 'agents',
  '/activity': 'activity',
  '/lab': 'lab',
  '/settings': 'settings',
};

function readInitialSectionFromPath(): NavSection {
  if (typeof window === 'undefined') return 'agent';
  const cleanPath = window.location.pathname.replace(/\/+$/, '') || '/';
  return PATH_TO_SECTION[cleanPath] ?? 'agent';
}

const VALID_AUTH_PAGES: AuthPageId[] = [
  'sign-in',
  'email-otp',
  'mfa-verify',
  'auth-success',
];

function readInitialAuthParams(): {
  startInPortal: boolean;
  authPage: AuthPageId;
  authError: string | null;
} {
  if (typeof window === 'undefined') {
    return {
      startInPortal: false,
      authPage: 'sign-in',
      authError: null,
    };
  }
  const qs = new URLSearchParams(window.location.search);
  const hashStr = (window.location.hash || '').replace(/^#/, '');
  const hash = new URLSearchParams(hashStr);

  const rawPage = qs.get('auth_page') as AuthPageId | null;
  const authError = qs.get('auth_error') || hash.get('error_description') || hash.get('error');

  const hadSensitiveAuthParams = Boolean(
    rawPage || authError || hash.has('access_token')
  );

  if (hadSensitiveAuthParams && !hash.has('auth_access_token') && !hash.has('auth_code')) {
    window.history.replaceState(null, '', window.location.pathname);
  }

  if ((rawPage && VALID_AUTH_PAGES.includes(rawPage)) || authError) {
    return {
      startInPortal: true,
      authPage: rawPage && VALID_AUTH_PAGES.includes(rawPage) ? rawPage : 'sign-in',
      authError,
    };
  }
  return {
    startInPortal: false,
    authPage: 'sign-in',
    authError: null,
  };
}

function isExplicitDemoEntry(): boolean {
  if (typeof window === 'undefined') return false;
  const cleanPath = window.location.pathname.replace(/\/+$/, '') || '/';
  const qs = new URLSearchParams(window.location.search);
  return cleanPath === '/demo' || qs.get('autostart') === '1';
}

export default function App() {
  const [initialAuth] = useState(() => readInitialAuthParams());
  const [viewMode, setViewMode] = useState<'console' | 'portal'>('portal');
  const [authPortalPage, setAuthPortalPage] = useState<AuthPageId>(initialAuth.authPage);
  const [portalNavNonce, setPortalNavNonce] = useState(0);
  const [portalError] = useState<string | null>(initialAuth.authError);
  const [mfaStepUpOpen, setMfaStepUpOpen] = useState(false);

  const [section, setSection] = useState<NavSection>(() => readInitialSectionFromPath());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [resettingDemo, setResettingDemo] = useState(false);

  const navigateSection = useCallback((nextSection: NavSection) => {
    setSection(nextSection);
    setMobileMenuOpen(false);
    if (typeof window !== 'undefined') {
      const targetPath = nextSection === 'agent' ? '/' : `/${nextSection}`;
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ section: nextSection }, '', targetPath);
      }
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setSection(readInitialSectionFromPath());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const [owner, setOwner] = useState<OwnerProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [delegations, setDelegations] = useState<DelegationItem[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [ledger, setLedger] = useState<SpendLedgerItem[]>([]);
  const [carts, setCarts] = useState<CartSummaryItem[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventItem[]>([]);
  const [auditIntegrity, setAuditIntegrity] = useState<AuditChainVerification | null>(null);
  const [checkupReport, setCheckupReport] = useState<SecurityCheckupReport | null>(null);

  const loadAllState = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [
        ovRes,
        agRes,
        polRes,
        delRes,
        aprRes,
        txRes,
        alertRes,
        audRes,
        checkRes,
      ] = await Promise.all([
        api.overview(),
        api.listAgents(),
        api.listPolicies(),
        api.listDelegations(),
        api.listApprovals(),
        api.getTransactionLedger(),
        api.listAlerts(),
        api.listAuditEvents(),
        api.getSecurityCheckup().catch(() => null),
      ]);

      setOverview(ovRes);
      setAgents(agRes.agents);
      setPolicies(polRes.policies);
      setDelegations(delRes.delegations);
      setApprovals(aprRes.approvals);
      setLedger(txRes.ledger);
      setCarts(txRes.carts);
      setAlerts(alertRes.alerts);
      setAuditEvents(audRes.events);
      setAuditIntegrity(audRes.integrity);
      setCheckupReport(checkRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to synchronize AgentVault state');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setMfaRequiredHandler(() => {
      setMfaStepUpOpen(true);
    });
    setOnTokenRefreshedHandler((nextOwner, token) => {
      setOwnerToken(token);
      setOwner(nextOwner);
    });
    return () => {
      setMfaRequiredHandler(null);
      setOnTokenRefreshedHandler(null);
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function init() {
      try {
        let sessionOwner: OwnerProfile | null = null;
        let sessionToken: string | null = null;
        let exchangedFromCallback = false;

        if (typeof window !== 'undefined' && window.location.hash) {
          const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
          const hashAccess = hashParams.get('auth_access_token');
          const hashCode = hashParams.get('auth_code');
          const hashState = hashParams.get('auth_state');
          const hashProvider = hashParams.get('auth_provider') || 'email_link';
          if (hashAccess || hashCode) {
            window.history.replaceState(null, '', window.location.pathname);
            const exchanged = await api.exchangeOAuthCallback({
              access_token: hashAccess,
              code: hashCode,
              state: hashState,
              provider: hashProvider,
            });
            sessionOwner = exchanged.owner;
            sessionToken = exchanged.access_token;
            exchangedFromCallback = true;
            if (!cancelled && exchanged.mfa_required) {
              setOwnerToken(sessionToken);
              setOwner(sessionOwner);
              setAuthPortalPage('mfa-verify');
              setViewMode('portal');
              setLoading(false);
              return;
            }
          }
        }

        if (!sessionToken) {
          try {
            const refreshed = await api.refreshSession();
            if (refreshed.restored && refreshed.owner && refreshed.access_token) {
              sessionOwner = refreshed.owner;
              sessionToken = refreshed.access_token;
            }
          } catch {
            // No active session cookie; remain on Login Page unless ?autostart=1 or /demo
          }
        }

        const explicitDemo = !initialAuth.startInPortal && isExplicitDemoEntry();
        if (!sessionToken && explicitDemo) {
          const demo = await api.demoSession('usr_alex');
          sessionOwner = demo.owner;
          sessionToken = demo.access_token;
        }

        if (cancelled) return;
        if (sessionToken && sessionOwner) {
          setOwnerToken(sessionToken);
          setOwner(sessionOwner);
          if (exchangedFromCallback || explicitDemo || !initialAuth.startInPortal) {
            setViewMode('console');
          }
          await loadAllState();
        } else {
          setViewMode('portal');
          setLoading(false);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to initialize session');
          setLoading(false);
        }
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, [initialAuth.startInPortal, loadAllState]);

  const handleSessionEstablished = useCallback(
    async (nextOwner: OwnerProfile, token: string, navigateToConsole: boolean) => {
      setOwnerToken(token);
      setOwner(nextOwner);
      if (navigateToConsole) {
        navigateSection('agent');
        setViewMode('console');
      }
      await loadAllState();
    },
    [loadAllState, navigateSection]
  );

  const handleLaunchDemo = useCallback(async () => {
    const demo = await api.demoSession('usr_alex');
    setOwnerToken(demo.access_token);
    setOwner(demo.owner);
    navigateSection('agent');
    setViewMode('console');
    await loadAllState();
  }, [loadAllState, navigateSection]);

  const handleSignOut = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Ignore logout error if already expired
    }
    setOwnerToken(null);
    setOwner(null);
    setOverview(null);
    setAgents([]);
    setPolicies([]);
    setDelegations([]);
    setApprovals([]);
    setLedger([]);
    setCarts([]);
    setAlerts([]);
    setAuditEvents([]);
    setAuthPortalPage('sign-in');
    setViewMode('portal');
  }, []);

  const handleResetDemoBanner = useCallback(async () => {
    setResettingDemo(true);
    try {
      await api.resetDemo();
      await loadAllState();
    } finally {
      setResettingDemo(false);
    }
  }, [loadAllState]);

  const activeNav = PRIMARY_NAV_ITEMS.find((n) => n.id === section) ?? PRIMARY_NAV_ITEMS[0];
  const pendingApprovalCount = overview?.counts.pending_approvals ?? 0;

  return (
    <>
      {viewMode === 'portal' ? (
        <AuthPortal
          initialPage={authPortalPage}
          navNonce={portalNavNonce}
          initialError={portalError}
          activeOwner={owner}
          onSessionEstablished={handleSessionEstablished}
          onLaunchDemo={handleLaunchDemo}
          onSignOut={handleSignOut}
          onReturnToConsole={
            owner
              ? () => {
                  setViewMode('console');
                }
              : undefined
          }
        />
      ) : (
        <div className="min-h-screen flex bg-[#060A13] text-slate-100">
          {/* Desktop Sidebar — Exact 7 Pages */}
          <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-[#0A101F] border-r border-slate-800/90">
            <div className="h-16 px-5 border-b border-slate-800/90 flex items-center gap-3">
              <div className="w-8 h-8 rounded-md bg-blue-600/20 border border-cyan-400/40 text-cyan-300 flex items-center justify-center font-mono font-semibold text-xs ops-focus-glow">
                AV
              </div>
              <div className="min-w-0">
                <div className="text-sm font-bold tracking-tight text-slate-100 whitespace-nowrap">
                  AgentVault
                </div>
                <div className="text-[11px] font-mono text-cyan-400/90 whitespace-nowrap">
                  Personal AI Security
                </div>
              </div>
            </div>

            <nav aria-label="Primary Navigation" className="flex-1 p-3 space-y-1 overflow-y-auto">
              {PRIMARY_NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = section === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigateSection(item.id)}
                    className={`w-full min-h-[42px] flex items-center justify-between gap-3 px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-blue-600/15 text-cyan-300 border border-cyan-500/40 ops-focus-glow'
                        : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                      <span>{item.label}</span>
                    </span>
                    {item.id === 'approvals' && pendingApprovalCount > 0 && (
                      <span className="font-mono text-[11px] font-semibold text-amber-400 tabular-nums">
                        {pendingApprovalCount}
                      </span>
                    )}
                    {item.id === 'vault' && checkupReport && checkupReport.counts.open_findings > 0 && (
                      <span className="font-mono text-[11px] font-semibold text-amber-300 tabular-nums">
                        {checkupReport.counts.open_findings}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="p-4 border-t border-slate-800/90 text-xs space-y-1.5 bg-[#070C18]">
              <div className="font-medium text-slate-100 truncate">
                {owner ? owner.display_name : 'Connecting...'}
              </div>
              <div className="font-mono text-[11px] text-slate-400 truncate">
                {owner ? owner.email : 'No session'}
              </div>
              {owner && (
                <div className="font-mono text-[10px] text-cyan-300/90 uppercase truncate">
                  role:{owner.role} · {owner.aal ?? 'aal1'} · {owner.is_demo ? 'demo' : 'org'}
                </div>
              )}
            </div>
          </aside>

          {/* Mobile Drawer */}
          {mobileMenuOpen && (
            <div className="fixed inset-0 z-50 lg:hidden flex">
              <div
                className="fixed inset-0 bg-black/70 backdrop-blur-xs"
                onClick={() => setMobileMenuOpen(false)}
                aria-hidden="true"
              />
              <aside className="relative w-64 bg-[#0A101F] h-full border-r border-slate-800 flex flex-col">
                <div className="h-14 px-4 border-b border-slate-800 flex items-center justify-between">
                  <span className="font-bold text-slate-100">AgentVault</span>
                  <button
                    type="button"
                    onClick={() => setMobileMenuOpen(false)}
                    aria-label="Close navigation menu"
                    className="p-2 text-slate-400 hover:text-slate-100"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>
                <nav aria-label="Mobile Navigation" className="p-3 space-y-1 flex-1 overflow-y-auto">
                  {PRIMARY_NAV_ITEMS.map((item) => {
                    const Icon = item.icon;
                    const active = section === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          navigateSection(item.id);
                          setMobileMenuOpen(false);
                        }}
                        className={`w-full min-h-[44px] flex items-center justify-between gap-2.5 px-3 py-2 rounded-md text-xs font-medium ${
                          active
                            ? 'bg-blue-600/15 text-cyan-300 border border-cyan-500/40'
                            : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span>{item.label}</span>
                        </span>
                        {item.id === 'approvals' && pendingApprovalCount > 0 && (
                          <span className="font-mono text-[11px] font-semibold text-amber-400 tabular-nums">
                            {pendingApprovalCount}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </nav>
                <div className="p-3 border-t border-slate-800 space-y-2 bg-[#070C18]">
                  <button
                    type="button"
                    onClick={() => {
                      setMobileMenuOpen(false);
                      setAuthPortalPage('sign-in');
                      setPortalNavNonce((n) => n + 1);
                      setViewMode('portal');
                    }}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-300 bg-[#0D1424] border border-cyan-500/40 rounded-md"
                  >
                    <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Auth Portal</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMobileMenuOpen(false);
                      void handleSignOut();
                    }}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md"
                  >
                    <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Sign Out</span>
                  </button>
                </div>
              </aside>
            </div>
          )}

          {/* Main Content Area */}
          <div className="flex-1 flex flex-col min-w-0 overflow-x-hidden">
            <header className="h-16 bg-[#0A101F]/95 border-b border-slate-800/90 px-4 sm:px-8 flex items-center justify-between gap-3 shrink-0">
              <div className="flex items-center gap-3 min-w-0">
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(true)}
                  aria-label="Open navigation menu"
                  className="lg:hidden p-1.5 text-slate-300 hover:text-white rounded-md border border-slate-700 bg-[#0D1424]"
                >
                  <Menu className="w-4 h-4" />
                </button>
                <div className="flex items-center gap-2 text-xs text-slate-400 truncate">
                  <span className="font-semibold text-slate-100 whitespace-nowrap">AgentVault</span>
                  <span aria-hidden="true">/</span>
                  <span className="text-cyan-400 font-medium truncate">{activeNav.label}</span>
                </div>
              </div>

              <div className="flex items-center gap-2.5 shrink-0">
                <span className="hidden xl:inline text-xs text-slate-400 font-mono whitespace-nowrap">
                  {owner ? `${owner.auth_user_id} · ${owner.role} · ${owner.aal ?? 'aal1'}` : 'guest'}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setAuthPortalPage('sign-in');
                    setPortalNavNonce((n) => n + 1);
                    setViewMode('portal');
                  }}
                  className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50 transition-colors whitespace-nowrap shrink-0"
                >
                  <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Auth Portal</span>
                </button>
                {owner && (
                  <button
                    type="button"
                    onClick={() => void handleSignOut()}
                    aria-label="Sign out of current session"
                    className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/50 hover:text-rose-200 transition-colors whitespace-nowrap shrink-0"
                  >
                    <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Sign Out</span>
                  </button>
                )}
                {!owner?.is_demo && (
                  <button
                    type="button"
                    onClick={() => void handleLaunchDemo()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 ops-focus-glow"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Try Demo</span>
                  </button>
                )}
              </div>
            </header>

            <main className="flex-1 px-4 pt-4 pb-16 sm:px-8 sm:pt-8 sm:pb-20 max-w-[1360px] w-full mx-auto">
              {owner?.is_demo && (
                <div className="mb-5 px-4 py-2.5 bg-cyan-950/35 border border-cyan-500/35 rounded-md text-xs text-cyan-100 flex flex-wrap items-center justify-between gap-2">
                  <span>Demo Mode — Synthetic workspace data. Real accounts stay isolated.</span>
                  <button
                    type="button"
                    disabled={resettingDemo}
                    onClick={() => void handleResetDemoBanner()}
                    className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:border-cyan-400 disabled:opacity-50 whitespace-nowrap"
                  >
                    <RotateCcw className="w-3 h-3" aria-hidden="true" />
                    <span>{resettingDemo ? 'Resetting...' : 'Reset Demo'}</span>
                  </button>
                </div>
              )}

              {error && (
                <div className="mb-6 px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200 flex items-center justify-between">
                  <span>{error}</span>
                  <button
                    type="button"
                    onClick={() => void loadAllState()}
                    className="font-medium underline ml-4 text-rose-100"
                  >
                    Retry
                  </button>
                </div>
              )}

              {loading && !overview ? (
                <div className="space-y-4">
                  <div className="h-24 ops-surface rounded-lg animate-pulse" />
                  <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                    <div className="h-24 ops-surface rounded-lg animate-pulse" />
                    <div className="h-24 ops-surface rounded-lg animate-pulse" />
                    <div className="h-24 ops-surface rounded-lg animate-pulse" />
                    <div className="h-24 ops-surface rounded-lg animate-pulse" />
                  </div>
                </div>
              ) : (
                <>
                  {section === 'agent' && (
                    <AgentHomeView
                      owner={owner}
                      overview={overview}
                      agents={agents}
                      onRefreshWorkspace={loadAllState}
                      onNavigateApprovals={() => navigateSection('approvals')}
                    />
                  )}
                  {section === 'approvals' && (
                    <ApprovalsView
                      owner={owner}
                      agents={agents}
                      approvals={approvals}
                      ledger={ledger}
                      carts={carts}
                      onRefresh={loadAllState}
                    />
                  )}
                  {section === 'vault' && (
                    <VaultView owner={owner} onRefreshWorkspace={loadAllState} />
                  )}
                  {section === 'agents' && (
                    <MyAgentsView
                      agents={agents}
                      policies={policies}
                      delegations={delegations}
                      onRefresh={loadAllState}
                    />
                  )}
                  {section === 'activity' && (
                    <ActivityView
                      owner={owner}
                      agents={agents}
                      auditEvents={auditEvents}
                      auditIntegrity={auditIntegrity}
                      alerts={alerts}
                      onRefreshWorkspace={loadAllState}
                    />
                  )}
                  {section === 'lab' && <AttackLabView onRefresh={loadAllState} />}
                  {section === 'settings' && (
                    <SettingsView
                      owner={owner}
                      overview={overview}
                      onOwnerChanged={async (nextOwner) => {
                        setOwner(nextOwner);
                        await loadAllState();
                      }}
                      onResetComplete={loadAllState}
                      onOpenAuthPortal={() => {
                        setAuthPortalPage('sign-in');
                        setPortalNavNonce((n) => n + 1);
                        setViewMode('portal');
                      }}
                      onSignOut={handleSignOut}
                    />
                  )}
                </>
              )}
            </main>
          </div>

          {owner && (
            <MfaStepUpModal
              open={mfaStepUpOpen}
              ownerEmail={owner.email}
              onClose={() => setMfaStepUpOpen(false)}
              onVerified={(verifiedOwner, token) => {
                setOwnerToken(token);
                setOwner(verifiedOwner);
                setMfaStepUpOpen(false);
                void loadAllState();
              }}
            />
          )}
        </div>
      )}
    </>
  );
}
