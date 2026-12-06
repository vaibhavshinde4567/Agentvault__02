import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  Building2,
  Copy,
  Download,
  Eye,
  EyeOff,
  History,
  KeyRound,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { api, type ApiClientError } from '../../api/client';
import type {
  DemoBankStatusResponse,
  OwnerProfile,
  SecurityCheckupReport,
  VaultCategory,
  VaultItemHistoryMeta,
  VaultItemMetadata,
  VaultReminderRecord,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';
import { StepUpVerifyModal } from '../auth/StepUpVerifyModal';

interface VaultViewProps {
  owner: OwnerProfile | null;
  onRefreshWorkspace?: () => Promise<void>;
}

const CATEGORIES: Array<{ id: '' | VaultCategory; label: string }> = [
  { id: '', label: 'All' },
  { id: 'login', label: 'Logins' },
  { id: 'wifi', label: 'Wi-Fi' },
  { id: 'id', label: 'IDs' },
  { id: 'insurance', label: 'Insurance' },
  { id: 'receipt', label: 'Receipts' },
  { id: 'note', label: 'Notes' },
];

const CATEGORY_LABEL: Record<VaultCategory, string> = {
  login: 'Login',
  wifi: 'Wi-Fi',
  id: 'ID Document',
  insurance: 'Insurance',
  receipt: 'Receipt',
  note: 'Secure Note',
};

export function VaultView({ owner, onRefreshWorkspace }: VaultViewProps) {
  const [items, setItems] = useState<VaultItemMetadata[]>([]);
  const [reminders, setReminders] = useState<VaultReminderRecord[]>([]);
  const [checkup, setCheckup] = useState<SecurityCheckupReport | null>(null);
  const [demoBank, setDemoBank] = useState<DemoBankStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [categoryFilter, setCategoryFilter] = useState<'' | VaultCategory>('');
  const [searchQuery, setSearchQuery] = useState('');

  const [revealedSecrets, setRevealedSecrets] = useState<
    Record<string, { secret: string | null; attachment_base64: string | null }>
  >({});
  const [itemHistories, setItemHistories] = useState<Record<string, VaultItemHistoryMeta[]>>({});
  const [openHistoryId, setOpenHistoryId] = useState<string | null>(null);
  const [fixingId, setFixingId] = useState<string | null>(null);

  // Demo Bank Sandbox manual proxy test form
  const [bankSeedBusy, setBankSeedBusy] = useState(false);
  const [bankLoginBusy, setBankLoginBusy] = useState(false);
  const [bankLoginUser, setBankLoginUser] = useState('');
  const [bankLoginPass, setBankLoginPass] = useState('');

  // Step-up re-authentication modal state
  const [reauthTargetId, setReauthTargetId] = useState<string | null>(null);

  // Add / Edit item modal state
  const [formOpen, setFormOpen] = useState(false);
  const [editingItem, setEditingItem] = useState<VaultItemMetadata | null>(null);
  const [formCategory, setFormCategory] = useState<VaultCategory>('login');
  const [formTitle, setFormTitle] = useState('');
  const [formSubtitle, setFormSubtitle] = useState('');
  const [formUsername, setFormUsername] = useState('');
  const [formSecret, setFormSecret] = useState('');
  const [formNotes, setFormNotes] = useState('');
  const [formExpiresAt, setFormExpiresAt] = useState('');
  const [formAttachName, setFormAttachName] = useState('');
  const [formAttachMime, setFormAttachMime] = useState('');
  const [formAttachBase64, setFormAttachBase64] = useState('');
  const [formBusy, setFormBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const loadVault = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [vRes, cRes, bRes] = await Promise.all([
        api.listVaultItems({
          category: categoryFilter || undefined,
          q: searchQuery.trim() || undefined,
        }),
        api.getSecurityCheckup().catch(() => null),
        api.getDemoBankStatus().catch(() => null),
      ]);
      setItems(vRes.items);
      setReminders(vRes.reminders);
      setCheckup(cRes);
      if (bRes) {
        setDemoBank(bRes);
        setBankLoginUser((prev) => prev || bRes.account.expected_username);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load vault items.');
    } finally {
      setLoading(false);
    }
  }, [categoryFilter, searchQuery]);

  useEffect(() => {
    void loadVault();
  }, [loadVault]);

  useEffect(() => {
    return () => {
      setRevealedSecrets({});
    };
  }, []);

  const performReveal = async (itemId: string) => {
    setError(null);
    try {
      const res = await api.revealVaultItem(itemId);
      setRevealedSecrets((prev) => ({
        ...prev,
        [itemId]: { secret: res.secret, attachment_base64: res.attachment_base64 },
      }));
      setTimeout(() => {
        setRevealedSecrets((prev) => {
          if (!prev[itemId]) return prev;
          const next = { ...prev };
          delete next[itemId];
          return next;
        });
      }, 20_000);
    } catch (err) {
      const apiErr = err as ApiClientError;
      if (apiErr.code === 'STEP_UP_REQUIRED' || apiErr.status === 403) {
        setReauthTargetId(itemId);
        return;
      }
      setError(apiErr.message || 'Unable to unlock this secret.');
    }
  };

  const handleToggleHistory = async (itemId: string) => {
    if (openHistoryId === itemId) {
      setOpenHistoryId(null);
      return;
    }
    try {
      const res = await api.getVaultItemHistory(itemId);
      setItemHistories((prev) => ({ ...prev, [itemId]: res.history }));
      setOpenHistoryId(itemId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load rotation history.');
    }
  };

  const handleFixFinding = async (findingId: string) => {
    setFixingId(findingId);
    setError(null);
    try {
      const res = await api.fixCheckupFinding(findingId);
      setStatusMsg(res.message);
      await loadVault();
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to apply fix.');
    } finally {
      setFixingId(null);
    }
  };

  const handleSeedDemoBank = async () => {
    setBankSeedBusy(true);
    setError(null);
    try {
      const res = await api.seedDemoBankCredential();
      setDemoBank(res.status);
      setStatusMsg(`Saved Demo Bank Sandbox login "${res.title}" in your encrypted Vault.`);
      await loadVault();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create Demo Bank sandbox login.');
    } finally {
      setBankSeedBusy(false);
    }
  };

  const handleDemoBankLogin = async (e: FormEvent) => {
    e.preventDefault();
    setBankLoginBusy(true);
    setError(null);
    try {
      const res = await api.loginDemoBank({
        username: bankLoginUser.trim(),
        password: bankLoginPass,
        vault_item_id: demoBank?.linked_vault_item?.id,
      });
      setBankLoginPass('');
      setStatusMsg(res.message);
      await loadVault();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo Bank sign-in rejected.');
      await loadVault();
    } finally {
      setBankLoginBusy(false);
    }
  };

  const openCreateModal = () => {
    setEditingItem(null);
    setFormCategory('login');
    setFormTitle('');
    setFormSubtitle('');
    setFormUsername('');
    setFormSecret('');
    setFormNotes('');
    setFormExpiresAt('');
    setFormAttachName('');
    setFormAttachMime('');
    setFormAttachBase64('');
    setFormError(null);
    setFormOpen(true);
  };

  const openEditModal = (item: VaultItemMetadata) => {
    setEditingItem(item);
    setFormCategory(item.category);
    setFormTitle(item.title);
    setFormSubtitle(item.subtitle);
    setFormUsername(item.username_or_ref ?? '');
    setFormSecret('');
    setFormNotes(item.notes);
    setFormExpiresAt(item.expires_at ? item.expires_at.slice(0, 10) : '');
    setFormAttachName(item.attachment_name ?? '');
    setFormAttachMime(item.attachment_mime ?? '');
    setFormAttachBase64('');
    setFormError(null);
    setFormOpen(true);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 350 * 1024) {
      setFormError('Attachments must be 350 KB or smaller.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result ?? '');
      const base64 = res.includes(',') ? res.split(',')[1] : res;
      setFormAttachName(file.name);
      setFormAttachMime(file.type || 'application/octet-stream');
      setFormAttachBase64(base64);
      setFormError(null);
    };
    reader.readAsDataURL(file);
  };

  const handleSaveItem = async (e: FormEvent) => {
    e.preventDefault();
    setFormBusy(true);
    setFormError(null);
    try {
      const expiresIso = formExpiresAt ? `${formExpiresAt}T00:00:00.000Z` : null;
      if (editingItem) {
        await api.updateVaultItem(editingItem.id, {
          title: formTitle.trim(),
          subtitle: formSubtitle.trim(),
          username_or_ref: formUsername.trim() || null,
          ...(formSecret ? { secret: formSecret } : {}),
          notes: formNotes.trim(),
          expires_at: expiresIso,
        });
        setStatusMsg(`Updated "${formTitle.trim()}" in your encrypted vault.`);
      } else {
        await api.createVaultItem({
          category: formCategory,
          title: formTitle.trim(),
          subtitle: formSubtitle.trim(),
          username_or_ref: formUsername.trim() || null,
          secret: formSecret || null,
          notes: formNotes.trim(),
          attachment_name: formAttachName || undefined,
          attachment_mime: formAttachMime || undefined,
          attachment_base64: formAttachBase64 || undefined,
          expires_at: expiresIso,
        });
        setStatusMsg(`Saved "${formTitle.trim()}" securely in your vault.`);
      }
      setFormOpen(false);
      await loadVault();
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save vault item.');
    } finally {
      setFormBusy(false);
    }
  };

  const handleDeleteItem = async (item: VaultItemMetadata) => {
    setError(null);
    try {
      await api.deleteVaultItem(item.id);
      setRevealedSecrets((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
      setStatusMsg(`Removed "${item.title}" from your vault.`);
      await loadVault();
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete item.');
    }
  };

  const copySecret = (secret: string, title: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(secret);
      setStatusMsg(`Copied secret for "${title}" to clipboard.`);
    }
  };

  const downloadAttachment = (item: VaultItemMetadata, base64: string) => {
    const mime = item.attachment_mime || 'application/octet-stream';
    const byteChars = atob(base64);
    const bytes = new Uint8Array(byteChars.length);
    for (let i = 0; i < byteChars.length; i += 1) {
      bytes[i] = byteChars.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = item.attachment_name || `${item.title}.bin`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const urgentReminders = reminders.filter(
    (r) => r.severity === 'EXPIRED' || r.severity === 'URGENT' || r.severity === 'UPCOMING'
  );
  const openFindings = checkup?.findings.filter((f) => !f.resolved) ?? [];
  const canEdit = String(owner?.role ?? 'owner').toLowerCase() !== 'member';

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800 pb-5 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <p className="text-xs font-medium text-cyan-400">Encrypted Personal Vault (AES-256-GCM)</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Vault</h1>
          <p className="text-sm text-slate-400">
            Secrets stay encrypted on the server and masked in your browser. Reveal requires a fresh step-up verification, and Sentinel checks password health without ever seeing raw passwords.
          </p>
        </div>
        {canEdit && (
          <button
            type="button"
            onClick={openCreateModal}
            className="min-h-[42px] inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            <span>Add Vault Item</span>
          </button>
        )}
      </div>

      {statusMsg && (
        <div role="status" className="px-4 py-3 bg-emerald-950/50 border border-emerald-500/40 rounded-md text-xs text-emerald-200 flex items-center justify-between gap-3">
          <span>{statusMsg}</span>
          <button type="button" onClick={() => setStatusMsg(null)} className="text-emerald-300 underline shrink-0">
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div role="alert" className="px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Password Health Flags */}
      {checkup && (
        <section aria-label="Vault Password Health" className="ops-surface rounded-lg p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-100">
                Password Health Checkup: {checkup.status_label}
              </h2>
            </div>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {openFindings.length} open finding(s)
            </span>
          </div>

          {openFindings.length === 0 ? (
            <p className="text-xs text-emerald-300">
              All saved passwords look strong and unique with no open checkup alerts.
            </p>
          ) : (
            <div className="divide-y divide-slate-800/80 text-xs">
              {openFindings.slice(0, 6).map((f) => (
                <div key={f.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-2">
                      <StatusLabel value={f.severity} />
                      <span className="font-medium text-slate-100">{f.title}</span>
                    </div>
                    <p className="text-slate-400">{f.plain_explanation}</p>
                  </div>
                  {canEdit && (
                    <button
                      type="button"
                      disabled={fixingId === f.id}
                      onClick={() => void handleFixFinding(f.id)}
                      className="px-3 py-1.5 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:border-cyan-400 disabled:opacity-50 whitespace-nowrap"
                    >
                      {fixingId === f.id ? 'Fixing...' : f.fix_label}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Expiry Reminders */}
      {urgentReminders.length > 0 && (
        <section aria-label="Upcoming Expiry Reminders" className="ops-surface rounded-lg p-5 border border-amber-500/35 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-amber-300">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Expiry &amp; Renewal Reminders ({urgentReminders.length})</span>
          </div>
          <div className="divide-y divide-slate-800/80 text-xs">
            {urgentReminders.map((rem) => (
              <div key={rem.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-medium text-slate-100">{rem.title}</span>
                  <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-400 tabular-nums">Due {rem.due_at.slice(0, 10)}</span>
                </div>
                <span className="font-medium tabular-nums text-amber-300">
                  {rem.days_remaining <= 0
                    ? 'Expired'
                    : rem.days_remaining === 1
                      ? 'Due tomorrow'
                      : `Due in ${rem.days_remaining} days`}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Search & Category Filter */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter vault items by category">
          {CATEGORIES.map((cat) => {
            const active = categoryFilter === cat.id;
            return (
              <button
                key={cat.id || 'all'}
                type="button"
                onClick={() => setCategoryFilter(cat.id)}
                className={`min-h-[40px] px-3.5 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/20 text-cyan-200 border-cyan-500/50'
                    : 'bg-[#0A101F] text-slate-300 border-slate-800 hover:border-slate-600'
                }`}
              >
                {cat.label}
              </button>
            );
          })}
        </div>

        <div className="relative w-full lg:w-72 shrink-0">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
          <input
            type="search"
            aria-label="Search your vault"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search logins, Wi-Fi, IDs..."
            className="w-full min-h-[40px] pl-9 pr-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Vault Items Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="h-36 ops-surface rounded-lg animate-pulse" />
          <div className="h-36 ops-surface rounded-lg animate-pulse" />
        </div>
      ) : items.length === 0 ? (
        <section className="ops-surface rounded-lg p-8 text-center space-y-3">
          <Lock className="w-6 h-6 text-cyan-400 mx-auto" aria-hidden="true" />
          <h2 className="text-base font-semibold text-slate-100">
            {searchQuery || categoryFilter ? 'No matching items in your vault' : 'Your vault is empty'}
          </h2>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Add your first login, Wi-Fi key, ID document, or note. Every secret is encrypted per-item with AES-256-GCM.
          </p>
        </section>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {items.map((item) => {
            const revealed = revealedSecrets[item.id];
            const historyOpen = openHistoryId === item.id;
            const historyRows = itemHistories[item.id] ?? [];
            return (
              <article key={item.id} className="ops-surface rounded-lg p-5 flex flex-col justify-between gap-4">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <div className="text-xs text-slate-400 flex flex-wrap items-center gap-1.5">
                        <span>{CATEGORY_LABEL[item.category]}</span>
                        {item.subtitle && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>{item.subtitle}</span>
                          </>
                        )}
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-[11px]">v{item.key_version}</span>
                        {item.expires_at && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="tabular-nums">Expires {item.expires_at.slice(0, 10)}</span>
                          </>
                        )}
                      </div>
                      <h2 className="text-base font-semibold text-slate-100 truncate">{item.title}</h2>
                    </div>

                    {item.rotate_recommended && (
                      <span className="text-xs font-medium text-amber-300 shrink-0">Rotate suggested</span>
                    )}
                  </div>

                  {item.username_or_ref && (
                    <div className="text-xs text-slate-300">
                      <span className="text-slate-400">Account / Ref: </span>
                      <span className="font-mono text-slate-200">{item.username_or_ref}</span>
                    </div>
                  )}

                  {(item.has_secret || item.has_attachment) && (
                    <div className="p-3 rounded-md bg-[#070B14] border border-slate-800 space-y-2">
                      {item.has_secret && (
                        <div className="flex items-center justify-between gap-2">
                          <div className="font-mono text-xs text-cyan-200 break-all">
                            {revealed?.secret ? revealed.secret : item.masked_secret}
                          </div>
                          {revealed?.secret && (
                            <button
                              type="button"
                              onClick={() => copySecret(revealed.secret!, item.title)}
                              className="px-2.5 py-1 text-xs text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-cyan-500/50 inline-flex items-center gap-1 shrink-0"
                            >
                              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Copy</span>
                            </button>
                          )}
                        </div>
                      )}

                      {item.has_attachment && (
                        <div className="flex items-center justify-between gap-2 text-xs text-slate-300">
                          <span className="truncate">Attachment: {item.attachment_name}</span>
                          {revealed?.attachment_base64 && (
                            <button
                              type="button"
                              onClick={() => downloadAttachment(item, revealed.attachment_base64!)}
                              className="text-cyan-300 hover:underline inline-flex items-center gap-1 shrink-0"
                            >
                              <Download className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Download</span>
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {item.notes && <p className="text-xs text-slate-400 leading-relaxed">{item.notes}</p>}

                  {historyOpen && (
                    <div className="p-3 rounded bg-[#060A13] border border-slate-800 text-[11px] space-y-1">
                      <div className="font-semibold text-slate-300">Rotation History (Metadata Only)</div>
                      {historyRows.length === 0 ? (
                        <div className="text-slate-500">No previous rotated versions recorded.</div>
                      ) : (
                        historyRows.map((h) => (
                          <div key={h.id} className="font-mono text-slate-400 flex items-center justify-between gap-2">
                            <span>v{h.key_version} · {h.note}</span>
                            <span>{h.created_at.slice(0, 10)}</span>
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-800/80">
                  <div className="flex items-center gap-2">
                    {(item.has_secret || item.has_attachment) && (
                      <button
                        type="button"
                        onClick={() => {
                          if (revealed) {
                            setRevealedSecrets((prev) => {
                              const next = { ...prev };
                              delete next[item.id];
                              return next;
                            });
                          } else {
                            void performReveal(item.id);
                          }
                        }}
                        className="min-h-[38px] inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400"
                      >
                        {revealed ? (
                          <>
                            <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Hide</span>
                          </>
                        ) : (
                          <>
                            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Reveal</span>
                          </>
                        )}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleToggleHistory(item.id)}
                      className="min-h-[38px] inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
                    >
                      <History className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>History</span>
                    </button>
                  </div>

                  {canEdit && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => openEditModal(item)}
                        aria-label={`Edit ${item.title}`}
                        className="min-h-[38px] inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
                      >
                        <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Edit</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteItem(item)}
                        aria-label={`Delete ${item.title}`}
                        className="min-h-[38px] inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/50"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </button>
                    </div>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Labelled Demo Bank (Sandbox) for Server Credential Proxy */}
      <section aria-label="Demo Bank Sandbox" className="ops-surface rounded-lg p-6 border border-cyan-500/30 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Building2 className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                Demo Bank (Sandbox Credential Proxy Target)
              </h2>
            </div>
            <p className="text-xs text-slate-400">
              {demoBank?.sandbox_notice ??
                'Demo Bank is a sandbox test target. Never store real banking credentials here.'}
            </p>
          </div>
          {canEdit && !demoBank?.linked_vault_item && (
            <button
              type="button"
              disabled={bankSeedBusy}
              onClick={() => void handleSeedDemoBank()}
              className="min-h-[38px] inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{bankSeedBusy ? 'Creating...' : 'Create Sandbox Vault Login'}</span>
            </button>
          )}
        </div>

        {demoBank && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
            <div className="lg:col-span-5 p-4 rounded-md bg-[#070B14] border border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">{demoBank.account.account_label}</span>
                <span className="font-mono text-cyan-300">{demoBank.account.account_number_masked}</span>
              </div>
              <div className="text-2xl font-semibold text-slate-100 tabular-nums">
                ₹{demoBank.account.balance_inr.toLocaleString('en-IN')}
              </div>
              <div className="font-mono text-[11px] text-slate-400 space-y-0.5">
                <div>Expected user: {demoBank.account.expected_username}</div>
                <div>
                  Vault link:{' '}
                  {demoBank.linked_vault_item
                    ? `${demoBank.linked_vault_item.title} (${demoBank.linked_vault_item.id})`
                    : 'Not seeded yet'}
                </div>
                <div>
                  Last proxy sign-in:{' '}
                  {demoBank.account.last_login_at
                    ? demoBank.account.last_login_at.slice(0, 19).replace('T', ' ') + ' UTC'
                    : 'Never'}
                </div>
              </div>

              <form onSubmit={handleDemoBankLogin} className="pt-2 border-t border-slate-800 space-y-2">
                <div className="font-medium text-slate-300">Manual Demo Bank Sign-In Check</div>
                <input
                  type="text"
                  required
                  value={bankLoginUser}
                  onChange={(e) => setBankLoginUser(e.target.value)}
                  placeholder="Sandbox username"
                  className="w-full px-3 py-1.5 text-xs border border-slate-700 rounded bg-[#060A13] text-slate-100"
                />
                <input
                  type="password"
                  required
                  value={bankLoginPass}
                  onChange={(e) => setBankLoginPass(e.target.value)}
                  placeholder="Sandbox password"
                  className="w-full px-3 py-1.5 text-xs border border-slate-700 rounded bg-[#060A13] text-slate-100"
                />
                <button
                  type="submit"
                  disabled={bankLoginBusy}
                  className="w-full py-2 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:border-cyan-400 disabled:opacity-50"
                >
                  {bankLoginBusy ? 'Checking...' : 'Sign In to Demo Bank'}
                </button>
              </form>
            </div>

            <div className="lg:col-span-7 p-4 rounded-md bg-[#070B14] border border-slate-800 space-y-2">
              <div className="font-semibold text-slate-200">
                Demo Bank Server Sign-In Log ({demoBank.logs.length})
              </div>
              {demoBank.logs.length === 0 ? (
                <p className="text-slate-400">
                  No sign-in attempts recorded yet. Ask Sentinel &quot;Check my Demo Bank balance&quot; and approve to watch the server proxy log in without leaking your password.
                </p>
              ) : (
                <div className="divide-y divide-slate-800/80 max-h-56 overflow-y-auto">
                  {demoBank.logs.map((log) => (
                    <div key={log.id} className="py-2 flex items-start justify-between gap-3">
                      <div className="space-y-0.5 min-w-0">
                        <div className="text-slate-200 break-words">{log.detail}</div>
                        <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                          {log.id} · {log.created_at.slice(0, 19).replace('T', ' ')} UTC
                        </div>
                      </div>
                      <StatusLabel value={log.status === 'SUCCESS' ? 'VERIFIED' : 'FAILED'} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Step-Up Re-Authentication Modal */}
      <StepUpVerifyModal
        open={Boolean(reauthTargetId)}
        owner={owner}
        title="Verify it's you"
        description="Confirm your identity with a fresh 6-digit verification code to reveal this secret for 20 seconds."
        confirmLabel="Confirm & Reveal"
        onClose={() => setReauthTargetId(null)}
        onVerified={async () => {
          const targetId = reauthTargetId;
          setReauthTargetId(null);
          if (targetId) {
            await performReveal(targetId);
          }
        }}
      />

      {/* Add / Edit Vault Item Modal */}
      {formOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={editingItem ? 'Edit Vault Item' : 'Add Vault Item'}>
          <form onSubmit={handleSaveItem} className="w-full max-w-lg ops-surface rounded-lg p-6 border border-slate-700 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-100">
                {editingItem ? 'Edit Vault Item' : 'Add Encrypted Vault Item'}
              </h2>
              <button type="button" onClick={() => setFormOpen(false)} aria-label="Close">
                <X className="w-4 h-4 text-slate-400" />
              </button>
            </div>
            {formError && (
              <div className="px-3 py-2 rounded bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
                {formError}
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              {!editingItem && (
                <div>
                  <label className="block text-slate-400 mb-1">Category</label>
                  <select
                    value={formCategory}
                    onChange={(e) => setFormCategory(e.target.value as VaultCategory)}
                    className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                  >
                    <option value="login">Login</option>
                    <option value="wifi">Wi-Fi</option>
                    <option value="id">ID Document</option>
                    <option value="insurance">Insurance</option>
                    <option value="receipt">Receipt</option>
                    <option value="note">Secure Note</option>
                  </select>
                </div>
              )}
              <div className={editingItem ? 'sm:col-span-2' : ''}>
                <label className="block text-slate-400 mb-1">Title</label>
                <input
                  type="text"
                  required
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  placeholder="e.g. GitHub Account"
                  className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Site / Provider (Optional)</label>
                <input
                  type="text"
                  value={formSubtitle}
                  onChange={(e) => setFormSubtitle(e.target.value)}
                  placeholder="github.com"
                  className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Username / Reference</label>
                <input
                  type="text"
                  value={formUsername}
                  onChange={(e) => setFormUsername(e.target.value)}
                  placeholder="alex@example.com"
                  className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-slate-400 mb-1">
                  {editingItem ? 'New Secret / Password (leave blank to keep existing)' : 'Secret / Password'}
                </label>
                <input
                  type="password"
                  value={formSecret}
                  onChange={(e) => setFormSecret(e.target.value)}
                  placeholder="Encrypted on server with AES-256-GCM"
                  className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Expiry Date (Optional)</label>
                <input
                  type="date"
                  value={formExpiresAt}
                  onChange={(e) => setFormExpiresAt(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                />
              </div>
              {!editingItem && (
                <div>
                  <label className="block text-slate-400 mb-1">Attachment (&le; 350 KB)</label>
                  <input type="file" onChange={handleFileChange} className="w-full text-[11px] text-slate-300" />
                </div>
              )}
              <div className="sm:col-span-2">
                <label className="block text-slate-400 mb-1">Notes</label>
                <textarea
                  rows={2}
                  value={formNotes}
                  onChange={(e) => setFormNotes(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-700 rounded bg-[#070B14] text-slate-100"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setFormOpen(false)}
                className="px-3 py-2 text-xs text-slate-300 bg-[#0D1424] border border-slate-700 rounded"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={formBusy}
                className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
              >
                {formBusy ? 'Saving...' : 'Save Item'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
