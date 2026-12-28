import React, { useMemo, useState } from 'react';
import {
  Search,
  ChevronRight,
  FolderOpen,
  Download,
  Trash2,
  ArrowLeft,
  Clock,
  Plus,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { IncidentRecord, ScanResult } from '../types';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { TextInput, TextArea, Select, Label } from '../components/ui/Input';
import { Dialog } from '../components/ui/Dialog';
import { RiskBadge } from '../components/sp/RiskBadge';
import { EmptyState } from '../components/sp/States';
import { ScanResultView } from '../components/sp/ScanResultView';
import { formatDateTime, formatShortDate, getInputTypeLabel } from '../services/presentation';
import { normalizeThreatCategory } from '../services/categories';
import { apiClient } from '../services/api';
import { useToast } from '../components/ui/Toast';

type CasesTab = 'all' | 'high_risk' | 'saved' | 'reported';

interface MyCasesScreenProps {
  history: ScanResult[];
  incidents: IncidentRecord[];
  savedScanIds: string[];
  onToggleSaved: (scanId: string, saved: boolean) => void;
  onIncidentCreated: (inc: IncidentRecord) => void;
  onIncidentUpdated: (inc: IncidentRecord) => void;
  onClearLocalHistory: () => void;
  onFeedbackUpdated: (updated: ScanResult) => void;
  onStartCheck: () => void;
  onOpenHelp: () => void;
}

export function MyCasesScreen({
  history,
  incidents,
  savedScanIds,
  onToggleSaved,
  onIncidentCreated,
  onIncidentUpdated,
  onClearLocalHistory,
  onFeedbackUpdated,
  onStartCheck,
  onOpenHelp,
}: MyCasesScreenProps) {
  const { notify } = useToast();
  const [tab, setTab] = useState<CasesTab>('all');
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sortOrder, setSortOrder] = useState<'newest' | 'oldest' | 'risk'>('newest');
  const [selectedScan, setSelectedScan] = useState<ScanResult | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<IncidentRecord | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newCategory, setNewCategory] = useState('Job & Task Scams');
  const [newSeverity, setNewSeverity] = useState<'low' | 'medium' | 'high' | 'critical'>('high');
  const [newNotes, setNewNotes] = useState('');

  const categories = useMemo(() => {
    const set = new Set<string>();
    history.forEach((s) => set.add(normalizeThreatCategory(s.scam_type)));
    return Array.from(set).sort();
  }, [history]);

  const counts = useMemo(() => {
    const highRisk = history.filter((s) => s.verdict === 'MALICIOUS' || s.verdict === 'SCAM' || s.verdict === 'HIGH_RISK').length;
    const saved = history.filter((s) => savedScanIds.includes(s.scan_id)).length;
    const reported = incidents.length;
    return { all: history.length, highRisk, saved, reported };
  }, [history, savedScanIds, incidents]);

  const filteredScans = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = history.filter((s) => {
      if (tab === 'high_risk' && s.verdict !== 'MALICIOUS' && s.verdict !== 'SCAM' && s.verdict !== 'HIGH_RISK') return false;
      if (tab === 'saved' && !savedScanIds.includes(s.scan_id)) return false;
      const cat = normalizeThreatCategory(s.scam_type);
      if (categoryFilter !== 'ALL' && cat !== categoryFilter) return false;
      if (!q) return true;
      return (
        s.scan_id.toLowerCase().includes(q) ||
        cat.toLowerCase().includes(q) ||
        s.platform.toLowerCase().includes(q) ||
        s.upi_ids.some((u) => u.toLowerCase().includes(q)) ||
        s.detected_urls.some((u) => u.toLowerCase().includes(q))
      );
    });
    return [...list].sort((a, b) => {
      if (sortOrder === 'risk') return b.risk_score - a.risk_score;
      const ta = new Date(a.timestamp).getTime();
      const tb = new Date(b.timestamp).getTime();
      return sortOrder === 'oldest' ? ta - tb : tb - ta;
    });
  }, [history, tab, savedScanIds, categoryFilter, search, sortOrder]);

  const handleExport = () => {
    const blob = new Blob([JSON.stringify({ scans: history, incidents }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `socialprotect-cases-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    notify('Cases exported as JSON.', 'success');
  };

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newTitle.trim().length < 3) return;
    const created = await apiClient.createIncident({
      title: newTitle.trim(),
      category: newCategory,
      severity: newSeverity,
      notes: newNotes.trim(),
    });
    if (created) {
      onIncidentCreated(created);
      setNewTitle('');
      setNewNotes('');
      setCreateOpen(false);
      setTab('reported');
      notify('Case saved.', 'success');
    }
  };

  if (selectedScan) {
    return (
      <ScanResultView
        result={selectedScan}
        backLabel="Back to My Cases"
        onBack={() => setSelectedScan(null)}
        isSaved={savedScanIds.includes(selectedScan.scan_id)}
        onSavedChange={(val) => onToggleSaved(selectedScan.scan_id, val)}
        onScanAnother={() => {
          setSelectedScan(null);
          onStartCheck();
        }}
        onFeedbackUpdated={(updated) => {
          setSelectedScan(updated);
          onFeedbackUpdated(updated);
        }}
        onOpenHelp={onOpenHelp}
      />
    );
  }

  if (selectedIncident) {
    return (
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="space-y-5">
        <Button variant="ghost" size="sm" onClick={() => setSelectedIncident(null)} icon={<ArrowLeft className="w-4 h-4" />} className="-ml-2">
          Back to My Cases
        </Button>

        <ContentPanel>
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <CardTitle>{selectedIncident.title}</CardTitle>
                <CardDescription>
                  {selectedIncident.incident_id} · {selectedIncident.category}
                  {selectedIncident.scan_id ? ` · Linked check: ${selectedIncident.scan_id}` : ''}
                </CardDescription>
              </div>
              <Select
                aria-label="Case status"
                value={selectedIncident.status}
                onChange={async (e) => {
                  const st = e.target.value as 'open' | 'investigating' | 'resolved';
                  const updated = await apiClient.updateIncident(selectedIncident.incident_id, { status: st });
                  if (updated) {
                    setSelectedIncident(updated);
                    onIncidentUpdated(updated);
                    notify(`Status updated to ${st}.`, 'success');
                  }
                }}
                className="w-40"
              >
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="resolved">Resolved</option>
              </Select>
            </div>
          </CardHeader>
          <CardContent className="space-y-5">
            {selectedIncident.notes && (
              <p className="p-4 rounded-[10px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] text-[13.5px] text-[var(--sp-text-primary)] leading-relaxed">
                {selectedIncident.notes}
              </p>
            )}
            <div className="flex gap-2">
              <TextInput
                aria-label="Add note"
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Log an action taken (e.g., Called 1930, blocked sender, froze card)…"
              />
              <Button
                variant="primary"
                onClick={async () => {
                  const text = noteInput.trim();
                  if (!text) return;
                  const updated = await apiClient.updateIncident(selectedIncident.incident_id, { event_note: text });
                  if (updated) {
                    setSelectedIncident(updated);
                    onIncidentUpdated(updated);
                    setNoteInput('');
                    notify('Note added to timeline.', 'success');
                  }
                }}
              >
                Add
              </Button>
            </div>

            <div>
              <div className="text-[12px] font-semibold text-[var(--sp-text-muted)] mb-2 flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Case Timeline</span>
              </div>
              <ol className="space-y-2.5 border-l-2 border-[var(--sp-border)] pl-4 ml-1">
                {(selectedIncident.events || []).map((ev) => (
                  <li key={ev.event_id} className="text-[13px]">
                    <div className="text-[var(--sp-text-primary)]">{ev.detail}</div>
                    <div className="text-[11px] text-[var(--sp-text-muted)]">{formatDateTime(ev.created_at)}</div>
                  </li>
                ))}
              </ol>
            </div>
          </CardContent>
        </ContentPanel>
      </motion.div>
    );
  }

  const tabs: { id: CasesTab; label: string; count: number }[] = [
    { id: 'all', label: 'All Cases', count: counts.all },
    { id: 'high_risk', label: 'High Risk', count: counts.highRisk },
    { id: 'saved', label: 'Saved', count: counts.saved },
    { id: 'reported', label: 'Reported Incidents', count: counts.reported },
  ];

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] sm:text-[30px] font-bold tracking-[-0.025em] text-[var(--sp-text-primary)] leading-tight">
            My Cases
          </h1>
          <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1">
            View and manage your investigation history, saved findings, and reported incidents.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)} icon={<Plus className="w-3.5 h-3.5" />}>
            Log Incident
          </Button>
          {history.length > 0 && (
            <>
              <Button variant="outline" size="sm" onClick={handleExport} icon={<Download className="w-3.5 h-3.5" />}>
                Export
              </Button>
              <Button variant="danger" size="sm" onClick={() => setConfirmClear(true)} icon={<Trash2 className="w-3.5 h-3.5" />}>
                Clear
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Pill Filter Tabs matching reference */}
      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Case views">
        {tabs.map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(t.id)}
              className={`px-4 py-2 rounded-full text-[13px] font-medium transition-colors cursor-pointer border ${
                active
                  ? 'bg-[var(--sp-brand)] text-white border-[var(--sp-brand)]'
                  : 'bg-[var(--sp-bg-surface)] text-[var(--sp-text-secondary)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
              }`}
            >
              {t.label} ({t.count})
            </button>
          );
        })}
      </div>

      {tab === 'reported' ? (
        incidents.length === 0 ? (
          <EmptyState
            icon={<FolderOpen className="w-5 h-5" />}
            title="No reported incidents yet"
            description="Save a high-risk scan or log a suspicious call, link, or payment request to track follow-up actions."
            actionLabel="Log an incident"
            onAction={() => setCreateOpen(true)}
          />
        ) : (
          <ContentPanel className="overflow-hidden">
            <ul className="divide-y divide-[var(--sp-border)]">
              {incidents.map((inc) => (
                <li key={inc.incident_id}>
                  <button
                    type="button"
                    onClick={() => setSelectedIncident(inc)}
                    className="w-full px-5 py-4 flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 text-left hover:bg-[var(--sp-bg-app)] transition-colors cursor-pointer"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="text-[14px] font-semibold text-[var(--sp-text-primary)] truncate">
                        {inc.title}
                      </div>
                      <div className="text-[12px] text-[var(--sp-text-muted)] font-mono-meta mt-0.5">
                        {inc.incident_id} · {inc.category}
                      </div>
                    </div>
                    <Badge variant={inc.status === 'resolved' ? 'low' : inc.severity === 'critical' ? 'critical' : 'warning'}>
                      {inc.status}
                    </Badge>
                    <span className="text-[12px] text-[var(--sp-text-muted)] whitespace-nowrap">
                      {formatShortDate(inc.updated_at)}
                    </span>
                    <ChevronRight className="w-4 h-4 text-[var(--sp-text-subtle)] hidden sm:block" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          </ContentPanel>
        )
      ) : (
        <ContentPanel className="overflow-hidden">
          <div className="p-4 border-b border-[var(--sp-border)] flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-[var(--sp-text-subtle)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <TextInput
                aria-label="Search cases"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by case ID, category, platform, or indicator…"
                className="pl-9"
              />
            </div>
            <Select aria-label="Filter category" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} className="sm:w-48">
              <option value="ALL">All categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </Select>
            <Select aria-label="Sort cases" value={sortOrder} onChange={(e) => setSortOrder(e.target.value as any)} className="sm:w-40">
              <option value="newest">Newest first</option>
              <option value="oldest">Oldest first</option>
              <option value="risk">Highest risk</option>
            </Select>
          </div>

          {filteredScans.length === 0 ? (
            <div className="p-8">
              <EmptyState
                icon={<FolderOpen className="w-5 h-5" />}
                title={history.length === 0 ? 'No cases yet' : 'No matching cases'}
                description={
                  history.length === 0
                    ? 'Check a suspicious message, link, UPI ID, or phone number to start your case log.'
                    : 'Try clearing your search or switching tabs.'
                }
                actionLabel={history.length === 0 ? 'Check for Scams' : 'Reset filters'}
                onAction={
                  history.length === 0
                    ? onStartCheck
                    : () => {
                        setSearch('');
                        setCategoryFilter('ALL');
                        setTab('all');
                      }
                }
              />
            </div>
          ) : (
            <>
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left border-collapse text-[13.5px]">
                  <thead>
                    <tr className="border-b border-[var(--sp-border)] bg-[var(--sp-bg-app)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                      <th className="py-2.5 px-5">Case ID</th>
                      <th className="py-2.5 px-4">Type</th>
                      <th className="py-2.5 px-4">Category</th>
                      <th className="py-2.5 px-4">Verdict</th>
                      <th className="py-2.5 px-4">Date</th>
                      <th className="py-2.5 px-4" />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--sp-border)]">
                    {filteredScans.map((s) => (
                      <tr
                        key={s.scan_id}
                        onClick={() => setSelectedScan(s)}
                        className="hover:bg-[var(--sp-bg-app)] transition-colors cursor-pointer"
                      >
                        <td className="py-3.5 px-5 font-mono-meta text-[12.5px] font-medium text-[var(--sp-text-primary)] whitespace-nowrap">
                          {s.scan_id}
                        </td>
                        <td className="py-3.5 px-4 text-[var(--sp-text-secondary)] whitespace-nowrap">
                          {s.platform} · {getInputTypeLabel(s)}
                        </td>
                        <td className="py-3.5 px-4 text-[var(--sp-text-primary)]">
                          {normalizeThreatCategory(s.scam_type)}
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <RiskBadge verdict={s.verdict} showIcon={false} />
                        </td>
                        <td className="py-3.5 px-4 text-[var(--sp-text-muted)] whitespace-nowrap">
                          {formatShortDate(s.timestamp)}
                        </td>
                        <td className="py-3.5 px-4 text-right">
                          <ChevronRight className="w-4 h-4 text-[var(--sp-text-subtle)] inline-block" aria-hidden="true" />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <ul className="md:hidden divide-y divide-[var(--sp-border)]">
                {filteredScans.map((s) => (
                  <li key={s.scan_id}>
                    <button
                      type="button"
                      onClick={() => setSelectedScan(s)}
                      className="w-full p-4 text-left hover:bg-[var(--sp-bg-app)] cursor-pointer space-y-1.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-[14px] font-medium text-[var(--sp-text-primary)]">
                          {normalizeThreatCategory(s.scam_type)}
                        </span>
                        <RiskBadge verdict={s.verdict} showIcon={false} />
                      </div>
                      <div className="text-[12px] text-[var(--sp-text-muted)] font-mono-meta">
                        {s.scan_id} · {s.platform} · {formatShortDate(s.timestamp)}
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </ContentPanel>
      )}

      <Dialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Log a new incident"
        description="Do not enter OTPs, PINs, passwords, or card numbers."
        maxWidth="md"
      >
        <form onSubmit={handleCreateIncident} className="space-y-4">
          <div>
            <Label htmlFor="mc-title">Title</Label>
            <TextInput id="mc-title" value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="e.g., Suspicious courier call asking for clearance fee" />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <Label htmlFor="mc-cat">Category</Label>
              <Select id="mc-cat" value={newCategory} onChange={(e) => setNewCategory(e.target.value)}>
                <option value="Job & Task Scams">Job &amp; Task Scams</option>
                <option value="Investment Scams">Investment Scams</option>
                <option value="UPI & Payment Fraud">UPI &amp; Payment Fraud</option>
                <option value="Phishing & Links">Phishing &amp; Links</option>
                <option value="Courier & Delivery Scams">Courier &amp; Delivery Scams</option>
                <option value="Impersonation & Support">Impersonation &amp; Support</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="mc-sev">Severity</Label>
              <Select id="mc-sev" value={newSeverity} onChange={(e) => setNewSeverity(e.target.value as any)}>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </Select>
            </div>
          </div>
          <div>
            <Label htmlFor="mc-notes">Notes</Label>
            <TextArea id="mc-notes" rows={3} value={newNotes} onChange={(e) => setNewNotes(e.target.value)} placeholder="Record dates, reference numbers, or steps already taken." />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" size="sm">Save Incident</Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={confirmClear}
        onClose={() => setConfirmClear(false)}
        title="Clear local investigation history?"
        description="Removes locally cached history in this browser. Server database records are unaffected."
        maxWidth="sm"
      >
        <div className="flex justify-end gap-2">
          <Button variant="outline" size="sm" onClick={() => setConfirmClear(false)}>Cancel</Button>
          <Button
            variant="danger"
            size="sm"
            onClick={() => {
              onClearLocalHistory();
              setConfirmClear(false);
              notify('Local history cleared.', 'info');
            }}
          >
            Clear local history
          </Button>
        </div>
      </Dialog>
    </motion.div>
  );
}
