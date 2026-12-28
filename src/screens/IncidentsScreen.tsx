import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { ClipboardList, Plus, Clock, LifeBuoy } from 'lucide-react';
import { PageHeader } from '../components/layout/PageHeader';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Dialog } from '../components/ui/Dialog';
import { Label, TextInput, TextArea, Select } from '../components/ui/Input';
import { EmptyState } from '../components/sp/States';
import { apiClient } from '../services/api';
import { formatDateTime } from '../services/presentation';
import { IncidentRecord } from '../types';
import { useToast } from '../components/ui/Toast';

interface IncidentsScreenProps {
  backendOnline: boolean;
  onOpenRecovery: () => void;
}

export function IncidentsScreen({ backendOnline, onOpenRecovery }: IncidentsScreenProps) {
  const { notify } = useToast();
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [filter, setFilter] = useState<'all' | 'open' | 'investigating' | 'resolved'>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  const [newTitle, setNewTitle] = useState('');
  const [newCategory, setNewCategory] = useState('Suspicious interaction');
  const [newSeverity, setNewSeverity] = useState<'low' | 'medium' | 'high' | 'critical'>('high');
  const [newNotes, setNewNotes] = useState('');
  const [noteInput, setNoteInput] = useState('');

  useEffect(() => {
    let active = true;
    apiClient.fetchIncidents().then((list) => {
      if (!active || !Array.isArray(list)) return;
      setIncidents(list);
      if (list.length > 0) setSelectedId((prev) => prev || list[0].incident_id);
    });
    return () => {
      active = false;
    };
  }, [backendOnline]);

  const filtered = incidents.filter((i) => (filter === 'all' ? true : i.status === filter));
  const active = filtered.find((i) => i.incident_id === selectedId) || filtered[0] || null;

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newTitle.trim().length < 3) {
      notify('Enter a short incident title (at least 3 characters).', 'error');
      return;
    }
    const created = await apiClient.createIncident({
      title: newTitle.trim(),
      category: newCategory,
      severity: newSeverity,
      notes: newNotes.trim(),
    });
    if (created) {
      setIncidents((prev) => [created, ...prev]);
      setSelectedId(created.incident_id);
      setNewTitle('');
      setNewNotes('');
      setCreateOpen(false);
      notify('Incident saved.', 'success');
    }
  };

  const handleStatusChange = async (inc: IncidentRecord, status: 'open' | 'investigating' | 'resolved') => {
    const updated = await apiClient.updateIncident(inc.incident_id, { status });
    if (updated) {
      setIncidents((prev) => prev.map((x) => (x.incident_id === inc.incident_id ? updated : x)));
      notify(`Incident marked as ${status}.`, 'success');
    }
  };

  const handleAddNote = async (inc: IncidentRecord) => {
    const clean = noteInput.trim();
    if (!clean) return;
    const updated = await apiClient.updateIncident(inc.incident_id, { event_note: clean });
    if (updated) {
      setIncidents((prev) => prev.map((x) => (x.incident_id === inc.incident_id ? updated : x)));
      setNoteInput('');
      notify('Timeline note added.', 'success');
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
      className="space-y-6"
    >
      <PageHeader
        title="Incidents"
        description="Track suspicious encounters, record actions taken, and keep evidence notes organised until resolved."
        actions={
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={onOpenRecovery} icon={<LifeBuoy className="w-3.5 h-3.5" />}>
              Recovery checklists
            </Button>
            <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)} icon={<Plus className="w-3.5 h-3.5" />}>
              New incident
            </Button>
          </div>
        }
      />

      {incidents.length === 0 ? (
        <EmptyState
          icon={<ClipboardList className="w-5 h-5" />}
          title="No open incidents"
          description="Save a high-risk scan as an incident, or log a suspicious call, link, or payment request here to track your follow-up steps."
          actionLabel="Create an incident"
          onAction={() => setCreateOpen(true)}
          secondaryAction={
            <Button variant="outline" onClick={onOpenRecovery}>
              Open recovery centre
            </Button>
          }
        />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {(['all', 'open', 'investigating', 'resolved'] as const).map((st) => (
              <Button
                key={st}
                size="sm"
                variant={filter === st ? 'primary' : 'outline'}
                onClick={() => setFilter(st)}
              >
                {st[0].toUpperCase() + st.slice(1)}
              </Button>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
            <ContentPanel className="overflow-hidden">
              <ul className="divide-y divide-[var(--sp-border)]">
                {filtered.map((inc) => (
                  <li key={inc.incident_id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(inc.incident_id)}
                      className={`w-full px-4 py-3 text-left transition-colors cursor-pointer ${
                        active?.incident_id === inc.incident_id ? 'bg-[var(--sp-brand-subtle)]' : 'hover:bg-[var(--sp-bg-app)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[13px] font-semibold text-[var(--sp-text-primary)] truncate">
                          {inc.title}
                        </span>
                        <Badge variant={inc.status === 'resolved' ? 'low' : inc.severity === 'critical' ? 'critical' : 'warning'}>
                          {inc.status}
                        </Badge>
                      </div>
                      <div className="text-[12px] text-[var(--sp-text-muted)] mt-0.5">
                        {inc.incident_id} · {inc.category}
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            </ContentPanel>

            {active && (
              <ContentPanel className="lg:col-span-2">
                <CardHeader>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <CardTitle>{active.title}</CardTitle>
                      <CardDescription>
                        {active.incident_id} · {active.category}
                        {active.scan_id ? ` · Linked scan: ${active.scan_id}` : ''}
                      </CardDescription>
                    </div>
                    <Select
                      aria-label="Incident status"
                      value={active.status}
                      onChange={(e) => handleStatusChange(active, e.target.value as any)}
                      className="w-40"
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                    </Select>
                  </div>
                </CardHeader>
                <CardContent className="space-y-5">
                  {active.notes && (
                    <div className="p-3.5 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] text-[13px] text-[var(--sp-text-primary)] leading-relaxed">
                      {active.notes}
                    </div>
                  )}

                  <div className="flex gap-2">
                    <TextInput
                      aria-label="Add timeline note"
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Log an action taken (e.g., Called 1930, froze card, blocked sender)…"
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          handleAddNote(active);
                        }
                      }}
                    />
                    <Button variant="outline" onClick={() => handleAddNote(active)}>
                      Add note
                    </Button>
                  </div>

                  <div>
                    <div className="text-[12px] font-medium text-[var(--sp-text-muted)] mb-2 flex items-center gap-1.5">
                      <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Timeline</span>
                    </div>
                    <ol className="space-y-2 border-l border-[var(--sp-border)] pl-4 ml-1.5">
                      {(active.events || []).map((ev) => (
                        <li key={ev.event_id} className="text-[13px]">
                          <div className="text-[var(--sp-text-primary)]">{ev.detail}</div>
                          <div className="text-[11px] text-[var(--sp-text-muted)]">{formatDateTime(ev.created_at)}</div>
                        </li>
                      ))}
                    </ol>
                  </div>
                </CardContent>
              </ContentPanel>
            )}
          </div>
        </div>
      )}

      <Dialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Log a new incident"
        description="Do not include OTPs, PINs, passwords, or full card numbers. Sensitive patterns are automatically redacted when saved to the backend."
        maxWidth="md"
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div>
            <Label htmlFor="inc-title">Title</Label>
            <TextInput
              id="inc-title"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="e.g., Fake courier SMS demanding customs fee"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <Label htmlFor="inc-cat">Category</Label>
              <Select id="inc-cat" value={newCategory} onChange={(e) => setNewCategory(e.target.value)}>
                <option value="Suspicious interaction">Suspicious interaction</option>
                <option value="UPI / financial fraud">UPI / financial fraud</option>
                <option value="Task / job scam">Task / job scam</option>
                <option value="Phishing / credential theft">Phishing / credential theft</option>
                <option value="Digital arrest / impersonation">Digital arrest / impersonation</option>
                <option value="Suspicious app / APK">Suspicious app / APK</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="inc-sev">Severity</Label>
              <Select id="inc-sev" value={newSeverity} onChange={(e) => setNewSeverity(e.target.value as any)}>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </Select>
            </div>
          </div>
          <div>
            <Label htmlFor="inc-notes">Initial notes (optional)</Label>
            <TextArea
              id="inc-notes"
              rows={3}
              value={newNotes}
              onChange={(e) => setNewNotes(e.target.value)}
              placeholder="Record dates, amounts, reference numbers, or steps already taken…"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="sm" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm">
              Save incident
            </Button>
          </div>
        </form>
      </Dialog>
    </motion.div>
  );
}
