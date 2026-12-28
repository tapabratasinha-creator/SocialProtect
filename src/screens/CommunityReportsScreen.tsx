import React, { useEffect, useMemo, useState } from 'react';
import { Search, Plus, ThumbsUp, ThumbsDown, Flag, Copy, Check, Users } from 'lucide-react';
import { motion } from 'framer-motion';
import { CampaignCluster, CommunityReport, ThreatEntity } from '../types';
import { PageHeader } from '../components/layout/PageHeader';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Tabs, TabOption } from '../components/ui/Tabs';
import { TextInput, TextArea, Select, Label, HelperText } from '../components/ui/Input';
import { Dialog } from '../components/ui/Dialog';
import { EvidenceSourceLabel } from '../components/sp/Indicators';
import { EmptyState } from '../components/sp/States';
import { apiClient } from '../services/api';
import { formatShortDate, maskIdentifier } from '../services/presentation';
import { useToast } from '../components/ui/Toast';

type CommunityTab = 'entities' | 'reports' | 'campaigns';

export interface ReportPrefill {
  entity?: string;
  platform?: string;
  scamType?: string;
  title?: string;
  description?: string;
}

interface CommunityReportsScreenProps {
  threats: ThreatEntity[];
  campaigns: CampaignCluster[];
  reports: CommunityReport[];
  maskPII: boolean;
  prefill?: ReportPrefill | null;
  onClearPrefill?: () => void;
  onVote: (id: string, type: 'UP' | 'DOWN') => void;
  onReportCreated: (report: CommunityReport) => void;
}

export function CommunityReportsScreen({
  threats,
  campaigns,
  reports,
  maskPII,
  prefill,
  onClearPrefill,
  onVote,
  onReportCreated,
}: CommunityReportsScreenProps) {
  const { notify } = useToast();
  const [tab, setTab] = useState<CommunityTab>('entities');
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedCampaignId, setSelectedCampaignId] = useState(campaigns[0]?.id || '');

  // Submit Report dialog state
  const [reportOpen, setReportOpen] = useState(false);
  const [entityVal, setEntityVal] = useState('');
  const [platform, setPlatform] = useState('WhatsApp');
  const [scamType, setScamType] = useState('Task scam');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');

  useEffect(() => {
    if (prefill) {
      setEntityVal(prefill.entity || '');
      setPlatform(prefill.platform || 'WhatsApp');
      setScamType(prefill.scamType || 'Task scam');
      setTitle(prefill.title || '');
      setDescription(prefill.description || '');
      setTab('reports');
      setReportOpen(true);
      onClearPrefill?.();
    }
  }, [prefill, onClearPrefill]);

  const tabOptions: TabOption<CommunityTab>[] = [
    { id: 'entities', label: 'Reported entities', count: threats.length },
    { id: 'reports', label: 'Community reports', count: reports.length },
    { id: 'campaigns', label: 'Campaign patterns', count: campaigns.length },
  ];

  const filteredEntities = useMemo(() => {
    const q = search.trim().toLowerCase();
    return threats.filter((t) => {
      if (typeFilter !== 'ALL' && t.type !== typeFilter) return false;
      if (!q) return true;
      return (
        t.value.toLowerCase().includes(q) ||
        t.campaign.toLowerCase().includes(q) ||
        t.cluster.toLowerCase().includes(q)
      );
    });
  }, [threats, search, typeFilter]);

  const filteredReports = useMemo(() => {
    const q = search.trim().toLowerCase();
    return reports.filter((r) => {
      if (!q) return true;
      return (
        r.entity.toLowerCase().includes(q) ||
        r.title.toLowerCase().includes(q) ||
        r.scamType.toLowerCase().includes(q) ||
        r.platform.toLowerCase().includes(q)
      );
    });
  }, [reports, search]);

  const activeCampaign = campaigns.find((c) => c.id === selectedCampaignId) || campaigns[0];

  const handleCopy = async (val: string, id: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedId(id);
      notify('Identifier copied.', 'success');
      window.setTimeout(() => setCopiedId(null), 1500);
    } catch {
      notify('Unable to copy.', 'error');
    }
  };

  const handleCreateReport = (e: React.FormEvent) => {
    e.preventDefault();
    if (!entityVal.trim() || !title.trim()) return;
    const created = apiClient.createCommunityReport({
      entity: entityVal.trim(),
      platform,
      scamType,
      title: title.trim(),
      description: description.trim() || 'User-submitted allegation pending review.',
    });
    onReportCreated(created);
    setReportOpen(false);
    setEntityVal('');
    setTitle('');
    setDescription('');
    setTab('reports');
    notify('Report saved as a user-submitted allegation (pending review).', 'success');
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
    >
      <PageHeader
        title="Community Intelligence"
        description="Search flagged identifiers, submit suspicious activity reports, and review documented scam patterns. Community allegations and votes are not independent proof of fraud."
        actions={
          <Button variant="primary" onClick={() => setReportOpen(true)} icon={<Plus className="w-4 h-4" />}>
            Report suspicious activity
          </Button>
        }
      />

      <div className="space-y-6">
        <Tabs
          options={tabOptions}
          value={tab}
          onChange={setTab}
          ariaLabel="Community intelligence sections"
        />

        {/* Shared search for entities and reports */}
        {(tab === 'entities' || tab === 'reports') && (
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-[var(--sp-text-subtle)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <TextInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search UPI ID, phone number, domain, handle, or pattern"
                aria-label="Search suspicious identifiers"
                className="pl-9"
              />
            </div>
            {tab === 'entities' && (
              <div className="sm:w-44">
                <Select
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                  aria-label="Filter by identifier type"
                >
                  <option value="ALL">All types</option>
                  <option value="UPI">UPI ID</option>
                  <option value="PHONE">Phone</option>
                  <option value="DOMAIN">Domain</option>
                  <option value="HANDLE">Handle</option>
                </Select>
              </div>
            )}
          </div>
        )}

        {/* TAB 1: Reported & Reference Entities */}
        {tab === 'entities' && (
          <div className="space-y-3">
            <p className="text-[12px] text-[var(--sp-text-muted)]">
              Items labelled <strong>Reference dataset</strong> are built-in test fixtures used to demonstrate cluster matching, not live law-enforcement feeds.
            </p>
            <ContentPanel className="overflow-hidden">
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[var(--sp-border)] bg-[var(--sp-bg-app)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                      <th className="py-2.5 px-4">Identifier</th>
                      <th className="py-2.5 px-4">Type</th>
                      <th className="py-2.5 px-4">Associated pattern</th>
                      <th className="py-2.5 px-4">Source</th>
                      <th className="py-2.5 px-4 text-right">Copy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--sp-border)] text-[13px]">
                    {filteredEntities.map((entity) => (
                      <tr key={entity.id} className="hover:bg-[var(--sp-bg-app)] transition-colors">
                        <td className="py-3 px-4 font-mono-meta text-[12px] font-medium text-[var(--sp-text-primary)]">
                          {maskIdentifier(entity.value, entity.type, maskPII)}
                        </td>
                        <td className="py-3 px-4 text-[var(--sp-text-secondary)]">{entity.type}</td>
                        <td className="py-3 px-4 text-[var(--sp-text-primary)]">
                          {entity.campaign}
                          <span className="block text-[12px] font-mono-meta text-[var(--sp-text-muted)]">
                            {entity.cluster}
                          </span>
                        </td>
                        <td className="py-3 px-4">
                          <EvidenceSourceLabel source={entity.isDemoData ? 'reference' : 'community'} />
                        </td>
                        <td className="py-3 px-4 text-right">
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleCopy(entity.value, entity.id)}
                            icon={
                              copiedId === entity.id ? (
                                <Check className="w-3.5 h-3.5 text-[var(--sp-low)]" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )
                            }
                          >
                            {copiedId === entity.id ? 'Copied' : 'Copy'}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <ul className="md:hidden divide-y divide-[var(--sp-border)]">
                {filteredEntities.map((entity) => (
                  <li key={entity.id} className="p-4 space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-mono-meta text-[13px] font-medium text-[var(--sp-text-primary)] break-all">
                        {maskIdentifier(entity.value, entity.type, maskPII)}
                      </span>
                      <EvidenceSourceLabel source={entity.isDemoData ? 'reference' : 'community'} />
                    </div>
                    <div className="text-[13px] text-[var(--sp-text-secondary)]">
                      {entity.type} · {entity.campaign}
                    </div>
                    <div className="text-[12px] font-mono-meta text-[var(--sp-text-muted)]">
                      {entity.cluster}
                    </div>
                  </li>
                ))}
              </ul>
            </ContentPanel>
          </div>
        )}

        {/* TAB 2: Community-submitted allegations */}
        {tab === 'reports' && (
          <div className="space-y-4">
            <div className="p-3.5 rounded-[8px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] text-[13px] text-[var(--sp-text-secondary)]">
              Reports submitted here are stored locally in your browser as <strong>user-submitted allegations</strong> awaiting moderation. Votes help highlight patterns but do not establish verified criminal activity.
            </div>

            {filteredReports.length === 0 ? (
              <EmptyState
                icon={<Users className="w-5 h-5" strokeWidth={1.75} />}
                title="No community reports yet"
                description="Share details of a suspicious account, link, or payment request to keep a structured record for review."
                actionLabel="Report suspicious activity"
                onAction={() => setReportOpen(true)}
              />
            ) : (
              <ContentPanel className="overflow-hidden">
                <ul className="divide-y divide-[var(--sp-border)]">
                  {filteredReports.map((report) => (
                    <li key={report.id} className="p-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <EvidenceSourceLabel source="community" />
                          <Badge variant={report.consensus === 'SCAM_CONFIRMED' ? 'warning' : 'neutral'}>
                            {report.consensus === 'SCAM_CONFIRMED'
                              ? 'Multiple community flags'
                              : 'Pending review'}
                          </Badge>
                          <span className="text-[12px] text-[var(--sp-text-muted)]">
                            {report.platform} · {report.scamType} · {formatShortDate(report.timestamp)}
                          </span>
                        </div>
                        <h3 className="text-[15px] font-medium text-[var(--sp-text-primary)] leading-snug">
                          {report.title}
                        </h3>
                        <p className="text-[13px] text-[var(--sp-text-secondary)] leading-relaxed">
                          {report.description}
                        </p>
                        <div className="pt-1 text-[12px] text-[var(--sp-text-muted)]">
                          Reported identifier:{' '}
                          <span className="font-mono-meta text-[var(--sp-text-primary)]">
                            {report.entity}
                          </span>
                        </div>
                      </div>

                      <div className="flex sm:flex-col items-center gap-2 flex-shrink-0">
                        <Button
                          size="sm"
                          variant={report.userVote === 'UP' ? 'danger' : 'outline'}
                          onClick={() => onVote(report.id, 'UP')}
                          icon={<ThumbsUp className="w-3.5 h-3.5" />}
                          className="tabular-nums"
                        >
                          {report.upvotes}
                        </Button>
                        <Button
                          size="sm"
                          variant={report.userVote === 'DOWN' ? 'primary' : 'outline'}
                          onClick={() => onVote(report.id, 'DOWN')}
                          icon={<ThumbsDown className="w-3.5 h-3.5" />}
                          className="tabular-nums"
                        >
                          {report.downvotes}
                        </Button>
                      </div>
                    </li>
                  ))}
                </ul>
              </ContentPanel>
            )}
          </div>
        )}

        {/* TAB 3: Campaign Patterns (reference case studies) */}
        {tab === 'campaigns' && activeCampaign && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              {campaigns.map((camp) => (
                <Button
                  key={camp.id}
                  size="sm"
                  variant={camp.id === activeCampaign.id ? 'primary' : 'outline'}
                  onClick={() => setSelectedCampaignId(camp.id)}
                >
                  {camp.name}
                </Button>
              ))}
            </div>

            <ContentPanel>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2 mb-1">
                  <EvidenceSourceLabel source="reference" />
                  <Badge variant={activeCampaign.risk === 'CRITICAL' ? 'critical' : 'high'}>
                    {activeCampaign.risk === 'CRITICAL' ? 'Critical pattern' : 'High-risk pattern'}
                  </Badge>
                </div>
                <CardTitle>{activeCampaign.name}</CardTitle>
                <CardDescription>{activeCampaign.description}</CardDescription>
              </CardHeader>
              <CardContent>
                <h4 className="text-[13px] font-medium text-[var(--sp-text-primary)] mb-3">
                  Linked reference identifiers
                </h4>
                <div className="divide-y divide-[var(--sp-border)] border border-[var(--sp-border)] rounded-[8px]">
                  {activeCampaign.links.map((link, idx) => {
                    const targetNode = activeCampaign.nodes.find((n) => n.id === link.target);
                    return (
                      <div
                        key={idx}
                        className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[13px]"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <Flag className="w-3.5 h-3.5 text-[var(--sp-text-muted)] flex-shrink-0" aria-hidden="true" />
                          <span className="font-mono-meta text-[12px] text-[var(--sp-text-primary)] break-all">
                            {targetNode?.label || link.target}
                          </span>
                        </div>
                        <span className="text-[12px] text-[var(--sp-text-secondary)] whitespace-nowrap">
                          {link.relationship}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </CardContent>
            </ContentPanel>
          </div>
        )}
      </div>

      {/* Submit Report Dialog */}
      <Dialog
        open={reportOpen}
        onClose={() => setReportOpen(false)}
        title="Report suspicious activity"
        description="Submit details about a suspicious account, link, or payment request. Do not include your own passwords, OTPs, or private identity documents."
        maxWidth="md"
      >
        <form onSubmit={handleCreateReport} className="space-y-4">
          <div>
            <Label htmlFor="rep-entity">Suspicious identifier (UPI ID, phone, URL, or handle)</Label>
            <TextInput
              id="rep-entity"
              required
              value={entityVal}
              onChange={(e) => setEntityVal(e.target.value)}
              placeholder="name@bank, +91..., or https://..."
              className="font-mono-meta text-[13px]"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <Label htmlFor="rep-platform">Platform</Label>
              <Select id="rep-platform" value={platform} onChange={(e) => setPlatform(e.target.value)}>
                <option value="WhatsApp">WhatsApp</option>
                <option value="Telegram">Telegram</option>
                <option value="Instagram">Instagram</option>
                <option value="SMS">SMS</option>
                <option value="Facebook">Facebook</option>
                <option value="Email">Email</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="rep-type">Category</Label>
              <Select id="rep-type" value={scamType} onChange={(e) => setScamType(e.target.value)}>
                <option value="Task scam">Task / job scam</option>
                <option value="Investment fraud">Investment / crypto fraud</option>
                <option value="Courier scam">Courier / customs scam</option>
                <option value="Impersonation">Impersonation</option>
                <option value="Phishing">Phishing link</option>
                <option value="Payment fraud">Payment fraud</option>
              </Select>
            </div>
          </div>

          <div>
            <Label htmlFor="rep-title">Short summary</Label>
            <TextInput
              id="rep-title"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="For example: Asked for a deposit before releasing task pay"
            />
          </div>

          <div>
            <Label htmlFor="rep-desc">What happened? (supporting evidence)</Label>
            <TextArea
              id="rep-desc"
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the claim made, payment requested, or red flags noticed."
            />
            <HelperText>
              Reports are labelled as user-submitted allegations pending moderation.
            </HelperText>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="sm" onClick={() => setReportOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm">
              Submit report
            </Button>
          </div>
        </form>
      </Dialog>
    </motion.div>
  );
}
