import React, { useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Search,
  Database,
  Network,
  Server,
  Layers,
  Info,
  X,
  Copy,
  ShieldPlus,
} from 'lucide-react';
import { Button } from '../components/ui/Button';
import { useToast } from '../components/ui/Toast';
import { PageHeader } from '../components/layout/PageHeader';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/Card';
import { Tabs, TabOption } from '../components/ui/Tabs';
import { TextInput, Select } from '../components/ui/Input';
import { Badge } from '../components/ui/Badge';
import { EmptyState } from '../components/sp/States';
import { apiClient } from '../services/api';
import { IntelProvider, TaxonomyGroup, TaxonomyRule, ThreatEntity } from '../types';

type IntelTab = 'entities' | 'campaigns' | 'providers' | 'taxonomy';

const INTEL_TABS: TabOption<IntelTab>[] = [
  { id: 'entities', label: 'Indicators', icon: <Database className="w-3.5 h-3.5" /> },
  { id: 'campaigns', label: 'Campaigns', icon: <Network className="w-3.5 h-3.5" /> },
  { id: 'providers', label: 'Sources', icon: <Server className="w-3.5 h-3.5" /> },
  { id: 'taxonomy', label: 'Taxonomy & rules', icon: <Layers className="w-3.5 h-3.5" /> },
];

interface CampaignGraph {
  id: string;
  code: string;
  name: string;
  category: string;
  status: string;
  risk: string;
  description: string;
  activeEntitiesCount: number;
  nodes: { id: string; label: string; type: string; status?: string; reportsCount?: number }[];
  links: { source: string; target: string; relationship: string }[];
  isDemoData?: boolean;
}

interface ThreatIntelScreenProps {
  initialTab?: IntelTab;
  fallbackThreats: ThreatEntity[];
  fallbackCampaigns: any[];
  backendOnline: boolean;
  onInvestigateIndicator?: () => void;
}

function StatusPill({ status }: { status: string }) {
  const s = status.toUpperCase();
  if (s === 'VERIFIED_FRAUD' || s === 'CRITICAL') return <Badge variant="critical">{status.replace(/_/g, ' ')}</Badge>;
  if (s === 'CONFIGURED' || s === 'ADAPTER_READY_PUBLIC') return <Badge variant="low">{status.replace(/_/g, ' ')}</Badge>;
  if (s === 'SUSPICIOUS' || s === 'HIGH' || s === 'ACTIVE_DEMO_SEED') return <Badge variant="warning">{status.replace(/_/g, ' ')}</Badge>;
  if (s === 'AWAITING_CREDENTIALS') return <Badge variant="neutral">Awaiting key</Badge>;
  return <Badge variant="neutral">{status.replace(/_/g, ' ')}</Badge>;
}

export function ThreatIntelScreen({
  initialTab = 'entities',
  fallbackThreats,
  fallbackCampaigns,
  backendOnline,
  onInvestigateIndicator,
}: ThreatIntelScreenProps) {
  const { notify } = useToast();
  const [tab, setTab] = useState<IntelTab>(initialTab);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [selectedEntity, setSelectedEntity] = useState<any | null>(null);

  const [entities, setEntities] = useState<any[]>(fallbackThreats);
  const [campaigns, setCampaigns] = useState<CampaignGraph[]>(() =>
    fallbackCampaigns.map((c) => ({
      id: c.id,
      code: c.name,
      name: c.name,
      category: c.category,
      status: 'seeded_reference',
      risk: c.risk,
      description: c.description,
      activeEntitiesCount: c.activeEntitiesCount,
      nodes: c.nodes || [],
      links: c.links || [],
      isDemoData: true,
    }))
  );
  const [providers, setProviders] = useState<IntelProvider[]>([]);
  const [taxonomyGroups, setTaxonomyGroups] = useState<TaxonomyGroup[]>([]);
  const [taxonomyRules, setTaxonomyRules] = useState<TaxonomyRule[]>([]);
  const [selectedCampaignId, setSelectedCampaignId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    if (!backendOnline) return;
    Promise.all([
      apiClient.fetchIntelEntities(),
      apiClient.fetchIntelCampaigns(),
      apiClient.fetchIntelProviders(),
      apiClient.fetchIntelTaxonomy(),
    ]).then(([ents, camps, provs, tax]) => {
      if (!active) return;
      if (Array.isArray(ents)) setEntities(ents);
      if (Array.isArray(camps) && camps.length > 0) {
        setCampaigns(camps);
        setSelectedCampaignId(camps[0].id);
      }
      if (Array.isArray(provs)) setProviders(provs);
      if (tax) {
        setTaxonomyGroups(tax.groups || []);
        setTaxonomyRules(tax.rules || []);
      }
    });
    return () => {
      active = false;
    };
  }, [backendOnline]);

  useEffect(() => {
    if (!selectedCampaignId && campaigns.length > 0) {
      setSelectedCampaignId(campaigns[0].id);
    }
  }, [campaigns, selectedCampaignId]);

  const filteredEntities = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entities.filter((e) => {
      if (typeFilter !== 'ALL' && (e.type || '').toUpperCase() !== typeFilter) return false;
      if (statusFilter !== 'ALL' && (e.status || '').toUpperCase() !== statusFilter) return false;
      if (!q) return true;
      return (
        String(e.value || '').toLowerCase().includes(q) ||
        String(e.campaign || '').toLowerCase().includes(q) ||
        String(e.cluster || '').toLowerCase().includes(q)
      );
    });
  }, [entities, search, typeFilter, statusFilter]);

  const activeCampaign = campaigns.find((c) => c.id === selectedCampaignId) || campaigns[0];
  const selectedNode = activeCampaign?.nodes.find((n) => n.id === selectedNodeId) || null;

  // Deterministic radial layout for campaign relationship graph
  const graphLayout = useMemo(() => {
    if (!activeCampaign) return { cx: 260, cy: 150, positions: {} as Record<string, { x: number; y: number }> };
    const cx = 260;
    const cy = 150;
    const positions: Record<string, { x: number; y: number }> = {};
    const centerNode = activeCampaign.nodes.find((n) => n.type === 'campaign') || activeCampaign.nodes[0];
    const outer = activeCampaign.nodes.filter((n) => n.id !== centerNode?.id);
    if (centerNode) positions[centerNode.id] = { x: cx, y: cy };
    const rx = 175;
    const ry = 102;
    outer.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(outer.length, 1) - Math.PI / 2;
      positions[n.id] = {
        x: cx + rx * Math.cos(angle),
        y: cy + ry * Math.sin(angle),
      };
    });
    return { cx, cy, positions };
  }, [activeCampaign]);

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
      className="space-y-6"
    >
      <PageHeader
        title="Threat Intelligence"
        description="Search extracted and reference indicators, inspect candidate campaign links, review intelligence source status, and explore detection rules."
      />

      <Tabs options={INTEL_TABS} value={tab} onChange={setTab} ariaLabel="Threat intelligence section" variant="segmented" />

      {tab === 'entities' && (
        <div className="space-y-4">
          <ContentPanel className="p-4 flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-[var(--sp-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <TextInput
                aria-label="Search indicators"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search UPI IDs, phone numbers, domains, handles, or clusters…"
                className="pl-9"
              />
            </div>
            <Select aria-label="Filter by type" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="sm:w-40">
              <option value="ALL">All types</option>
              <option value="UPI">UPI</option>
              <option value="PHONE">Phone</option>
              <option value="DOMAIN">Domain</option>
              <option value="URL">URL</option>
              <option value="HANDLE">Handle</option>
            </Select>
            <Select aria-label="Filter by status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="sm:w-44">
              <option value="ALL">All statuses</option>
              <option value="VERIFIED_FRAUD">Reference verified</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="UNVERIFIED">Unverified</option>
            </Select>
          </ContentPanel>

          <ContentPanel className="overflow-hidden">
            {filteredEntities.length === 0 ? (
              <div className="p-8">
                <EmptyState
                  icon={<Database className="w-5 h-5" />}
                  title="No matching indicators"
                  description="Try clearing your search or run a new scan to record fresh indicators."
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-[13px]">
                  <thead>
                    <tr className="border-b border-[var(--sp-border)] bg-[var(--sp-bg-app)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                      <th className="py-2.5 px-4">Indicator</th>
                      <th className="py-2.5 px-4">Type</th>
                      <th className="py-2.5 px-4">Status</th>
                      <th className="py-2.5 px-4">Cluster / Campaign</th>
                      <th className="py-2.5 px-4 text-right">Observations</th>
                      <th className="py-2.5 px-4">Provenance</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--sp-border)]">
                    {filteredEntities.map((item) => (
                      <tr
                        key={item.id}
                        onClick={() => setSelectedEntity(item)}
                        className="hover:bg-[var(--sp-bg-elevated)] transition-colors cursor-pointer"
                      >
                        <td className="py-3 px-4 font-mono-meta text-[12px] text-[var(--sp-text-primary)] break-all max-w-[260px]">
                          {item.value}
                        </td>
                        <td className="py-3 px-4 text-[var(--sp-text-secondary)]">{item.type}</td>
                        <td className="py-3 px-4">
                          <StatusPill status={item.status} />
                        </td>
                        <td className="py-3 px-4 text-[var(--sp-text-primary)]">
                          <div>{item.campaign}</div>
                          {item.cluster && item.cluster !== '—' && (
                            <div className="text-[11px] text-[var(--sp-text-muted)] font-mono-meta">{item.cluster}</div>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right tabular-nums text-[var(--sp-text-secondary)]">
                          {item.reportsCount ?? 0}
                        </td>
                        <td className="py-3 px-4 text-[12px] text-[var(--sp-text-muted)]">
                          {item.isDemoData ? 'Demo reference fixture' : 'Observed scan'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </ContentPanel>
        </div>
      )}

      {tab === 'campaigns' && activeCampaign && (
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 p-3.5 rounded-[10px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] text-[13px] text-[var(--sp-text-secondary)]">
            <Info className="w-4 h-4 flex-shrink-0 mt-0.5 text-[var(--sp-text-muted)]" aria-hidden="true" />
            <span>
              Relationships show shared indicators or reference demo fixtures. A graph edge does <strong className="font-medium text-[var(--sp-text-primary)]">not</strong> automatically prove criminal intent or shared ownership.
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
            <ContentPanel className="overflow-hidden">
              <div className="px-4 py-3 border-b border-[var(--sp-border)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                Campaign clusters ({campaigns.length})
              </div>
              <ul className="divide-y divide-[var(--sp-border)]">
                {campaigns.map((camp) => (
                  <li key={camp.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedCampaignId(camp.id);
                        setSelectedNodeId(null);
                      }}
                      className={`w-full px-4 py-3 text-left transition-colors cursor-pointer ${
                        camp.id === activeCampaign.id ? 'bg-[var(--sp-brand-subtle)]' : 'hover:bg-[var(--sp-bg-app)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[13px] font-semibold text-[var(--sp-text-primary)] truncate">
                          {camp.code}
                        </span>
                        <StatusPill status={camp.risk} />
                      </div>
                      <div className="text-[12px] text-[var(--sp-text-secondary)] mt-0.5 truncate">{camp.category}</div>
                      <div className="text-[11px] text-[var(--sp-text-muted)] mt-1">
                        {camp.activeEntitiesCount} indicators · {camp.isDemoData ? 'Reference fixture' : camp.status}
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            </ContentPanel>

            <ContentPanel className="lg:col-span-2">
              <CardHeader>
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <CardTitle>{activeCampaign.name}</CardTitle>
                  {activeCampaign.isDemoData && <Badge variant="neutral">Reference case</Badge>}
                </div>
                <CardDescription>{activeCampaign.description}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="rounded-[10px] border border-[var(--sp-border)] bg-[var(--sp-bg-app)] overflow-hidden">
                  <svg
                    viewBox="0 0 520 300"
                    className="w-full h-auto block"
                    role="img"
                    aria-label={`Relationship graph for ${activeCampaign.name}`}
                  >
                    {activeCampaign.links.map((lk, idx) => {
                      const a = graphLayout.positions[lk.source];
                      const b = graphLayout.positions[lk.target];
                      if (!a || !b) return null;
                      return (
                        <line
                          key={idx}
                          x1={a.x}
                          y1={a.y}
                          x2={b.x}
                          y2={b.y}
                          stroke="var(--sp-border-strong)"
                          strokeWidth="1.5"
                          strokeDasharray={lk.relationship === 'seeded_fixture' ? '4 3' : undefined}
                        />
                      );
                    })}
                    {activeCampaign.nodes.map((node) => {
                      const pos = graphLayout.positions[node.id];
                      if (!pos) return null;
                      const isCenter = node.type === 'campaign';
                      const isSelected = selectedNodeId === node.id;
                      const fill = isCenter ? 'var(--sp-brand)' : 'var(--sp-bg-surface)';
                      const stroke = isSelected ? 'var(--sp-cyan)' : isCenter ? 'var(--sp-brand-hover)' : 'var(--sp-border-strong)';
                      const shortLabel = node.label.length > 22 ? node.label.slice(0, 20) + '…' : node.label;
                      return (
                        <g
                          key={node.id}
                          transform={`translate(${pos.x}, ${pos.y})`}
                          className="cursor-pointer"
                          onClick={() => setSelectedNodeId(node.id)}
                        >
                          <circle r={isCenter ? 28 : 18} fill={fill} stroke={stroke} strokeWidth={isSelected ? 3 : 1.5} />
                          <text
                            textAnchor="middle"
                            y={isCenter ? 42 : 31}
                            fontSize="10.5"
                            fill="var(--sp-text-primary)"
                            fontWeight={isCenter ? 600 : 500}
                          >
                            {shortLabel}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>

                {selectedNode ? (
                  <div className="p-3.5 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] text-[13px] space-y-1">
                    <div className="font-semibold text-[var(--sp-text-primary)] font-mono-meta break-all">
                      {selectedNode.label}
                    </div>
                    <div className="text-[12px] text-[var(--sp-text-secondary)]">
                      Type: {selectedNode.type.toUpperCase()} · Status: {selectedNode.status || 'observed'}
                      {selectedNode.reportsCount !== undefined ? ` · Observations: ${selectedNode.reportsCount}` : ''}
                    </div>
                  </div>
                ) : (
                  <p className="text-[12px] text-[var(--sp-text-muted)]">Select any node in the graph to inspect its details.</p>
                )}
              </CardContent>
            </ContentPanel>
          </div>
        </div>
      )}

      {tab === 'providers' && (
        <ContentPanel className="overflow-hidden">
          {!backendOnline || providers.length === 0 ? (
            <div className="p-8">
              <EmptyState
                icon={<Server className="w-5 h-5" />}
                title="Connect backend to inspect live provider status"
                description="Intelligence source configuration lives exclusively on the FastAPI backend so credentials are never exposed to the browser."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[13px]">
                <thead>
                  <tr className="border-b border-[var(--sp-border)] bg-[var(--sp-bg-app)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                    <th className="py-2.5 px-4">Provider</th>
                    <th className="py-2.5 px-4">Indicators</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-4">Licensing / notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--sp-border)]">
                  {providers.map((p) => (
                    <tr key={p.id} className="hover:bg-[var(--sp-bg-app)]">
                      <td className="py-3 px-4 font-medium text-[var(--sp-text-primary)]">{p.name}</td>
                      <td className="py-3 px-4 text-[12px] text-[var(--sp-text-secondary)]">{p.types.join(', ')}</td>
                      <td className="py-3 px-4">
                        <StatusPill status={p.status} />
                      </td>
                      <td className="py-3 px-4 text-[12px] text-[var(--sp-text-secondary)] max-w-md">{p.license_note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </ContentPanel>
      )}

      {tab === 'taxonomy' && (
        <div className="space-y-6">
          {!backendOnline || taxonomyGroups.length === 0 ? (
            <ContentPanel className="p-8">
              <EmptyState
                icon={<Layers className="w-5 h-5" />}
                title="Taxonomy loads from the live backend"
                description="Start the FastAPI backend to browse the 7-group fraud taxonomy and versioned multilingual detection rules."
              />
            </ContentPanel>
          ) : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {taxonomyGroups.map((grp) => (
                  <ContentPanel key={grp.id} className="p-4 space-y-2">
                    <div className="flex items-center gap-2">
                      <span className="w-5 h-5 rounded-[5px] bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] text-[11px] font-semibold flex items-center justify-center">
                        {grp.code}
                      </span>
                      <h3 className="text-[14px] font-semibold text-[var(--sp-text-primary)]">{grp.name}</h3>
                    </div>
                    <p className="text-[12px] text-[var(--sp-text-secondary)] leading-relaxed">
                      {grp.subcategories.join(' · ')}
                    </p>
                  </ContentPanel>
                ))}
              </div>

              <ContentPanel className="overflow-hidden">
                <div className="px-4 py-3 border-b border-[var(--sp-border)] text-[13px] font-semibold text-[var(--sp-text-primary)]">
                  Versioned Detection Rules ({taxonomyRules.length})
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-[13px]">
                    <thead>
                      <tr className="border-b border-[var(--sp-border)] bg-[var(--sp-bg-app)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                        <th className="py-2.5 px-4">Rule ID</th>
                        <th className="py-2.5 px-4">Rule</th>
                        <th className="py-2.5 px-4">Severity</th>
                        <th className="py-2.5 px-4 text-right">Weight</th>
                        <th className="py-2.5 px-4">False-positive note</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--sp-border)]">
                      {taxonomyRules.map((rule) => (
                        <tr key={rule.rule_id} className="hover:bg-[var(--sp-bg-app)]">
                          <td className="py-3 px-4 font-mono-meta text-[12px] text-[var(--sp-brand)] whitespace-nowrap">
                            {rule.rule_id}
                            <span className="text-[var(--sp-text-muted)] ml-1">v{rule.version}</span>
                          </td>
                          <td className="py-3 px-4">
                            <div className="font-medium text-[var(--sp-text-primary)]">{rule.title}</div>
                            <div className="text-[12px] text-[var(--sp-text-secondary)]">{rule.description}</div>
                          </td>
                          <td className="py-3 px-4">
                            <StatusPill status={rule.severity} />
                          </td>
                          <td className="py-3 px-4 text-right tabular-nums text-[var(--sp-text-secondary)]">{rule.weight}</td>
                          <td className="py-3 px-4 text-[12px] text-[var(--sp-text-muted)] max-w-xs">
                            {rule.false_positive_notes}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </ContentPanel>
            </>
          )}
        </div>
      )}

      {/* Indicator Detail Side Drawer */}
      {selectedEntity && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="Indicator details"
        >
          <div
            className="fixed inset-0 backdrop-blur-[2px]"
            style={{ backgroundColor: 'var(--sp-backdrop)' }}
            onClick={() => setSelectedEntity(null)}
            aria-hidden="true"
          />
          <div
            style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
            className="relative z-10 w-full max-w-md h-full bg-[var(--sp-bg-elevated)] border-l border-[var(--sp-border-strong)] p-6 flex flex-col justify-between overflow-y-auto"
          >
            <div className="space-y-5">
              <div className="flex items-start justify-between gap-3 border-b border-[var(--sp-border)] pb-4">
                <div className="min-w-0">
                  <div className="text-[11px] font-mono-meta uppercase tracking-[0.06em] text-[var(--sp-cyan)]">
                    {selectedEntity.type} Indicator
                  </div>
                  <h3 className="text-[16px] font-semibold font-mono-meta text-[var(--sp-text-primary)] break-all mt-1">
                    {selectedEntity.value}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedEntity(null)}
                  aria-label="Close indicator drawer"
                  className="p-1.5 rounded-[6px] text-[var(--sp-text-secondary)] hover:bg-[var(--sp-bg-surface)] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                <StatusPill status={selectedEntity.status} />
                {selectedEntity.isDemoData && <Badge variant="neutral">Demo reference fixture</Badge>}
              </div>

              <dl className="divide-y divide-[var(--sp-border)] text-[13px]">
                <div className="py-2.5 flex justify-between gap-2">
                  <dt className="text-[var(--sp-text-muted)]">Campaign</dt>
                  <dd className="text-[var(--sp-text-primary)] text-right">{selectedEntity.campaign}</dd>
                </div>
                <div className="py-2.5 flex justify-between gap-2">
                  <dt className="text-[var(--sp-text-muted)]">Cluster</dt>
                  <dd className="font-mono-meta text-[var(--sp-text-primary)]">{selectedEntity.cluster || '—'}</dd>
                </div>
                <div className="py-2.5 flex justify-between gap-2">
                  <dt className="text-[var(--sp-text-muted)]">Confidence</dt>
                  <dd className="tabular-nums text-[var(--sp-text-primary)]">{selectedEntity.confidence ?? 0}%</dd>
                </div>
                <div className="py-2.5 flex justify-between gap-2">
                  <dt className="text-[var(--sp-text-muted)]">Observations</dt>
                  <dd className="tabular-nums text-[var(--sp-text-primary)]">{selectedEntity.reportsCount ?? 0}</dd>
                </div>
                <div className="py-2.5 flex justify-between gap-2">
                  <dt className="text-[var(--sp-text-muted)]">First seen</dt>
                  <dd className="font-mono-meta text-[12px] text-[var(--sp-text-secondary)]">{selectedEntity.firstSeen || '—'}</dd>
                </div>
                <div className="py-2.5 flex justify-between gap-2">
                  <dt className="text-[var(--sp-text-muted)]">Last seen</dt>
                  <dd className="font-mono-meta text-[12px] text-[var(--sp-text-secondary)]">{selectedEntity.lastSeen || '—'}</dd>
                </div>
              </dl>
            </div>

            <div className="pt-4 border-t border-[var(--sp-border)] flex flex-wrap gap-2">
              <Button
                variant="outline"
                size="sm"
                icon={<Copy className="w-3.5 h-3.5" />}
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(selectedEntity.value);
                    notify('Indicator copied.', 'success');
                  } catch {
                    notify('Copy failed.', 'error');
                  }
                }}
              >
                Copy indicator
              </Button>
              {onInvestigateIndicator && (
                <Button
                  variant="primary"
                  size="sm"
                  icon={<ShieldPlus className="w-3.5 h-3.5" />}
                  onClick={() => {
                    setSelectedEntity(null);
                    onInvestigateIndicator();
                  }}
                >
                  New Investigation
                </Button>
              )}
            </div>
          </div>
        </div>
      )}
    </motion.div>
  );
}
