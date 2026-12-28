import React, { useMemo, useState } from 'react';
import { Download, History as HistoryIcon, Search, Trash2 } from 'lucide-react';
import { motion } from 'framer-motion';
import { ScanResult } from '../types';
import { PageHeader } from '../components/layout/PageHeader';
import { ContentPanel } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { TextInput, Select } from '../components/ui/Input';
import { Dialog } from '../components/ui/Dialog';
import { RiskBadge } from '../components/sp/RiskBadge';
import { EmptyState } from '../components/sp/States';
import { ScanResultView } from '../components/sp/ScanResultView';
import { formatShortDate, getInputTypeLabel, getPlainVerdictHeadline } from '../services/presentation';
import { useToast } from '../components/ui/Toast';

interface HistoryScreenProps {
  history: ScanResult[];
  onNavigateNewScan: () => void;
  onClearHistory: () => void;
  onReportToCommunity: (result: ScanResult) => void;
  onFeedbackUpdated: (updated: ScanResult) => void;
}

export function HistoryScreen({
  history,
  onNavigateNewScan,
  onClearHistory,
  onReportToCommunity,
  onFeedbackUpdated,
}: HistoryScreenProps) {
  const { notify } = useToast();
  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('ALL');
  const [selected, setSelected] = useState<ScanResult | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return history.filter((item) => {
      const matchesVerdict = verdictFilter === 'ALL' || item.verdict === verdictFilter;
      if (!matchesVerdict) return false;
      if (!q) return true;
      return (
        item.scan_id.toLowerCase().includes(q) ||
        getPlainVerdictHeadline(item).toLowerCase().includes(q) ||
        item.platform.toLowerCase().includes(q) ||
        item.scam_type.toLowerCase().includes(q) ||
        item.upi_ids.some((u) => u.toLowerCase().includes(q)) ||
        item.detected_urls.some((u) => u.toLowerCase().includes(q))
      );
    });
  }, [history, search, verdictFilter]);

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(history, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `socialprotect-history-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    notify('Scan history exported as JSON.', 'success');
  };

  if (selected) {
    return (
      <ScanResultView
        result={selected}
        backLabel="Back to scan history"
        onBack={() => setSelected(null)}
        onScanAnother={() => {
          setSelected(null);
          onNavigateNewScan();
        }}
        onReportToCommunity={onReportToCommunity}
        onFeedbackUpdated={(updated) => {
          setSelected(updated);
          onFeedbackUpdated(updated);
        }}
      />
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
    >
      <PageHeader
        title="Scan History"
        description="Previous checks saved in this browser and synced from the connected backend."
        actions={
          history.length > 0 && (
            <>
              <Button variant="outline" size="sm" onClick={handleExport} icon={<Download className="w-3.5 h-3.5" />}>
                Export JSON
              </Button>
              <Button
                variant="danger"
                size="sm"
                onClick={() => setConfirmClear(true)}
                icon={<Trash2 className="w-3.5 h-3.5" />}
              >
                Clear local
              </Button>
            </>
          )
        }
      />

      {history.length === 0 ? (
        <EmptyState
          icon={<HistoryIcon className="w-5 h-5" strokeWidth={1.75} />}
          title="No saved scans"
          description="When you analyse a message, link, screenshot, or payment identifier, the full evidence-backed result appears here."
          actionLabel="New Scan"
          onAction={onNavigateNewScan}
        />
      ) : (
        <div className="space-y-4">
          {/* Search & filter bar */}
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-[var(--sp-text-subtle)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <TextInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by verdict, platform, UPI ID, link, or scan ID"
                aria-label="Search scan history"
                className="pl-9"
              />
            </div>
            <div className="sm:w-48">
              <Select
                value={verdictFilter}
                onChange={(e) => setVerdictFilter(e.target.value)}
                aria-label="Filter by risk level"
              >
                <option value="ALL">All risk levels</option>
                <option value="SCAM">Critical risk</option>
                <option value="HIGH_RISK">High risk</option>
                <option value="SUSPICIOUS">Suspicious</option>
                <option value="LOW_RISK">Low risk</option>
                <option value="SAFE">No indicators</option>
              </Select>
            </div>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              icon={<Search className="w-5 h-5" strokeWidth={1.75} />}
              title="No matching scans"
              description="Try adjusting your search query or clearing the risk filter."
              actionLabel="Reset filters"
              onAction={() => {
                setSearch('');
                setVerdictFilter('ALL');
              }}
            />
          ) : (
            <ContentPanel className="overflow-hidden">
              {/* Desktop table */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[var(--sp-border)] bg-[var(--sp-bg-app)] text-[12px] font-medium text-[var(--sp-text-muted)]">
                      <th className="py-2.5 px-4">Date</th>
                      <th className="py-2.5 px-4">Input type</th>
                      <th className="py-2.5 px-4">Verdict</th>
                      <th className="py-2.5 px-4">Risk level</th>
                      <th className="py-2.5 px-4">Summary</th>
                      <th className="py-2.5 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--sp-border)] text-[13px]">
                    {filtered.map((item) => (
                      <tr key={item.scan_id} className="hover:bg-[var(--sp-bg-app)] transition-colors">
                        <td className="py-3 px-4 text-[var(--sp-text-secondary)] whitespace-nowrap tabular-nums">
                          {formatShortDate(item.timestamp)}
                        </td>
                        <td className="py-3 px-4 text-[var(--sp-text-secondary)] whitespace-nowrap">
                          {getInputTypeLabel(item)}
                        </td>
                        <td className="py-3 px-4 font-medium text-[var(--sp-text-primary)] whitespace-nowrap">
                          {getPlainVerdictHeadline(item)}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <RiskBadge verdict={item.verdict} showIcon={false} />
                        </td>
                        <td className="py-3 px-4 text-[var(--sp-text-secondary)] max-w-xs truncate">
                          {item.summary || item.reason}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <Button variant="link" onClick={() => setSelected(item)}>
                            View result
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Mobile stacked entries */}
              <ul className="md:hidden divide-y divide-[var(--sp-border)]">
                {filtered.map((item) => (
                  <li key={item.scan_id}>
                    <button
                      type="button"
                      onClick={() => setSelected(item)}
                      className="w-full p-4 text-left hover:bg-[var(--sp-bg-app)] transition-colors cursor-pointer space-y-2"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-[14px] font-medium text-[var(--sp-text-primary)] leading-snug">
                          {getPlainVerdictHeadline(item)}
                        </span>
                        <RiskBadge verdict={item.verdict} showIcon={false} />
                      </div>
                      <p className="text-[13px] text-[var(--sp-text-secondary)] line-clamp-2">
                        {item.summary || item.reason}
                      </p>
                      <div className="text-[12px] text-[var(--sp-text-muted)] tabular-nums">
                        {getInputTypeLabel(item)} · {item.platform} · {formatShortDate(item.timestamp)}
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            </ContentPanel>
          )}
        </div>
      )}

      <Dialog
        open={confirmClear}
        onClose={() => setConfirmClear(false)}
        title="Clear local scan history?"
        description="This removes scans stored in this browser. Records stored in the backend SQLite or AWS database are not deleted."
        maxWidth="sm"
      >
        <div className="flex justify-end gap-2">
          <Button variant="outline" size="sm" onClick={() => setConfirmClear(false)}>
            Cancel
          </Button>
          <Button
            variant="danger"
            size="sm"
            onClick={() => {
              onClearHistory();
              setConfirmClear(false);
              notify('Local scan history cleared.', 'info');
            }}
          >
            Clear local history
          </Button>
        </div>
      </Dialog>
    </motion.div>
  );
}
