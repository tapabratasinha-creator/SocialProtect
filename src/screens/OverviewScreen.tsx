import React, { useMemo, useState } from 'react';
import {
  Search,
  AlertTriangle,
  CheckCircle2,
  ShieldCheck,
  MessageSquare,
  Link2,
  CreditCard,
  Phone,
  UserCircle,
  MoreHorizontal,
  ArrowRight,
  ChevronRight,
  Lightbulb,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { ResponsiveContainer, BarChart, Bar, Tooltip, XAxis } from 'recharts';
import { IncidentRecord, ScanResult } from '../types';
import { ContentPanel } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { RiskBadge } from '../components/sp/RiskBadge';
import { formatShortDate } from '../services/presentation';
import { normalizeThreatCategory } from '../services/categories';

export type QuickScanKind = 'message' | 'url' | 'payment' | 'phone' | 'social' | 'other';

interface OverviewScreenProps {
  displayName: string;
  history: ScanResult[];
  incidents: IncidentRecord[];
  backendOnline: boolean;
  onQuickCheck: (kind: QuickScanKind, initialText?: string) => void;
  onNavigateCases: () => void;
  onNavigateProtection: () => void;
  onNavigateHelp: () => void;
  onOpenScan: (scan: ScanResult) => void;
}

const QUICK_TYPES: { id: QuickScanKind; label: string; icon: React.ReactNode }[] = [
  { id: 'message', label: 'Message', icon: <MessageSquare className="w-4 h-4" /> },
  { id: 'url', label: 'Link', icon: <Link2 className="w-4 h-4" /> },
  { id: 'payment', label: 'UPI / Payment', icon: <CreditCard className="w-4 h-4" /> },
  { id: 'phone', label: 'Phone', icon: <Phone className="w-4 h-4" /> },
  { id: 'social', label: 'Profile', icon: <UserCircle className="w-4 h-4" /> },
  { id: 'other', label: 'Other', icon: <MoreHorizontal className="w-4 h-4" /> },
];

export function OverviewScreen({
  displayName,
  history,
  incidents,
  backendOnline,
  onQuickCheck,
  onNavigateCases,
  onNavigateProtection,
  onNavigateHelp,
  onOpenScan,
}: OverviewScreenProps) {
  const [quickInput, setQuickInput] = useState('');

  const totalScans = history.length;
  const flaggedCount = history.filter(
    (s) => s.verdict === 'MALICIOUS' || s.verdict === 'SCAM' || s.verdict === 'HIGH_RISK' || s.verdict === 'SUSPICIOUS'
  ).length;
  const openCasesCount = incidents.filter((i) => i.status !== 'resolved').length;

  const weekData = useMemo(() => {
    const days: { key: string; label: string; count: number }[] = [];
    const now = new Date();
    for (let i = 6; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(now.getDate() - i);
      const key = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString(undefined, { weekday: 'narrow' });
      days.push({ key, label, count: 0 });
    }
    history.forEach((s) => {
      const k = (s.timestamp || '').slice(0, 10);
      const hit = days.find((d) => d.key === k);
      if (hit) hit.count += 1;
    });
    return days;
  }, [history]);

  const weekTotal = weekData.reduce((acc, d) => acc + d.count, 0);

  const handleQuickSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const val = quickInput.trim();
    if (!val) {
      onQuickCheck('message');
      return;
    }
    let inferred: QuickScanKind = 'message';
    if (/^https?:\/\//i.test(val) || /^www\./i.test(val)) inferred = 'url';
    else if (/^[a-z0-9._-]+@[a-z0-9.-]+$/i.test(val) && !/@(gmail|yahoo|outlook|hotmail)\./i.test(val)) inferred = 'payment';
    else if (/^\+?\d[\d\s-]{8,14}$/.test(val)) inferred = 'phone';
    onQuickCheck(inferred, val);
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="space-y-6"
    >
      {/* Greeting */}
      <div className="space-y-1">
        <h1 className="text-[26px] sm:text-[30px] font-bold tracking-[-0.025em] text-[var(--sp-text-primary)] leading-tight">
          {displayName ? `Welcome back, ${displayName}` : 'Welcome back'}
        </h1>
        <p className="text-[14px] text-[var(--sp-text-secondary)]">
          Here’s your cyber-safety overview. {backendOnline ? 'Live analysis is connected.' : 'Running local browser checks until the backend is connected.'}
        </p>
      </div>

      {/* Main 2-column grid matching reference hierarchy */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left primary column */}
        <div className="lg:col-span-8 space-y-5">
          {/* 3 Compact useful metrics */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <ContentPanel className="p-4 flex items-center gap-3.5">
              <span className="w-10 h-10 rounded-[10px] bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] flex items-center justify-center flex-shrink-0">
                <Search className="w-4.5 h-4.5" aria-hidden="true" />
              </span>
              <div>
                <div className="text-[22px] font-bold text-[var(--sp-text-primary)] tabular-nums leading-none">
                  {totalScans}
                </div>
                <div className="text-[12.5px] text-[var(--sp-text-muted)] mt-1">Investigations</div>
              </div>
            </ContentPanel>

            <ContentPanel className="p-4 flex items-center gap-3.5">
              <span className="w-10 h-10 rounded-[10px] bg-[var(--sp-high-bg)] text-[var(--sp-high)] flex items-center justify-center flex-shrink-0">
                <AlertTriangle className="w-4.5 h-4.5" aria-hidden="true" />
              </span>
              <div>
                <div className="text-[22px] font-bold text-[var(--sp-text-primary)] tabular-nums leading-none">
                  {flaggedCount}
                </div>
                <div className="text-[12.5px] text-[var(--sp-text-muted)] mt-1">High-risk findings</div>
              </div>
            </ContentPanel>

            <ContentPanel className="p-4 flex items-center gap-3.5">
              <span className="w-10 h-10 rounded-[10px] bg-[var(--sp-low-bg)] text-[var(--sp-low)] flex items-center justify-center flex-shrink-0">
                <CheckCircle2 className="w-4.5 h-4.5" aria-hidden="true" />
              </span>
              <div>
                <div className="text-[22px] font-bold text-[var(--sp-text-primary)] tabular-nums leading-none">
                  {openCasesCount}
                </div>
                <div className="text-[12.5px] text-[var(--sp-text-muted)] mt-1">Unresolved cases</div>
              </div>
            </ContentPanel>
          </div>

          {/* Prominent Quick Check card */}
          <ContentPanel className="p-5 sm:p-6 space-y-4">
            <div>
              <h2 className="text-[17px] font-semibold text-[var(--sp-text-primary)]">
                Have something suspicious? Check it here.
              </h2>
              <p className="text-[13px] text-[var(--sp-text-secondary)] mt-0.5">
                Paste a message, link, UPI ID, or phone number to review evidence and next steps.
              </p>
            </div>

            <form onSubmit={handleQuickSubmit} className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={quickInput}
                onChange={(e) => setQuickInput(e.target.value)}
                placeholder="Paste a message, link, UPI ID, or phone number…"
                aria-label="Quick check suspicious item"
                className="flex-1 h-11 px-3.5 rounded-[10px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] focus:border-[var(--sp-brand)] focus:bg-[var(--sp-bg-surface)] text-[14px] text-[var(--sp-text-primary)] placeholder:text-[var(--sp-text-subtle)] outline-none transition-colors"
              />
              <Button type="submit" variant="primary" size="lg" icon={<ArrowRight className="w-4 h-4" />}>
                Analyze
              </Button>
            </form>

            <div className="grid grid-cols-3 sm:grid-cols-6 gap-2 pt-1">
              {QUICK_TYPES.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => onQuickCheck(t.id)}
                  className="flex flex-col items-center gap-1.5 py-2.5 px-2 rounded-[10px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] hover:border-[var(--sp-brand-border)] hover:bg-[var(--sp-brand-subtle)] hover:text-[var(--sp-brand)] text-[var(--sp-text-secondary)] transition-colors cursor-pointer"
                >
                  {t.icon}
                  <span className="text-[11.5px] font-medium whitespace-nowrap">{t.label}</span>
                </button>
              ))}
            </div>
          </ContentPanel>

          {/* Recent Investigations */}
          <ContentPanel className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[var(--sp-border)] flex items-center justify-between">
              <h2 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">Recent Investigations</h2>
              {history.length > 0 && (
                <Button variant="link" size="sm" onClick={onNavigateCases}>
                  View All →
                </Button>
              )}
            </div>

            {history.length === 0 ? (
              <div className="px-5 py-10 text-center space-y-2">
                <p className="text-[14px] font-medium text-[var(--sp-text-primary)]">No investigations yet</p>
                <p className="text-[13px] text-[var(--sp-text-muted)] max-w-sm mx-auto">
                  When you check a suspicious message, link, UPI ID, or screenshot, your results appear here.
                </p>
              </div>
            ) : (
              <ul className="divide-y divide-[var(--sp-border)]">
                {history.slice(0, 5).map((scan) => (
                  <li key={scan.scan_id}>
                    <button
                      type="button"
                      onClick={() => onOpenScan(scan)}
                      className="w-full px-5 py-3.5 flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 text-left hover:bg-[var(--sp-bg-app)] transition-colors cursor-pointer"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="text-[13.5px] font-medium text-[var(--sp-text-primary)] truncate">
                          {normalizeThreatCategory(scan.scam_type)}
                        </div>
                        <div className="text-[12px] text-[var(--sp-text-muted)] font-mono-meta mt-0.5 truncate">
                          {scan.scan_id} · {scan.platform}
                        </div>
                      </div>
                      <RiskBadge verdict={scan.verdict} showIcon={false} />
                      <span className="text-[12px] text-[var(--sp-text-muted)] whitespace-nowrap hidden sm:inline">
                        {formatShortDate(scan.timestamp)}
                      </span>
                      <ChevronRight className="w-4 h-4 text-[var(--sp-text-subtle)] flex-shrink-0 hidden sm:block" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </ContentPanel>
        </div>

        {/* Right rail: Security Status + This Week + Safety Tip */}
        <div className="lg:col-span-4 space-y-5">
          {/* Security Status card */}
          <ContentPanel className="p-5 text-center space-y-3">
            <h2 className="text-[13.5px] font-semibold text-[var(--sp-text-primary)] text-left">Security Status</h2>
            <div
              className={`w-14 h-14 mx-auto rounded-[16px] flex items-center justify-center ${
                openCasesCount > 0 ? 'bg-[var(--sp-warning-bg)] text-[var(--sp-warning)]' : 'bg-[var(--sp-low-bg)] text-[var(--sp-low)]'
              }`}
            >
              {openCasesCount > 0 ? <AlertTriangle className="w-7 h-7" /> : <ShieldCheck className="w-7 h-7" />}
            </div>
            <div>
              <div className="text-[15px] font-semibold text-[var(--sp-text-primary)]">
                {openCasesCount > 0 ? `${openCasesCount} unresolved ${openCasesCount === 1 ? 'case' : 'cases'}` : 'No open incidents'}
              </div>
              <p className="text-[12.5px] text-[var(--sp-text-secondary)] mt-1 leading-relaxed">
                {openCasesCount > 0
                  ? 'Review your open cases in My Cases and follow recommended recovery steps.'
                  : 'Stay alert and check any unexpected payment requests, links, or job offers.'}
              </p>
            </div>
            {openCasesCount > 0 && (
              <Button variant="outline" size="sm" onClick={onNavigateCases} className="w-full">
                Review open cases
              </Button>
            )}
          </ContentPanel>

          {/* This Week mini bar chart (real recorded data only) */}
          <ContentPanel className="p-5 space-y-3">
            <div className="flex items-baseline justify-between gap-2">
              <h2 className="text-[13.5px] font-semibold text-[var(--sp-text-primary)]">This Week</h2>
              <span className="text-[12px] text-[var(--sp-text-muted)] tabular-nums">
                {weekTotal} {weekTotal === 1 ? 'check' : 'checks'}
              </span>
            </div>
            <div className="h-[110px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={weekData} margin={{ top: 6, right: 0, left: 0, bottom: 0 }}>
                  <XAxis dataKey="label" stroke="var(--sp-text-muted)" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip
                    cursor={{ fill: 'var(--sp-bg-secondary)' }}
                    contentStyle={{
                      backgroundColor: 'var(--sp-bg-elevated)',
                      borderColor: 'var(--sp-border)',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: 'var(--sp-text-primary)',
                    }}
                  />
                  <Bar dataKey="count" name="Checks" fill="var(--sp-brand)" radius={[4, 4, 0, 0]} maxBarSize={22} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </ContentPanel>

          {/* Short Protection Tip */}
          <ContentPanel className="p-5 space-y-2.5 bg-[var(--sp-brand-subtle)] border-[var(--sp-brand-border)]">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--sp-brand)]">
              <Lightbulb className="w-4 h-4 flex-shrink-0" aria-hidden="true" />
              <span>Quick safety tip</span>
            </div>
            <p className="text-[12.5px] text-[var(--sp-text-secondary)] leading-relaxed">
              You never need to enter a UPI PIN or scan a QR code to receive money or a refund. Pause before approving any collect request.
            </p>
            <div className="flex items-center gap-3 pt-1">
              <Button variant="link" size="sm" onClick={onNavigateProtection}>
                Safety guides →
              </Button>
              <Button variant="link" size="sm" onClick={onNavigateHelp}>
                Been scammed?
              </Button>
            </div>
          </ContentPanel>
        </div>
      </div>
    </motion.div>
  );
}
