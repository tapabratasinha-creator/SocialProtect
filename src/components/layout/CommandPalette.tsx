import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Search,
  LayoutGrid,
  ShieldPlus,
  Sparkles,
  FolderOpen,
  BookOpen,
  LifeBuoy,
  Settings,
  ArrowRight,
  Database,
} from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';
import { ScreenId } from './Sidebar';
import { ScanResult, ThreatEntity } from '../../types';
import { getPlainVerdictHeadline } from '../../services/presentation';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (screen: ScreenId, opts?: { protectionTab?: 'live' | 'guides' | 'knowledge' | 'community' }) => void;
  onOpenScan: (scan: ScanResult) => void;
  history: ScanResult[];
  threats: ThreatEntity[];
}

interface CommandItem {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: React.ReactNode;
  action: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onOpenScan,
  history,
  threats,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setActiveIndex(0);
      return;
    }
    const timer = window.setTimeout(() => inputRef.current?.focus(), 15);
    return () => window.clearTimeout(timer);
  }, [open]);

  const items = useMemo<CommandItem[]>(() => {
    const q = query.trim().toLowerCase();
    const navItems: CommandItem[] = [
      { id: 'nav-overview', group: 'Navigate', label: 'Overview', hint: 'Security dashboard', icon: <LayoutGrid className="w-4 h-4" />, action: () => onNavigate('overview') },
      { id: 'nav-scan', group: 'Navigate', label: 'Check for Scams', hint: 'Analyze message, link, UPI, phone', icon: <ShieldPlus className="w-4 h-4" />, action: () => onNavigate('scan') },
      { id: 'nav-cyra', group: 'Navigate', label: 'Ask CYRA', hint: 'AI cyber-safety companion', icon: <Sparkles className="w-4 h-4" />, action: () => onNavigate('cyra') },
      { id: 'nav-cases', group: 'Navigate', label: 'My Cases', hint: `${history.length} investigations`, icon: <FolderOpen className="w-4 h-4" />, action: () => onNavigate('cases') },
      { id: 'nav-guides', group: 'Protection', label: 'Protection Center — Scam Guides', hint: 'Learn warning signs', icon: <BookOpen className="w-4 h-4" />, action: () => onNavigate('protection', { protectionTab: 'guides' }) },
      { id: 'nav-kb', group: 'Protection', label: 'Threat Knowledge Base', hint: 'Indicators, campaigns & sources', icon: <Database className="w-4 h-4" />, action: () => onNavigate('protection', { protectionTab: 'knowledge' }) },
      { id: 'nav-help', group: 'Support', label: 'Get Help — Incident Response', hint: '1930 / cybercrime.gov.in', icon: <LifeBuoy className="w-4 h-4" />, action: () => onNavigate('help') },
      { id: 'nav-settings', group: 'Preferences', label: 'Settings & Appearance', hint: 'Light / Dark / System & privacy', icon: <Settings className="w-4 h-4" />, action: () => onNavigate('settings') },
    ];

    const scanItems: CommandItem[] = history.slice(0, 8).map((s) => ({
      id: `scan-${s.scan_id}`,
      group: 'Recent Cases',
      label: getPlainVerdictHeadline(s),
      hint: `${s.scan_id} · ${s.platform}`,
      icon: <FolderOpen className="w-4 h-4" />,
      action: () => onOpenScan(s),
    }));

    const threatItems: CommandItem[] = threats.slice(0, 6).map((t) => ({
      id: `thr-${t.id}`,
      group: 'Knowledge Base',
      label: t.value,
      hint: `${t.type} · ${t.cluster || t.campaign}`,
      icon: <Database className="w-4 h-4" />,
      action: () => onNavigate('protection', { protectionTab: 'knowledge' }),
    }));

    const all = [...navItems, ...scanItems, ...threatItems];
    if (!q) return all.slice(0, 10);
    return all.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        (item.hint || '').toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q)
    );
  }, [query, history, threats, onNavigate, onOpenScan]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((i) => (items.length ? (i + 1) % items.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
    } else if (e.key === 'Enter' && items[activeIndex]) {
      e.preventDefault();
      items[activeIndex].action();
      onClose();
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-[70] flex items-start justify-center pt-[12vh] px-4"
          role="dialog"
          aria-modal="true"
          aria-label="Search workspace"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            onClick={onClose}
            className="fixed inset-0 backdrop-blur-[2px]"
            style={{ backgroundColor: 'var(--sp-backdrop)' }}
            aria-hidden="true"
          />
          <motion.div
            initial={{ opacity: 0, y: -8, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -6, scale: 0.99 }}
            transition={{ duration: 0.15, ease: 'easeOut' }}
            style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
            onKeyDown={handleKeyDown}
            className="relative z-10 w-full max-w-xl bg-[var(--sp-bg-elevated)] border border-[var(--sp-border)] rounded-[14px] overflow-hidden"
          >
            <div className="flex items-center gap-2.5 px-4 py-3 border-b border-[var(--sp-border)]">
              <Search className="w-4 h-4 text-[var(--sp-text-muted)] flex-shrink-0" aria-hidden="true" />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to a screen, case ID, or indicator…"
                aria-label="Search commands, cases, and indicators"
                className="w-full bg-transparent text-[14px] text-[var(--sp-text-primary)] placeholder:text-[var(--sp-text-muted)] outline-none"
              />
              <kbd className="hidden sm:inline-block px-1.5 py-0.5 text-[11px] font-mono-meta text-[var(--sp-text-muted)] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] rounded-[4px]">
                ESC
              </kbd>
            </div>

            <div className="max-h-[360px] overflow-y-auto py-2">
              {items.length === 0 ? (
                <div className="px-4 py-8 text-center text-[13px] text-[var(--sp-text-muted)]">
                  No matching screens, cases, or indicators.
                </div>
              ) : (
                items.map((item, idx) => {
                  const active = idx === activeIndex;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => {
                        item.action();
                        onClose();
                      }}
                      className={`w-full px-4 py-2.5 flex items-center justify-between gap-3 text-left transition-colors cursor-pointer ${
                        active ? 'bg-[var(--sp-brand-subtle)]' : 'hover:bg-[var(--sp-bg-secondary)]'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <span className={active ? 'text-[var(--sp-brand)]' : 'text-[var(--sp-text-muted)]'} aria-hidden="true">
                          {item.icon}
                        </span>
                        <div className="min-w-0">
                          <div className="text-[13px] font-medium text-[var(--sp-text-primary)] truncate">
                            {item.label}
                          </div>
                          {item.hint && (
                            <div className="text-[11px] text-[var(--sp-text-muted)] truncate">
                              {item.hint}
                            </div>
                          )}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 flex-shrink-0">
                        <span className="text-[11px] text-[var(--sp-text-subtle)]">{item.group}</span>
                        {active && <ArrowRight className="w-3.5 h-3.5 text-[var(--sp-brand)]" aria-hidden="true" />}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
