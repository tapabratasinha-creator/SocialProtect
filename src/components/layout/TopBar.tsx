import React, { useState, useRef, useEffect } from 'react';
import {
  Menu,
  ChevronRight,
  Search,
  Bell,
  Sun,
  Moon,
  Monitor,
  Settings,
  AlertTriangle,
  ShieldCheck,
} from 'lucide-react';
import { ScreenId, SCREEN_META } from './Sidebar';
import { Button } from '../ui/Button';
import { IconButton } from '../ui/IconButton';
import { ScanResult } from '../../types';
import { ThemePreference } from '../../services/categories';
import { getPlainVerdictHeadline, formatShortDate } from '../../services/presentation';

interface TopBarProps {
  currentScreen: ScreenId;
  subLabel?: string | null;
  backendOnline: boolean;
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  highRiskAlerts: ScanResult[];
  onNavigateHome: () => void;
  onNavigateNewScan: () => void;
  onNavigateSettings: () => void;
  onOpenScan: (scan: ScanResult) => void;
  onOpenCommandPalette: () => void;
  onOpenMobileMenu: () => void;
}

export function TopBar({
  currentScreen,
  subLabel,
  backendOnline,
  themePref,
  onChangeTheme,
  highRiskAlerts,
  onNavigateHome,
  onNavigateNewScan,
  onNavigateSettings,
  onOpenScan,
  onOpenCommandPalette,
  onOpenMobileMenu,
}: TopBarProps) {
  const screenLabel = SCREEN_META[currentScreen].label;
  const [notifOpen, setNotifOpen] = useState(false);
  const [acctOpen, setAcctOpen] = useState(false);
  const notifRef = useRef<HTMLDivElement>(null);
  const acctRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) setNotifOpen(false);
      if (acctRef.current && !acctRef.current.contains(e.target as Node)) setAcctOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const cycleTheme = () => {
    const next: ThemePreference = themePref === 'light' ? 'dark' : themePref === 'dark' ? 'system' : 'light';
    onChangeTheme(next);
  };

  return (
    <header className="h-[60px] bg-[var(--sp-bg-surface)]/95 backdrop-blur border-b border-[var(--sp-border)] px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-3 sticky top-0 z-20 flex-shrink-0">
      <div className="flex items-center gap-2.5 min-w-0">
        <IconButton
          label="Open navigation menu"
          onClick={onOpenMobileMenu}
          className="lg:hidden -ml-1.5"
        >
          <Menu className="w-5 h-5" strokeWidth={1.75} />
        </IconButton>

        <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-[13px] min-w-0">
          <button
            type="button"
            onClick={onNavigateHome}
            className="text-[var(--sp-text-muted)] hover:text-[var(--sp-text-primary)] transition-colors cursor-pointer whitespace-nowrap"
          >
            SocialProtect
          </button>
          <ChevronRight className="w-3.5 h-3.5 text-[var(--sp-text-subtle)] flex-shrink-0" aria-hidden="true" />
          <span
            className={
              subLabel
                ? 'text-[var(--sp-text-muted)] whitespace-nowrap truncate'
                : 'text-[var(--sp-text-primary)] font-semibold whitespace-nowrap truncate'
            }
          >
            {screenLabel}
          </span>
          {subLabel && (
            <>
              <ChevronRight className="w-3.5 h-3.5 text-[var(--sp-text-subtle)] flex-shrink-0 hidden sm:block" aria-hidden="true" />
              <span className="text-[var(--sp-text-primary)] font-mono-meta text-[12px] truncate hidden sm:inline">
                {subLabel}
              </span>
            </>
          )}
        </nav>
      </div>

      <div className="flex items-center gap-1.5 sm:gap-2 flex-shrink-0">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Search workspace"
          className="hidden md:flex items-center gap-2 h-[34px] px-3 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] hover:border-[var(--sp-border-strong)] text-[12px] text-[var(--sp-text-muted)] transition-colors cursor-pointer"
        >
          <Search className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Search…</span>
          <kbd className="px-1.5 py-0.5 text-[10px] font-mono-meta bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[4px]">
            Ctrl K
          </kbd>
        </button>

        <IconButton label="Quick theme toggle" onClick={cycleTheme} title={`Theme: ${themePref} (click to switch)`}>
          {themePref === 'light' ? (
            <Sun className="w-4 h-4" />
          ) : themePref === 'dark' ? (
            <Moon className="w-4 h-4" />
          ) : (
            <Monitor className="w-4 h-4" />
          )}
        </IconButton>

        {/* High-risk alerts popover */}
        <div className="relative" ref={notifRef}>
          <button
            type="button"
            onClick={() => {
              setNotifOpen((o) => !o);
              setAcctOpen(false);
            }}
            aria-label="Security alerts"
            aria-expanded={notifOpen}
            className="relative w-8 h-8 rounded-[8px] flex items-center justify-center text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)] transition-colors cursor-pointer"
          >
            <Bell className="w-4 h-4" />
            {highRiskAlerts.length > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-[var(--sp-high)]" aria-hidden="true" />
            )}
          </button>

          {notifOpen && (
            <div
              style={{ boxShadow: 'var(--sp-shadow-popover)' }}
              className="absolute right-0 mt-2 w-80 bg-[var(--sp-bg-elevated)] border border-[var(--sp-border)] rounded-[12px] overflow-hidden z-40"
            >
              <div className="px-4 py-2.5 border-b border-[var(--sp-border)] flex items-center justify-between">
                <span className="text-[12.5px] font-semibold text-[var(--sp-text-primary)]">Alerts from your checks</span>
                <span className="text-[11px] font-mono-meta text-[var(--sp-text-muted)]">{highRiskAlerts.length}</span>
              </div>
              {highRiskAlerts.length === 0 ? (
                <div className="px-4 py-6 text-center text-[12.5px] text-[var(--sp-text-muted)]">
                  No high-risk findings recorded yet.
                </div>
              ) : (
                <ul className="divide-y divide-[var(--sp-border)] max-h-64 overflow-y-auto">
                  {highRiskAlerts.slice(0, 5).map((item) => (
                    <li key={item.scan_id}>
                      <button
                        type="button"
                        onClick={() => {
                          setNotifOpen(false);
                          onOpenScan(item);
                        }}
                        className="w-full px-4 py-2.5 text-left hover:bg-[var(--sp-bg-secondary)] transition-colors flex items-start gap-2.5 cursor-pointer"
                      >
                        <AlertTriangle className="w-4 h-4 text-[var(--sp-high)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                        <div className="min-w-0">
                          <div className="text-[12.5px] font-medium text-[var(--sp-text-primary)] truncate">
                            {getPlainVerdictHeadline(item)}
                          </div>
                          <div className="text-[11px] text-[var(--sp-text-muted)] mt-0.5">
                            {item.scan_id} · {formatShortDate(item.timestamp)}
                          </div>
                        </div>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>

        {/* Account / preferences menu */}
        <div className="relative" ref={acctRef}>
          <button
            type="button"
            onClick={() => {
              setAcctOpen((o) => !o);
              setNotifOpen(false);
            }}
            aria-label="Account and preferences"
            aria-expanded={acctOpen}
            className="w-8 h-8 rounded-[8px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] flex items-center justify-center text-[var(--sp-brand)] cursor-pointer hover:border-[var(--sp-border-strong)]"
          >
            <ShieldCheck className="w-4 h-4" />
          </button>

          {acctOpen && (
            <div
              style={{ boxShadow: 'var(--sp-shadow-popover)' }}
              className="absolute right-0 mt-2 w-60 bg-[var(--sp-bg-elevated)] border border-[var(--sp-border)] rounded-[12px] overflow-hidden z-40 p-2 space-y-1 text-[12.5px]"
            >
              <div className="px-2.5 py-2 border-b border-[var(--sp-border)]">
                <div className="font-semibold text-[var(--sp-text-primary)]">Workspace Preferences</div>
                <div className="text-[11px] text-[var(--sp-text-muted)] mt-0.5">
                  {backendOnline ? 'Connected to FastAPI backend' : 'Running local browser checks'}
                </div>
              </div>
              <div className="px-2.5 py-1.5">
                <div className="text-[11px] text-[var(--sp-text-muted)] mb-1.5">Appearance</div>
                <div className="grid grid-cols-3 gap-1">
                  {(['light', 'dark', 'system'] as ThemePreference[]).map((pref) => (
                    <button
                      key={pref}
                      type="button"
                      onClick={() => onChangeTheme(pref)}
                      className={`py-1 px-1.5 rounded-[6px] text-[11px] font-medium capitalize cursor-pointer border ${
                        themePref === pref
                          ? 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] border-[var(--sp-brand-border)]'
                          : 'bg-[var(--sp-bg-app)] text-[var(--sp-text-secondary)] border-[var(--sp-border)]'
                      }`}
                    >
                      {pref}
                    </button>
                  ))}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setAcctOpen(false);
                  onNavigateSettings();
                }}
                className="w-full px-2.5 py-2 rounded-[6px] text-left text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)] flex items-center gap-2 cursor-pointer"
              >
                <Settings className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Settings, privacy &amp; data</span>
              </button>
            </div>
          )}
        </div>

        {currentScreen !== 'scan' && (
          <Button variant="primary" size="sm" onClick={onNavigateNewScan} className="hidden sm:inline-flex">
            Check Now
          </Button>
        )}
      </div>
    </header>
  );
}
