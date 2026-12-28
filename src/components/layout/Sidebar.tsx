import React, { useState } from 'react';
import {
  LayoutGrid,
  ShieldPlus,
  Sparkles,
  FolderOpen,
  BookOpen,
  LifeBuoy,
  Settings,
  X,
  PanelLeftClose,
  PanelLeftOpen,
  User,
} from 'lucide-react';
import { BrandLogo } from '../sp/BrandLogo';
import { cn } from '../../lib/utils';

export type ScreenId =
  | 'overview'
  | 'scan'
  | 'cyra'
  | 'cases'
  | 'protection'
  | 'help'
  | 'settings';

export const SCREEN_META: Record<ScreenId, { label: string }> = {
  overview: { label: 'Overview' },
  scan: { label: 'Check for Scams' },
  cyra: { label: 'Ask CYRA' },
  cases: { label: 'My Cases' },
  protection: { label: 'Protection Center' },
  help: { label: 'Get Help' },
  settings: { label: 'Settings' },
};

interface SidebarProps {
  currentScreen: ScreenId;
  onSelectScreen: (screen: ScreenId) => void;
  displayName: string;
  backendOnline: boolean;
  isOpenMobile: boolean;
  onCloseMobile: () => void;
  onShowLanding: () => void;
}

export function Sidebar({
  currentScreen,
  onSelectScreen,
  displayName,
  backendOnline,
  isOpenMobile,
  onCloseMobile,
  onShowLanding,
}: SidebarProps) {
  const [collapsed, setCollapsed] = useState(false);

  const primaryNav: { id: ScreenId; label: string; icon: React.ReactNode }[] = [
    { id: 'overview', label: 'Overview', icon: <LayoutGrid className="w-[18px] h-[18px]" strokeWidth={1.85} /> },
    { id: 'scan', label: 'Check for Scams', icon: <ShieldPlus className="w-[18px] h-[18px]" strokeWidth={1.85} /> },
    { id: 'cyra', label: 'Ask CYRA', icon: <Sparkles className="w-[18px] h-[18px]" strokeWidth={1.85} /> },
    { id: 'cases', label: 'My Cases', icon: <FolderOpen className="w-[18px] h-[18px]" strokeWidth={1.85} /> },
    { id: 'protection', label: 'Protection Center', icon: <BookOpen className="w-[18px] h-[18px]" strokeWidth={1.85} /> },
    { id: 'help', label: 'Get Help', icon: <LifeBuoy className="w-[18px] h-[18px]" strokeWidth={1.85} /> },
  ];

  const handleSelect = (id: ScreenId) => {
    onSelectScreen(id);
    onCloseMobile();
  };

  const renderBody = (isMobile: boolean) => {
    const narrow = !isMobile && collapsed;
    return (
      <aside
        aria-label="Primary navigation"
        className={cn(
          'h-full lg:h-screen lg:sticky lg:top-0 bg-[var(--sp-bg-sidebar)] border-r border-[var(--sp-border)] flex flex-col justify-between select-none transition-[width] duration-150',
          narrow ? 'w-[68px]' : 'w-[236px]'
        )}
      >
        <div className="flex flex-col min-h-0">
          {/* Brand header */}
          <div className={cn('h-[60px] px-4 flex items-center border-b border-[var(--sp-border)] flex-shrink-0', narrow ? 'justify-center px-2' : 'justify-between')}>
            <button
              type="button"
              onClick={onShowLanding}
              className="flex items-center text-left cursor-pointer rounded-[6px]"
              title="View SocialProtect home"
            >
              <BrandLogo compact={narrow} />
            </button>

            {isMobile ? (
              <button
                type="button"
                onClick={onCloseMobile}
                aria-label="Close navigation menu"
                className="p-1.5 rounded-[6px] text-[var(--sp-text-secondary)] hover:bg-[var(--sp-bg-secondary)] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            ) : (
              !narrow && (
                <button
                  type="button"
                  onClick={() => setCollapsed(true)}
                  aria-label="Collapse sidebar"
                  title="Collapse sidebar"
                  className="p-1 rounded-[6px] text-[var(--sp-text-subtle)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)] cursor-pointer"
                >
                  <PanelLeftClose className="w-4 h-4" />
                </button>
              )
            )}
          </div>

          {/* 5 Primary items */}
          <nav className="p-3 space-y-1 overflow-y-auto" aria-label="Workspace">
            {primaryNav.map((item) => {
              const active = currentScreen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelect(item.id)}
                  title={narrow ? item.label : undefined}
                  aria-label={narrow ? item.label : undefined}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'w-full flex items-center gap-3 px-3 min-h-[40px] rounded-[10px] text-[13.5px] font-medium transition-colors duration-150 cursor-pointer text-left',
                    narrow && 'justify-center px-0',
                    active
                      ? 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)]'
                      : 'text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)]'
                  )}
                >
                  <span
                    className={cn('flex-shrink-0', active ? 'text-[var(--sp-brand)]' : 'text-[var(--sp-text-muted)]')}
                    aria-hidden="true"
                  >
                    {item.icon}
                  </span>
                  {!narrow && <span className="truncate">{item.label}</span>}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Profile & Settings trigger */}
        <div className="p-3 border-t border-[var(--sp-border)] space-y-2 flex-shrink-0">
          {!isMobile && narrow && (
            <button
              type="button"
              onClick={() => setCollapsed(false)}
              aria-label="Expand sidebar"
              title="Expand sidebar"
              className="w-full flex items-center justify-center min-h-[36px] rounded-[8px] text-[var(--sp-text-muted)] hover:bg-[var(--sp-bg-secondary)] cursor-pointer"
            >
              <PanelLeftOpen className="w-4 h-4" />
            </button>
          )}
          <button
            type="button"
            onClick={() => handleSelect('settings')}
            aria-label="Account and Settings"
            className={cn(
              'w-full flex items-center gap-2.5 p-2 rounded-[10px] border transition-colors cursor-pointer text-left',
              narrow ? 'justify-center' : '',
              currentScreen === 'settings'
                ? 'bg-[var(--sp-brand-subtle)] border-[var(--sp-brand-border)]'
                : 'bg-[var(--sp-bg-app)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
            )}
          >
            <span className="w-8 h-8 rounded-full bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] flex items-center justify-center flex-shrink-0">
              <User className="w-4 h-4" aria-hidden="true" />
            </span>
            {!narrow && (
              <>
                <div className="min-w-0 flex-1">
                  <div className="text-[12.5px] font-semibold text-[var(--sp-text-primary)] truncate">
                    {displayName || 'Local Workspace'}
                  </div>
                  <div className="text-[11px] text-[var(--sp-text-muted)] flex items-center gap-1.5">
                    <span
                      className={cn(
                        'w-1.5 h-1.5 rounded-full flex-shrink-0',
                        backendOnline ? 'bg-[var(--sp-low)]' : 'bg-[var(--sp-warning)]'
                      )}
                    />
                    <span className="truncate">{backendOnline ? 'API connected' : 'Local check mode'}</span>
                  </div>
                </div>
                <Settings className="w-4 h-4 text-[var(--sp-text-muted)] flex-shrink-0" aria-hidden="true" />
              </>
            )}
          </button>
        </div>
      </aside>
    );
  };

  return (
    <>
      <div className="hidden lg:block flex-shrink-0">{renderBody(false)}</div>
      {isOpenMobile && (
        <div className="fixed inset-0 z-50 lg:hidden flex" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div
            className="fixed inset-0 backdrop-blur-[2px]"
            style={{ backgroundColor: 'var(--sp-backdrop)' }}
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full" style={{ boxShadow: 'var(--sp-shadow-overlay)' }}>
            {renderBody(true)}
          </div>
        </div>
      )}
    </>
  );
}
