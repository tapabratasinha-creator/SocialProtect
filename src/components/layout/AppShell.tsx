import React from 'react';
import { LayoutGrid, ShieldPlus, Sparkles, FolderOpen, Menu } from 'lucide-react';
import { Sidebar, ScreenId } from './Sidebar';
import { TopBar } from './TopBar';
import { PageContainer } from './PageHeader';
import { ScanResult } from '../../types';
import { ThemePreference } from '../../services/categories';
import { cn } from '../../lib/utils';

interface AppShellProps {
  currentScreen: ScreenId;
  subLabel?: string | null;
  onSelectScreen: (screen: ScreenId) => void;
  displayName: string;
  backendOnline: boolean;
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  highRiskAlerts: ScanResult[];
  onOpenScan: (scan: ScanResult) => void;
  onOpenCommandPalette: () => void;
  mobileMenuOpen: boolean;
  onOpenMobileMenu: () => void;
  onCloseMobileMenu: () => void;
  onShowLanding: () => void;
  children: React.ReactNode;
}

export function AppShell({
  currentScreen,
  subLabel,
  onSelectScreen,
  displayName,
  backendOnline,
  themePref,
  onChangeTheme,
  highRiskAlerts,
  onOpenScan,
  onOpenCommandPalette,
  mobileMenuOpen,
  onOpenMobileMenu,
  onCloseMobileMenu,
  onShowLanding,
  children,
}: AppShellProps) {
  const mobileNav: { id: ScreenId; label: string; icon: React.ReactNode }[] = [
    { id: 'overview', label: 'Overview', icon: <LayoutGrid className="w-5 h-5" /> },
    { id: 'scan', label: 'Check', icon: <ShieldPlus className="w-5 h-5" /> },
    { id: 'cyra', label: 'CYRA', icon: <Sparkles className="w-5 h-5" /> },
    { id: 'cases', label: 'Cases', icon: <FolderOpen className="w-5 h-5" /> },
  ];

  return (
    <div className="min-h-screen flex bg-[var(--sp-bg-app)] text-[var(--sp-text-primary)]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[100] focus:px-3 focus:py-2 focus:rounded-[6px] focus:bg-[var(--sp-brand)] focus:text-white focus:text-[13px]"
      >
        Skip to main content
      </a>

      <Sidebar
        currentScreen={currentScreen}
        onSelectScreen={onSelectScreen}
        displayName={displayName}
        backendOnline={backendOnline}
        isOpenMobile={mobileMenuOpen}
        onCloseMobile={onCloseMobileMenu}
        onShowLanding={onShowLanding}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          currentScreen={currentScreen}
          subLabel={subLabel}
          backendOnline={backendOnline}
          themePref={themePref}
          onChangeTheme={onChangeTheme}
          highRiskAlerts={highRiskAlerts}
          onNavigateHome={() => onSelectScreen('overview')}
          onNavigateNewScan={() => onSelectScreen('scan')}
          onNavigateSettings={() => onSelectScreen('settings')}
          onOpenScan={onOpenScan}
          onOpenCommandPalette={onOpenCommandPalette}
          onOpenMobileMenu={onOpenMobileMenu}
        />

        <main id="main-content" className="flex-1 min-w-0 pb-20 lg:pb-8">
          <PageContainer>{children}</PageContainer>
        </main>
      </div>

      {/* Mobile Bottom Navigation (4 primary destinations + More menu) */}
      <nav
        aria-label="Mobile navigation"
        className="fixed bottom-0 inset-x-0 z-30 lg:hidden bg-[var(--sp-bg-surface)]/95 backdrop-blur border-t border-[var(--sp-border)] grid grid-cols-5 h-[62px]"
      >
        {mobileNav.map((item) => {
          const active = currentScreen === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectScreen(item.id)}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'flex flex-col items-center justify-center gap-0.5 text-[11px] font-medium cursor-pointer',
                active ? 'text-[var(--sp-brand)]' : 'text-[var(--sp-text-muted)]'
              )}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          );
        })}
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="flex flex-col items-center justify-center gap-0.5 text-[11px] font-medium text-[var(--sp-text-muted)] cursor-pointer"
        >
          <Menu className="w-5 h-5" />
          <span>More</span>
        </button>
      </nav>
    </div>
  );
}
