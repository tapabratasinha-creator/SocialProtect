import React, { useCallback, useEffect, useState } from 'react';
import { MotionConfig } from 'framer-motion';
import { AppShell } from './components/layout/AppShell';
import { ScreenId } from './components/layout/Sidebar';
import { CommandPalette } from './components/layout/CommandPalette';
import { OnboardingModal } from './components/sp/OnboardingModal';
import { ToastProvider } from './components/ui/Toast';
import { LandingScreen } from './screens/LandingScreen';
import { OverviewScreen, QuickScanKind } from './screens/OverviewScreen';
import { ScanScreen } from './screens/ScanScreen';
import { CyraScreen } from './screens/CyraScreen';
import { MyCasesScreen } from './screens/MyCasesScreen';
import { ProtectionCenterScreen, ProtectionTab } from './screens/ProtectionCenterScreen';
import { GetHelpScreen } from './screens/GetHelpScreen';
import { SettingsScreen } from './screens/SettingsScreen';
import { ScanResultView } from './components/sp/ScanResultView';
import { apiClient } from './services/api';
import { applyTheme, getSavedTheme, ThemePreference } from './services/categories';
import {
  CampaignCluster,
  CommunityReport,
  FamilyMember,
  IncidentRecord,
  ScanResult,
  SystemSettings,
  ThreatEntity,
  ThreatFeedItem,
} from './types';

const LS_KEYS = {
  enteredApp: 'sp_has_entered_app_v4',
  onboarded: 'sp_onboarded_v4',
  displayName: 'sp_display_name_v4',
  savedScans: 'sp_saved_scan_ids_v4',
};

function readBool(key: string): boolean {
  try {
    return localStorage.getItem(key) === '1';
  } catch {
    return false;
  }
}

function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [showLanding, setShowLanding] = useState<boolean>(() => !readBool(LS_KEYS.enteredApp));
  const [showOnboarding, setShowOnboarding] = useState<boolean>(false);
  const [displayName, setDisplayName] = useState<string>(() => {
    try {
      return localStorage.getItem(LS_KEYS.displayName) || '';
    } catch {
      return '';
    }
  });
  const [themePref, setThemePref] = useState<ThemePreference>(() => getSavedTheme());
  const [currentScreen, setCurrentScreen] = useState<ScreenId>('overview');
  const [protectionTab, setProtectionTab] = useState<ProtectionTab>('live');
  const [cyraMediaContext, setCyraMediaContext] = useState<ThreatFeedItem | null>(null);
  const [scanPrefill, setScanPrefill] = useState<{ kind: QuickScanKind; text: string }>({ kind: 'message', text: '' });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [backendOnline, setBackendOnline] = useState(false);
  const [openedScan, setOpenedScan] = useState<ScanResult | null>(null);

  const [threats, setThreats] = useState<ThreatEntity[]>(() => apiClient.getThreats());
  const [campaigns] = useState<CampaignCluster[]>(() => apiClient.getCampaigns());
  const [communityReports, setCommunityReports] = useState<CommunityReport[]>(() => apiClient.getCommunityReports());
  const [familyMembers, setFamilyMembers] = useState<FamilyMember[]>(() => apiClient.getFamilyMembers());
  const [history, setHistory] = useState<ScanResult[]>(() => apiClient.getHistory());
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [savedScanIds, setSavedScanIds] = useState<string[]>(() => readJson(LS_KEYS.savedScans, []));
  const [settings, setSettings] = useState<SystemSettings>(() => apiClient.getSettings());

  // Apply light/dark/system theme and track system changes
  useEffect(() => {
    applyTheme(themePref);
    if (themePref !== 'system' || typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = () => applyTheme('system');
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, [themePref]);

  // Global Ctrl+K shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen((o) => !o);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Load backend health & real data
  useEffect(() => {
    let active = true;
    apiClient.getHealth().then(async (health) => {
      if (!active) return;
      setBackendOnline(health.online);
      const [syncedHistory, syncedThreats, syncedIncidents] = await Promise.all([
        health.online ? apiClient.syncHistoryFromBackend() : Promise.resolve(null),
        health.online ? apiClient.syncThreatsFromBackend() : Promise.resolve(null),
        apiClient.fetchIncidents(),
      ]);
      if (!active) return;
      if (syncedHistory) setHistory(syncedHistory);
      if (syncedThreats) setThreats(syncedThreats);
      if (Array.isArray(syncedIncidents)) setIncidents(syncedIncidents);
    });
    return () => {
      active = false;
    };
  }, []);

  const enterApp = useCallback((target: ScreenId, options?: { openGuides?: boolean }) => {
    try {
      localStorage.setItem(LS_KEYS.enteredApp, '1');
    } catch {
      // ignore
    }
    setShowLanding(false);
    if (options?.openGuides) setProtectionTab('live');
    setCurrentScreen(target);
    if (!readBool(LS_KEYS.onboarded)) {
      setShowOnboarding(true);
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const completeOnboarding = useCallback(() => {
    try {
      localStorage.setItem(LS_KEYS.onboarded, '1');
    } catch {
      // ignore
    }
    setShowOnboarding(false);
  }, []);

  const navigate = useCallback((screen: ScreenId, opts?: { protectionTab?: ProtectionTab }) => {
    setOpenedScan(null);
    if (opts?.protectionTab) setProtectionTab(opts.protectionTab);
    setCurrentScreen(screen);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const handleQuickCheck = useCallback((kind: QuickScanKind, text = '') => {
    setScanPrefill({ kind, text });
    setOpenedScan(null);
    setCurrentScreen('scan');
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const handleToggleSaved = useCallback((scanId: string, saved: boolean) => {
    setSavedScanIds((prev) => {
      const next = saved ? Array.from(new Set([...prev, scanId])) : prev.filter((id) => id !== scanId);
      try {
        localStorage.setItem(LS_KEYS.savedScans, JSON.stringify(next));
      } catch {
        // ignore
      }
      return next;
    });
  }, []);

  const handleDisplayName = useCallback((name: string) => {
    setDisplayName(name);
    try {
      localStorage.setItem(LS_KEYS.displayName, name);
    } catch {
      // ignore
    }
  }, []);

  const handleVote = useCallback((id: string, type: 'UP' | 'DOWN') => {
    const updated = apiClient.voteCommunityReport(id, type);
    if (updated) {
      setCommunityReports((prev) => prev.map((r) => (r.id === id ? updated : r)));
    }
  }, []);

  const handleResetAllLocalData = useCallback(() => {
    apiClient.clearAllLocalData();
    setHistory([]);
    setCommunityReports([]);
    setFamilyMembers([]);
    setSavedScanIds([]);
    setThreats(apiClient.getThreats());
    setSettings(apiClient.getSettings());
    setOpenedScan(null);
    try {
      localStorage.removeItem(LS_KEYS.savedScans);
    } catch {
      // ignore
    }
  }, []);

  const highRiskAlerts = history.filter(
    (s) => s.verdict === 'MALICIOUS' || s.verdict === 'HIGH_RISK' || s.verdict === 'SCAM'
  );

  return (
    <MotionConfig reducedMotion="user">
      <ToastProvider>
        {showLanding ? (
          <LandingScreen
            onStartCheck={() => enterApp('scan')}
            onExploreGuides={() => enterApp('protection', { openGuides: true })}
            onOpenDashboard={() => enterApp('overview')}
          />
        ) : (
          <AppShell
            currentScreen={currentScreen}
            subLabel={openedScan ? openedScan.scan_id : null}
            onSelectScreen={navigate}
            displayName={displayName}
            backendOnline={backendOnline}
            themePref={themePref}
            onChangeTheme={setThemePref}
            highRiskAlerts={highRiskAlerts}
            onOpenScan={(scan) => {
              setOpenedScan(scan);
              window.scrollTo({ top: 0, behavior: 'auto' });
            }}
            onOpenCommandPalette={() => setCommandOpen(true)}
            mobileMenuOpen={mobileMenuOpen}
            onOpenMobileMenu={() => setMobileMenuOpen(true)}
            onCloseMobileMenu={() => setMobileMenuOpen(false)}
            onShowLanding={() => setShowLanding(true)}
          >
            {openedScan ? (
              <ScanResultView
                result={openedScan}
                backLabel="Back"
                onBack={() => setOpenedScan(null)}
                isSaved={savedScanIds.includes(openedScan.scan_id)}
                onSavedChange={(s) => handleToggleSaved(openedScan.scan_id, s)}
                onScanAnother={() => navigate('scan')}
                onFeedbackUpdated={(updated) => {
                  setOpenedScan(updated);
                  setHistory((prev) => prev.map((x) => (x.scan_id === updated.scan_id ? updated : x)));
                }}
                onOpenHelp={() => navigate('help')}
              />
            ) : (
              <>
                {currentScreen === 'overview' && (
                  <OverviewScreen
                    displayName={displayName}
                    history={history}
                    incidents={incidents}
                    backendOnline={backendOnline}
                    onQuickCheck={handleQuickCheck}
                    onNavigateCases={() => navigate('cases')}
                    onNavigateProtection={() => navigate('protection', { protectionTab: 'guides' })}
                    onNavigateHelp={() => navigate('help')}
                    onOpenScan={(scan) => {
                      setOpenedScan(scan);
                      window.scrollTo({ top: 0, behavior: 'auto' });
                    }}
                  />
                )}

                {currentScreen === 'scan' && (
                  <ScanScreen
                    backendOnline={backendOnline}
                    initialKind={scanPrefill.kind}
                    initialText={scanPrefill.text}
                    onScanCompleted={(scan) =>
                      setHistory((prev) => [scan, ...prev.filter((s) => s.scan_id !== scan.scan_id)])
                    }
                    onSavedCaseChange={handleToggleSaved}
                    onOpenHelp={() => navigate('help')}
                  />
                )}

                {currentScreen === 'cyra' && (
                  <CyraScreen
                    backendOnline={backendOnline}
                    initialMediaContext={cyraMediaContext}
                    onClearMediaContext={() => setCyraMediaContext(null)}
                    onOpenHelp={() => navigate('help')}
                    onOpenCases={() => navigate('cases')}
                  />
                )}

                {currentScreen === 'cases' && (
                  <MyCasesScreen
                    history={history}
                    incidents={incidents}
                    savedScanIds={savedScanIds}
                    onToggleSaved={handleToggleSaved}
                    onIncidentCreated={(inc) => setIncidents((prev) => [inc, ...prev])}
                    onIncidentUpdated={(inc) =>
                      setIncidents((prev) => prev.map((x) => (x.incident_id === inc.incident_id ? inc : x)))
                    }
                    onClearLocalHistory={() => {
                      apiClient.clearLocalHistory();
                      setHistory([]);
                    }}
                    onFeedbackUpdated={(updated) =>
                      setHistory((prev) => prev.map((x) => (x.scan_id === updated.scan_id ? updated : x)))
                    }
                    onStartCheck={() => navigate('scan')}
                    onOpenHelp={() => navigate('help')}
                  />
                )}

                {currentScreen === 'protection' && (
                  <ProtectionCenterScreen
                    key={protectionTab}
                    initialTab={protectionTab}
                    history={history}
                    threats={threats}
                    campaigns={campaigns}
                    reports={communityReports}
                    maskPII={settings.maskPII}
                    backendOnline={backendOnline}
                    onVote={handleVote}
                    onReportCreated={(rep) => setCommunityReports((prev) => [rep, ...prev])}
                    onStartCheck={() => navigate('scan')}
                    onAskCyraAboutItem={(item) => {
                      setCyraMediaContext(item);
                      navigate('cyra');
                    }}
                  />
                )}

                {currentScreen === 'help' && <GetHelpScreen />}

                {currentScreen === 'settings' && (
                  <SettingsScreen
                    settings={settings}
                    backendOnline={backendOnline}
                    displayName={displayName}
                    onChangeDisplayName={handleDisplayName}
                    themePref={themePref}
                    onChangeTheme={setThemePref}
                    familyMembers={familyMembers}
                    onMemberAdded={(m) => setFamilyMembers((prev) => [...prev, m])}
                    onMemberRemoved={(id) => setFamilyMembers(apiClient.removeFamilyMember(id))}
                    onMemberReset={(id) => setFamilyMembers(apiClient.resetFamilyStatus(id))}
                    onUpdateSettings={setSettings}
                    onResetAllLocalData={handleResetAllLocalData}
                    onShowOnboarding={() => setShowOnboarding(true)}
                  />
                )}
              </>
            )}
          </AppShell>
        )}

        <OnboardingModal open={showOnboarding && !showLanding} onComplete={completeOnboarding} />

        <CommandPalette
          open={commandOpen}
          onClose={() => setCommandOpen(false)}
          onNavigate={navigate}
          onOpenScan={(scan) => {
            setShowLanding(false);
            setOpenedScan(scan);
            window.scrollTo({ top: 0, behavior: 'auto' });
          }}
          history={history}
          threats={threats}
        />
      </ToastProvider>
    </MotionConfig>
  );
}
