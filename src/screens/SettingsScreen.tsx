import React, { useState } from 'react';
import { Download, Trash2, Sun, Moon, Monitor, Shield } from 'lucide-react';
import { motion } from 'framer-motion';
import { FamilyMember, SystemSettings } from '../types';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Select, Label, TextInput } from '../components/ui/Input';
import { Switch } from '../components/ui/Controls';
import { Dialog } from '../components/ui/Dialog';
import { FamilyShieldScreen } from './FamilyShieldScreen';
import { API_BASE, apiClient } from '../services/api';
import { ThemePreference } from '../services/categories';
import { useToast } from '../components/ui/Toast';

interface SettingsScreenProps {
  settings: SystemSettings;
  backendOnline: boolean;
  displayName: string;
  onChangeDisplayName: (name: string) => void;
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  familyMembers: FamilyMember[];
  onMemberAdded: (m: FamilyMember) => void;
  onMemberRemoved: (id: string) => void;
  onMemberReset: (id: string) => void;
  onUpdateSettings: (updated: SystemSettings) => void;
  onResetAllLocalData: () => void;
  onShowOnboarding: () => void;
}

export function SettingsScreen({
  settings,
  backendOnline,
  displayName,
  onChangeDisplayName,
  themePref,
  onChangeTheme,
  familyMembers,
  onMemberAdded,
  onMemberRemoved,
  onMemberReset,
  onUpdateSettings,
  onResetAllLocalData,
  onShowOnboarding,
}: SettingsScreenProps) {
  const { notify } = useToast();
  const [confirmReset, setConfirmReset] = useState(false);
  const [showFamily, setShowFamily] = useState(false);

  const patch = (partial: Partial<SystemSettings>) => {
    const next = apiClient.updateSettings(partial);
    onUpdateSettings(next);
    notify('Preference saved.', 'success');
  };

  const handleExportAll = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      scans: apiClient.getHistory(),
      communityReports: apiClient.getCommunityReports(),
      familyContacts: apiClient.getFamilyMembers(),
      settings: apiClient.getSettings(),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `socialprotect-local-export-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    notify('Local data exported.', 'success');
  };

  if (showFamily) {
    return (
      <div className="space-y-4">
        <Button variant="ghost" size="sm" onClick={() => setShowFamily(false)} className="-ml-2">
          ← Back to Settings
        </Button>
        <FamilyShieldScreen
          familyMembers={familyMembers}
          backendOnline={backendOnline}
          onMemberAdded={onMemberAdded}
          onMemberRemoved={onMemberRemoved}
          onMemberReset={onMemberReset}
        />
      </div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
      className="space-y-6 max-w-3xl"
    >
      <div>
        <h1 className="text-[26px] sm:text-[30px] font-bold tracking-[-0.025em] text-[var(--sp-text-primary)] leading-tight">
          Settings
        </h1>
        <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1">
          Manage your profile, appearance, privacy controls, trusted contacts, and data.
        </p>
      </div>

      {/* Profile */}
      <ContentPanel>
        <CardHeader>
          <CardTitle>Profile</CardTitle>
          <CardDescription>Stored locally in this browser — no account creation required.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="max-w-sm">
            <Label htmlFor="set-name">Display name (optional)</Label>
            <TextInput
              id="set-name"
              value={displayName}
              onChange={(e) => onChangeDisplayName(e.target.value)}
              placeholder="e.g., Alex"
            />
          </div>
          <Button variant="outline" size="sm" onClick={onShowOnboarding}>
            Replay introduction walkthrough
          </Button>
        </CardContent>
      </ContentPanel>

      {/* Appearance */}
      <ContentPanel>
        <CardHeader>
          <CardTitle>Appearance</CardTitle>
          <CardDescription>Light mode is the default. Your preference is saved automatically.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {[
              { id: 'light' as const, label: 'Light mode', desc: 'Crisp default interface', icon: Sun },
              { id: 'dark' as const, label: 'Dark mode', desc: 'Low-light navy palette', icon: Moon },
              { id: 'system' as const, label: 'System', desc: 'Match device setting', icon: Monitor },
            ].map((opt) => {
              const Icon = opt.icon;
              const active = themePref === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    onChangeTheme(opt.id);
                    notify(`Appearance set to ${opt.label.toLowerCase()}.`, 'success');
                  }}
                  className={`p-3.5 rounded-[10px] border text-left transition-colors cursor-pointer flex items-center gap-3 ${
                    active
                      ? 'bg-[var(--sp-brand-subtle)] border-[var(--sp-brand)] ring-1 ring-[var(--sp-brand)]'
                      : 'bg-[var(--sp-bg-app)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
                  }`}
                >
                  <Icon className={`w-4 h-4 flex-shrink-0 ${active ? 'text-[var(--sp-brand)]' : 'text-[var(--sp-text-muted)]'}`} aria-hidden="true" />
                  <div>
                    <div className="text-[13.5px] font-semibold text-[var(--sp-text-primary)]">{opt.label}</div>
                    <div className="text-[11.5px] text-[var(--sp-text-muted)]">{opt.desc}</div>
                  </div>
                </button>
              );
            })}
          </div>
        </CardContent>
      </ContentPanel>

      {/* Privacy & Data */}
      <ContentPanel>
        <CardHeader>
          <CardTitle>Privacy &amp; Investigation Data</CardTitle>
          <CardDescription>Control redaction, retention, export, and local deletion.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <Switch
            id="set-mask-pii"
            checked={settings.maskPII}
            onChange={(checked) => patch({ maskPII: checked })}
            label="Mask phone numbers and UPI IDs"
            description="Partially hides payment and phone identifiers in Community Reports."
          />

          <div className="pt-4 border-t border-[var(--sp-border)] flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-[14px] font-medium text-[var(--sp-text-primary)]">Family Protection contacts</div>
              <p className="text-[13px] text-[var(--sp-text-secondary)] mt-0.5">
                {familyMembers.length} trusted {familyMembers.length === 1 ? 'contact' : 'contacts'} saved locally.
              </p>
            </div>
            <Button variant="outline" size="sm" onClick={() => setShowFamily(true)} icon={<Shield className="w-3.5 h-3.5" />}>
              Manage contacts
            </Button>
          </div>

          <div className="pt-4 border-t border-[var(--sp-border)] flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-[14px] font-medium text-[var(--sp-text-primary)]">Local browser data</div>
              <p className="text-[13px] text-[var(--sp-text-secondary)] mt-0.5">
                Export or delete history, reports, and contacts stored in this browser.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={handleExportAll} icon={<Download className="w-3.5 h-3.5" />}>
                Export JSON
              </Button>
              <Button variant="danger" size="sm" onClick={() => setConfirmReset(true)} icon={<Trash2 className="w-3.5 h-3.5" />}>
                Clear all
              </Button>
            </div>
          </div>
        </CardContent>
      </ContentPanel>

      {/* Alert threshold */}
      <ContentPanel>
        <CardHeader>
          <CardTitle>Alert Threshold &amp; Connection</CardTitle>
          <CardDescription>Runtime settings for this SocialProtect workspace.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="max-w-xs">
            <Label htmlFor="set-threshold">Default trusted-contact threshold</Label>
            <Select
              id="set-threshold"
              value={settings.autoAlertThreshold}
              onChange={(e) => patch({ autoAlertThreshold: Number(e.target.value) })}
            >
              <option value={60}>Risk score ≥ 60 (High &amp; Critical)</option>
              <option value={80}>Risk score ≥ 80 (Critical only)</option>
              <option value={90}>Risk score ≥ 90 (Very high only)</option>
            </Select>
          </div>

          <dl className="divide-y divide-[var(--sp-border)] text-[13px] pt-2">
            <div className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <dt className="text-[var(--sp-text-secondary)]">API base URL</dt>
              <dd className="font-mono-meta text-[12px] text-[var(--sp-text-primary)] break-all">{API_BASE}</dd>
            </div>
            <div className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <dt className="text-[var(--sp-text-secondary)]">Backend connection</dt>
              <dd className={backendOnline ? 'text-[var(--sp-low-text)] font-medium' : 'text-[var(--sp-warning-text)] font-medium'}>
                {backendOnline ? 'Connected' : 'Offline (local checks only)'}
              </dd>
            </div>
            <div className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <dt className="text-[var(--sp-text-secondary)]">App version</dt>
              <dd className="font-mono-meta text-[12px] text-[var(--sp-text-primary)]">5.0.0</dd>
            </div>
          </dl>
        </CardContent>
      </ContentPanel>

      <Dialog
        open={confirmReset}
        onClose={() => setConfirmReset(false)}
        title="Clear all local browser data?"
        description="Deletes locally saved history, reports, trusted contacts, and preferences in this browser. Backend records are unaffected."
        maxWidth="sm"
      >
        <div className="flex justify-end gap-2">
          <Button variant="outline" size="sm" onClick={() => setConfirmReset(false)}>Cancel</Button>
          <Button
            variant="danger"
            size="sm"
            onClick={() => {
              onResetAllLocalData();
              setConfirmReset(false);
              notify('Local data cleared.', 'info');
            }}
          >
            Clear local data
          </Button>
        </div>
      </Dialog>
    </motion.div>
  );
}
