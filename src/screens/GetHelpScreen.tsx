import React, { useState } from 'react';
import {
  Headphones,
  ChevronRight,
  ShieldAlert,
  ClipboardCheck,
  HelpCircle,
  Phone,
  ExternalLink,
  CheckSquare,
  Square,
  ArrowLeft,
  Info,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { ContentPanel } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { cn } from '../lib/utils';

type HelpView = 'home' | 'wizard' | 'report' | 'next' | 'faq';

interface Scenario {
  id: string;
  label: string;
  urgency: string;
  actions: string[];
  evidenceNeeded: string[];
}

const SCENARIOS: Scenario[] = [
  {
    id: 'money',
    label: 'I transferred money or paid via UPI',
    urgency: 'Act immediately',
    actions: [
      'Call India’s 24×7 National Cyber Crime Helpline at 1930 right away.',
      'Contact your bank or UPI app using the official phone number inside the app or back of your card to dispute and request a freeze.',
      'File a formal complaint at cybercrime.gov.in with full payment details.',
      'Do not pay any “recovery fee” or “tax” to get your money back.',
    ],
    evidenceNeeded: ['UTR / Transaction ID', 'Date, time, and exact amount', 'Recipient UPI ID or bank account', 'Screenshots of chat & payment receipt'],
  },
  {
    id: 'otp',
    label: 'I shared an OTP, PIN, or password',
    urgency: 'Act immediately',
    actions: [
      'Change your password and UPI PIN immediately from a clean, trusted device.',
      'Sign out of all other sessions and enable multi-factor authentication.',
      'Temporarily freeze affected debit/credit cards inside your bank app.',
      'Check account settings for unfamiliar recovery numbers or email forwarding rules.',
    ],
    evidenceNeeded: ['Time the OTP/password was shared', 'Sender number or phishing link URL', 'Alerts of any unauthorized logins'],
  },
  {
    id: 'app',
    label: 'I installed a suspicious app or screen-sharing tool',
    urgency: 'High priority',
    actions: [
      'Turn on Airplane Mode immediately to disconnect internet access.',
      'Revoke Accessibility / Device Admin permissions, then uninstall the app.',
      'From a separate phone, call your bank if banking apps were opened while connected.',
      'Check SMS and call forwarding settings for unauthorized numbers.',
    ],
    evidenceNeeded: ['App name / APK file source', 'Remote-access session ID if shown', 'Caller phone number & timestamps'],
  },
  {
    id: 'link',
    label: 'I clicked a suspicious link or shared personal info',
    urgency: 'Standard — stay alert',
    actions: [
      'Close the tab immediately and do not grant download or notification permissions.',
      'If you typed credentials, change those passwords on the genuine official site.',
      'Report suspicious calls, SMS, or WhatsApp messages on Sanchar Saathi (Chakshu).',
      'Watch bank and email alerts closely over the next few days.',
    ],
    evidenceNeeded: ['Full suspicious URL', 'Screenshot of the page (without entering new details)', 'Sender phone number or handle'],
  },
];

const OFFICIAL_CHANNELS = [
  {
    title: 'National Cyber Crime Helpline',
    value: '1930',
    desc: '24×7 toll-free helpline in India for immediate reporting of financial cyber fraud.',
    href: 'tel:1930',
    label: 'Call 1930',
    external: false,
  },
  {
    title: 'Cyber Crime Reporting Portal',
    value: 'cybercrime.gov.in',
    desc: 'Official Ministry of Home Affairs portal to file complaints and track status.',
    href: 'https://cybercrime.gov.in/',
    label: 'Open Portal',
    external: true,
  },
  {
    title: 'Sanchar Saathi — Chakshu',
    value: 'sancharsaathi.gov.in',
    desc: 'Report suspected fraud calls, SMS, or WhatsApp messages before losing money.',
    href: 'https://www.sancharsaathi.gov.in/',
    label: 'Open Sanchar Saathi',
    external: true,
  },
];

export function GetHelpScreen() {
  const [view, setView] = useState<HelpView>('home');
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(SCENARIOS[0].id);
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});

  const scenario = SCENARIOS.find((s) => s.id === selectedScenarioId) || SCENARIOS[0];

  const toggle = (key: string) => setCheckedSteps((prev) => ({ ...prev, [key]: !prev[key] }));

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="space-y-6"
    >
      {view !== 'home' && (
        <Button variant="ghost" size="sm" onClick={() => setView('home')} icon={<ArrowLeft className="w-4 h-4" />} className="-ml-2">
          Back to Get Help
        </Button>
      )}

      <div>
        <h1 className="text-[26px] sm:text-[30px] font-bold tracking-[-0.025em] text-[var(--sp-text-primary)] leading-tight">
          Get Help
        </h1>
        <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1">
          Already affected by a scam? Follow step-by-step guidance and reach verified official reporting channels.
        </p>
      </div>

      {view === 'home' && (
        <>
          {/* Prominent clickable hero banner matching reference */}
          <button
            type="button"
            onClick={() => setView('wizard')}
            className="w-full p-6 sm:p-8 rounded-[16px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] hover:border-[var(--sp-brand)] transition-colors flex flex-col sm:flex-row items-center gap-5 text-left cursor-pointer"
            style={{ boxShadow: 'var(--sp-shadow-panel)' }}
          >
            <span className="w-14 h-14 rounded-full bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] flex items-center justify-center flex-shrink-0">
              <Headphones className="w-7 h-7" aria-hidden="true" />
            </span>
            <div className="flex-1 min-w-0 text-center sm:text-left">
              <h2 className="text-[20px] sm:text-[22px] font-bold text-[var(--sp-text-primary)] tracking-[-0.015em]">
                I’ve been scammed
              </h2>
              <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1 max-w-xl">
                Follow a guided process to take immediate action, preserve evidence, secure your accounts, and report through official channels.
              </p>
            </div>
            <ChevronRight className="w-5 h-5 text-[var(--sp-text-muted)] hidden sm:block flex-shrink-0" aria-hidden="true" />
          </button>

          {/* 3 action cards matching reference */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <button
              type="button"
              onClick={() => setView('report')}
              className="p-5 rounded-[14px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] hover:border-[var(--sp-brand-border)] text-left transition-colors cursor-pointer space-y-2"
              style={{ boxShadow: 'var(--sp-shadow-panel)' }}
            >
              <span className="w-10 h-10 rounded-[10px] bg-[var(--sp-info-bg)] text-[var(--sp-info)] flex items-center justify-center">
                <ShieldAlert className="w-5 h-5" aria-hidden="true" />
              </span>
              <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">Report a Scam</h3>
              <p className="text-[13px] text-[var(--sp-text-secondary)] leading-snug">
                Verified official Indian helplines and government portals for reporting fraud.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setView('next')}
              className="p-5 rounded-[14px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] hover:border-[var(--sp-brand-border)] text-left transition-colors cursor-pointer space-y-2"
              style={{ boxShadow: 'var(--sp-shadow-panel)' }}
            >
              <span className="w-10 h-10 rounded-[10px] bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] flex items-center justify-center">
                <ClipboardCheck className="w-5 h-5" aria-hidden="true" />
              </span>
              <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">What to Do Next</h3>
              <p className="text-[13px] text-[var(--sp-text-secondary)] leading-snug">
                Immediate steps to limit damage, preserve screenshots, and secure credentials.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setView('faq')}
              className="p-5 rounded-[14px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] hover:border-[var(--sp-brand-border)] text-left transition-colors cursor-pointer space-y-2"
              style={{ boxShadow: 'var(--sp-shadow-panel)' }}
            >
              <span className="w-10 h-10 rounded-[10px] bg-[var(--sp-low-bg)] text-[var(--sp-low)] flex items-center justify-center">
                <HelpCircle className="w-5 h-5" aria-hidden="true" />
              </span>
              <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">Need Support?</h3>
              <p className="text-[13px] text-[var(--sp-text-secondary)] leading-snug">
                Answers to common questions about evidence, recovery limits, and privacy.
              </p>
            </button>
          </div>

          {/* Transparent disclaimer */}
          <div className="flex items-start gap-2.5 p-4 rounded-[12px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] text-[13px] text-[var(--sp-text-secondary)]">
            <Info className="w-4 h-4 flex-shrink-0 mt-0.5 text-[var(--sp-text-muted)]" aria-hidden="true" />
            <span>
              SocialProtect does <strong className="font-semibold text-[var(--sp-text-primary)]">not</strong> replace law enforcement, banks, or official cybercrime-reporting services, cannot freeze accounts, and never promises financial recovery. Always file complaints directly through verified official channels.
            </span>
          </div>
        </>
      )}

      {(view === 'wizard' || view === 'next') && (
        <div className="space-y-5">
          <div className="flex flex-wrap gap-2">
            {SCENARIOS.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setSelectedScenarioId(s.id)}
                className={cn(
                  'px-3.5 py-2 rounded-full text-[13px] font-medium border cursor-pointer transition-colors',
                  selectedScenarioId === s.id
                    ? 'bg-[var(--sp-brand)] text-white border-[var(--sp-brand)]'
                    : 'bg-[var(--sp-bg-surface)] text-[var(--sp-text-secondary)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
                )}
              >
                {s.label}
              </button>
            ))}
          </div>

          <ContentPanel className="p-6 space-y-5 max-w-3xl">
            <div className="border-b border-[var(--sp-border)] pb-4">
              <span className="text-[12px] font-semibold text-[var(--sp-high-text)]">{scenario.urgency}</span>
              <h2 className="text-[20px] font-bold text-[var(--sp-text-primary)] mt-1">{scenario.label}</h2>
            </div>

            <ol className="space-y-2.5">
              {scenario.actions.map((step, i) => {
                const k = `${scenario.id}:${i}`;
                const done = Boolean(checkedSteps[k]);
                return (
                  <li key={k}>
                    <button
                      type="button"
                      onClick={() => toggle(k)}
                      className={cn(
                        'w-full flex items-start gap-3 p-3.5 rounded-[10px] border text-left cursor-pointer transition-colors',
                        done
                          ? 'bg-[var(--sp-low-bg)] border-[var(--sp-low-border)]'
                          : 'bg-[var(--sp-bg-app)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
                      )}
                    >
                      {done ? (
                        <CheckSquare className="w-4 h-4 text-[var(--sp-low)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                      ) : (
                        <Square className="w-4 h-4 text-[var(--sp-text-muted)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                      )}
                      <span className={cn('text-[13.5px]', done ? 'line-through text-[var(--sp-low-text)]' : 'text-[var(--sp-text-primary)]')}>
                        {i + 1}. {step}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>

            <div className="pt-4 border-t border-[var(--sp-border)] space-y-2">
              <h3 className="text-[14px] font-semibold text-[var(--sp-text-primary)]">Information you may need when reporting</h3>
              <ul className="list-disc pl-5 text-[13px] text-[var(--sp-text-secondary)] space-y-1">
                {scenario.evidenceNeeded.map((e, i) => <li key={i}>{e}</li>)}
              </ul>
            </div>
          </ContentPanel>
        </div>
      )}

      {(view === 'report' || view === 'wizard') && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {OFFICIAL_CHANNELS.map((ch) => (
            <ContentPanel key={ch.title} className="p-5 flex flex-col justify-between gap-3">
              <div className="space-y-1.5">
                <div className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--sp-text-muted)]">
                  {ch.external ? <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" /> : <Phone className="w-3.5 h-3.5" aria-hidden="true" />}
                  <span>Official Resource (India)</span>
                </div>
                <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">{ch.title}</h3>
                <p className="font-mono-meta text-[13px] text-[var(--sp-brand)] font-semibold">{ch.value}</p>
                <p className="text-[13px] text-[var(--sp-text-secondary)] leading-relaxed">{ch.desc}</p>
              </div>
              <a
                href={ch.href}
                target={ch.external ? '_blank' : undefined}
                rel={ch.external ? 'noopener noreferrer' : undefined}
                className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--sp-brand)] hover:underline"
              >
                {ch.label}
                {ch.external && <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />}
              </a>
            </ContentPanel>
          ))}
        </div>
      )}

      {view === 'faq' && (
        <ContentPanel className="p-6 max-w-3xl divide-y divide-[var(--sp-border)]">
          {[
            {
              q: 'Can SocialProtect file a police complaint or freeze a scammer’s account?',
              a: 'No. Only law enforcement, your bank, and official government portals (1930 / cybercrime.gov.in) can take action on bank accounts or file legal complaints.',
            },
            {
              q: 'Does a “No Significant Threat Detected” result prove something is safe?',
              a: 'No. New scams appear daily. Always verify unexpected requests for money, OTPs, or personal data through an independent official source.',
            },
            {
              q: 'Does SocialProtect read my WhatsApp, SMS, or calls in the background?',
              a: 'No. SocialProtect only inspects the text, links, identifiers, or screenshots you explicitly submit.',
            },
            {
              q: 'Are OTPs, PINs, or passwords stored when I check a message?',
              a: 'No. Common OTP, PIN, CVV, password, and Luhn-valid card patterns are automatically redacted before AI processing and storage.',
            },
          ].map((item) => (
            <div key={item.q} className="py-4 first:pt-0 last:pb-0 space-y-1">
              <h3 className="text-[14.5px] font-semibold text-[var(--sp-text-primary)]">{item.q}</h3>
              <p className="text-[13.5px] text-[var(--sp-text-secondary)] leading-relaxed">{item.a}</p>
            </div>
          ))}
        </ContentPanel>
      )}
    </motion.div>
  );
}
