import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  Phone,
  ExternalLink,
  ShieldAlert,
  BookOpen,
  LifeBuoy,
  CheckSquare,
  Square,
  Info,
} from 'lucide-react';
import { PageHeader } from '../components/layout/PageHeader';
import { ContentPanel } from '../components/ui/Card';
import { Tabs, TabOption } from '../components/ui/Tabs';
import { cn } from '../lib/utils';

type CentreTab = 'recovery' | 'guides';

interface SafetyGuide {
  id: string;
  title: string;
  summary: string;
  warningSigns: string[];
  howToProtect: string[];
}

interface RecoveryWorkflow {
  id: string;
  title: string;
  urgency: 'Immediate' | 'High' | 'Standard';
  summary: string;
  steps: {
    title: string;
    detail: string;
  }[];
}

const CENTRE_TABS: TabOption<CentreTab>[] = [
  { id: 'recovery', label: 'Protection & recovery', icon: <LifeBuoy className="w-3.5 h-3.5" /> },
  { id: 'guides', label: 'Prevention guides', icon: <BookOpen className="w-3.5 h-3.5" /> },
];

const RECOVERY_WORKFLOWS: RecoveryWorkflow[] = [
  {
    id: 'financial-fraud',
    title: 'Financial or UPI fraud',
    urgency: 'Immediate',
    summary:
      'If money was transferred to a scammer or you authorised an unintended UPI or card transaction, speed improves the chance of freezing the receiving account.',
    steps: [
      {
        title: 'Call the National Cyber Crime Helpline (1930) immediately',
        detail:
          'Keep your transaction ID (UTR), date, time, amount, recipient UPI ID/account number, and your bank details ready.',
      },
      {
        title: 'Contact your bank and UPI app to dispute and freeze funds',
        detail:
          'Use the official phone number on the back of your card or inside your banking app — do not search for support numbers in message threads.',
      },
      {
        title: 'File a formal complaint on cybercrime.gov.in',
        detail:
          'Upload screenshots of the conversation, payment receipt, transaction reference number, and sender details.',
      },
      {
        title: 'Preserve all evidence',
        detail:
          'Do not delete chats, SMS alerts, call logs, or payment receipts. Take screenshots before blocking the sender.',
      },
      {
        title: 'Change banking credentials if disclosed',
        detail:
          'Reset your UPI PIN, net-banking password, and card limits from a trusted device.',
      },
    ],
  },
  {
    id: 'credential-disclosure',
    title: 'Password, OTP, or KYC disclosure',
    urgency: 'Immediate',
    summary:
      'If you shared an OTP, password, card CVV, or uploaded ID documents to an unverified page, act quickly to lock down affected accounts.',
    steps: [
      {
        title: 'Change passwords immediately on the affected account',
        detail:
          'Use a trusted device and browser. Change the same password anywhere else it was reused.',
      },
      {
        title: 'Revoke active sessions and enable multi-factor authentication',
        detail:
          'Sign out of all other devices inside account security settings and switch to an authenticator app or hardware key where available.',
      },
      {
        title: 'Temporarily block cards or banking access',
        detail:
          'If card numbers, CVVs, or banking OTPs were exposed, freeze the card immediately in your bank app and notify fraud support.',
      },
      {
        title: 'Review recent activity and alerts',
        detail:
          'Check for unauthorised logins, forwarding rules, new recovery phone numbers, or unfamiliar linked devices.',
      },
      {
        title: 'Monitor identity and credit reports',
        detail:
          'If government ID copies (PAN/Aadhaar/passport) were sent, report suspected misuse on cybercrime.gov.in and monitor for unexpected loan enquiries.',
      },
    ],
  },
  {
    id: 'suspicious-app',
    title: 'Suspicious app or APK installation',
    urgency: 'High',
    summary:
      'Sideloaded APK files and deceptive apps can read SMS OTPs, overlay banking screens, or stay active in the background.',
    steps: [
      {
        title: 'Disconnect from the internet immediately',
        detail:
          'Turn on Airplane Mode or switch off Wi-Fi and mobile data to stop any active data exfiltration or remote control.',
      },
      {
        title: 'Check and revoke Accessibility / Device Admin permissions',
        detail:
          'In system Settings, remove special access permissions granted to unfamiliar apps before uninstalling them.',
      },
      {
        title: 'Uninstall the suspicious app',
        detail:
          'Remove the app completely and delete the downloaded APK file from your Downloads folder.',
      },
      {
        title: 'Run a trusted device security scan',
        detail:
          'Re-enable Google Play Protect (Android) and run a full scan. If suspicious behaviour persists, back up personal photos and perform a factory reset.',
      },
      {
        title: 'Change sensitive passwords from a different, clean device',
        detail:
          'Update email, banking, and UPI credentials only after you are confident the compromised device is clean.',
      },
    ],
  },
  {
    id: 'suspicious-url',
    title: 'Clicked a suspicious link',
    urgency: 'High',
    summary:
      'Opening a phishing link does not always compromise your device by itself, but what you entered or downloaded afterwards matters.',
    steps: [
      {
        title: 'Close the browser tab immediately',
        detail:
          'Do not interact further, do not tap pop-ups, and do not grant notification or download permissions.',
      },
      {
        title: 'If you entered credentials, reset them immediately',
        detail:
          'Change passwords on the genuine website or official app and sign out of all active sessions.',
      },
      {
        title: 'Check browser downloads and recent files',
        detail:
          'Delete any unexpected file that downloaded automatically without opening it.',
      },
      {
        title: 'Clear site data for the suspicious domain',
        detail:
          'Remove cookies, cache, and notification permissions granted to that site in browser settings.',
      },
      {
        title: 'Report the link via Sanchar Saathi / Chakshu',
        detail:
          'If the link arrived by SMS, WhatsApp, or call in India, report the suspected fraud communication at sancharsaathi.gov.in.',
      },
    ],
  },
  {
    id: 'remote-access',
    title: 'Remote access or screen-sharing scam',
    urgency: 'Immediate',
    summary:
      'Fraudsters posing as bank, courier, or tech support ask victims to install screen-sharing tools (such as AnyDesk, TeamViewer, or QuickSupport) to observe OTPs or initiate transfers.',
    steps: [
      {
        title: 'End the call and turn off internet immediately',
        detail:
          'Enable Airplane Mode to sever any live remote-viewing or remote-control session straight away.',
      },
      {
        title: 'Remove the remote-access application',
        detail:
          'Revoke its permissions and uninstall the app while still offline.',
      },
      {
        title: 'Notify your bank from a separate phone',
        detail:
          'Ask to freeze outgoing transfers temporarily if any banking app was opened during the screen-sharing session.',
      },
      {
        title: 'Inspect SMS forwarding and call forwarding settings',
        detail:
          'Ensure no unfamiliar numbers were configured to intercept your incoming OTP messages or calls.',
      },
      {
        title: 'Report financial loss on 1930 and cybercrime.gov.in',
        detail:
          'Include the remote-access ID, caller phone number, and timestamps if available.',
      },
    ],
  },
  {
    id: 'suspicious-comms',
    title: 'Suspicious call, SMS, or WhatsApp message',
    urgency: 'Standard',
    summary:
      'When you have not lost money or shared credentials, reporting suspicious communications helps disrupt repeat campaigns without exposing yourself further.',
    steps: [
      {
        title: 'Do not reply, call back, or tap embedded links',
        detail:
          'Responding confirms your number or profile is active and may trigger follow-up targeting.',
      },
      {
        title: 'Capture screenshots before blocking',
        detail:
          'Save the sender number/handle, message text, and any payment identifiers in case reporting is needed.',
      },
      {
        title: 'Report suspected fraud communications on Chakshu (Sanchar Saathi)',
        detail:
          'Use the official Department of Telecommunications portal to report suspicious calls, SMS, or messaging-app impersonation.',
      },
      {
        title: 'Block and report inside the messaging platform',
        detail:
          'Use the native report feature in WhatsApp, Telegram, Instagram, or your phone dialler.',
      },
      {
        title: 'Warn vulnerable family members',
        detail:
          'Briefly share the pattern (not sensitive personal details) so others recognise similar messages.',
      },
    ],
  },
];

const OFFICIAL_RESOURCES = [
  {
    name: 'National Cyber Crime Helpline',
    value: '1930',
    description: '24×7 toll-free helpline in India for immediate reporting of financial cyber fraud.',
    href: 'tel:1930',
    actionLabel: 'Call 1930',
    external: false,
  },
  {
    name: 'National Cyber Crime Reporting Portal',
    value: 'cybercrime.gov.in',
    description: 'Official Ministry of Home Affairs portal to file formal cybercrime complaints and track status.',
    href: 'https://cybercrime.gov.in',
    actionLabel: 'Open portal',
    external: true,
  },
  {
    name: 'Sanchar Saathi — Chakshu',
    value: 'sancharsaathi.gov.in',
    description: 'Report suspected fraud calls, SMS, or WhatsApp messages before financial loss occurs.',
    href: 'https://sancharsaathi.gov.in/sfc/',
    actionLabel: 'Open Chakshu',
    external: true,
  },
];

const SAFETY_GUIDES: SafetyGuide[] = [
  {
    id: 'job-task',
    title: 'Job & task scams',
    summary:
      'Offers to pay daily wages for liking videos, rating apps, or completing simple online tasks often pay out a tiny sum first before demanding larger "registration" or "unlock" deposits.',
    warningSigns: [
      'High daily pay promised for minimal skills or short hours.',
      'Communication shifts quickly to Telegram or WhatsApp groups.',
      'You are asked to pay a refundable deposit, task fee, or tax to withdraw earnings.',
      'Urgent wording such as "only a few slots left today".',
    ],
    howToProtect: [
      'Never pay money to unlock a job, salary, or commission.',
      'Verify the company through its official website and published careers page.',
      'Stop engaging immediately if a task platform asks you to deposit funds into a personal UPI account.',
    ],
  },
  {
    id: 'investment',
    title: 'Investment & crypto fraud',
    summary:
      'Fraudulent schemes advertise guaranteed or unusually fast profits through trading bots, VIP groups, or cloned brokerage dashboards showing fabricated account balances.',
    warningSigns: [
      'Promises of guaranteed, fixed, or "zero-risk" returns.',
      'Pressure to transfer funds directly to personal bank accounts or unverified wallets.',
      'Edited payout screenshots or celebrity endorsements in social ads.',
      'Withdrawal blocked unless you pay extra "verification" or "clearance" charges.',
    ],
    howToProtect: [
      'Treat any guaranteed-return claim as a major warning sign.',
      'Check whether the firm is registered with your country’s financial regulator before investing.',
      'Never share wallet seed phrases, private keys, or login OTPs.',
    ],
  },
  {
    id: 'courier',
    title: 'Courier & customs scams',
    summary:
      'Scammers claim an international parcel in your name is held at customs or contains prohibited items, using fear of arrest or fines to pressure immediate transfers.',
    warningSigns: [
      'Unsolicited calls or messages claiming a parcel you never ordered is seized.',
      'Demands for clearance fees via personal UPI IDs or gift cards.',
      'Threats of immediate police action, account freezes, or video-call "interrogations".',
    ],
    howToProtect: [
      'Hang up and verify parcel tracking directly on the official courier website.',
      'Government agencies and customs departments do not demand fines through personal UPI IDs.',
      'Talk to a trusted family member before acting on urgent legal threats.',
    ],
  },
  {
    id: 'impersonation',
    title: 'Impersonation attempts',
    summary:
      'Messages pretending to be bank support, employers, government officials, or friends asking for money, credentials, or quick favours.',
    warningSigns: [
      'Unfamiliar numbers or lookalike usernames claiming to be someone you know.',
      'Emotional urgency — emergencies, locked accounts, or embarrassment.',
      'Requests to switch channels or keep the conversation secret.',
    ],
    howToProtect: [
      'Call the person or organisation back using a number you already saved or found on the official site.',
      'Check email domains and profile handles carefully for subtle spelling changes.',
    ],
  },
  {
    id: 'phishing',
    title: 'Phishing & fake verification links',
    summary:
      'Links mimicking banks, delivery companies, or reward portals designed to steal passwords, OTPs, card numbers, or identity documents.',
    warningSigns: [
      'Urgent notices claiming your account or KYC expires within hours.',
      'Unfamiliar domains containing words like "verify", "login", "reward", or "claim".',
      'Pages asking for card CVV, ATM PIN, or SMS OTP to redeem points.',
    ],
    howToProtect: [
      'Open official apps directly or type the bank URL yourself instead of tapping message links.',
      'Never share SMS OTPs or card PINs to "cancel" a charge or claim a refund.',
    ],
  },
  {
    id: 'payment',
    title: 'Payment & UPI fraud',
    summary:
      'Tricks aimed at getting you to authorise an outgoing transfer while believing you are receiving money, a refund, or a small deposit.',
    warningSigns: [
      'Claims that you must enter your UPI PIN or scan a QR code to receive funds.',
      'Fake payment-confirmation screenshots sent without matching bank balance updates.',
      'Requests to send money first so a larger refund can be issued.',
    ],
    howToProtect: [
      'You never need to enter a PIN or scan a QR code to receive money.',
      'Always confirm incoming payments in your own bank or UPI app before handing over goods or refunds.',
    ],
  },
  {
    id: 'social-engineering',
    title: 'Social engineering tactics',
    summary:
      'Most digital scams succeed not by breaking software, but by creating time pressure, excitement, trust, or fear so people skip normal verification.',
    warningSigns: [
      'Artificial deadlines demanding an immediate decision.',
      'Flattery, exclusive-access claims, or overwhelming friendliness early in contact.',
      'Discouraging you from speaking with family, friends, or your bank.',
    ],
    howToProtect: [
      'Slow down. Legitimate opportunities and organisations allow time for verification.',
      'Double-check high-stakes requests with a second independent person or channel.',
    ],
  },
];

const URGENCY_STYLES: Record<RecoveryWorkflow['urgency'], string> = {
  Immediate: 'bg-[var(--sp-critical-bg)] text-[var(--sp-critical-text)] border-[var(--sp-critical-border)]',
  High: 'bg-[var(--sp-warning-bg)] text-[var(--sp-warning-text)] border-[var(--sp-warning-border)]',
  Standard: 'bg-[var(--sp-bg-secondary)] text-[var(--sp-text-secondary)] border-[var(--sp-border)]',
};

export function SafetyCentreScreen() {
  const [tab, setTab] = useState<CentreTab>('recovery');
  const [activeGuideId, setActiveGuideId] = useState<string>(SAFETY_GUIDES[0].id);
  const [activeWorkflowId, setActiveWorkflowId] = useState<string>(RECOVERY_WORKFLOWS[0].id);
  const [completedSteps, setCompletedSteps] = useState<Record<string, boolean>>({});

  const activeGuide = SAFETY_GUIDES.find((g) => g.id === activeGuideId) || SAFETY_GUIDES[0];
  const activeWorkflow = RECOVERY_WORKFLOWS.find((w) => w.id === activeWorkflowId) || RECOVERY_WORKFLOWS[0];

  const toggleStep = (workflowId: string, index: number) => {
    const key = `${workflowId}:${index}`;
    setCompletedSteps((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
      className="space-y-6"
    >
      <PageHeader
        title="Safety Centre"
        description="Step-by-step incident recovery checklists, official Indian cybercrime reporting resources, and practical scam prevention guides."
      />

      <div className="flex items-center justify-between flex-wrap gap-3">
        <Tabs
          options={CENTRE_TABS}
          value={tab}
          onChange={setTab}
          ariaLabel="Safety Centre section"
          variant="segmented"
        />
      </div>

      {tab === 'recovery' ? (
        <div className="space-y-6">
          {/* Official Reporting Channels */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {OFFICIAL_RESOURCES.map((res) => (
              <ContentPanel key={res.name} className="p-4 flex flex-col justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-1.5 text-[12px] font-medium text-[var(--sp-text-muted)]">
                    {res.external ? (
                      <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      <Phone className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>Official Resource</span>
                  </div>
                  <h3 className="text-[14px] font-semibold text-[var(--sp-text-primary)]">{res.name}</h3>
                  <p className="font-mono-meta text-[13px] text-[var(--sp-brand)]">{res.value}</p>
                  <p className="text-[13px] text-[var(--sp-text-secondary)] leading-relaxed">{res.description}</p>
                </div>
                <div>
                  <a
                    href={res.href}
                    target={res.external ? '_blank' : undefined}
                    rel={res.external ? 'noopener noreferrer' : undefined}
                    className="inline-flex items-center gap-1.5 text-[13px] font-medium text-[var(--sp-brand)] hover:underline"
                  >
                    {res.actionLabel}
                    {res.external && <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />}
                  </a>
                </div>
              </ContentPanel>
            ))}
          </div>

          {/* Transparent disclosure */}
          <div className="flex items-start gap-2.5 p-3.5 rounded-[10px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] text-[13px] text-[var(--sp-text-secondary)]">
            <Info className="w-4 h-4 flex-shrink-0 mt-0.5 text-[var(--sp-text-muted)]" aria-hidden="true" />
            <span>
              SocialProtect provides recovery guidance only. It does <strong className="font-medium text-[var(--sp-text-primary)]">not</strong> file official police complaints, submit reports to government portals, or contact banks on your behalf. Checklist ticks stay in this browser tab only.
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-4 gap-8 items-start">
            <nav aria-label="Incident recovery scenarios" className="lg:col-span-1">
              <div className="flex lg:flex-col gap-1 overflow-x-auto pb-2 lg:pb-0">
                {RECOVERY_WORKFLOWS.map((wf) => {
                  const selected = wf.id === activeWorkflow.id;
                  return (
                    <button
                      key={wf.id}
                      type="button"
                      onClick={() => setActiveWorkflowId(wf.id)}
                      className={cn(
                        'text-left px-3 py-2 rounded-[8px] text-[13px] font-medium transition-colors whitespace-nowrap lg:whitespace-normal cursor-pointer',
                        selected
                          ? 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)]'
                          : 'text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)]'
                      )}
                    >
                      {wf.title}
                    </button>
                  );
                })}
              </div>
            </nav>

            <ContentPanel className="lg:col-span-3 p-6 sm:p-8">
              <article className="max-w-2xl space-y-6">
                <header className="border-b border-[var(--sp-border)] pb-5">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={cn(
                        'inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] border text-[11px] font-medium',
                        URGENCY_STYLES[activeWorkflow.urgency]
                      )}
                    >
                      <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                      {activeWorkflow.urgency} priority
                    </span>
                    <span className="text-[12px] text-[var(--sp-text-muted)]">Recovery Checklist</span>
                  </div>
                  <h2 className="text-[24px] font-semibold text-[var(--sp-text-primary)] tracking-[-0.02em] mt-2">
                    {activeWorkflow.title}
                  </h2>
                  <p className="text-[15px] text-[var(--sp-text-secondary)] mt-2 leading-relaxed">
                    {activeWorkflow.summary}
                  </p>
                </header>

                <ol className="space-y-3">
                  {activeWorkflow.steps.map((step, i) => {
                    const checked = Boolean(completedSteps[`${activeWorkflow.id}:${i}`]);
                    return (
                      <li key={i}>
                        <button
                          type="button"
                          onClick={() => toggleStep(activeWorkflow.id, i)}
                          aria-pressed={checked}
                          className={cn(
                            'w-full text-left flex items-start gap-3 p-3.5 rounded-[10px] border transition-colors cursor-pointer',
                            checked
                              ? 'bg-[var(--sp-low-bg)] border-[var(--sp-low-border)]'
                              : 'bg-[var(--sp-surface)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
                          )}
                        >
                          {checked ? (
                            <CheckSquare className="w-4 h-4 text-[var(--sp-low)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                          ) : (
                            <Square className="w-4 h-4 text-[var(--sp-text-muted)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                          )}
                          <div>
                            <div
                              className={cn(
                                'text-[14px] font-medium',
                                checked
                                  ? 'text-[var(--sp-low-text)] line-through'
                                  : 'text-[var(--sp-text-primary)]'
                              )}
                            >
                              {i + 1}. {step.title}
                            </div>
                            <p className="text-[13px] text-[var(--sp-text-secondary)] mt-1 leading-relaxed">
                              {step.detail}
                            </p>
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ol>
              </article>
            </ContentPanel>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-8 items-start">
          {/* Editorial index list */}
          <nav aria-label="Safety guide topics" className="lg:col-span-1">
            <div className="flex lg:flex-col gap-1 overflow-x-auto pb-2 lg:pb-0">
              {SAFETY_GUIDES.map((guide) => {
                const selected = guide.id === activeGuide.id;
                return (
                  <button
                    key={guide.id}
                    type="button"
                    onClick={() => setActiveGuideId(guide.id)}
                    className={cn(
                      'text-left px-3 py-2 rounded-[8px] text-[13px] font-medium transition-colors whitespace-nowrap lg:whitespace-normal cursor-pointer',
                      selected
                        ? 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)]'
                        : 'text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)]'
                    )}
                  >
                    {guide.title}
                  </button>
                );
              })}
            </div>
          </nav>

          {/* Editorial article body */}
          <ContentPanel className="lg:col-span-3 p-6 sm:p-8">
            <article className="max-w-2xl space-y-6">
              <header className="border-b border-[var(--sp-border)] pb-5">
                <p className="text-[12px] font-medium text-[var(--sp-text-muted)] uppercase tracking-[0.04em]">
                  Prevention Guide
                </p>
                <h2 className="text-[24px] font-semibold text-[var(--sp-text-primary)] tracking-[-0.02em] mt-1">
                  {activeGuide.title}
                </h2>
                <p className="text-[16px] text-[var(--sp-text-secondary)] mt-2.5 leading-relaxed">
                  {activeGuide.summary}
                </p>
              </header>

              <section>
                <h3 className="text-[16px] font-semibold text-[var(--sp-text-primary)] mb-2.5">
                  Common warning signs
                </h3>
                <ul className="space-y-2 text-[14px] text-[var(--sp-text-primary)] leading-relaxed list-disc pl-5">
                  {activeGuide.warningSigns.map((sign, i) => (
                    <li key={i}>{sign}</li>
                  ))}
                </ul>
              </section>

              <section className="pt-5 border-t border-[var(--sp-border)]">
                <h3 className="text-[16px] font-semibold text-[var(--sp-text-primary)] mb-2.5">
                  How to protect yourself
                </h3>
                <ul className="space-y-2 text-[14px] text-[var(--sp-text-primary)] leading-relaxed list-disc pl-5">
                  {activeGuide.howToProtect.map((tip, i) => (
                    <li key={i}>{tip}</li>
                  ))}
                </ul>
              </section>
            </article>
          </ContentPanel>
        </div>
      )}
    </motion.div>
  );
}
