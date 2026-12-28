import React, { useEffect, useState } from 'react';
import {
  MessageSquare,
  Link2,
  CreditCard,
  Phone,
  UserCircle,
  MoreHorizontal,
  ArrowRight,
  Upload,
  AlertTriangle,
  Lock,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { ContentPanel } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Label, TextArea, TextInput, Select, FieldError, HelperText } from '../components/ui/Input';
import { Checkbox, Switch } from '../components/ui/Controls';
import { FileUpload } from '../components/sp/FileUpload';
import { AnalysisStatus } from '../components/sp/AnalysisStatus';
import { ScanResultView } from '../components/sp/ScanResultView';
import { ErrorState } from '../components/sp/States';
import { apiClient } from '../services/api';
import { ScanResult } from '../types';
import { QuickScanKind } from './OverviewScreen';

interface ScanScreenProps {
  backendOnline: boolean;
  initialKind?: QuickScanKind;
  initialText?: string;
  onScanCompleted: (result: ScanResult) => void;
  onSavedCaseChange?: (scanId: string, saved: boolean) => void;
  onOpenHelp: () => void;
}

const INPUT_CARDS: {
  id: QuickScanKind;
  title: string;
  description: string;
  icon: React.ReactNode;
  tint: string;
}[] = [
  {
    id: 'message',
    title: 'Message Analysis',
    description: 'Check suspicious WhatsApp, Telegram, or SMS messages.',
    icon: <MessageSquare className="w-5 h-5" />,
    tint: 'bg-[#EFF6FF] text-[#1D4ED8]',
  },
  {
    id: 'url',
    title: 'Link Inspection',
    description: 'Check if a website link shows phishing or risk cues.',
    icon: <Link2 className="w-5 h-5" />,
    tint: 'bg-[#EEF2FF] text-[#4F46E5]',
  },
  {
    id: 'payment',
    title: 'UPI / Payment',
    description: 'Check UPI IDs, payment requests, or refund claims.',
    icon: <CreditCard className="w-5 h-5" />,
    tint: 'bg-[#FFFBEB] text-[#B45309]',
  },
  {
    id: 'phone',
    title: 'Phone Verification',
    description: 'Check suspicious phone numbers and context.',
    icon: <Phone className="w-5 h-5" />,
    tint: 'bg-[#FEF2F2] text-[#B91C1C]',
  },
  {
    id: 'social',
    title: 'Social Profile',
    description: 'Analyze social handles, pitches, or impersonation.',
    icon: <UserCircle className="w-5 h-5" />,
    tint: 'bg-[#E0F2FE] text-[#0284C7]',
  },
  {
    id: 'other',
    title: 'Email / File / APK / Other',
    description: 'Check emails, headers, screenshots, PDFs, or suspicious .apk files.',
    icon: <MoreHorizontal className="w-5 h-5" />,
    tint: 'bg-[#F1F5F9] text-[#475569]',
  },
];

const EXAMPLES: Record<QuickScanKind, { label: string; platform: string; value: string; extra?: string }> = {
  message: {
    label: 'Load example task scam',
    platform: 'Telegram',
    value:
      'Work from home: earn Rs. 3,000–5,000 daily liking YouTube videos. Refundable registration deposit of Rs. 999 required to activate your ID. Only 3 slots left. Pay UPI: earnquick99@okaxis.',
  },
  url: {
    label: 'Load example suspicious link',
    platform: 'SMS',
    value: 'https://sbi-card-verify.net/login',
    extra: 'Received via SMS claiming my bank card KYC expires tonight.',
  },
  payment: {
    label: 'Load example payment request',
    platform: 'WhatsApp',
    value: 'customs_clearance_fee@okicici',
    extra: 'Asked for Rs. 1,450 clearance fee to release an international parcel.',
  },
  phone: {
    label: 'Load example caller report',
    platform: 'SMS',
    value: '+919876543210',
    extra: 'Caller claimed to be from customs and threatened legal action unless paid today.',
  },
  social: {
    label: 'Load example social pitch',
    platform: 'Instagram',
    value: '@vip_profit_trader_admin — Guaranteed 10x crypto profit in 24 hours, zero risk. Send to crypto_signals_vip@ybl.',
  },
  other: {
    label: 'Load example phishing email',
    platform: 'Email',
    value: 'Urgent KYC update from sbi-support-help@gmail.com. Visit https://sbi-card-verify.net/login immediately.',
    extra: 'From: SBI Support <sbi-support-help@gmail.com>\nReply-To: collect@evil-domain.xyz\nAuthentication-Results: spf=fail dmarc=fail',
  },
};

export function ScanScreen({
  backendOnline,
  initialKind = 'message',
  initialText = '',
  onScanCompleted,
  onSavedCaseChange,
  onOpenHelp,
}: ScanScreenProps) {
  const [kind, setKind] = useState<QuickScanKind>(initialKind);
  const [platform, setPlatform] = useState('WhatsApp');
  const [primaryValue, setPrimaryValue] = useState(initialText);
  const [contextNote, setContextNote] = useState('');
  const [showUpload, setShowUpload] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [staticFile, setStaticFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [saveContent, setSaveContent] = useState(false);
  const [familyAlert, setFamilyAlert] = useState(false);

  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isAnalysing, setIsAnalysing] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);

  useEffect(() => {
    setKind(initialKind);
    if (initialText) setPrimaryValue(initialText);
  }, [initialKind, initialText]);

  const handleSelectFile = (picked: File) => {
    setFileError(null);
    if (!['image/png', 'image/jpeg', 'image/jpg', 'image/webp'].includes(picked.type)) {
      setFileError('Please choose a PNG, JPG, or WEBP image.');
      return;
    }
    if (picked.size === 0) {
      setFileError('The selected file is empty.');
      return;
    }
    if (picked.size > 8 * 1024 * 1024) {
      setFileError('File size exceeds the 8 MB maximum.');
      return;
    }
    setStaticFile(null);
    setFile(picked);
    const reader = new FileReader();
    reader.onload = (ev) => setPreviewUrl(typeof ev.target?.result === 'string' ? ev.target.result : null);
    reader.readAsDataURL(picked);
  };

  const handleRemoveFile = () => {
    setFile(null);
    setStaticFile(null);
    setPreviewUrl(null);
    setFileError(null);
  };

  const handleLoadExample = () => {
    const ex = EXAMPLES[kind];
    setPlatform(ex.platform);
    setPrimaryValue(ex.value);
    setContextNote(ex.extra || '');
    setValidationError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);
    setSubmitError(null);

    const trimmed = primaryValue.trim();
    const note = contextNote.trim();

    if (!trimmed && !file && !staticFile) {
      setValidationError('Enter suspicious content, a link, an identifier, upload a screenshot, or select a file/APK.');
      return;
    }

    if (staticFile) {
      setIsAnalysing(true);
      setResult(null);
      try {
        const scanResult = await apiClient.scanFileStatic(staticFile, [trimmed, note].filter(Boolean).join('\n'));
        setResult(scanResult);
        onScanCompleted(scanResult);
      } catch (err: any) {
        setSubmitError(err?.message || 'Unable to inspect file right now.');
      } finally {
        setIsAnalysing(false);
      }
      return;
    }

    if (kind === 'url' && trimmed) {
      const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
      try {
        const parsed = new URL(candidate);
        if (!parsed.hostname || !parsed.hostname.includes('.')) {
          setValidationError('Enter a valid website domain (e.g., https://example.com).');
          return;
        }
      } catch {
        setValidationError('Enter a valid website URL.');
        return;
      }
    }

    const payloadText = kind === 'url' && trimmed && !/^https?:\/\//i.test(trimmed)
      ? `https://${trimmed}${note ? `\n${note}` : ''}`
      : note && kind !== 'other'
      ? `${trimmed}\n${note}`
      : trimmed;

    const formData = new FormData();
    formData.append('social_text', payloadText);
    formData.append('platform', platform);
    formData.append('family_alert', familyAlert ? 'true' : 'false');
    formData.append('save_content', saveContent ? 'true' : 'false');
    if (kind === 'other' && note) {
      formData.append('email_headers', note);
    }
    if (file) {
      formData.append('image', file);
    }

    setIsAnalysing(true);
    setResult(null);
    try {
      const scanResult = await apiClient.scan(formData);
      setResult(scanResult);
      onScanCompleted(scanResult);
    } catch (err: any) {
      setSubmitError(err?.message || 'Unable to complete the check right now.');
    } finally {
      setIsAnalysing(false);
    }
  };

  if (result) {
    return (
      <ScanResultView
        result={result}
        onScanAnother={() => {
          setResult(null);
          setPrimaryValue('');
          setContextNote('');
          handleRemoveFile();
          setValidationError(null);
          setSubmitError(null);
        }}
        onSavedChange={(saved) => onSavedCaseChange?.(result.scan_id, saved)}
        onOpenHelp={onOpenHelp}
      />
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="space-y-6"
    >
      <div>
        <h1 className="text-[26px] sm:text-[30px] font-bold tracking-[-0.025em] text-[var(--sp-text-primary)] leading-tight">
          Check for Scams
        </h1>
        <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1">
          Analyze any suspicious content and get a clear, evidence-backed risk assessment.
        </p>
      </div>

      {isAnalysing ? (
        <AnalysisStatus
          hasImage={Boolean(file)}
          hasUrl={kind === 'url' || /https?:\/\/|www\./i.test(primaryValue)}
          backendOnline={backendOnline}
        />
      ) : (
        <ContentPanel className="p-5 sm:p-7 space-y-6">
          {/* 3×2 Input Type Cards matching reference */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5" role="radiogroup" aria-label="What do you want to check?">
            {INPUT_CARDS.map((card) => {
              const selected = kind === card.id;
              return (
                <button
                  key={card.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => {
                    setKind(card.id);
                    setValidationError(null);
                    setSubmitError(null);
                  }}
                  className={`p-4 rounded-[12px] text-left transition-all cursor-pointer border ${
                    selected
                      ? 'border-[var(--sp-brand)] bg-[var(--sp-brand-subtle)]/50 ring-1 ring-[var(--sp-brand)]'
                      : 'border-[var(--sp-border)] bg-[var(--sp-bg-surface)] hover:border-[var(--sp-border-strong)] hover:bg-[var(--sp-bg-app)]'
                  }`}
                >
                  <span className={`w-9 h-9 rounded-[9px] flex items-center justify-center mb-3 ${card.tint}`}>
                    {card.icon}
                  </span>
                  <div className="text-[14px] font-semibold text-[var(--sp-text-primary)]">{card.title}</div>
                  <p className="text-[12.5px] text-[var(--sp-text-secondary)] mt-1 leading-snug">
                    {card.description}
                  </p>
                </button>
              );
            })}
          </div>

          <form onSubmit={handleSubmit} noValidate className="space-y-4 pt-2 border-t border-[var(--sp-border)]">
            {kind === 'payment' && (
              <div className="flex items-start gap-2.5 p-3 rounded-[10px] bg-[var(--sp-warning-bg)] border border-[var(--sp-warning-border)] text-[12.5px] text-[var(--sp-warning-text)]">
                <AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" aria-hidden="true" />
                <span>
                  Never share OTPs, UPI PINs, passwords, CVV codes, or full card numbers. Only enter the UPI ID or payment request description.
                </span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
              <div>
                <Label htmlFor="sp-platform">Where did this come from?</Label>
                <Select id="sp-platform" value={platform} onChange={(e) => setPlatform(e.target.value)}>
                  <option value="WhatsApp">WhatsApp</option>
                  <option value="Telegram">Telegram</option>
                  <option value="Instagram">Instagram</option>
                  <option value="SMS">SMS / Text message</option>
                  <option value="Email">Email</option>
                  <option value="Facebook">Facebook</option>
                  <option value="X">X (Twitter)</option>
                  <option value="Website">Website</option>
                  <option value="Other">Other</option>
                </Select>
              </div>
              <div className="flex sm:justify-end">
                <Button variant="link" size="sm" onClick={handleLoadExample}>
                  {EXAMPLES[kind].label}
                </Button>
              </div>
            </div>

            {kind === 'url' ? (
              <div className="space-y-3">
                <div>
                  <Label htmlFor="sp-url">Website URL</Label>
                  <TextInput
                    id="sp-url"
                    type="url"
                    value={primaryValue}
                    hasError={Boolean(validationError)}
                    onChange={(e) => {
                      setPrimaryValue(e.target.value);
                      if (validationError) setValidationError(null);
                    }}
                    placeholder="https://example.com/login"
                    className="font-mono-meta text-[13px]"
                  />
                  <HelperText>Checked safely without accessing private or internal networks.</HelperText>
                </div>
                <div>
                  <Label htmlFor="sp-url-note">Context (optional)</Label>
                  <TextInput
                    id="sp-url-note"
                    value={contextNote}
                    onChange={(e) => setContextNote(e.target.value)}
                    placeholder="e.g., Received in SMS claiming my account expires today"
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div>
                  <Label htmlFor="sp-main-input">
                    {kind === 'payment'
                      ? 'UPI ID or payment request details'
                      : kind === 'phone'
                      ? 'Suspicious phone number'
                      : kind === 'social'
                      ? 'Social profile handle, link, or bio'
                      : kind === 'other'
                      ? 'Email body, message, or description'
                      : 'Suspicious message or conversation'}
                  </Label>
                  <TextArea
                    id="sp-main-input"
                    rows={4}
                    maxLength={15000}
                    value={primaryValue}
                    hasError={Boolean(validationError)}
                    onChange={(e) => {
                      setPrimaryValue(e.target.value);
                      if (validationError) setValidationError(null);
                    }}
                    placeholder={
                      kind === 'payment'
                        ? 'e.g., name@bank or describe the payment request…'
                        : kind === 'phone'
                        ? 'e.g., +919876543210'
                        : 'Paste the suspicious message here… e.g., “Earn ₹5,000 daily liking videos…”'
                    }
                  />
                </div>

                {(kind === 'other' || kind === 'payment' || kind === 'phone') && (
                  <div>
                    <Label htmlFor="sp-extra">
                      {kind === 'other' ? 'Optional email headers (SPF / DKIM / DMARC)' : 'Additional context (optional)'}
                    </Label>
                    <TextArea
                      id="sp-extra"
                      rows={2}
                      value={contextNote}
                      onChange={(e) => setContextNote(e.target.value)}
                      placeholder={
                        kind === 'other'
                          ? 'From: ... Reply-To: ... Authentication-Results: spf=fail dmarc=fail'
                          : 'Briefly explain what happened or what they asked you to do.'
                      }
                      className={kind === 'other' ? 'font-mono-meta text-[12px]' : undefined}
                    />
                  </div>
                )}

                {kind === 'other' && (
                  <div className="p-3.5 rounded-[10px] border border-[var(--sp-border)] bg-[var(--sp-bg-app)] space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-[13px] font-semibold text-[var(--sp-text-primary)]">
                          Static file or Android APK inspection (optional)
                        </div>
                        <p className="text-[12px] text-[var(--sp-text-secondary)]">
                          Checks SHA-256 hash, file signature, double extensions, and APK manifest permissions without ever executing the file (max 8 MB).
                        </p>
                      </div>
                      <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[8px] border border-[var(--sp-border-strong)] bg-[var(--sp-bg-surface)] text-[12.5px] font-medium text-[var(--sp-text-primary)] cursor-pointer hover:bg-[var(--sp-bg-secondary)]">
                        <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{staticFile ? 'Replace file' : 'Choose file / .apk'}</span>
                        <input
                          type="file"
                          className="sr-only"
                          accept=".apk,.pdf,.txt,.eml,.zip,.doc,.docx,.exe"
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            if (!f) return;
                            if (f.size === 0 || f.size > 8 * 1024 * 1024) {
                              setFileError('File must be between 1 byte and 8 MB.');
                              return;
                            }
                            setFileError(null);
                            setFile(null);
                            setPreviewUrl(null);
                            setStaticFile(f);
                          }}
                        />
                      </label>
                    </div>
                    {staticFile && (
                      <div className="flex items-center justify-between text-[12px] bg-[var(--sp-bg-surface)] px-3 py-2 rounded-[8px] border border-[var(--sp-border)]">
                        <span className="font-mono-meta truncate text-[var(--sp-text-primary)]">
                          {staticFile.name} ({Math.max(1, Math.round(staticFile.size / 1024))} KB)
                        </span>
                        <button
                          type="button"
                          onClick={() => setStaticFile(null)}
                          className="text-[var(--sp-critical-text)] font-medium hover:underline cursor-pointer ml-3"
                        >
                          Remove
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {(showUpload || file) && (
              <div className="pt-1">
                <FileUpload
                  file={file}
                  previewUrl={previewUrl}
                  onSelectFile={handleSelectFile}
                  onRemoveFile={handleRemoveFile}
                  error={fileError}
                />
              </div>
            )}

            {validationError && <FieldError>{validationError}</FieldError>}
            {submitError && <ErrorState title="Could not complete check" message={submitError} />}

            {/* Privacy & consent */}
            <div className="pt-3 border-t border-[var(--sp-border)] space-y-3">
              <Switch
                id="sp-fam-toggle"
                checked={familyAlert}
                onChange={setFamilyAlert}
                label="Alert trusted contact if Critical Risk"
                description="Triggers only when risk score is 80+ and delivery is configured on the server."
              />
              <Checkbox
                id="sp-save-consent"
                checked={saveContent}
                onChange={(e) => setSaveContent(e.target.checked)}
                label="Save a redacted summary in case history (OTPs, PINs, passwords, and card numbers are redacted before storage)."
              />
            </div>

            {/* Action bar matching reference */}
            <div className="pt-2 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <Button
                  variant="outline"
                  size="md"
                  onClick={() => setShowUpload((s) => !s)}
                  icon={<Upload className="w-4 h-4" />}
                >
                  {file ? 'Screenshot attached' : 'Upload screenshot'}
                </Button>
                <span className="hidden sm:inline-flex items-center gap-1.5 text-[12px] text-[var(--sp-text-muted)]">
                  <Lock className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{backendOnline ? 'Backend checks active' : 'Offline pattern mode'}</span>
                </span>
              </div>

              <Button type="submit" variant="primary" size="lg" icon={<ArrowRight className="w-4 h-4" />}>
                Analyze Now
              </Button>
            </div>
          </form>
        </ContentPanel>
      )}
    </motion.div>
  );
}
