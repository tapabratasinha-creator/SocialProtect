import React, { useState } from 'react';
import {
  ArrowLeft,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  HelpCircle,
  CheckCircle2,
  Bookmark,
  Download,
  Flag,
  ChevronDown,
  RotateCcw,
  Copy,
  LifeBuoy,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { ScanResult } from '../../types';
import {
  buildStructuredEvidence,
  formatDateTime,
  getExternalVerificationSummary,
  getInputTypeLabel,
  getRecommendedActions,
} from '../../services/presentation';
import {
  buildDownloadableReportText,
  getDisplayVerdict,
  normalizeThreatCategory,
} from '../../services/categories';
import { apiClient } from '../../services/api';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../ui/Card';
import { Button } from '../ui/Button';
import { Dialog } from '../ui/Dialog';
import { TextArea, Label } from '../ui/Input';
import { RiskIndicator, ConfidenceIndicator } from './Indicators';
import { EvidenceCard } from './EvidenceCard';
import { VerificationStatus } from './VerificationStatus';
import { useToast } from '../ui/Toast';

interface ScanResultViewProps {
  result: ScanResult;
  onScanAnother: () => void;
  onBack?: () => void;
  backLabel?: string;
  isSaved?: boolean;
  onSavedChange?: (saved: boolean) => void;
  onFeedbackUpdated?: (updated: ScanResult) => void;
  onOpenHelp?: () => void;
}

export function ScanResultView({
  result,
  onScanAnother,
  onBack,
  backLabel = 'Back to Overview',
  isSaved = false,
  onSavedChange,
  onFeedbackUpdated,
  onOpenHelp,
}: ScanResultViewProps) {
  const { notify } = useToast();
  const [saved, setSaved] = useState(isSaved);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [reportWrongOpen, setReportWrongOpen] = useState(false);
  const [wrongReason, setWrongReason] = useState('');
  const [submittingFeedback, setSubmittingFeedback] = useState(false);

  const verdictMeta = getDisplayVerdict(result.verdict, result.risk_score);
  const category = normalizeThreatCategory(result.scam_type);
  const evidenceItems = buildStructuredEvidence(result);
  const verification = getExternalVerificationSummary(result);
  const recommendations = getRecommendedActions(result);
  const redFlags = result.red_flags?.length ? result.red_flags : result.evidence?.slice(0, 4) || [];

  const bannerStyles = {
    critical: 'bg-[var(--sp-critical-bg)] border-[var(--sp-critical-border)] text-[var(--sp-critical-text)]',
    high: 'bg-[var(--sp-high-bg)] border-[var(--sp-high-border)] text-[var(--sp-high-text)]',
    warning: 'bg-[var(--sp-warning-bg)] border-[var(--sp-warning-border)] text-[var(--sp-warning-text)]',
    neutral: 'bg-[var(--sp-info-bg)] border-[var(--sp-info-border)] text-[var(--sp-info-text)]',
    low: 'bg-[var(--sp-low-bg)] border-[var(--sp-low-border)] text-[var(--sp-low-text)]',
  }[verdictMeta.tone];

  const VerdictIcon =
    verdictMeta.tone === 'low'
      ? ShieldCheck
      : verdictMeta.tone === 'warning'
      ? AlertTriangle
      : verdictMeta.tone === 'neutral'
      ? HelpCircle
      : ShieldAlert;

  const handleSaveCase = async () => {
    const next = !saved;
    setSaved(next);
    onSavedChange?.(next);
    if (next) {
      await apiClient.createIncident({
        title: `${verdictMeta.shortLabel} — ${category}`,
        category,
        severity:
          result.verdict === 'MALICIOUS' || result.verdict === 'SCAM'
            ? 'critical'
            : result.verdict === 'HIGH_RISK'
            ? 'high'
            : result.verdict === 'SUSPICIOUS'
            ? 'medium'
            : 'low',
        scan_id: result.scan_id,
        notes: result.summary || result.reason,
      });
      notify('Case saved to My Cases.', 'success');
    } else {
      notify('Removed from saved bookmark.', 'info');
    }
  };

  const handleDownloadReport = () => {
    const text = buildDownloadableReportText(result);
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `socialprotect-report-${result.scan_id}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    notify('Report downloaded.', 'success');
  };

  const handleCopyIndicator = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      notify(`Copied ${val}`, 'success');
    } catch {
      notify('Could not copy indicator.', 'error');
    }
  };

  const handleSubmitWrongFeedback = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmittingFeedback(true);
    try {
      const verdictGuess = result.risk_score >= 60 ? 'SAFE' : 'SCAM';
      const res = await apiClient.submitFeedback(result.scan_id, verdictGuess, wrongReason.trim());
      if (res?.community) {
        onFeedbackUpdated?.({ ...result, community: res.community });
      }
      setReportWrongOpen(false);
      setWrongReason('');
      notify('Feedback recorded — thank you for helping improve accuracy.', 'success');
    } catch {
      notify('Could not record feedback right now.', 'error');
    } finally {
      setSubmittingFeedback(false);
    }
  };

  const extractedIndicators = [
    ...result.upi_ids.map((v) => ({ label: 'UPI', value: v })),
    ...result.phone_numbers.map((v) => ({ label: 'Phone', value: v })),
    ...result.detected_urls.map((v) => ({ label: 'URL', value: v })),
    ...result.social_handles.map((v) => ({ label: 'Handle', value: v })),
  ];

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="space-y-5"
    >
      {onBack && (
        <Button variant="ghost" size="sm" onClick={onBack} icon={<ArrowLeft className="w-4 h-4" />} className="-ml-2">
          {backLabel}
        </Button>
      )}

      {/* Main Verdict Card */}
      <ContentPanel className="overflow-hidden">
        <div className="p-6 sm:p-8 text-center space-y-4">
          <div className={`inline-flex items-center gap-3 px-5 py-3 rounded-[14px] border ${bannerStyles}`}>
            <VerdictIcon className="w-8 h-8 flex-shrink-0" strokeWidth={2} aria-hidden="true" />
            <div className="text-left">
              <div className="text-[22px] sm:text-[26px] font-bold tracking-[-0.02em] leading-none">
                {verdictMeta.label}
              </div>
              <div className="text-[13px] font-medium mt-1 opacity-90">
                {verdictMeta.headlinePrefix} {category}
              </div>
            </div>
          </div>

          <p className="text-[15px] text-[var(--sp-text-secondary)] max-w-2xl mx-auto leading-relaxed">
            {result.summary || result.reason}
          </p>

          <p className="text-[12px] text-[var(--sp-text-muted)]">
            {getInputTypeLabel(result)} · {result.platform} · {formatDateTime(result.timestamp)}
            {result.language && result.language.code !== 'unknown' ? ` · ${result.language.label}` : ''}
            {typeof result.analysis_coverage === 'number' ? ` · Coverage ${result.analysis_coverage}%` : ''}
            {result.analysis_status ? ` · ${result.analysis_status === 'complete' ? 'Complete' : 'Partial'}` : ''}
          </p>

          {(result.verdict === 'INCONCLUSIVE' ||
            result.verdict === 'NO_THREAT_DETECTED' ||
            result.analysis_status === 'partial' ||
            (result.limitations && result.limitations.length > 0)) && (
            <div className="max-w-2xl mx-auto text-left rounded-[10px] border border-[var(--sp-info-border)] bg-[var(--sp-info-bg)] px-4 py-3 text-[12.5px] text-[var(--sp-info-text)] space-y-1">
              <div className="font-semibold">
                {result.verdict === 'NO_THREAT_DETECTED'
                  ? 'Important disclaimer — does not certify authenticity'
                  : 'Limitations & uncertainty'}
              </div>
              <ul className="list-disc pl-4 space-y-0.5 opacity-95">
                {(result.limitations?.length
                  ? result.limitations
                  : ['No threat detected does NOT certify the sender, link, or transaction as authentic.']
                )
                  .slice(0, 4)
                  .map((lim, i) => (
                    <li key={i}>{lim}</li>
                  ))}
              </ul>
            </div>
          )}
        </div>

        {/* 2-Column Key Red Flags & Recommended Actions */}
        <div className="px-5 sm:px-7 pb-6 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="rounded-[12px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] p-5 space-y-3">
            <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">Key Red Flags</h3>
            {redFlags.length > 0 ? (
              <ul className="space-y-2.5">
                {redFlags.slice(0, 6).map((flag, idx) => (
                  <li key={idx} className="flex items-start gap-2.5 text-[13.5px] text-[var(--sp-text-primary)]">
                    <ShieldAlert className="w-4 h-4 text-[var(--sp-high)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                    <span className="leading-snug">{flag}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-[13px] text-[var(--sp-text-secondary)]">
                No strong warning signs were isolated. Absence of detected indicators does not guarantee safety.
              </p>
            )}
          </div>

          <div className="rounded-[12px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] p-5 space-y-3">
            <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">Recommended Actions</h3>
            <ul className="space-y-2.5">
              {recommendations.map((action, idx) => (
                <li key={idx} className="flex items-start gap-2.5 text-[13.5px] text-[var(--sp-text-primary)]">
                  <CheckCircle2 className="w-4 h-4 text-[var(--sp-low)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                  <span className="leading-snug">{action}</span>
                </li>
              ))}
            </ul>
            {(result.risk_score >= 60) && onOpenHelp && (
              <div className="pt-2">
                <Button variant="link" size="sm" onClick={onOpenHelp} icon={<LifeBuoy className="w-3.5 h-3.5" />}>
                  Already sent money or shared an OTP? Get Help →
                </Button>
              </div>
            )}
          </div>
        </div>

        {/* Action bar matching reference */}
        <div className="px-5 sm:px-7 py-4 bg-[var(--sp-bg-app)] border-t border-[var(--sp-border)] flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant={saved ? 'secondary' : 'outline'}
              size="sm"
              onClick={handleSaveCase}
              icon={<Bookmark className="w-3.5 h-3.5" />}
            >
              {saved ? 'Saved' : 'Save Case'}
            </Button>
            <Button variant="outline" size="sm" onClick={handleDownloadReport} icon={<Download className="w-3.5 h-3.5" />}>
              Download Report
            </Button>
            <Button variant="outline" size="sm" onClick={() => setReportWrongOpen(true)} icon={<Flag className="w-3.5 h-3.5" />}>
              Report Incorrect
            </Button>
          </div>
          <Button variant="primary" size="sm" onClick={onScanAnother} icon={<RotateCcw className="w-3.5 h-3.5" />}>
            New Investigation
          </Button>
        </div>
      </ContentPanel>

      {/* Expandable Technical & Intelligence Details (collapsed by default) */}
      <ContentPanel>
        <button
          type="button"
          onClick={() => setDetailsOpen((o) => !o)}
          aria-expanded={detailsOpen}
          className="w-full px-5 py-4 flex items-center justify-between text-left cursor-pointer hover:bg-[var(--sp-bg-app)] rounded-[12px] transition-colors"
        >
          <div>
            <div className="text-[14px] font-semibold text-[var(--sp-text-primary)]">
              Investigation details &amp; technical evidence
            </div>
            <div className="text-[12px] text-[var(--sp-text-muted)]">
              Case ID {result.scan_id} · Risk score {result.risk_score}/100 · Confidence {result.confidence}%
              {typeof result.analysis_coverage === 'number' ? ` · Coverage ${result.analysis_coverage}%` : ''}
              {result.engine_version ? ` · Engine v${result.engine_version}` : ''}
            </div>
          </div>
          <ChevronDown
            className={`w-4 h-4 text-[var(--sp-text-secondary)] transition-transform duration-150 ${detailsOpen ? 'rotate-180' : ''}`}
            aria-hidden="true"
          />
        </button>

        {detailsOpen && (
          <div className="px-5 pb-6 pt-4 border-t border-[var(--sp-border)] space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-6 max-w-xl">
              <RiskIndicator score={result.risk_score} verdict={result.verdict} />
              <ConfidenceIndicator confidence={result.confidence} />
            </div>

            <VerificationStatus
              state={verification.state}
              title={verification.title}
              description={verification.description}
            />

            {extractedIndicators.length > 0 && (
              <div>
                <h4 className="text-[13px] font-semibold text-[var(--sp-text-primary)] mb-2">
                  Indicators examined (click to copy)
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {extractedIndicators.map((ind, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => handleCopyIndicator(ind.value)}
                      className="px-3 py-2 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] hover:border-[var(--sp-border-strong)] flex items-center justify-between gap-2 text-left cursor-pointer"
                    >
                      <span className="font-mono-meta text-[12px] text-[var(--sp-text-primary)] truncate">
                        {ind.value}
                      </span>
                      <span className="inline-flex items-center gap-1 text-[10.5px] font-mono-meta text-[var(--sp-brand)] flex-shrink-0">
                        {ind.label}
                        <Copy className="w-3 h-3" aria-hidden="true" />
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {evidenceItems.length > 0 && (
              <div>
                <h4 className="text-[13px] font-semibold text-[var(--sp-text-primary)] mb-2">
                  Evidence provenance breakdown
                </h4>
                <div className="rounded-[10px] border border-[var(--sp-border)] px-4 divide-y divide-[var(--sp-border)]">
                  {evidenceItems.map((ev, i) => (
                    <EvidenceCard key={i} item={ev} />
                  ))}
                </div>
              </div>
            )}

            {result.rule_hits && result.rule_hits.length > 0 && (
              <div>
                <h4 className="text-[13px] font-semibold text-[var(--sp-text-primary)] mb-2">
                  Detection rules matched
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[12px]">
                  {result.rule_hits.map((rh) => (
                    <div key={rh.rule_id} className="p-3 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)]">
                      <div className="font-mono-meta text-[var(--sp-brand)]">{rh.rule_id} v{rh.version}</div>
                      <div className="font-medium text-[var(--sp-text-primary)] mt-0.5">{rh.title}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.security_flags?.redactions_applied?.length ? (
              <p className="text-[12px] text-[var(--sp-text-muted)]">
                Privacy protection redacted: {result.security_flags.redactions_applied.join(', ')}.
              </p>
            ) : null}

            {result.evasion_signals && result.evasion_signals.length > 0 && (
              <div>
                <h4 className="text-[13px] font-semibold text-[var(--sp-text-primary)] mb-2">
                  Adversarial obfuscation / evasion signals
                </h4>
                <ul className="rounded-[8px] border border-[var(--sp-warning-border)] bg-[var(--sp-warning-bg)] px-4 py-3 text-[12.5px] text-[var(--sp-warning-text)] space-y-1 list-disc pl-7">
                  {result.evasion_signals.map((sig, idx) => (
                    <li key={idx}>{sig}</li>
                  ))}
                </ul>
              </div>
            )}

            {result.qr_analysis && result.qr_analysis.upi_uris?.length > 0 && (
              <div>
                <h4 className="text-[13px] font-semibold text-[var(--sp-text-primary)] mb-2">
                  Decoded UPI / QR payment URI(s)
                </h4>
                <div className="space-y-2 text-[12px]">
                  {result.qr_analysis.upi_uris.map((u, idx) => (
                    <div key={idx} className="p-3 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] space-y-1">
                      <div className="font-mono-meta text-[var(--sp-brand)] break-all">{u.payee_vpa || u.uri}</div>
                      {u.amount && (
                        <div className="text-[var(--sp-text-secondary)]">
                          Pre-filled amount: <strong>{u.currency} {u.amount}</strong> {u.note ? `· Note: "${u.note}"` : ''}
                        </div>
                      )}
                      {u.flags.map((f, fi) => (
                        <div key={fi} className="text-[var(--sp-high-text)]">• {f}</div>
                      ))}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.file_analysis && (
              <div>
                <h4 className="text-[13px] font-semibold text-[var(--sp-text-primary)] mb-2">
                  Static file / APK inspection (never executed)
                </h4>
                <div className="p-3.5 rounded-[8px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] space-y-2 text-[12px]">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div>
                      <span className="text-[var(--sp-text-muted)]">File:</span>{' '}
                      <span className="font-medium text-[var(--sp-text-primary)]">{result.file_analysis.filename}</span>
                    </div>
                    <div>
                      <span className="text-[var(--sp-text-muted)]">Detected type:</span>{' '}
                      <span className="font-mono-meta text-[var(--sp-text-primary)]">{result.file_analysis.detected_magic}</span>
                    </div>
                    <div className="sm:col-span-2">
                      <span className="text-[var(--sp-text-muted)]">SHA-256:</span>{' '}
                      <span className="font-mono-meta break-all text-[var(--sp-text-primary)]">{result.file_analysis.sha256}</span>
                    </div>
                  </div>
                  {result.file_analysis.signature_hits?.length > 0 && (
                    <div>
                      <div className="font-semibold text-[var(--sp-text-primary)] mt-1">Signature hits</div>
                      <ul className="list-disc pl-5 text-[var(--sp-high-text)]">
                        {result.file_analysis.signature_hits.map((h) => (
                          <li key={h.rule_id}>{h.rule_id}: {h.label} ({h.severity})</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {result.file_analysis.apk_analysis?.dangerous_permissions?.length ? (
                    <div>
                      <div className="font-semibold text-[var(--sp-text-primary)] mt-1">High-risk Android permissions</div>
                      <ul className="list-disc pl-5 text-[var(--sp-high-text)] space-y-0.5">
                        {result.file_analysis.apk_analysis.dangerous_permissions.map((p) => (
                          <li key={p.permission}>
                            <span className="font-mono-meta">{p.permission}</span> ({p.severity}) — {p.reason}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                  <p className="text-[var(--sp-text-muted)] italic">{result.file_analysis.sandbox_note}</p>
                </div>
              </div>
            )}

            <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[12px] pt-3 border-t border-[var(--sp-border)]">
              <div>
                <dt className="text-[var(--sp-text-muted)]">Case ID</dt>
                <dd className="font-mono-meta text-[var(--sp-text-primary)] mt-0.5">{result.scan_id}</dd>
              </div>
              <div>
                <dt className="text-[var(--sp-text-muted)]">Analysis status</dt>
                <dd className="text-[var(--sp-text-primary)] mt-0.5 capitalize">{result.analysis_status || 'unknown'}</dd>
              </div>
              <div>
                <dt className="text-[var(--sp-text-muted)]">Coverage</dt>
                <dd className="text-[var(--sp-text-primary)] mt-0.5">{typeof result.analysis_coverage === 'number' ? `${result.analysis_coverage}%` : '—'}</dd>
              </div>
              <div>
                <dt className="text-[var(--sp-text-muted)]">Engine</dt>
                <dd className="font-mono-meta text-[var(--sp-text-primary)] mt-0.5">{result.engine_version || 'legacy'}</dd>
              </div>
            </dl>
          </div>
        )}
      </ContentPanel>

      {/* Report Incorrect dialog */}
      <Dialog
        open={reportWrongOpen}
        onClose={() => setReportWrongOpen(false)}
        title="Report an incorrect assessment"
        description="Tell us why this verdict seems inaccurate. Avoid pasting OTPs, PINs, or passwords."
        maxWidth="sm"
      >
        <form onSubmit={handleSubmitWrongFeedback} className="space-y-4">
          <div>
            <Label htmlFor="sp-wrong-reason">Notes (optional)</Label>
            <TextArea
              id="sp-wrong-reason"
              rows={3}
              value={wrongReason}
              onChange={(e) => setWrongReason(e.target.value)}
              placeholder="e.g., This was a verified message from my bank branch…"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => setReportWrongOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={submittingFeedback}>
              Submit feedback
            </Button>
          </div>
        </form>
      </Dialog>
    </motion.div>
  );
}
