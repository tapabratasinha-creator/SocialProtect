import React from 'react';
import { ShieldCheck, AlertTriangle, AlertOctagon, ShieldAlert, HelpCircle } from 'lucide-react';
import { cn } from '../../lib/utils';
import { ThreatVerdict } from '../../types';

export function getSeverityMeta(verdict: ThreatVerdict) {
  switch (verdict) {
    case 'MALICIOUS':
    case 'SCAM':
      return {
        label: 'Malicious',
        shortLabel: 'Malicious',
        tone: 'critical' as const,
        icon: AlertOctagon,
        className:
          'bg-[var(--sp-critical-bg)] text-[var(--sp-critical-text)] border-[var(--sp-critical-border)]',
        barColor: 'bg-[var(--sp-critical)]',
      };
    case 'HIGH_RISK':
      return {
        label: 'High Risk',
        shortLabel: 'High Risk',
        tone: 'high' as const,
        icon: ShieldAlert,
        className: 'bg-[var(--sp-high-bg)] text-[var(--sp-high-text)] border-[var(--sp-high-border)]',
        barColor: 'bg-[var(--sp-high)]',
      };
    case 'SUSPICIOUS':
      return {
        label: 'Suspicious',
        shortLabel: 'Suspicious',
        tone: 'warning' as const,
        icon: AlertTriangle,
        className:
          'bg-[var(--sp-warning-bg)] text-[var(--sp-warning-text)] border-[var(--sp-warning-border)]',
        barColor: 'bg-[var(--sp-warning)]',
      };
    case 'NO_THREAT_DETECTED':
    case 'LOW_RISK':
    case 'SAFE':
      return {
        label: 'No Threat Detected',
        shortLabel: 'No Threat Detected',
        tone: 'low' as const,
        icon: ShieldCheck,
        className: 'bg-[var(--sp-low-bg)] text-[var(--sp-low-text)] border-[var(--sp-low-border)]',
        barColor: 'bg-[var(--sp-low)]',
      };
    default:
      return {
        label: 'Inconclusive',
        shortLabel: 'Inconclusive',
        tone: 'neutral' as const,
        icon: HelpCircle,
        className: 'bg-[var(--sp-info-bg)] text-[var(--sp-info-text)] border-[var(--sp-info-border)]',
        barColor: 'bg-[var(--sp-info)]',
      };
  }
}

export function RiskBadge({
  verdict,
  className,
  showIcon = true,
}: {
  verdict: ThreatVerdict;
  className?: string;
  showIcon?: boolean;
}) {
  const meta = getSeverityMeta(verdict);
  const Icon = meta.icon;

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 text-[12px] font-medium px-2.5 py-0.5 rounded-[6px] border whitespace-nowrap',
        meta.className,
        className
      )}
    >
      {showIcon && <Icon className="w-3.5 h-3.5 flex-shrink-0" strokeWidth={1.85} aria-hidden="true" />}
      <span>{meta.label}</span>
    </span>
  );
}
