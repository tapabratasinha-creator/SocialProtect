import React from 'react';
import { cn } from '../../lib/utils';
import { VerificationStatus, ThreatVerdict } from '../../types';

export type BadgeVariant = 'neutral' | 'brand' | 'low' | 'warning' | 'high' | 'critical';

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  status?: VerificationStatus | ThreatVerdict;
  dot?: boolean;
}

const STATUS_MAP: Record<string, { variant: BadgeVariant; label: string }> = {
  VERIFIED_FRAUD: { variant: 'critical', label: 'Matched flagged record' },
  SCAM: { variant: 'critical', label: 'Critical risk' },
  HIGH_RISK: { variant: 'high', label: 'High risk' },
  REPORTED: { variant: 'warning', label: 'Community reported' },
  SUSPICIOUS: { variant: 'warning', label: 'Suspicious' },
  UNVERIFIED: { variant: 'neutral', label: 'Unverified' },
  LOW_RISK: { variant: 'low', label: 'Low risk' },
  SAFE: { variant: 'low', label: 'Low risk' },
};

export function Badge({ className, variant, status, dot = false, children, ...props }: BadgeProps) {
  const mapped = status ? STATUS_MAP[status] : undefined;
  const resolvedVariant: BadgeVariant = variant || mapped?.variant || 'neutral';
  const label = children ?? mapped?.label ?? status ?? '';

  const styles: Record<BadgeVariant, string> = {
    neutral: 'bg-[var(--sp-info-bg)] text-[var(--sp-info-text)] border-[var(--sp-info-border)]',
    brand: 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] border-[var(--sp-brand-border)]',
    low: 'bg-[var(--sp-low-bg)] text-[var(--sp-low-text)] border-[var(--sp-low-border)]',
    warning: 'bg-[var(--sp-warning-bg)] text-[var(--sp-warning-text)] border-[var(--sp-warning-border)]',
    high: 'bg-[var(--sp-high-bg)] text-[var(--sp-high-text)] border-[var(--sp-high-border)]',
    critical: 'bg-[var(--sp-critical-bg)] text-[var(--sp-critical-text)] border-[var(--sp-critical-border)]',
  };

  const dots: Record<BadgeVariant, string> = {
    neutral: 'bg-[var(--sp-info)]',
    brand: 'bg-[var(--sp-brand)]',
    low: 'bg-[var(--sp-low)]',
    warning: 'bg-[var(--sp-warning)]',
    high: 'bg-[var(--sp-high)]',
    critical: 'bg-[var(--sp-critical)]',
  };

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 text-[12px] font-medium px-2 py-0.5 rounded-[6px] border whitespace-nowrap',
        styles[resolvedVariant],
        className
      )}
      {...props}
    >
      {dot && <span className={cn('w-1.5 h-1.5 rounded-full flex-shrink-0', dots[resolvedVariant])} aria-hidden="true" />}
      {label}
    </span>
  );
}
