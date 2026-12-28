import React from 'react';
import { cn } from '../../lib/utils';
import { ThreatVerdict } from '../../types';
import { getSeverityMeta } from './RiskBadge';

export type EvidenceSourceType =
  | 'observed'
  | 'ai'
  | 'external'
  | 'community'
  | 'reference'
  | 'unverified';

const SOURCE_LABELS: Record<EvidenceSourceType, { label: string; className: string }> = {
  observed: {
    label: 'Observed in content',
    className: 'bg-[var(--sp-info-bg)] text-[var(--sp-info-text)] border-[var(--sp-info-border)]',
  },
  ai: {
    label: 'AI interpretation',
    className: 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] border-[var(--sp-brand-border)]',
  },
  external: {
    label: 'External check',
    className: 'bg-[var(--sp-low-bg)] text-[var(--sp-low-text)] border-[var(--sp-low-border)]',
  },
  community: {
    label: 'Community report',
    className: 'bg-[var(--sp-warning-bg)] text-[var(--sp-warning-text)] border-[var(--sp-warning-border)]',
  },
  reference: {
    label: 'Reference dataset',
    className: 'bg-[var(--sp-warning-bg)] text-[var(--sp-warning-text)] border-[var(--sp-warning-border)]',
  },
  unverified: {
    label: 'Unverified',
    className: 'bg-[var(--sp-info-bg)] text-[var(--sp-info-text)] border-[var(--sp-info-border)]',
  },
};

export function EvidenceSourceLabel({ source }: { source: EvidenceSourceType }) {
  const cfg = SOURCE_LABELS[source];
  return (
    <span
      className={cn(
        'inline-flex items-center text-[11px] font-medium px-2 py-0.5 rounded-[5px] border whitespace-nowrap',
        cfg.className
      )}
    >
      {cfg.label}
    </span>
  );
}

export function RiskIndicator({
  score,
  verdict,
  className,
}: {
  score: number | null;
  verdict: ThreatVerdict;
  className?: string;
}) {
  if (score === null || Number.isNaN(score)) {
    return (
      <div className={cn('space-y-1.5', className)}>
        <div className="flex items-center justify-between text-[12px]">
          <span className="text-[var(--sp-text-secondary)]">Risk score</span>
          <span className="text-[var(--sp-text-muted)]">Not available</span>
        </div>
      </div>
    );
  }

  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const meta = getSeverityMeta(verdict);

  return (
    <div className={cn('space-y-1.5', className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[12px] font-medium text-[var(--sp-text-secondary)]">Risk score</span>
        <span className="text-[14px] font-semibold text-[var(--sp-text-primary)] tabular-nums">
          {clamped}
          <span className="text-[12px] font-normal text-[var(--sp-text-muted)]"> / 100</span>
        </span>
      </div>
      <div
        className="w-full h-1.5 rounded-full bg-[var(--sp-bg-secondary)] overflow-hidden"
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={`Risk score ${clamped} out of 100`}
      >
        <div
          className={cn('h-full rounded-full transition-all duration-300', meta.barColor)}
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}

export function ConfidenceIndicator({
  confidence,
  className,
}: {
  confidence: number;
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(confidence)));
  const label = clamped >= 80 ? 'High' : clamped >= 55 ? 'Moderate' : 'Limited';

  return (
    <div className={cn('space-y-1.5', className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[12px] font-medium text-[var(--sp-text-secondary)]">Confidence</span>
        <span className="text-[13px] font-medium text-[var(--sp-text-primary)] tabular-nums">
          {label} <span className="text-[var(--sp-text-muted)] font-normal">({clamped}%)</span>
        </span>
      </div>
      <div
        className="w-full h-1.5 rounded-full bg-[var(--sp-bg-secondary)] overflow-hidden"
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={`Analysis confidence ${label}, ${clamped} percent`}
      >
        <div
          className="h-full rounded-full bg-[var(--sp-text-secondary)] transition-all duration-300"
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}
