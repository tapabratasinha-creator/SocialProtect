import React from 'react';
import { CheckCircle2, AlertCircle, MinusCircle, ShieldBan } from 'lucide-react';
import { cn } from '../../lib/utils';

export type ExternalCheckState = 'retrieved' | 'unavailable' | 'blocked' | 'not_run' | 'incomplete';

interface VerificationStatusProps {
  state: ExternalCheckState;
  title: string;
  description: string;
  className?: string;
}

export function VerificationStatus({ state, title, description, className }: VerificationStatusProps) {
  const cfg = {
    retrieved: {
      icon: CheckCircle2,
      iconClass: 'text-[var(--sp-low)]',
      bg: 'bg-[var(--sp-low-bg)] border-[var(--sp-low-border)]',
    },
    unavailable: {
      icon: AlertCircle,
      iconClass: 'text-[var(--sp-warning)]',
      bg: 'bg-[var(--sp-warning-bg)] border-[var(--sp-warning-border)]',
    },
    incomplete: {
      icon: AlertCircle,
      iconClass: 'text-[var(--sp-warning)]',
      bg: 'bg-[var(--sp-warning-bg)] border-[var(--sp-warning-border)]',
    },
    blocked: {
      icon: ShieldBan,
      iconClass: 'text-[var(--sp-high)]',
      bg: 'bg-[var(--sp-high-bg)] border-[var(--sp-high-border)]',
    },
    not_run: {
      icon: MinusCircle,
      iconClass: 'text-[var(--sp-info)]',
      bg: 'bg-[var(--sp-bg-secondary)] border-[var(--sp-border)]',
    },
  }[state];

  const Icon = cfg.icon;

  return (
    <div
      className={cn(
        'flex items-start gap-3 p-3.5 rounded-[8px] border',
        cfg.bg,
        className
      )}
    >
      <Icon className={cn('w-4 h-4 flex-shrink-0 mt-0.5', cfg.iconClass)} strokeWidth={1.85} aria-hidden="true" />
      <div className="min-w-0">
        <div className="text-[13px] font-medium text-[var(--sp-text-primary)]">{title}</div>
        <p className="text-[13px] text-[var(--sp-text-secondary)] mt-0.5 leading-relaxed">
          {description}
        </p>
      </div>
    </div>
  );
}
