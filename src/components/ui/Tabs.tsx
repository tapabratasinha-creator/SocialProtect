import React from 'react';
import { cn } from '../../lib/utils';

export interface TabOption<T extends string> {
  id: T;
  label: string;
  icon?: React.ReactNode;
  count?: number;
}

interface TabsProps<T extends string> {
  options: TabOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  variant?: 'underline' | 'segmented';
  className?: string;
}

export function Tabs<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  variant = 'underline',
  className,
}: TabsProps<T>) {
  if (variant === 'segmented') {
    return (
      <div
        role="tablist"
        aria-label={ariaLabel}
        className={cn(
          'inline-flex flex-wrap gap-1 p-1 rounded-[8px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)]',
          className
        )}
      >
        {options.map((opt) => {
          const active = opt.id === value;
          return (
            <button
              key={opt.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onChange(opt.id)}
              className={cn(
                'inline-flex items-center gap-1.5 px-3 min-h-[34px] text-[13px] font-medium rounded-[6px] transition-colors duration-150 cursor-pointer whitespace-nowrap',
                active
                  ? 'bg-[var(--sp-bg-surface)] text-[var(--sp-text-primary)] border border-[var(--sp-border)]'
                  : 'text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] border border-transparent'
              )}
            >
              {opt.icon && <span className="flex-shrink-0" aria-hidden="true">{opt.icon}</span>}
              <span>{opt.label}</span>
              {typeof opt.count === 'number' && (
                <span className="text-[12px] text-[var(--sp-text-muted)] tabular-nums">{opt.count}</span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={cn('flex items-center gap-1 border-b border-[var(--sp-border)] overflow-x-auto', className)}
    >
      {options.map((opt) => {
        const active = opt.id === value;
        return (
          <button
            key={opt.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(opt.id)}
            className={cn(
              'inline-flex items-center gap-2 px-3 py-2.5 text-[14px] font-medium border-b-2 -mb-px transition-colors duration-150 cursor-pointer whitespace-nowrap',
              active
                ? 'border-[var(--sp-brand)] text-[var(--sp-text-primary)]'
                : 'border-transparent text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:border-[var(--sp-border-strong)]'
            )}
          >
            {opt.icon && <span className="flex-shrink-0" aria-hidden="true">{opt.icon}</span>}
            <span>{opt.label}</span>
            {typeof opt.count === 'number' && (
              <span
                className={cn(
                  'text-[12px] px-1.5 py-0.5 rounded-[6px] tabular-nums',
                  active
                    ? 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)]'
                    : 'bg-[var(--sp-bg-secondary)] text-[var(--sp-text-secondary)]'
                )}
              >
                {opt.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
