import React from 'react';
import { cn } from '../../lib/utils';

export function PageContainer({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('w-full max-w-[1200px] mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8', className)}
      {...props}
    />
  );
}

interface PageHeaderProps {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  className?: string;
}

export function PageHeader({ title, description, actions, className }: PageHeaderProps) {
  return (
    <div
      className={cn(
        'flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-[var(--sp-border)] mb-6',
        className
      )}
    >
      <div className="min-w-0">
        <h1 className="text-[26px] sm:text-[28px] font-semibold text-[var(--sp-text-primary)] tracking-[-0.02em] leading-[1.2]">
          {title}
        </h1>
        {description && (
          <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1.5 leading-relaxed max-w-2xl">
            {description}
          </p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2.5 flex-shrink-0">{actions}</div>}
    </div>
  );
}

interface SectionHeaderProps {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  className?: string;
}

export function SectionHeader({ title, description, actions, className }: SectionHeaderProps) {
  return (
    <div className={cn('flex flex-wrap items-center justify-between gap-3 mb-3', className)}>
      <div className="min-w-0">
        <h2 className="text-[16px] font-semibold text-[var(--sp-text-primary)] tracking-[-0.01em]">
          {title}
        </h2>
        {description && (
          <p className="text-[13px] text-[var(--sp-text-secondary)] mt-0.5">{description}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2 flex-shrink-0">{actions}</div>}
    </div>
  );
}
