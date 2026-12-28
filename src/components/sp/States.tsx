import React from 'react';
import { AlertCircle, Loader2 } from 'lucide-react';
import { ContentPanel } from '../ui/Card';
import { Button } from '../ui/Button';

export function EmptyState({
  icon,
  title,
  description,
  actionLabel,
  onAction,
  secondaryAction,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryAction?: React.ReactNode;
}) {
  return (
    <ContentPanel className="px-6 py-12 text-center">
      <div
        className="w-10 h-10 rounded-[10px] bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] text-[var(--sp-text-secondary)] mx-auto flex items-center justify-center mb-3"
        aria-hidden="true"
      >
        {icon}
      </div>
      <h3 className="text-[16px] font-semibold text-[var(--sp-text-primary)]">{title}</h3>
      <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1 max-w-md mx-auto leading-relaxed">
        {description}
      </p>
      {(actionLabel && onAction) || secondaryAction ? (
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
          {actionLabel && onAction && (
            <Button variant="primary" onClick={onAction}>
              {actionLabel}
            </Button>
          )}
          {secondaryAction}
        </div>
      ) : null}
    </ContentPanel>
  );
}

export function ErrorState({
  title = 'Something went wrong',
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="p-4 rounded-[10px] bg-[var(--sp-high-bg)] border border-[var(--sp-high-border)] flex items-start gap-3"
    >
      <AlertCircle className="w-4 h-4 text-[var(--sp-high)] flex-shrink-0 mt-0.5" aria-hidden="true" />
      <div className="flex-1 min-w-0">
        <div className="text-[14px] font-medium text-[var(--sp-high-text)]">{title}</div>
        <p className="text-[13px] text-[var(--sp-text-primary)] mt-0.5 leading-relaxed">{message}</p>
        {onRetry && (
          <Button variant="outline" size="sm" onClick={onRetry} className="mt-3">
            Try again
          </Button>
        )}
      </div>
    </div>
  );
}

export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="py-12 flex items-center justify-center gap-2.5 text-[14px] text-[var(--sp-text-secondary)]"
    >
      <Loader2 className="w-4 h-4 animate-spin text-[var(--sp-text-muted)]" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}
