import React from 'react';
import { cn } from '../../lib/utils';

export function ContentPanel({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      style={{ boxShadow: 'var(--sp-shadow-panel)' }}
      className={cn(
        'bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[12px]',
        className
      )}
      {...props}
    />
  );
}

export const Card = ContentPanel;

export function CardHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('px-5 py-4 border-b border-[var(--sp-border)] flex flex-col gap-0.5', className)}
      {...props}
    />
  );
}

export function CardTitle({ className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h3
      className={cn('text-[16px] font-semibold text-[var(--sp-text-primary)] tracking-[-0.01em]', className)}
      {...props}
    />
  );
}

export function CardDescription({ className, ...props }: React.HTMLAttributes<HTMLParagraphElement>) {
  return (
    <p
      className={cn('text-[13px] text-[var(--sp-text-secondary)] leading-normal', className)}
      {...props}
    />
  );
}

export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-5', className)} {...props} />;
}

export function CardFooter({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        'px-5 py-3.5 border-t border-[var(--sp-border)] bg-[var(--sp-bg-app)] rounded-b-[12px] flex items-center justify-between gap-3',
        className
      )}
      {...props}
    />
  );
}
