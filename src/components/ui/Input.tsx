import React from 'react';
import { cn } from '../../lib/utils';

export function Label({
  className,
  children,
  ...props
}: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return (
    <label
      className={cn('block text-[13px] font-medium text-[var(--sp-text-primary)] mb-1.5', className)}
      {...props}
    >
      {children}
    </label>
  );
}

export function HelperText({ className, ...props }: React.HTMLAttributes<HTMLParagraphElement>) {
  return (
    <p className={cn('text-[12px] text-[var(--sp-text-muted)] mt-1.5 leading-relaxed', className)} {...props} />
  );
}

export function FieldError({ className, ...props }: React.HTMLAttributes<HTMLParagraphElement>) {
  return (
    <p
      role="alert"
      className={cn('text-[12px] font-medium text-[var(--sp-high-text)] mt-1.5', className)}
      {...props}
    />
  );
}

const controlBase =
  'w-full bg-[var(--sp-bg-surface)] text-[14px] text-[var(--sp-text-primary)] placeholder:text-[var(--sp-text-subtle)] border border-[var(--sp-border)] rounded-[8px] transition-colors duration-150 hover:border-[var(--sp-border-strong)] focus:border-[var(--sp-brand)] focus:outline-none disabled:opacity-60 disabled:bg-[var(--sp-bg-secondary)]';

export const TextInput = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement> & { hasError?: boolean }
>(({ className, hasError, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      controlBase,
      'h-10 px-3',
      hasError && 'border-[var(--sp-high)] focus:border-[var(--sp-high)]',
      className
    )}
    {...props}
  />
));
TextInput.displayName = 'TextInput';

export const TextArea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement> & { hasError?: boolean }
>(({ className, hasError, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      controlBase,
      'p-3 leading-relaxed resize-y min-h-[120px]',
      hasError && 'border-[var(--sp-high)] focus:border-[var(--sp-high)]',
      className
    )}
    {...props}
  />
));
TextArea.displayName = 'TextArea';

export const Select = React.forwardRef<
  HTMLSelectElement,
  React.SelectHTMLAttributes<HTMLSelectElement> & { hasError?: boolean }
>(({ className, hasError, children, ...props }, ref) => (
  <select
    ref={ref}
    className={cn(
      controlBase,
      'h-10 px-3 pr-8 cursor-pointer',
      hasError && 'border-[var(--sp-high)] focus:border-[var(--sp-high)]',
      className
    )}
    {...props}
  >
    {children}
  </select>
));
Select.displayName = 'Select';
