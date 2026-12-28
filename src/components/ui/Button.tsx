import React from 'react';
import { Loader2 } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'link';
  size?: 'sm' | 'md' | 'lg' | 'icon';
  loading?: boolean;
  icon?: React.ReactNode;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      variant = 'secondary',
      size = 'md',
      loading = false,
      icon,
      children,
      disabled,
      type = 'button',
      ...props
    },
    ref
  ) => {
    const base =
      'inline-flex items-center justify-center font-medium transition-colors duration-150 select-none whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer';

    const variants: Record<NonNullable<ButtonProps['variant']>, string> = {
      primary:
        'bg-[var(--sp-brand)] text-white hover:bg-[var(--sp-brand-hover)] border border-transparent',
      secondary:
        'bg-[var(--sp-bg-secondary)] text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-hover)] border border-[var(--sp-border)]',
      outline:
        'bg-[var(--sp-bg-surface)] text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-app)] border border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]',
      ghost:
        'bg-transparent text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] hover:bg-[var(--sp-bg-secondary)] border border-transparent',
      danger:
        'bg-[var(--sp-bg-surface)] text-[var(--sp-high-text)] hover:bg-[var(--sp-high-bg)] border border-[var(--sp-high-border)]',
      link:
        'bg-transparent text-[var(--sp-brand)] hover:text-[var(--sp-brand-hover)] hover:underline border-transparent p-0 h-auto',
    };

    const sizes: Record<NonNullable<ButtonProps['size']>, string> = {
      sm: 'text-[13px] px-3 h-8 rounded-[6px] gap-1.5',
      md: 'text-[14px] px-4 h-10 rounded-[8px] gap-2',
      lg: 'text-[14px] px-5 h-11 rounded-[8px] gap-2',
      icon: 'h-9 w-9 p-0 rounded-[8px]',
    };

    return (
      <button
        ref={ref}
        type={type}
        disabled={disabled || loading}
        className={cn(base, variants[variant], variant === 'link' ? 'text-[13px] gap-1' : sizes[size], className)}
        {...props}
      >
        {loading ? (
          <Loader2 className="w-4 h-4 animate-spin flex-shrink-0" aria-hidden="true" />
        ) : icon ? (
          <span className="flex-shrink-0 flex items-center" aria-hidden="true">
            {icon}
          </span>
        ) : null}
        {children}
      </button>
    );
  }
);

Button.displayName = 'Button';
