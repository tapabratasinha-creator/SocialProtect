import React from 'react';
import { cn } from '../../lib/utils';

interface BrandLogoProps {
  compact?: boolean;
  className?: string;
}

/**
 * Renders the user-supplied SocialProtect brand logo (`public/logo.png`).
 * Uses a crisp subtle white tile when dark mode is active so the logo remains legible.
 */
export function BrandLogo({ compact = false, className }: BrandLogoProps) {
  if (compact) {
    return (
      <span
        className={cn(
          'inline-flex items-center justify-center w-9 h-9 rounded-[10px] bg-white border border-[var(--sp-border)] overflow-hidden flex-shrink-0',
          className
        )}
      >
        <img
          src="./logo.png"
          alt="SocialProtect logo"
          className="w-8 h-8 object-cover object-top"
        />
      </span>
    );
  }

  return (
    <span className={cn('inline-flex items-center gap-2', className)}>
      <span className="inline-flex items-center justify-center h-9 px-1.5 rounded-[10px] bg-white border border-[var(--sp-border)] overflow-hidden flex-shrink-0">
        <img
          src="./logo.png"
          alt="SocialProtect"
          className="h-7 w-auto object-contain"
        />
      </span>
    </span>
  );
}
