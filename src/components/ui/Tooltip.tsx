import React, { useState } from 'react';
import { cn } from '../../lib/utils';

interface TooltipProps {
  content: string;
  children: React.ReactElement;
  className?: string;
}

export function Tooltip({ content, children, className }: TooltipProps) {
  const [visible, setVisible] = useState(false);

  return (
    <span
      className={cn('relative inline-flex items-center', className)}
      onMouseEnter={() => setVisible(true)}
      onMouseLeave={() => setVisible(false)}
      onFocus={() => setVisible(true)}
      onBlur={() => setVisible(false)}
    >
      {children}
      {visible && (
        <span
          role="tooltip"
          style={{ boxShadow: 'var(--sp-shadow-popover)' }}
          className="pointer-events-none absolute bottom-full left-1/2 -translate-x-1/2 mb-1.5 z-50 px-2.5 py-1 text-[12px] font-normal text-[var(--sp-text-primary)] bg-[var(--sp-bg-elevated)] border border-[var(--sp-border-strong)] rounded-[6px] whitespace-nowrap"
        >
          {content}
        </span>
      )}
    </span>
  );
}
