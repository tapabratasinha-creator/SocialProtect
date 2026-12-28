import React, { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';
import { IconButton } from './IconButton';
import { cn } from '../../lib/utils';

interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  maxWidth?: 'sm' | 'md' | 'lg' | 'xl';
}

const WIDTHS = {
  sm: 'max-w-sm',
  md: 'max-w-md',
  lg: 'max-w-lg',
  xl: 'max-w-2xl',
};

export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  maxWidth = 'md',
}: DialogProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const prevFocus = document.activeElement as HTMLElement | null;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    const timer = window.setTimeout(() => panelRef.current?.focus(), 10);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.clearTimeout(timer);
      prevFocus?.focus?.();
    };
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="sp-dialog-title"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
            onClick={onClose}
            className="fixed inset-0 backdrop-blur-[2px]"
            style={{ backgroundColor: 'var(--sp-backdrop)' }}
            aria-hidden="true"
          />
          <motion.div
            ref={panelRef}
            tabIndex={-1}
            initial={{ opacity: 0, y: 8, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 6, scale: 0.99 }}
            transition={{ duration: 0.16, ease: 'easeOut' }}
            style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
            className={cn(
              'relative z-10 w-full bg-[var(--sp-bg-elevated)] border border-[var(--sp-border-strong)] rounded-[12px] max-h-[90vh] flex flex-col outline-none',
              WIDTHS[maxWidth]
            )}
          >
            <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-[var(--sp-border)]">
              <div className="min-w-0">
                <h2
                  id="sp-dialog-title"
                  className="text-[16px] font-semibold text-[var(--sp-text-primary)] tracking-[-0.01em]"
                >
                  {title}
                </h2>
                {description && (
                  <p className="text-[13px] text-[var(--sp-text-secondary)] mt-0.5 leading-relaxed">
                    {description}
                  </p>
                )}
              </div>
              <IconButton label="Close dialog" size="sm" onClick={onClose}>
                <X className="w-4 h-4" />
              </IconButton>
            </div>
            <div className="p-5 overflow-y-auto">{children}</div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
