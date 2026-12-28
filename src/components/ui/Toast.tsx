import React, { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, AlertCircle, Info, X } from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';

type ToastTone = 'info' | 'success' | 'error';

interface ToastItem {
  id: string;
  message: string;
  tone: ToastTone;
}

interface ToastContextValue {
  notify: (message: string, tone?: ToastTone) => void;
}

const ToastContext = createContext<ToastContextValue>({ notify: () => {} });

export function useToast() {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback(
    (message: string, tone: ToastTone = 'info') => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-2), { id, message, tone }]);
      window.setTimeout(() => dismiss(id), 4000);
    },
    [dismiss]
  );

  return (
    <ToastContext.Provider value={{ notify }}>
      {children}
      <div
        aria-live="polite"
        aria-atomic="true"
        className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 max-w-sm w-[calc(100vw-32px)] pointer-events-none"
      >
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 8 }}
              transition={{ duration: 0.16 }}
              style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
              className="pointer-events-auto flex items-start gap-2.5 px-3.5 py-3 rounded-[10px] bg-[var(--sp-bg-elevated)] border border-[var(--sp-border)] text-[13px] text-[var(--sp-text-primary)]"
            >
              {t.tone === 'success' && (
                <CheckCircle2 className="w-4 h-4 text-[var(--sp-low)] flex-shrink-0 mt-0.5" aria-hidden="true" />
              )}
              {t.tone === 'error' && (
                <AlertCircle className="w-4 h-4 text-[var(--sp-high)] flex-shrink-0 mt-0.5" aria-hidden="true" />
              )}
              {t.tone === 'info' && (
                <Info className="w-4 h-4 text-[var(--sp-brand)] flex-shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <span className="flex-1 leading-snug">{t.message}</span>
              <button
                type="button"
                aria-label="Dismiss notification"
                onClick={() => dismiss(t.id)}
                className="text-[var(--sp-text-subtle)] hover:text-[var(--sp-text-primary)] p-0.5 rounded cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </ToastContext.Provider>
  );
}
