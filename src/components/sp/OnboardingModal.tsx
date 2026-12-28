import React, { useState } from 'react';
import { ArrowRight } from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';
import { OnboardingDiagram } from './Illustrations';
import { BrandLogo } from './BrandLogo';
import { Button } from '../ui/Button';

interface OnboardingModalProps {
  open: boolean;
  onComplete: () => void;
}

const STEPS = [
  {
    title: 'How SocialProtect Works',
    description:
      'Submit a suspicious message, link, UPI ID, phone number, email, or screenshot. We combine rule-based checks, safe URL inspection, and AI-assisted explanations to give you a clear verdict.',
  },
  {
    title: 'What You Can Check',
    description:
      'Use one unified workspace for WhatsApp/Telegram messages, job & task offers, phishing links, UPI payment requests, phone numbers, social profiles, and screenshots.',
  },
  {
    title: 'How to Read Results',
    description:
      'Every result separates confirmed records, heuristic warning signs, community feedback, and uncertainty. The absence of detected indicators never guarantees that something is safe.',
  },
  {
    title: 'Your Privacy Comes First',
    description:
      'SocialProtect never continuously monitors your private messages, calls, or bank accounts. OTPs, PINs, passwords, and card numbers are automatically redacted before analysis and storage.',
  },
];

export function OnboardingModal({ open, onComplete }: OnboardingModalProps) {
  const [step, setStep] = useState(0);
  const current = STEPS[step];
  const isLast = step === STEPS.length - 1;

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-[80] flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="sp-onboard-title"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 backdrop-blur-[2px]"
            style={{ backgroundColor: 'var(--sp-backdrop)' }}
            aria-hidden="true"
          />
          <motion.div
            initial={{ opacity: 0, y: 12, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8, scale: 0.99 }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
            style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
            className="relative z-10 w-full max-w-lg bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[16px] overflow-hidden"
          >
            {/* Header */}
            <div className="px-6 pt-5 flex items-center justify-between">
              <BrandLogo />
              <button
                type="button"
                onClick={onComplete}
                className="text-[13px] font-medium text-[var(--sp-text-secondary)] hover:text-[var(--sp-text-primary)] cursor-pointer"
              >
                Skip
              </button>
            </div>

            {/* Body */}
            <div className="px-6 pt-6 pb-4 text-center space-y-5">
              <OnboardingDiagram step={step} />

              <div className="space-y-2 max-w-md mx-auto">
                <h2
                  id="sp-onboard-title"
                  className="text-[22px] font-bold tracking-[-0.02em] text-[var(--sp-text-primary)]"
                >
                  {current.title}
                </h2>
                <p className="text-[14px] text-[var(--sp-text-secondary)] leading-relaxed">
                  {current.description}
                </p>
              </div>
            </div>

            {/* Footer */}
            <div className="px-6 py-5 flex items-center justify-between border-t border-[var(--sp-border)] bg-[var(--sp-bg-app)]">
              <div className="flex items-center gap-1.5" role="tablist" aria-label="Onboarding progress">
                {STEPS.map((_, idx) => (
                  <button
                    key={idx}
                    type="button"
                    aria-label={`Step ${idx + 1}`}
                    onClick={() => setStep(idx)}
                    className={`h-2 rounded-full transition-all cursor-pointer ${
                      idx === step ? 'w-5 bg-[var(--sp-brand)]' : 'w-2 bg-[var(--sp-border-strong)]'
                    }`}
                  />
                ))}
              </div>

              <Button
                variant="primary"
                size="md"
                onClick={() => (isLast ? onComplete() : setStep((s) => s + 1))}
                icon={<ArrowRight className="w-4 h-4" />}
              >
                {isLast ? 'Open SocialProtect' : 'Next'}
              </Button>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
