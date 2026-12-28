import React from 'react';
import { ShieldCheck, Loader2, Circle, Clock } from 'lucide-react';
import { ContentPanel } from '../ui/Card';

interface AnalysisStatusProps {
  hasImage: boolean;
  hasUrl: boolean;
  backendOnline: boolean;
}

export function AnalysisStatus({ hasImage, hasUrl, backendOnline }: AnalysisStatusProps) {
  const stages = [
    { label: 'Received', detail: 'Your input' },
    { label: 'Validated', detail: 'Format & privacy' },
    { label: 'Inspecting', detail: hasImage ? 'Text & OCR' : 'Content & claims' },
    { label: 'Checking', detail: hasUrl ? 'Links & intel' : 'Known patterns' },
    { label: 'Correlating', detail: 'Indicators' },
    { label: 'Preparing', detail: 'Clear verdict' },
  ];

  return (
    <ContentPanel className="p-8 sm:p-12 text-center space-y-8" role="status" aria-live="polite">
      <div className="space-y-3">
        <div className="w-16 h-16 rounded-full bg-[var(--sp-brand-subtle)] border border-[var(--sp-brand-border)] text-[var(--sp-brand)] mx-auto flex items-center justify-center">
          <ShieldCheck className="w-8 h-8" strokeWidth={1.9} aria-hidden="true" />
        </div>
        <h2 className="text-[22px] sm:text-[24px] font-bold tracking-[-0.02em] text-[var(--sp-text-primary)]">
          Analyzing Your Submission
        </h2>
        <p className="text-[14px] text-[var(--sp-text-secondary)] max-w-md mx-auto">
          {backendOnline
            ? 'Checking for scam indicators, known threat patterns, and safety signals. Stages complete when the backend returns its response.'
            : 'Backend is offline — running local pattern checks inside your browser.'}
        </p>
      </div>

      {/* Horizontal 6-step pipeline */}
      <ol className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 max-w-3xl mx-auto">
        {stages.map((s, idx) => {
          const isWaiting = idx === 2;
          return (
            <li key={s.label} className="flex flex-col items-center gap-2">
              <span
                className={`w-9 h-9 rounded-full flex items-center justify-center border ${
                  isWaiting
                    ? 'bg-[var(--sp-brand-subtle)] border-[var(--sp-brand)] text-[var(--sp-brand)]'
                    : 'bg-[var(--sp-bg-app)] border-[var(--sp-border-strong)] text-[var(--sp-text-muted)]'
                }`}
              >
                {isWaiting ? (
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Circle className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </span>
              <div>
                <div className="text-[12.5px] font-semibold text-[var(--sp-text-primary)]">{s.label}</div>
                <div className="text-[11px] text-[var(--sp-text-muted)]">{s.detail}</div>
              </div>
            </li>
          );
        })}
      </ol>

      <div className="inline-flex items-center gap-2 px-4 py-2 rounded-[10px] bg-[var(--sp-info-bg)] border border-[var(--sp-info-border)] text-[12.5px] text-[var(--sp-info-text)]">
        <Clock className="w-3.5 h-3.5 flex-shrink-0" aria-hidden="true" />
        <span>
          {backendOnline
            ? 'Full analysis with AI and link checks typically takes 5–20 seconds.'
            : 'Local checks usually finish right away.'}
        </span>
      </div>
    </ContentPanel>
  );
}
