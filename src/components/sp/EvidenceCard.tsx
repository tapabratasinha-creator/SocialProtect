import React from 'react';
import { EvidenceSourceLabel, EvidenceSourceType } from './Indicators';
import { cn } from '../../lib/utils';

export interface StructuredEvidenceItem {
  title: string;
  explanation: string;
  excerpt?: string;
  source: EvidenceSourceType;
  relevance?: 'High' | 'Medium' | 'Info';
}

export function EvidenceCard({ item }: { item: StructuredEvidenceItem }) {
  const relevanceColor =
    item.relevance === 'High'
      ? 'text-[var(--sp-high-text)]'
      : item.relevance === 'Medium'
      ? 'text-[var(--sp-warning-text)]'
      : 'text-[var(--sp-text-secondary)]';

  return (
    <div className="py-4 first:pt-0 last:pb-0 border-b border-[var(--sp-border)] last:border-b-0">
      <div className="flex flex-wrap items-start justify-between gap-2 mb-1">
        <h4 className="text-[14px] font-medium text-[var(--sp-text-primary)] leading-snug">
          {item.title}
        </h4>
        <div className="flex items-center gap-2 flex-shrink-0">
          {item.relevance && (
            <span className={cn('text-[12px] font-medium', relevanceColor)}>
              {item.relevance} relevance
            </span>
          )}
          <EvidenceSourceLabel source={item.source} />
        </div>
      </div>
      <p className="text-[13px] text-[var(--sp-text-secondary)] leading-relaxed">
        {item.explanation}
      </p>
      {item.excerpt && (
        <div className="mt-2 px-3 py-2 rounded-[6px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] font-mono-meta text-[12px] text-[var(--sp-text-primary)] break-all">
          {item.excerpt}
        </div>
      )}
    </div>
  );
}
