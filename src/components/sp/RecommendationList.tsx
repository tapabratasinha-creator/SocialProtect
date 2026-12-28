import React from 'react';
import { Check } from 'lucide-react';

export function RecommendationList({ items }: { items: string[] }) {
  return (
    <ul className="space-y-2.5">
      {items.map((item, idx) => (
        <li key={idx} className="flex items-start gap-2.5 text-[14px] text-[var(--sp-text-primary)] leading-relaxed">
          <span
            className="mt-1 w-4 h-4 rounded-full bg-[var(--sp-brand-subtle)] border border-[var(--sp-brand-border)] text-[var(--sp-brand)] flex items-center justify-center flex-shrink-0"
            aria-hidden="true"
          >
            <Check className="w-2.5 h-2.5" strokeWidth={2.5} />
          </span>
          <span>{item}</span>
        </li>
      ))}
    </ul>
  );
}
