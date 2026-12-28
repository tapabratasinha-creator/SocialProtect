import React from 'react';
import { AlertTriangle, ShieldCheck } from 'lucide-react';

/**
 * Custom editorial vector illustrations matching SocialProtect's light-first identity.
 * No emojis, no stock art, no decorative blobs.
 */

export function HeroPhoneMockup() {
  return (
    <div className="relative mx-auto w-[280px] sm:w-[300px] select-none" aria-label="Illustrative example of a scam check result">
      {/* Subtle framed backdrop plane */}
      <div
        className="absolute -inset-4 rounded-[28px] bg-[var(--sp-brand-subtle)] border border-[var(--sp-brand-border)] opacity-70 -rotate-2"
        aria-hidden="true"
      />
      <div
        style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
        className="relative rounded-[28px] bg-[var(--sp-bg-surface)] border-[6px] border-[#0F172A] overflow-hidden"
      >
        {/* Top notch bar */}
        <div className="h-6 bg-[#0F172A] flex items-center justify-center">
          <div className="w-16 h-1.5 rounded-full bg-slate-600" />
        </div>

        <div className="p-4 space-y-3 bg-[var(--sp-bg-app)]">
          {/* Example SMS/Chat snippet */}
          <div className="rounded-[12px] bg-[var(--sp-warning-bg)] border border-[var(--sp-warning-border)] p-3 text-left">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--sp-warning-text)]">
              <AlertTriangle className="w-3.5 h-3.5 flex-shrink-0" aria-hidden="true" />
              <span>Example message received</span>
            </div>
            <p className="text-[12px] text-[var(--sp-text-primary)] font-medium mt-1 leading-snug">
              “Earn ₹5,000 daily liking videos. Pay ₹999 refundable deposit to activate your ID.”
            </p>
          </div>

          {/* Example Verdict Card */}
          <div className="rounded-[12px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] p-3.5 space-y-2.5 text-left">
            <div className="flex items-center gap-2">
              <span className="w-5 h-5 rounded-[6px] bg-[var(--sp-brand)] text-white flex items-center justify-center flex-shrink-0">
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              </span>
              <span className="text-[12px] font-semibold text-[var(--sp-text-primary)]">SocialProtect</span>
              <span className="ml-auto text-[10px] font-mono-meta text-[var(--sp-text-muted)]">PREVIEW</span>
            </div>

            <div className="rounded-[10px] bg-[var(--sp-high-bg)] border border-[var(--sp-high-border)] p-2.5">
              <div className="text-[13px] font-bold text-[var(--sp-high-text)]">Critical Risk</div>
              <div className="text-[11px] font-medium text-[var(--sp-text-primary)] mt-0.5">
                Strong signs of a Job &amp; Task Scam
              </div>
            </div>

            <p className="text-[11px] text-[var(--sp-text-secondary)] leading-relaxed">
              Combines unrealistic daily-earning promises with an upfront deposit demand. Do not pay or share OTPs.
            </p>
          </div>

          <div className="text-center text-[10px] text-[var(--sp-text-muted)] pb-0.5">
            Illustrative example — real checks use your input
          </div>
        </div>
      </div>
    </div>
  );
}

export function OnboardingDiagram({ step }: { step: number }) {
  return (
    <svg viewBox="0 0 420 200" className="w-full max-w-[400px] h-auto mx-auto block" role="img" aria-label="How SocialProtect processes suspicious items">
      {/* Subtle connecting arcs */}
      <path d="M90 120 Q150 96 178 100" fill="none" stroke="var(--sp-border-strong)" strokeWidth="1.5" strokeDasharray="4 4" />
      <path d="M120 48 Q160 66 184 86" fill="none" stroke="var(--sp-border-strong)" strokeWidth="1.5" strokeDasharray="4 4" />
      <path d="M210 34 L210 62" fill="none" stroke="var(--sp-border-strong)" strokeWidth="1.5" strokeDasharray="4 4" />
      <path d="M300 48 Q260 66 236 86" fill="none" stroke="var(--sp-border-strong)" strokeWidth="1.5" strokeDasharray="4 4" />
      <path d="M330 120 Q270 96 242 100" fill="none" stroke="var(--sp-border-strong)" strokeWidth="1.5" strokeDasharray="4 4" />

      {/* Central laptop / shield */}
      <rect x="148" y="64" width="124" height="82" rx="10" fill="var(--sp-brand-subtle)" stroke="var(--sp-brand)" strokeWidth="2" />
      <rect x="134" y="146" width="152" height="10" rx="5" fill="var(--sp-border-strong)" />
      <path d="M210 81 L232 90 L232 107 C232 121 222 131 210 135 C198 131 188 121 188 107 L188 90 Z" fill="var(--sp-brand)" />
      <path d="M201 108 L207 114 L219 101" fill="none" stroke="#FFFFFF" strokeWidth="2.8" strokeLinecap="round" strokeLinejoin="round" />

      {/* Surrounding input nodes */}
      {[
        { x: 68, y: 120, label: 'UPI', active: step === 1 },
        { x: 108, y: 42, label: 'MSG', active: step === 0 || step === 1 },
        { x: 210, y: 24, label: 'LINK', active: step === 0 || step === 1 },
        { x: 312, y: 42, label: 'CALL', active: step === 2 },
        { x: 352, y: 120, label: 'USER', active: step === 3 },
      ].map((n) => (
        <g key={n.label} transform={`translate(${n.x}, ${n.y})`}>
          <circle
            r="22"
            fill={n.active ? 'var(--sp-brand-subtle)' : 'var(--sp-bg-surface)'}
            stroke={n.active ? 'var(--sp-brand)' : 'var(--sp-border-strong)'}
            strokeWidth={n.active ? '2' : '1.5'}
          />
          <text
            textAnchor="middle"
            dominantBaseline="central"
            fontSize="10"
            fontWeight="700"
            fill={n.active ? 'var(--sp-brand)' : 'var(--sp-text-secondary)'}
            style={{ fontFamily: 'var(--sp-font-mono)' }}
          >
            {n.label}
          </text>
        </g>
      ))}
    </svg>
  );
}

export function GuideIllustration({ id }: { id: string }) {
  const baseBg = 'var(--sp-brand-subtle)';
  if (id === 'job-task') {
    return (
      <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
        <rect width="240" height="120" fill={baseBg} />
        <rect x="64" y="28" width="112" height="66" rx="8" fill="#1E293B" />
        <rect x="70" y="34" width="100" height="54" rx="4" fill="#EFF6FF" />
        <rect x="52" y="94" width="136" height="8" rx="4" fill="#CBD5E1" />
        <rect x="82" y="45" width="52" height="6" rx="3" fill="#93C5FD" />
        <rect x="82" y="56" width="68" height="6" rx="3" fill="#CBD5E1" />
        <rect x="82" y="67" width="44" height="6" rx="3" fill="#CBD5E1" />
        <circle cx="164" cy="40" r="14" fill="#FEF2F2" stroke="#DC2626" strokeWidth="2" />
        <path d="M164 33 V41 M164 45 V45.5" stroke="#DC2626" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    );
  }
  if (id === 'investment') {
    return (
      <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
        <rect width="240" height="120" fill="#FFFBEB" />
        <rect x="44" y="72" width="18" height="28" rx="3" fill="#FDE68A" />
        <rect x="72" y="58" width="18" height="42" rx="3" fill="#FCD34D" />
        <rect x="100" y="44" width="18" height="56" rx="3" fill="#F59E0B" />
        <rect x="128" y="30" width="18" height="70" rx="3" fill="#DC2626" />
        <path d="M44 68 L84 48 L112 36 L146 20" fill="none" stroke="#DC2626" strokeWidth="2.5" strokeLinecap="round" />
        <path d="M138 20 L147 20 L146 29" fill="none" stroke="#DC2626" strokeWidth="2.5" strokeLinecap="round" />
        <circle cx="182" cy="70" r="22" fill="#FFFFFF" stroke="#D97706" strokeWidth="2" />
        <text x="182" y="75" textAnchor="middle" fontSize="16" fontWeight="700" fill="#B45309">₹</text>
      </svg>
    );
  }
  if (id === 'upi-payment') {
    return (
      <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
        <rect width="240" height="120" fill="#ECFDF5" />
        <rect x="86" y="14" width="68" height="92" rx="10" fill="#0F172A" />
        <rect x="92" y="22" width="56" height="76" rx="6" fill="#FFFFFF" />
        <rect x="100" y="34" width="40" height="20" rx="4" fill="#ECFDF5" stroke="#059669" strokeWidth="1.5" />
        <text x="120" y="48" textAnchor="middle" fontSize="11" fontWeight="700" fill="#047857" style={{ fontFamily: 'var(--sp-font-mono)' }}>UPI</text>
        <rect x="100" y="62" width="40" height="6" rx="3" fill="#CBD5E1" />
        <rect x="100" y="74" width="28" height="6" rx="3" fill="#A7F3D0" />
        <circle cx="164" cy="40" r="14" fill="#FEF2F2" stroke="#DC2626" strokeWidth="2" />
        <path d="M164 33 V41 M164 45 V45.5" stroke="#DC2626" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    );
  }
  if (id === 'phishing') {
    return (
      <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
        <rect width="240" height="120" fill="#EFF6FF" />
        <rect x="38" y="38" width="164" height="44" rx="10" fill="#FFFFFF" stroke="#93C5FD" strokeWidth="2" />
        <circle cx="62" cy="60" r="11" fill="#EFF6FF" stroke="#1D4ED8" strokeWidth="2" />
        <rect x="82" y="52" width="96" height="7" rx="3.5" fill="#BFDBFE" />
        <rect x="82" y="64" width="62" height="6" rx="3" fill="#E2E8F0" />
        <circle cx="188" cy="36" r="14" fill="#FEF2F2" stroke="#DC2626" strokeWidth="2" />
        <path d="M188 29 V37 M188 41 V41.5" stroke="#DC2626" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    );
  }
  if (id === 'courier') {
    return (
      <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
        <rect width="240" height="120" fill="#FFF7ED" />
        <rect x="76" y="30" width="88" height="64" rx="8" fill="#FFFFFF" stroke="#FDBA74" strokeWidth="2" />
        <line x1="76" y1="50" x2="164" y2="50" stroke="#FED7AA" strokeWidth="2" />
        <rect x="110" y="30" width="20" height="20" fill="#FFEDD5" />
        <rect x="92" y="64" width="44" height="6" rx="3" fill="#FDBA74" />
        <rect x="92" y="75" width="28" height="6" rx="3" fill="#E2E8F0" />
      </svg>
    );
  }
  if (id === 'impersonation') {
    return (
      <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
        <rect width="240" height="120" fill="#EEF2FF" />
        <circle cx="100" cy="48" r="18" fill="#FFFFFF" stroke="#6366F1" strokeWidth="2" />
        <path d="M68 92 C68 74 82 68 100 68 C118 68 132 74 132 92" fill="#FFFFFF" stroke="#6366F1" strokeWidth="2" />
        <rect x="136" y="34" width="58" height="40" rx="8" fill="#FFFFFF" stroke="#93C5FD" strokeWidth="2" />
        <rect x="146" y="46" width="38" height="6" rx="3" fill="#C7D2FE" />
        <rect x="146" y="57" width="24" height="6" rx="3" fill="#E2E8F0" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 240 120" className="w-full h-28 rounded-[10px] block" aria-hidden="true">
      <rect width="240" height="120" fill={baseBg} />
      <path d="M120 22 L156 36 V60 C156 80 140 94 120 100 C100 94 84 80 84 60 V36 Z" fill="#FFFFFF" stroke="#1D4ED8" strokeWidth="2.5" />
      <path d="M107 60 L116 69 L134 50" fill="none" stroke="#1D4ED8" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
