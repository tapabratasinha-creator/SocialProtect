import React from 'react';
import { ShieldCheck, ArrowRight, MessageSquare, Link2, CreditCard, Phone, Lock, FileSearch, CheckCircle2 } from 'lucide-react';
import { motion } from 'framer-motion';
import { HeroPhoneMockup } from '../components/sp/Illustrations';
import { BrandLogo } from '../components/sp/BrandLogo';
import { Button } from '../components/ui/Button';

interface LandingScreenProps {
  onStartCheck: () => void;
  onExploreGuides: () => void;
  onOpenDashboard: () => void;
}

export function LandingScreen({
  onStartCheck,
  onExploreGuides,
  onOpenDashboard,
}: LandingScreenProps) {
  return (
    <div className="min-h-screen bg-[var(--sp-bg-app)] text-[var(--sp-text-primary)] flex flex-col">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 bg-[var(--sp-bg-surface)]/95 backdrop-blur border-b border-[var(--sp-border)]">
        <div className="max-w-[1160px] mx-auto px-4 sm:px-6 h-[64px] flex items-center justify-between gap-4">
          <BrandLogo />

          <nav className="hidden md:flex items-center gap-6 text-[13px] font-medium text-[var(--sp-text-secondary)]">
            <a href="#features" className="hover:text-[var(--sp-text-primary)] transition-colors">
              Features
            </a>
            <button type="button" onClick={onExploreGuides} className="hover:text-[var(--sp-text-primary)] transition-colors cursor-pointer">
              Safety Guides
            </button>
            <a href="#privacy" className="hover:text-[var(--sp-text-primary)] transition-colors">
              Privacy
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            <Button variant="ghost" size="sm" onClick={onOpenDashboard}>
              Open App
            </Button>
            <Button variant="primary" size="sm" onClick={onStartCheck}>
              Get Started
            </Button>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <main className="flex-1">
        <section className="bg-gradient-to-b from-[var(--sp-bg-hero-tint)] to-[var(--sp-bg-app)] border-b border-[var(--sp-border)]">
          <div className="max-w-[1160px] mx-auto px-4 sm:px-6 py-12 sm:py-20 grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25, ease: 'easeOut' }}
              className="lg:col-span-7 space-y-6"
            >
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] text-[12px] font-medium text-[var(--sp-brand)]">
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Understand the threat. Verify the evidence. Know what to do next.</span>
              </div>

              <h1 className="text-[36px] sm:text-[50px] font-bold tracking-[-0.03em] leading-[1.08] text-[var(--sp-text-primary)]">
                Cyber Safety for Everyone
              </h1>

              <p className="text-[16px] sm:text-[17px] text-[var(--sp-text-secondary)] leading-relaxed max-w-[540px]">
                Check suspicious messages, links, UPI IDs, phone numbers, and online offers. Detect common scam patterns, review the actual evidence, and know what steps to take next.
              </p>

              <div className="flex flex-col sm:flex-row gap-3 pt-1">
                <Button variant="primary" size="lg" onClick={onStartCheck} icon={<ArrowRight className="w-4 h-4" />}>
                  Check Something Suspicious
                </Button>
                <Button variant="outline" size="lg" onClick={onExploreGuides}>
                  Explore Protection Center
                </Button>
              </div>
            </motion.div>

            <motion.div
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.3, ease: 'easeOut', delay: 0.05 }}
              className="lg:col-span-5"
            >
              <HeroPhoneMockup />
            </motion.div>
          </div>
        </section>

        {/* 4-item capability strip */}
        <section id="features" className="max-w-[1160px] mx-auto px-4 sm:px-6 -mt-6 relative z-10">
          <div
            style={{ boxShadow: 'var(--sp-shadow-panel)' }}
            className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[14px] divide-y sm:divide-y-0 sm:divide-x divide-[var(--sp-border)]"
          >
            {[
              { icon: MessageSquare, title: 'Message & Chat Check', desc: 'WhatsApp, Telegram, SMS & job offers' },
              { icon: Link2, title: 'Link Safety Check', desc: 'SSRF-isolated domain & phishing inspection' },
              { icon: CreditCard, title: 'UPI & Payment Verify', desc: 'Advance-fee, QR & refund scam cues' },
              { icon: Phone, title: 'Phone & Profile Check', desc: 'Suspicious contacts & impersonation signs' },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div key={item.title} className="p-5 flex items-start gap-3">
                  <span className="w-9 h-9 rounded-[9px] bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] flex items-center justify-center flex-shrink-0">
                    <Icon className="w-4 h-4" strokeWidth={1.85} aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <h2 className="text-[13px] font-semibold text-[var(--sp-text-primary)]">{item.title}</h2>
                    <p className="text-[12px] text-[var(--sp-text-muted)] mt-0.5 leading-snug">{item.desc}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* How it works + Privacy promise */}
        <section id="privacy" className="max-w-[1160px] mx-auto px-4 sm:px-6 py-16 sm:py-20 space-y-12">
          <div className="text-center max-w-2xl mx-auto space-y-2">
            <h2 className="text-[24px] sm:text-[28px] font-bold tracking-[-0.02em] text-[var(--sp-text-primary)]">
              Clear evidence, never black-box warnings
            </h2>
            <p className="text-[15px] text-[var(--sp-text-secondary)]">
              Every submission goes through structured safety checks designed to protect your privacy and explain findings in plain language.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {[
              {
                icon: FileSearch,
                title: '1. Submit what looks suspicious',
                desc: 'Paste a message, link, UPI ID, phone number, email, or screenshot directly inside one unified workspace.',
              },
              {
                icon: CheckCircle2,
                title: '2. Review traceable evidence',
                desc: 'See exact red flags, distinguishing verified intelligence from heuristic patterns and AI-assisted explanations.',
              },
              {
                icon: Lock,
                title: '3. Privacy & honest boundaries',
                desc: 'OTPs, PINs, passwords, and card numbers are redacted before processing. SocialProtect never reads your private inbox or calls.',
              },
            ].map((step) => {
              const Icon = step.icon;
              return (
                <div
                  key={step.title}
                  className="bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[14px] p-6 space-y-2.5"
                  style={{ boxShadow: 'var(--sp-shadow-panel)' }}
                >
                  <span className="w-9 h-9 rounded-[9px] bg-[var(--sp-bg-secondary)] text-[var(--sp-brand)] flex items-center justify-center">
                    <Icon className="w-4.5 h-4.5" aria-hidden="true" />
                  </span>
                  <h3 className="text-[15px] font-semibold text-[var(--sp-text-primary)]">{step.title}</h3>
                  <p className="text-[13px] text-[var(--sp-text-secondary)] leading-relaxed">{step.desc}</p>
                </div>
              );
            })}
          </div>
        </section>
      </main>

      <footer className="border-t border-[var(--sp-border)] bg-[var(--sp-bg-surface)] py-6">
        <div className="max-w-[1160px] mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-[12px] text-[var(--sp-text-muted)]">
          <span>SocialProtect — Personal cyber-safety &amp; scam guidance.</span>
          <span>For urgent financial cyber fraud in India, call <strong className="text-[var(--sp-text-primary)]">1930</strong> or visit <a href="https://cybercrime.gov.in/" target="_blank" rel="noopener noreferrer" className="text-[var(--sp-brand)] hover:underline">cybercrime.gov.in</a>.</span>
        </div>
      </footer>
    </div>
  );
}
