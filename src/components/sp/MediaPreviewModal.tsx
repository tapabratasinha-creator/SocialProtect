import React, { useState } from 'react';
import { X, ExternalLink, Sparkles, ZoomIn, ZoomOut, Calendar, ShieldCheck } from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';
import { ThreatFeedItem } from '../../types';
import { Button } from '../ui/Button';
import { Badge } from '../ui/Badge';
import { formatShortDate } from '../../services/presentation';

interface MediaPreviewModalProps {
  item: ThreatFeedItem | null;
  onClose: () => void;
  onAskCyra: (item: ThreatFeedItem) => void;
}

export function MediaPreviewModal({ item, onClose, onAskCyra }: MediaPreviewModalProps) {
  const [zoom, setZoom] = useState(1);

  if (!item) return null;

  const isVideoEmbed = item.media_type === 'video' && item.embed_url?.startsWith('https://www.youtube-nocookie.com/embed/');
  const isInstagram = item.source_url.includes('instagram.com');

  const isLive = item.verification_status === 'verified_source_feed' || item.verification_status === 'verified_api_feed';

  return (
    <AnimatePresence>
      <div
        className="fixed inset-0 z-[75] flex items-center justify-center p-4"
        role="dialog"
        aria-modal="true"
        aria-label={item.headline}
      >
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={() => {
            setZoom(1);
            onClose();
          }}
          className="fixed inset-0 backdrop-blur-[2px]"
          style={{ backgroundColor: 'var(--sp-backdrop)' }}
          aria-hidden="true"
        />

        <motion.div
          initial={{ opacity: 0, y: 12, scale: 0.99 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={{ opacity: 0, y: 8, scale: 0.99 }}
          transition={{ duration: 0.18, ease: 'easeOut' }}
          style={{ boxShadow: 'var(--sp-shadow-overlay)' }}
          className="relative z-10 w-full max-w-3xl bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[16px] overflow-hidden max-h-[92vh] flex flex-col"
        >
          {/* Header */}
          <div className="px-5 py-4 border-b border-[var(--sp-border)] flex items-start justify-between gap-4">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={isLive ? 'low' : 'brand'}>
                  {isLive ? 'Verified source feed' : item.verification_status === 'official_reference' ? 'Official reference' : 'Educational illustration'}
                </Badge>
                <span className="text-[12px] text-[var(--sp-text-muted)]">{item.category} · {item.region}</span>
              </div>
              <h2 className="text-[18px] sm:text-[20px] font-bold text-[var(--sp-text-primary)] leading-snug">
                {item.headline}
              </h2>
            </div>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                onClose();
              }}
              aria-label="Close preview"
              className="p-1.5 rounded-[8px] text-[var(--sp-text-secondary)] hover:bg-[var(--sp-bg-secondary)] cursor-pointer flex-shrink-0"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Media Stage */}
          <div className="overflow-y-auto flex-1">
            {isVideoEmbed ? (
              <div className="aspect-video w-full bg-black">
                <iframe
                  src={item.embed_url!}
                  title={item.headline}
                  className="w-full h-full border-0"
                  allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"
                  allowFullScreen
                />
              </div>
            ) : item.thumbnail_url ? (
              <div className="relative bg-[var(--sp-bg-app)] border-b border-[var(--sp-border)] overflow-hidden">
                <div className="max-h-[420px] overflow-auto flex items-center justify-center p-2">
                  <img
                    src={item.thumbnail_url}
                    alt={item.headline}
                    style={{ transform: `scale(${zoom})`, transformOrigin: 'center center' }}
                    className="max-h-[390px] w-auto rounded-[10px] transition-transform duration-150 object-contain"
                  />
                </div>
                <div className="absolute bottom-3 right-3 flex items-center gap-1 bg-[var(--sp-bg-surface)]/95 border border-[var(--sp-border)] rounded-[8px] p-1">
                  <button
                    type="button"
                    aria-label="Zoom out"
                    onClick={() => setZoom((z) => Math.max(1, Number((z - 0.5).toFixed(1))))}
                    className="p-1 rounded hover:bg-[var(--sp-bg-secondary)] text-[var(--sp-text-primary)] cursor-pointer"
                  >
                    <ZoomOut className="w-4 h-4" />
                  </button>
                  <span className="text-[11px] font-mono-meta px-1.5 text-[var(--sp-text-secondary)]">{zoom}x</span>
                  <button
                    type="button"
                    aria-label="Zoom in"
                    onClick={() => setZoom((z) => Math.min(2, Number((z + 0.5).toFixed(1))))}
                    className="p-1 rounded hover:bg-[var(--sp-bg-secondary)] text-[var(--sp-text-primary)] cursor-pointer"
                  >
                    <ZoomIn className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ) : null}

            <div className="p-5 sm:p-6 space-y-4">
              <p className="text-[14.5px] text-[var(--sp-text-secondary)] leading-relaxed">
                {item.description}
              </p>

              <div className="flex flex-wrap gap-x-5 gap-y-2 text-[12px] text-[var(--sp-text-muted)] pt-2 border-t border-[var(--sp-border)]">
                <span className="inline-flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-[var(--sp-brand)]" aria-hidden="true" />
                  <span>Source: <strong className="text-[var(--sp-text-primary)] font-medium">{item.source_name}</strong></span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Calendar className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    Published: {item.published_at === 'Educational reference' ? 'Educational reference' : formatShortDate(item.published_at)}
                  </span>
                </span>
                <span>Retrieved: {formatShortDate(item.retrieved_at)}</span>
              </div>

              <p className="text-[12px] text-[var(--sp-text-muted)]">
                Attribution: {item.credibility}
                {isInstagram && ' · Instagram embeds may be restricted by the platform; use Open on Instagram if playback is unavailable.'}
              </p>
            </div>
          </div>

          {/* Footer actions */}
          <div className="px-5 py-4 border-t border-[var(--sp-border)] bg-[var(--sp-bg-app)] flex flex-wrap items-center justify-between gap-2.5">
            <a
              href={item.source_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-[13px] font-medium text-[var(--sp-text-secondary)] hover:text-[var(--sp-brand)]"
            >
              <span>{isVideoEmbed ? 'Open on YouTube' : isInstagram ? 'Open on Instagram' : 'Open original source'}</span>
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </a>

            <Button
              variant="primary"
              size="sm"
              icon={<Sparkles className="w-3.5 h-3.5" />}
              onClick={() => {
                onClose();
                onAskCyra(item);
              }}
            >
              Ask CYRA about this
            </Button>
          </div>
        </motion.div>
      </div>
    </AnimatePresence>
  );
}
