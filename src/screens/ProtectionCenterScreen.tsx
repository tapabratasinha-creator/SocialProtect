import React, { useEffect, useMemo, useState } from 'react';
import {
  Search,
  RefreshCw,
  ArrowLeft,
  ArrowRight,
  AlertTriangle,
  CheckCircle2,
  Ban,
  Play,
  Sparkles,
  ExternalLink,
  Image as ImageIcon,
  FileText,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { GuideIllustration } from '../components/sp/Illustrations';
import { MediaPreviewModal } from '../components/sp/MediaPreviewModal';
import { ContentPanel } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { TextInput } from '../components/ui/Input';
import { Tabs } from '../components/ui/Tabs';
import { ThreatIntelScreen } from './ThreatIntelScreen';
import { CommunityReportsScreen } from './CommunityReportsScreen';
import { apiClient } from '../services/api';
import { formatShortDate } from '../services/presentation';
import { normalizeThreatCategory } from '../services/categories';
import { CampaignCluster, CommunityReport, ScanResult, ThreatEntity, ThreatFeedItem } from '../types';
import { useToast } from '../components/ui/Toast';

export type ProtectionTab = 'live' | 'guides' | 'knowledge' | 'community';

type FeedFilter = 'All' | 'Trending' | 'India' | 'Global' | 'Videos' | 'Images' | 'Official Alerts' | 'Cybersecurity News';

const FEED_FILTERS: FeedFilter[] = [
  'All',
  'Trending',
  'India',
  'Global',
  'Videos',
  'Images',
  'Official Alerts',
  'Cybersecurity News',
];

// Honest fallback educational catalog when the FastAPI backend is unreachable
const OFFLINE_EDUCATIONAL_FEED: ThreatFeedItem[] = [
  {
    item_id: 'EDU-JOB-001',
    headline: 'Fake WhatsApp & Telegram job offers (task scams)',
    description:
      'How scammers promise ₹3,000–₹5,000 daily for liking videos or rating apps before locking withdrawals behind refundable deposit demands.',
    category: 'Task scams',
    region: 'India',
    source_name: 'SocialProtect Education',
    source_url: 'https://cybercrime.gov.in/',
    published_at: 'Educational reference',
    retrieved_at: new Date().toISOString(),
    media_type: 'image',
    label: 'Educational · Awareness',
    thumbnail_url: null,
    embed_url: null,
    verification_status: 'educational_reference',
    credibility: 'SocialProtect awareness graphic (illustrative)',
    duration: '2 min read',
    tags: ['whatsapp', 'telegram', 'task scam', 'india'],
    is_trending: true,
  },
  {
    item_id: 'EDU-INV-002',
    headline: 'Fake investment apps & guaranteed-return groups',
    description:
      'Cloned trading dashboards and VIP chat groups show fabricated profits, then demand extra clearance deposits before withdrawals.',
    category: 'Investment',
    region: 'India',
    source_name: 'SocialProtect Education',
    source_url: 'https://cybercrime.gov.in/',
    published_at: 'Educational reference',
    retrieved_at: new Date().toISOString(),
    media_type: 'image',
    label: 'Educational · Awareness',
    thumbnail_url: './posters/investment-fraud.jpg',
    embed_url: null,
    verification_status: 'educational_reference',
    credibility: 'SocialProtect awareness poster (illustrative)',
    duration: '3 min read',
    tags: ['investment', 'crypto', 'trading', 'india'],
    is_trending: true,
  },
  {
    item_id: 'EDU-UPI-003',
    headline: 'Fake UPI collect requests vs legitimate payments',
    description:
      'Visual comparison showing why you never need to enter a UPI PIN or scan a QR code to receive money or a refund.',
    category: 'Payments',
    region: 'India',
    source_name: 'SocialProtect Education',
    source_url: 'https://www.sancharsaathi.gov.in/',
    published_at: 'Educational reference',
    retrieved_at: new Date().toISOString(),
    media_type: 'image',
    label: 'Image · Awareness',
    thumbnail_url: './posters/upi-fraud.jpg',
    embed_url: null,
    verification_status: 'educational_reference',
    credibility: 'SocialProtect awareness poster (illustrative)',
    duration: '1 min visual',
    tags: ['upi', 'qr code', 'refund', 'india'],
    is_trending: true,
  },
  {
    item_id: 'EDU-AI-004',
    headline: 'Deepfake video & AI voice-cloning scams',
    description:
      'How fraudsters clone celebrity endorsements or family voices to promote fake investment platforms or urgent emergency requests.',
    category: 'AI fraud',
    region: 'Global',
    source_name: 'SocialProtect Education',
    source_url: 'https://www.cisa.gov/',
    published_at: 'Educational reference',
    retrieved_at: new Date().toISOString(),
    media_type: 'image',
    label: 'Educational · Research',
    thumbnail_url: null,
    embed_url: null,
    verification_status: 'educational_reference',
    credibility: 'SocialProtect awareness graphic (illustrative)',
    duration: '3 min read',
    tags: ['deepfake', 'voice clone', 'ai fraud', 'global'],
    is_trending: true,
  },
];

const PROTECTION_GUIDES = [
  {
    id: 'job-task',
    category: 'Job & Task Scams',
    title: 'Job & Task Scams',
    shortDesc: 'Fake job offers, task-based earnings, and advance-fee frauds.',
    howItWorks:
      'Scammers recruit via WhatsApp or Telegram promising daily payouts for simple tasks like liking videos or rating apps, then demand refundable deposit fees to unlock withdrawals.',
    warningSigns: ['High daily pay for minimal skills.', 'Moves quickly to Telegram groups.', 'Upfront fee required to withdraw earnings.'],
    exampleMessage: '“Earn ₹3,000–5,000 daily liking videos. Pay ₹999 refundable deposit to activate your ID.”',
    whatToAvoid: ['Never pay a deposit to unlock a salary or commission.'],
    ifAffected: ['Stop paying immediately. Save screenshots and transaction IDs; call 1930 (India) or report on cybercrime.gov.in.'],
  },
  {
    id: 'investment',
    category: 'Investment Scams',
    title: 'Investment Scams',
    shortDesc: 'Fraudulent trading, crypto doubling, and guaranteed-return schemes.',
    howItWorks: 'Fake VIP groups display fabricated profits on cloned trading apps and block withdrawals until extra clearance fees are paid.',
    warningSigns: ['Guaranteed or zero-risk returns.', 'Transfers to personal UPI IDs.'],
    exampleMessage: '“Guaranteed 10x crypto profit in 24 hours. Transfer to our VIP desk UPI.”',
    whatToAvoid: ['Never transfer capital to personal accounts or unverified wallets.'],
    ifAffected: ['Contact your bank immediately and report via 1930 and cybercrime.gov.in.'],
  },
  {
    id: 'upi-payment',
    category: 'UPI & Payment',
    title: 'UPI & Payment Fraud',
    shortDesc: 'Fake payment requests, refund scams, and QR-code misuse.',
    howItWorks: 'Fraudsters send collect requests or QR codes claiming you must enter a UPI PIN to receive a refund.',
    warningSigns: ['Asked to enter PIN or scan QR to receive funds.', 'Fake payment screenshots.'],
    exampleMessage: '“Scan this QR code and enter your UPI PIN to accept your refund.”',
    whatToAvoid: ['You never enter a PIN to receive money.'],
    ifAffected: ['Save UTR/reference ID and notify your bank and 1930 promptly.'],
  },
  {
    id: 'phishing',
    category: 'Phishing',
    title: 'Phishing & Malicious Links',
    shortDesc: 'Lookalike websites stealing passwords, OTPs, or cards.',
    howItWorks: 'Urgent SMS or email warnings claim your KYC or account expires unless you click a lookalike link.',
    warningSigns: ['Misspelled domains.', 'Urgent freeze threats.', 'Requests for OTP/CVV/PIN.'],
    exampleMessage: '“Your KYC expires tonight. Update at https://sbi-card-verify.net/login.”',
    whatToAvoid: ['Open official apps directly instead of tapping SMS links.'],
    ifAffected: ['Change passwords, revoke sessions, and freeze affected cards.'],
  },
  {
    id: 'impersonation',
    category: 'Social Media',
    title: 'Social-Media Impersonation',
    shortDesc: 'Fake profiles posing as friends, employers, or brands.',
    howItWorks: 'Lookalike accounts message contacts requesting emergency loans or verification codes.',
    warningSigns: ['Altered usernames.', 'Urgent secrecy demands.'],
    exampleMessage: '“Lost my phone, new account — can you send ₹4,000 quickly?”',
    whatToAvoid: ['Call the person directly on their saved phone number.'],
    ifAffected: ['Report the impersonating profile inside the platform.'],
  },
  {
    id: 'courier',
    category: 'Courier & Support',
    title: 'Courier & Digital Arrest Scams',
    shortDesc: 'Fake customs holds, police threats, and video-call intimidation.',
    howItWorks: 'Callers threaten arrest over a fake seized parcel and coerce victims into staying on video calls and paying fines.',
    warningSigns: ['Parcels you never ordered.', 'Video-call “interrogations”.', 'UPI fines.'],
    exampleMessage: '“Customs hold: Pay ₹1,450 clearance fee now or face arrest.”',
    whatToAvoid: ['Indian police do not conduct digital arrests over video calls.'],
    ifAffected: ['Disconnect and report via Sanchar Saathi (Chakshu) and 1930.'],
  },
];

const CATEGORY_PILL_STYLE: Record<string, string> = {
  'Task scams': 'bg-[#FFF3E6] text-[#B45309]',
  'Investment': 'bg-[#FEECEF] text-[#B91C1C]',
  'Payments': 'bg-[#FEF3C7] text-[#92400E]',
  'AI fraud': 'bg-[#E0F2FE] text-[#0369A1]',
  'Phishing': 'bg-[#EEF2FF] text-[#1D4ED8]',
  'Impersonation': 'bg-[#F3E8FF] text-[#7E22CE]',
  'Malware & Advisories': 'bg-[#FEF2F2] text-[#B91C1C]',
};

interface ProtectionCenterScreenProps {
  initialTab?: ProtectionTab;
  history: ScanResult[];
  threats: ThreatEntity[];
  campaigns: CampaignCluster[];
  reports: CommunityReport[];
  maskPII: boolean;
  backendOnline: boolean;
  onVote: (id: string, type: 'UP' | 'DOWN') => void;
  onReportCreated: (report: CommunityReport) => void;
  onStartCheck: () => void;
  onAskCyraAboutItem: (item: ThreatFeedItem) => void;
}

export function ProtectionCenterScreen({
  initialTab = 'live',
  history,
  threats,
  campaigns,
  reports,
  maskPII,
  backendOnline,
  onVote,
  onReportCreated,
  onStartCheck,
  onAskCyraAboutItem,
}: ProtectionCenterScreenProps) {
  const { notify } = useToast();
  const [tab, setTab] = useState<ProtectionTab>(initialTab);
  const [feedItems, setFeedItems] = useState<ThreatFeedItem[]>(OFFLINE_EDUCATIONAL_FEED);
  const [liveFeedCount, setLiveFeedCount] = useState(0);
  const [lastRefreshed, setLastRefreshed] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [feedFilter, setFeedFilter] = useState<FeedFilter>('All');
  const [search, setSearch] = useState('');
  const [previewItem, setPreviewItem] = useState<ThreatFeedItem | null>(null);
  const [openGuideId, setOpenGuideId] = useState<string | null>(null);

  const loadFeed = async () => {
    const res = await apiClient.fetchThreatFeed();
    if (res && Array.isArray(res.items) && res.items.length > 0) {
      setFeedItems(res.items);
      setLiveFeedCount(Number(res.live_feed_count) || 0);
      setLastRefreshed(res.last_refreshed_at || null);
    }
  };

  useEffect(() => {
    if (backendOnline) {
      loadFeed();
    }
  }, [backendOnline]);

  const handleRefreshFeed = async () => {
    if (!backendOnline) {
      notify('Connect the FastAPI backend to pull live RSS and YouTube feeds.', 'info');
      return;
    }
    setRefreshing(true);
    try {
      const res = await apiClient.refreshThreatFeed();
      if (res) {
        await loadFeed();
        notify(`Feed refreshed — ${res.fetched_count ?? 0} live items fetched.`, 'success');
      }
    } finally {
      setRefreshing(false);
    }
  };

  const filteredFeed = useMemo(() => {
    const q = search.trim().toLowerCase();
    return feedItems.filter((it) => {
      if (feedFilter === 'Trending' && !it.is_trending) return false;
      if (feedFilter === 'India' && it.region.toLowerCase() !== 'india') return false;
      if (feedFilter === 'Global' && it.region.toLowerCase() !== 'global') return false;
      if (feedFilter === 'Videos' && it.media_type !== 'video') return false;
      if (feedFilter === 'Images' && it.media_type !== 'image') return false;
      if (feedFilter === 'Official Alerts' && it.media_type !== 'official_alert') return false;
      if (feedFilter === 'Cybersecurity News' && it.media_type !== 'article') return false;
      if (!q) return true;
      return (
        it.headline.toLowerCase().includes(q) ||
        it.description.toLowerCase().includes(q) ||
        it.category.toLowerCase().includes(q) ||
        it.source_name.toLowerCase().includes(q)
      );
    });
  }, [feedItems, feedFilter, search]);

  // Personalized tip derived strictly from user's real history
  const recommendedCategory = useMemo(() => {
    const firstHigh = history.find((h) => h.risk_score >= 60);
    return firstHigh ? normalizeThreatCategory(firstHigh.scam_type) : null;
  }, [history]);

  const openGuide = PROTECTION_GUIDES.find((g) => g.id === openGuideId) || null;

  const renderCardThumbnail = (item: ThreatFeedItem) => {
    if (item.thumbnail_url) {
      return (
        <div className="relative aspect-video w-full rounded-[12px] overflow-hidden bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)]">
          <img
            src={item.thumbnail_url}
            alt={item.headline}
            loading="lazy"
            className="w-full h-full object-cover group-hover:scale-[1.02] transition-transform duration-200"
          />
          {item.media_type === 'video' && (
            <span className="absolute inset-0 flex items-center justify-center bg-black/25">
              <span className="w-11 h-11 rounded-full bg-white/95 text-[#0F172A] flex items-center justify-center shadow">
                <Play className="w-5 h-5 fill-current ml-0.5" aria-hidden="true" />
              </span>
            </span>
          )}
        </div>
      );
    }

    // Crisp fallback editorial poster for items without external thumbnails
    const svgId =
      item.category === 'Task scams'
        ? 'job-task'
        : item.category === 'Investment'
        ? 'investment'
        : item.category === 'Payments'
        ? 'upi-payment'
        : item.category === 'Phishing'
        ? 'phishing'
        : item.category === 'Impersonation'
        ? 'courier'
        : 'impersonation';

    return (
      <div className="relative aspect-video w-full rounded-[12px] overflow-hidden bg-[var(--sp-bg-secondary)] border border-[var(--sp-border)] flex items-center justify-center">
        <div className="w-full h-full flex items-center justify-center p-2">
          <GuideIllustration id={svgId} />
        </div>
        {item.media_type === 'article' || item.media_type === 'official_alert' ? (
          <span className="absolute top-2.5 left-2.5 px-2 py-0.5 rounded-md bg-[var(--sp-bg-surface)]/95 border border-[var(--sp-border)] text-[10.5px] font-medium text-[var(--sp-text-primary)] inline-flex items-center gap-1">
            <FileText className="w-3 h-3 text-[var(--sp-brand)]" aria-hidden="true" />
            {item.source_name}
          </span>
        ) : (
          <span className="absolute top-2.5 left-2.5 px-2 py-0.5 rounded-md bg-[var(--sp-bg-surface)]/95 border border-[var(--sp-border)] text-[10.5px] font-medium text-[var(--sp-text-primary)] inline-flex items-center gap-1">
            <ImageIcon className="w-3 h-3 text-[var(--sp-brand)]" aria-hidden="true" />
            Awareness poster
          </span>
        )}
      </div>
    );
  };

  if (openGuide) {
    return (
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="space-y-5">
        <Button variant="ghost" size="sm" onClick={() => setOpenGuideId(null)} icon={<ArrowLeft className="w-4 h-4" />} className="-ml-2">
          Back to Protection Center
        </Button>
        <ContentPanel className="p-6 sm:p-8 max-w-3xl space-y-6">
          <GuideIllustration id={openGuide.id} />
          <div className="space-y-2 border-b border-[var(--sp-border)] pb-5">
            <span className="text-[12px] font-medium text-[var(--sp-brand)]">{openGuide.category}</span>
            <h1 className="text-[26px] font-bold text-[var(--sp-text-primary)]">{openGuide.title}</h1>
            <p className="text-[15px] text-[var(--sp-text-secondary)] leading-relaxed">{openGuide.howItWorks}</p>
          </div>
          <section className="space-y-2">
            <h2 className="text-[15px] font-semibold text-[var(--sp-text-primary)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-[var(--sp-warning)]" aria-hidden="true" />
              <span>Common warning signs</span>
            </h2>
            <ul className="list-disc pl-5 text-[14px] text-[var(--sp-text-secondary)] space-y-1">
              {openGuide.warningSigns.map((s, i) => <li key={i}>{s}</li>)}
            </ul>
          </section>
          <section className="p-4 rounded-[12px] bg-[var(--sp-warning-bg)] border border-[var(--sp-warning-border)]">
            <div className="text-[11px] font-semibold text-[var(--sp-warning-text)] uppercase">Example message</div>
            <p className="text-[13.5px] text-[var(--sp-text-primary)] italic mt-1">{openGuide.exampleMessage}</p>
          </section>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section>
              <h2 className="text-[14px] font-semibold text-[var(--sp-text-primary)] flex items-center gap-2 mb-1.5">
                <Ban className="w-4 h-4 text-[var(--sp-high)]" aria-hidden="true" /> What to avoid
              </h2>
              <ul className="list-disc pl-5 text-[13.5px] text-[var(--sp-text-secondary)] space-y-1">
                {openGuide.whatToAvoid.map((w, i) => <li key={i}>{w}</li>)}
              </ul>
            </section>
            <section>
              <h2 className="text-[14px] font-semibold text-[var(--sp-text-primary)] flex items-center gap-2 mb-1.5">
                <CheckCircle2 className="w-4 h-4 text-[var(--sp-low)]" aria-hidden="true" /> If affected
              </h2>
              <ul className="list-disc pl-5 text-[13.5px] text-[var(--sp-text-secondary)] space-y-1">
                {openGuide.ifAffected.map((w, i) => <li key={i}>{w}</li>)}
              </ul>
            </section>
          </div>
        </ContentPanel>
      </motion.div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] sm:text-[30px] font-bold tracking-[-0.025em] text-[var(--sp-text-primary)] leading-tight">
            Protection Center
          </h1>
          <p className="text-[14px] text-[var(--sp-text-secondary)] mt-1">
            Stay informed about emerging scams, visual examples, safety guides, and verified advisories.
          </p>
        </div>
        {tab === 'live' && (
          <Button variant="outline" size="sm" loading={refreshing} onClick={handleRefreshFeed} icon={<RefreshCw className="w-3.5 h-3.5" />}>
            Refresh feed
          </Button>
        )}
      </div>

      {recommendedCategory && (
        <div className="p-3.5 rounded-[12px] bg-[var(--sp-brand-subtle)] border border-[var(--sp-brand-border)] flex flex-wrap items-center justify-between gap-2 text-[13px]">
          <span className="text-[var(--sp-text-primary)]">
            <strong className="text-[var(--sp-brand)]">Recommended for you:</strong> Based on a recent check, review our guides on <strong>{recommendedCategory}</strong>.
          </span>
          <Button variant="link" size="sm" onClick={() => setTab('guides')}>
            Browse guides →
          </Button>
        </div>
      )}

      <Tabs
        ariaLabel="Protection Center section"
        value={tab}
        onChange={setTab}
        options={[
          { id: 'live', label: 'Live Scams & Threats', count: feedItems.length },
          { id: 'guides', label: 'Safety Guides', count: PROTECTION_GUIDES.length },
          { id: 'knowledge', label: 'Threat Knowledge Base' },
          { id: 'community', label: 'Community Reports', count: reports.length },
        ]}
      />

      {tab === 'live' && (
        <ContentPanel className="p-5 sm:p-6 space-y-5">
          {/* Header row matching uploaded reference image */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-[18px] font-bold text-[var(--sp-text-primary)]">Live Scams &amp; Latest Threats</h2>
              <p className="text-[12.5px] text-[var(--sp-text-muted)] mt-0.5">
                {liveFeedCount > 0
                  ? `${liveFeedCount} live RSS/API items · Last updated ${lastRefreshed ? formatShortDate(lastRefreshed) : 'just now'}`
                  : 'Educational awareness cards shown below — click Refresh feed with the backend connected to pull live RSS/advisory feeds.'}
              </p>
            </div>
            <span
              className={`px-3 py-1 rounded-full text-[12px] font-semibold border ${
                liveFeedCount > 0
                  ? 'bg-[var(--sp-low-bg)] text-[var(--sp-low-text)] border-[var(--sp-low-border)]'
                  : 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] border-[var(--sp-brand-border)]'
              }`}
            >
              {liveFeedCount > 0 ? 'Live feed' : 'Educational catalog'}
            </span>
          </div>

          {/* Search + filters */}
          <div className="space-y-3">
            <div className="relative max-w-xl">
              <Search className="w-4 h-4 text-[var(--sp-text-subtle)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <TextInput
                aria-label="Search scams and threats"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search scam names, categories, or sources…"
                className="pl-10 rounded-[10px]"
              />
            </div>

            <div className="flex flex-wrap gap-1.5">
              {FEED_FILTERS.map((f) => {
                const active = feedFilter === f;
                return (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setFeedFilter(f)}
                    className={`px-3 py-1.5 rounded-full text-[12px] font-medium transition-colors cursor-pointer border ${
                      active
                        ? 'bg-[var(--sp-brand)] text-white border-[var(--sp-brand)]'
                        : 'bg-[var(--sp-bg-app)] text-[var(--sp-text-secondary)] border-[var(--sp-border)] hover:border-[var(--sp-border-strong)]'
                    }`}
                  >
                    {f}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Visual 2×2 / responsive media card grid matching reference */}
          {filteredFeed.length === 0 ? (
            <div className="py-10 text-center text-[13.5px] text-[var(--sp-text-muted)]">
              No items match this filter. Try switching to <strong>All</strong> or clicking <strong>Refresh feed</strong>.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {filteredFeed.map((item) => {
                const pillStyle = CATEGORY_PILL_STYLE[item.category] || 'bg-[var(--sp-bg-secondary)] text-[var(--sp-text-secondary)]';
                return (
                  <article key={item.item_id} className="group flex flex-col gap-2.5">
                    <button
                      type="button"
                      onClick={() => setPreviewItem(item)}
                      className="text-left flex flex-col gap-2.5 cursor-pointer"
                    >
                      {renderCardThumbnail(item)}
                      <div className="space-y-1.5 px-0.5">
                        <h3 className="text-[16px] font-bold text-[var(--sp-text-primary)] group-hover:text-[var(--sp-brand)] transition-colors leading-snug">
                          {item.headline}
                        </h3>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`px-2.5 py-0.5 rounded-full text-[11.5px] font-medium ${pillStyle}`}>
                            {item.category}
                          </span>
                          <span className="text-[11.5px] text-[var(--sp-text-muted)]">{item.region}</span>
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[12.5px] text-[var(--sp-text-muted)]">
                          <span>{item.label}{item.duration ? ` · ${item.duration}` : ''}</span>
                          <span className="text-[11.5px]">
                            {item.published_at === 'Educational reference' ? 'Educational' : formatShortDate(item.published_at)}
                          </span>
                        </div>
                      </div>
                    </button>

                    <div className="flex items-center gap-3 px-0.5">
                      <button
                        type="button"
                        onClick={() => onAskCyraAboutItem(item)}
                        className="inline-flex items-center gap-1 text-[12px] font-semibold text-[var(--sp-brand)] hover:underline cursor-pointer"
                      >
                        <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Ask CYRA</span>
                      </button>
                      <a
                        href={item.source_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-[12px] text-[var(--sp-text-muted)] hover:text-[var(--sp-text-primary)]"
                      >
                        <span>{item.source_name}</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    </div>
                  </article>
                );
              })}
            </div>
          )}

          <p className="text-[12px] text-[var(--sp-text-muted)] pt-3 border-t border-[var(--sp-border)]">
            Each item opens an in-app preview with source attribution and an <strong>Ask CYRA about this</strong> action. Educational items are clearly separated from live RSS/API advisories.
          </p>
        </ContentPanel>
      )}

      {tab === 'guides' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {PROTECTION_GUIDES.map((guide) => (
            <ContentPanel key={guide.id} className="p-4 flex flex-col justify-between gap-4 hover:border-[var(--sp-border-strong)] transition-colors">
              <div className="space-y-3">
                <GuideIllustration id={guide.id} />
                <div>
                  <h2 className="text-[15.5px] font-semibold text-[var(--sp-text-primary)]">{guide.title}</h2>
                  <p className="text-[13px] text-[var(--sp-text-secondary)] mt-1">{guide.shortDesc}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setOpenGuideId(guide.id)}
                className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--sp-brand)] hover:underline cursor-pointer w-fit"
              >
                <span>Read Guide</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </ContentPanel>
          ))}
        </div>
      )}

      {tab === 'knowledge' && (
        <ThreatIntelScreen
          fallbackThreats={threats}
          fallbackCampaigns={campaigns}
          backendOnline={backendOnline}
          onInvestigateIndicator={onStartCheck}
        />
      )}

      {tab === 'community' && (
        <CommunityReportsScreen
          threats={threats}
          campaigns={campaigns}
          reports={reports}
          maskPII={maskPII}
          onVote={onVote}
          onReportCreated={onReportCreated}
        />
      )}

      <MediaPreviewModal
        item={previewItem}
        onClose={() => setPreviewItem(null)}
        onAskCyra={onAskCyraAboutItem}
      />
    </motion.div>
  );
}
