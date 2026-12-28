export type ThreatVerdict =
  | 'MALICIOUS'
  | 'HIGH_RISK'
  | 'SUSPICIOUS'
  | 'INCONCLUSIVE'
  | 'NO_THREAT_DETECTED'
  // Legacy compatibility for older stored browser history records:
  | 'SCAM'
  | 'LOW_RISK'
  | 'SAFE';

export type VerificationStatus =
  | 'VERIFIED_FRAUD'
  | 'REPORTED'
  | 'SUSPICIOUS'
  | 'INCONCLUSIVE'
  | 'NO_THREAT_DETECTED'
  | 'UNVERIFIED'
  | 'LOW_RISK'
  | 'SAFE';

export type UserRole = 'Admin' | 'Security Analyst' | 'Viewer';

export type AnalysisMode = 'ai_plus_rules' | 'deterministic_fallback' | 'local_fallback';

export interface WebsiteCheck {
  url: string;
  reachable: boolean;
  status: number | null;
  https: boolean;
  hostname: string | null;
  redirected: boolean;
  final_url?: string;
  blocked?: boolean;
  suspicious_signals: string[];
}

export interface CommunitySummary {
  total: number;
  scam_reports: number;
  safe_reports: number;
  unsure_reports: number;
  community_verdict: string;
}

export interface EvidenceSources {
  observed: string[];
  ai_interpretation: string[];
  external_intelligence: string[];
  uncertainty_notes: string[];
}

export interface ScanResult {
  scan_id: string;
  timestamp: string;
  platform: string;
  risk_score: number;
  verdict: ThreatVerdict;
  threat_status: VerificationStatus;
  scam_type: string;
  confidence: number;
  analysis_coverage?: number;
  analysis_status?: 'complete' | 'partial';
  limitations?: string[];
  engine_version?: string;
  categories?: string[];
  evasion_signals?: string[];
  qr_analysis?: {
    qr_decoder_status: string;
    decoded_payloads: string[];
    upi_uris: {
      uri: string;
      payee_vpa: string;
      payee_name: string;
      amount?: string | null;
      currency: string;
      merchant_code?: string | null;
      note: string;
      flags: string[];
      severity: string;
    }[];
  };
  file_analysis?: {
    filename: string;
    size_bytes: number;
    declared_mime: string;
    detected_magic: string;
    sha256: string;
    md5: string;
    yara_status: string;
    signature_hits: { rule_id: string; label: string; severity: string }[];
    apk_analysis?: {
      is_valid_apk: boolean;
      has_manifest?: boolean;
      has_v1_signature?: boolean;
      dex_count?: number;
      file_count?: number;
      dangerous_permissions?: { permission: string; severity: string; reason: string }[];
      error?: string;
    } | null;
    sandbox_note: string;
  };
  recommended_actions?: string[];
  analysis_mode?: AnalysisMode;
  ai_available?: boolean;
  input_types_analyzed?: string[];
  summary: string;
  reason: string;
  evidence: string[];
  red_flags: string[];
  recommended_action: string;
  evidence_sources?: EvidenceSources;
  detected_vpa?: string | null;
  upi_ids: string[];
  phone_numbers: string[];
  social_handles: string[];
  detected_urls: string[];
  website_analysis: WebsiteCheck[];
  community: CommunitySummary;
  ocr?: {
    requested: boolean;
    success: boolean;
    error: string | null;
  };
  family_shield: {
    requested: boolean;
    alert_sent: boolean;
    dispatched_via?: string;
    threshold: number;
  };
  storage?: {
    screenshot_stored: boolean;
    screenshot_key: string | null;
    record_backend?: string;
    raw_text_saved?: boolean;
    retention_days?: number;
  };
  security_flags?: {
    prompt_injection_detected: boolean;
    redactions_applied: string[];
  };
  evidence_strength?: 'strong' | 'moderate' | 'limited' | 'insufficient';
  intelligence_freshness?: 'live' | 'cached' | 'unavailable' | 'not_queried';
  language?: {
    code: string;
    label: string;
    scripts: string[];
  };
  rule_hits?: RuleHit[];
  domain_intel?: DomainIntel[];
  email_intel?: EmailIntel;
  phone_intel?: PhoneIntel[];
  upi_intel?: UpiIntel[];
  intel_lookups?: IntelLookup[];
  related_campaigns?: RelatedCampaign[];
  self_healing?: {
    enabled?: boolean;
    status: string;
    demo_simulated?: boolean;
    brightdata_available?: boolean;
    local_fallback_active?: boolean;
    message: string;
    recovered: boolean;
  };
  isDemoData?: boolean;
}

export interface ThreatEntity {
  id: string;
  value: string;
  type: 'UPI' | 'PHONE' | 'DOMAIN' | 'HANDLE';
  status: VerificationStatus;
  campaign: string;
  cluster: string;
  confidence: number;
  reportsCount: number;
  firstSeen: string;
  lastSeen: string;
  riskScore: number;
  notes?: string;
  isDemoData?: boolean;
}

export interface NetworkNode {
  id: string;
  label: string;
  type: 'campaign' | 'upi' | 'phone' | 'domain' | 'victim';
  status?: VerificationStatus;
}

export interface NetworkLink {
  source: string;
  target: string;
  relationship: string;
}

export interface CampaignCluster {
  id: string;
  name: string;
  category: string;
  risk: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  activeEntitiesCount: number;
  description: string;
  victimsReported: number;
  estimatedLoss: string;
  primaryMule: string;
  primaryDomain: string;
  nodes: NetworkNode[];
  links: NetworkLink[];
}

export interface CommunityReport {
  id: string;
  scanId: string;
  platform: string;
  scamType: string;
  title: string;
  description: string;
  entity: string;
  timestamp: string;
  upvotes: number;
  downvotes: number;
  consensus: 'SCAM_CONFIRMED' | 'SAFE_VERIFIED' | 'DISPUTED' | 'PENDING';
  userVote?: 'UP' | 'DOWN';
}

export interface FamilyMember {
  id: string;
  name: string;
  relation: string;
  phone: string;
  status: 'PROTECTED' | 'ALERT_TRIGGERED' | 'PENDING';
  threshold: number;
  alertsCount: number;
  lastAlertTime?: string;
}

export interface SystemSettings {
  currentRole: UserRole;
  maskPII: boolean;
  autoAlertThreshold: number;
  geminiModel: string;
  brightDataCollector: string;
  rateLimitingEnabled: boolean;
  requestsPerMinute: number;
  ssrfProtectionActive: boolean;
  s3ScreenshotArchival: boolean;
  dataRetentionDays: number;
}

export interface RuleHit {
  rule_id: string;
  version: string;
  group_id: string;
  category: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  matched_phrase: string;
  false_positive_notes: string;
}

export interface DomainIntel {
  hostname: string;
  tld?: string;
  is_shortener: boolean;
  is_punycode?: boolean;
  lookalike_of?: string | null;
  signals: string[];
}

export interface EmailIntel {
  emails: string[];
  auth_results: { spf: string; dkim: string; dmarc: string };
  signals: string[];
  note: string;
}

export interface PhoneIntel {
  raw: string;
  normalized: string;
  country_hint: string;
  valid_numbering_format: boolean;
  owner_verified: boolean;
  note: string;
}

export interface UpiIntel {
  vpa: string;
  psp_handle: string;
  known_psp_format: boolean;
  lure_terms: string[];
  signals: string[];
  account_owner_verified: boolean;
}

export interface IntelLookup {
  provider: string;
  indicator: string;
  indicator_type: string;
  verdict: string;
  summary: string;
  confidence: number;
  retrieved_at: string;
  cache_hit: boolean;
  attribution: string;
}

export interface RelatedCampaign {
  campaign_id: string;
  code: string;
  name: string;
  category: string;
  status: string;
  risk_level: string;
  description: string;
}

export interface IntelProvider {
  id: string;
  name: string;
  types: string[];
  auth_required: boolean;
  configured: boolean;
  status: string;
  env_var?: string;
  license_note: string;
  reliability: string;
}

export interface TaxonomyGroup {
  id: string;
  code: string;
  name: string;
  subcategories: string[];
}

export interface TaxonomyRule {
  rule_id: string;
  version: string;
  group_id: string;
  category: string;
  title: string;
  description: string;
  severity: string;
  weight: number;
  false_positive_notes: string;
  pattern_count: number;
}

export interface IncidentEvent {
  event_id: string;
  type: string;
  detail: string;
  created_at: string;
}

export interface IncidentRecord {
  incident_id: string;
  scan_id?: string | null;
  title: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'open' | 'investigating' | 'resolved';
  notes: string;
  created_at: string;
  updated_at: string;
  events: IncidentEvent[];
}

export interface ThreatFeedItem {
  item_id: string;
  headline: string;
  description: string;
  category: string;
  region: string;
  source_name: string;
  source_url: string;
  published_at: string;
  retrieved_at: string;
  media_type: 'image' | 'video' | 'article' | 'official_alert' | string;
  label: string;
  thumbnail_url?: string | null;
  embed_url?: string | null;
  verification_status: 'verified_source_feed' | 'verified_api_feed' | 'official_reference' | 'educational_reference' | string;
  credibility: string;
  duration?: string | null;
  tags: string[];
  is_trending: boolean;
}

export interface CyraMessageMeta {
  mode?: 'investigate' | 'incident_response' | 'educate' | 'general';
  red_flags?: string[];
  recommended_actions?: string[];
  follow_up_questions?: string[];
  can_save_case?: boolean;
  uncertainty_note?: string;
  ai_powered?: boolean;
  tools_used?: string[];
  indicators?: {
    upi_ids: string[];
    phone_numbers: string[];
    urls: string[];
    social_handles: string[];
  };
  known_matches?: { entity: string; cluster: string; campaign: string }[];
  redactions_applied?: string[];
  prompt_injection_detected?: boolean;
  attachment_note?: string;
}

export interface CyraMessage {
  message_id: string;
  role: 'user' | 'assistant';
  content: string;
  meta: CyraMessageMeta;
  created_at: string;
}

export interface CyraConversation {
  conversation_id: string;
  title: string;
  mode: string;
  context_scan_id?: string | null;
  created_at: string;
  updated_at: string;
  messages?: CyraMessage[];
}
