import {
  ScanResult,
  ThreatEntity,
  CampaignCluster,
  CommunityReport,
  FamilyMember,
  SystemSettings,
  VerificationStatus,
  ThreatVerdict,
  AnalysisMode,
} from '../types';

export const API_BASE = ((import.meta as any).env?.VITE_API_BASE || 'http://127.0.0.1:8000').replace(/\/$/, '');

const STORAGE_KEYS = {
  history: 'sp_scan_history_v2',
  threats: 'sp_threats_v2',
  community: 'sp_community_v2',
  family: 'sp_family_v2',
  settings: 'sp_settings_v2',
};

function readStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeStorage<T>(key: string, value: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // ignore storage errors
  }
}

// =========================================================================
// REFERENCE DEMO DATA (Clearly distinguished from real user records)
// =========================================================================

export const REFERENCE_THREAT_ENTITIES: ThreatEntity[] = [
  {
    id: 'REF-001',
    value: 'earnquick99@okaxis',
    type: 'UPI',
    status: 'VERIFIED_FRAUD',
    campaign: 'Task & advance-fee scam pattern',
    cluster: 'TaskScam-Mule-101',
    confidence: 98,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 98,
    notes: 'Reference demo fixture used to test task-scam cluster matching.',
    isDemoData: true,
  },
  {
    id: 'REF-002',
    value: '+919876543210',
    type: 'PHONE',
    status: 'VERIFIED_FRAUD',
    campaign: 'Task & advance-fee scam pattern',
    cluster: 'TaskScam-Mule-101',
    confidence: 98,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 98,
    notes: 'Reference demo fixture representing a recruitment contact number.',
    isDemoData: true,
  },
  {
    id: 'REF-003',
    value: 'crypto_signals_vip@ybl',
    type: 'UPI',
    status: 'VERIFIED_FRAUD',
    campaign: 'Guaranteed-return investment pattern',
    cluster: 'TradingTrap-204',
    confidence: 96,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 95,
    notes: 'Reference demo fixture used to test crypto-investment cluster matching.',
    isDemoData: true,
  },
  {
    id: 'REF-004',
    value: 'fast-reward-claim.online',
    type: 'DOMAIN',
    status: 'VERIFIED_FRAUD',
    campaign: 'Guaranteed-return investment pattern',
    cluster: 'TradingTrap-204',
    confidence: 97,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 96,
    notes: 'Reference demo fixture representing a suspicious reward/login domain.',
    isDemoData: true,
  },
  {
    id: 'REF-005',
    value: 'customs_clearance_fee@okicici',
    type: 'UPI',
    status: 'VERIFIED_FRAUD',
    campaign: 'Courier & customs impersonation pattern',
    cluster: 'CourierFraud-309',
    confidence: 97,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 97,
    notes: 'Reference demo fixture used to test courier-impersonation matching.',
    isDemoData: true,
  },
  {
    id: 'REF-006',
    value: 'sbi-card-verify.net',
    type: 'DOMAIN',
    status: 'REPORTED',
    campaign: 'Fake bank KYC / reward phishing pattern',
    cluster: 'BankMule-412',
    confidence: 92,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 89,
    notes: 'Reference demo fixture representing a spoofed bank verification link.',
    isDemoData: true,
  },
  {
    id: 'REF-007',
    value: '@vip_profit_trader_admin',
    type: 'HANDLE',
    status: 'SUSPICIOUS',
    campaign: 'High-yield social trading pitch',
    cluster: 'TradingTrap-204',
    confidence: 75,
    reportsCount: 0,
    firstSeen: 'Reference',
    lastSeen: 'Reference',
    riskScore: 74,
    notes: 'Reference demo fixture flagged for urgency and unrealistic return claims.',
    isDemoData: true,
  },
];

export const REFERENCE_CAMPAIGNS: CampaignCluster[] = [
  {
    id: 'CAMP-001',
    name: 'TaskScam-Mule-101',
    category: 'Job & task advance-fee pattern',
    risk: 'CRITICAL',
    activeEntitiesCount: 4,
    description:
      'Reference case study showing how fake daily-earning tasks recruit people on messaging apps, then direct deposits to linked payment identifiers.',
    victimsReported: 0,
    estimatedLoss: 'Reference case',
    primaryMule: 'earnquick99@okaxis',
    primaryDomain: 'task-revenue-hub.online',
    nodes: [
      { id: 'C1', label: 'TaskScam-Mule-101', type: 'campaign' },
      { id: 'U1', label: 'earnquick99@okaxis', type: 'upi', status: 'VERIFIED_FRAUD' },
      { id: 'P1', label: '+919876543210', type: 'phone', status: 'VERIFIED_FRAUD' },
      { id: 'D1', label: 'task-revenue-hub.online', type: 'domain', status: 'VERIFIED_FRAUD' },
    ],
    links: [
      { source: 'C1', target: 'U1', relationship: 'Deposit UPI fixture' },
      { source: 'C1', target: 'P1', relationship: 'Recruiter phone fixture' },
      { source: 'C1', target: 'D1', relationship: 'Registration URL fixture' },
    ],
  },
  {
    id: 'CAMP-002',
    name: 'TradingTrap-204',
    category: 'Investment & crypto doubling pattern',
    risk: 'CRITICAL',
    activeEntitiesCount: 3,
    description:
      'Reference case study illustrating guaranteed-return trading pitches that steer victims from social handles to lookalike login sites and UPI transfers.',
    victimsReported: 0,
    estimatedLoss: 'Reference case',
    primaryMule: 'crypto_signals_vip@ybl',
    primaryDomain: 'fast-reward-claim.online',
    nodes: [
      { id: 'C2', label: 'TradingTrap-204', type: 'campaign' },
      { id: 'U3', label: 'crypto_signals_vip@ybl', type: 'upi', status: 'VERIFIED_FRAUD' },
      { id: 'D2', label: 'fast-reward-claim.online', type: 'domain', status: 'VERIFIED_FRAUD' },
      { id: 'H1', label: '@vip_profit_trader_admin', type: 'phone', status: 'SUSPICIOUS' },
    ],
    links: [
      { source: 'C2', target: 'U3', relationship: 'Payment UPI fixture' },
      { source: 'C2', target: 'D2', relationship: 'Portal URL fixture' },
      { source: 'C2', target: 'H1', relationship: 'Channel handle fixture' },
    ],
  },
  {
    id: 'CAMP-003',
    name: 'CourierFraud-309',
    category: 'Courier & customs impersonation pattern',
    risk: 'HIGH',
    activeEntitiesCount: 2,
    description:
      'Reference case study showing fear-based parcel-seizure notices requesting urgent clearance fees to personal payment IDs.',
    victimsReported: 0,
    estimatedLoss: 'Reference case',
    primaryMule: 'customs_clearance_fee@okicici',
    primaryDomain: 'parcel-tracking-gov.org',
    nodes: [
      { id: 'C3', label: 'CourierFraud-309', type: 'campaign' },
      { id: 'U4', label: 'customs_clearance_fee@okicici', type: 'upi', status: 'VERIFIED_FRAUD' },
      { id: 'P3', label: '+919822334455', type: 'phone', status: 'REPORTED' },
    ],
    links: [
      { source: 'C3', target: 'U4', relationship: 'Fee UPI fixture' },
      { source: 'C3', target: 'P3', relationship: 'Caller phone fixture' },
    ],
  },
];

// Real user-scoped records start empty by default (no fabricated user data)
let threatEntities: ThreatEntity[] = readStorage(STORAGE_KEYS.threats, REFERENCE_THREAT_ENTITIES);
let communityReports: CommunityReport[] = readStorage(STORAGE_KEYS.community, []);
let familyMembers: FamilyMember[] = readStorage(STORAGE_KEYS.family, []);
let scanHistory: ScanResult[] = readStorage(STORAGE_KEYS.history, []);

let currentSettings: SystemSettings = readStorage(STORAGE_KEYS.settings, {
  currentRole: 'Viewer',
  maskPII: true,
  autoAlertThreshold: 80,
  geminiModel: 'gemini-2.5-flash',
  brightDataCollector: 'Backend configured',
  rateLimitingEnabled: true,
  requestsPerMinute: 60,
  ssrfProtectionActive: true,
  s3ScreenshotArchival: false,
  dataRetentionDays: 30,
});

function mapBackendScan(data: any): ScanResult {
  let threat_status: VerificationStatus = data.verification_status || 'UNVERIFIED';
  if (!data.verification_status) {
    if (data.known_scam_matches && data.known_scam_matches.length > 0) {
      threat_status = 'VERIFIED_FRAUD';
    } else if (data.community && data.community.community_verdict === 'HIGH_RISK') {
      threat_status = 'REPORTED';
    } else if (data.verdict === 'INCONCLUSIVE') {
      threat_status = 'INCONCLUSIVE';
    } else if (data.risk_score >= 56) {
      threat_status = 'SUSPICIOUS';
    } else if (data.risk_score >= 28) {
      threat_status = 'UNVERIFIED';
    } else {
      threat_status = 'NO_THREAT_DETECTED';
    }
  }

  return {
    scan_id: data.scan_id || 'SP-' + Math.random().toString(36).substring(2, 8).toUpperCase(),
    timestamp: data.timestamp || new Date().toISOString(),
    platform: data.platform || 'General',
    risk_score: Number(data.risk_score) || 0,
    verdict: (data.verdict as ThreatVerdict) || 'INCONCLUSIVE',
    threat_status,
    scam_type: data.scam_type || 'General suspicious pattern',
    confidence: Number(data.confidence) || 0,
    analysis_coverage: typeof data.analysis_coverage === 'number' ? data.analysis_coverage : undefined,
    analysis_status: data.analysis_status === 'complete' || data.analysis_status === 'partial' ? data.analysis_status : undefined,
    limitations: Array.isArray(data.limitations) ? data.limitations : undefined,
    engine_version: data.engine_version,
    categories: Array.isArray(data.categories) ? data.categories : undefined,
    evasion_signals: Array.isArray(data.evasion_signals) ? data.evasion_signals : undefined,
    qr_analysis: data.qr_analysis,
    file_analysis: data.file_analysis,
    recommended_actions: Array.isArray(data.recommended_actions) ? data.recommended_actions : undefined,
    analysis_mode: (data.analysis_mode as AnalysisMode) || 'deterministic_fallback',
    ai_available: Boolean(data.ai_available),
    input_types_analyzed: data.input_types_analyzed || ['text'],
    summary: data.summary || data.reason || 'Analysis completed.',
    reason: data.reason || 'Analysis completed.',
    evidence: data.evidence || [],
    red_flags: data.red_flags || [],
    recommended_action: data.recommended_action || 'Verify independently before taking action.',
    evidence_sources: data.evidence_sources,
    detected_vpa: data.detected_vpa,
    upi_ids: data.upi_ids || [],
    phone_numbers: data.phone_numbers || [],
    social_handles: data.social_handles || [],
    detected_urls: data.detected_urls || [],
    website_analysis: data.website_analysis || [],
    community: data.community || {
      total: 0,
      scam_reports: 0,
      safe_reports: 0,
      unsure_reports: 0,
      community_verdict: 'NO_DATA',
    },
    ocr: data.ocr,
    family_shield: {
      requested: Boolean(data.family_shield?.requested),
      alert_sent: Boolean(data.family_shield?.alert_sent),
      dispatched_via: data.family_shield?.dispatched_via,
      threshold: data.family_shield?.threshold || 80,
    },
    storage: data.storage,
    security_flags: data.security_flags,
    evidence_strength: data.evidence_strength,
    intelligence_freshness: data.intelligence_freshness,
    language: data.language,
    rule_hits: data.rule_hits,
    domain_intel: data.domain_intel,
    email_intel: data.email_intel,
    phone_intel: data.phone_intel,
    upi_intel: data.upi_intel,
    intel_lookups: data.intel_lookups,
    related_campaigns: data.related_campaigns,
    self_healing: data.self_healing,
    isDemoData: false,
  };
}

// =========================================================================
// API CLIENT IMPLEMENTATION
// =========================================================================

export const apiClient = {
  async getHealth(): Promise<{ online: boolean; data?: any }> {
    try {
      const res = await fetch(`${API_BASE}/health`, { signal: AbortSignal.timeout(2500) });
      if (res.ok) {
        return { online: true, data: await res.json() };
      }
    } catch {
      // Backend unreachable
    }
    return { online: false };
  },

  async syncHistoryFromBackend(): Promise<ScanResult[] | null> {
    try {
      const res = await fetch(`${API_BASE}/scans?limit=50`, { signal: AbortSignal.timeout(3000) });
      if (!res.ok) return null;
      const data = await res.json();
      if (Array.isArray(data.scans)) {
        const mapped = data.scans.map(mapBackendScan);
        const ids = new Set(mapped.map((s: ScanResult) => s.scan_id));
        scanHistory = [...mapped, ...scanHistory.filter((s) => !ids.has(s.scan_id))];
        writeStorage(STORAGE_KEYS.history, scanHistory);
        return [...scanHistory];
      }
    } catch {
      // Offline
    }
    return null;
  },

  async syncThreatsFromBackend(): Promise<ThreatEntity[] | null> {
    try {
      const res = await fetch(`${API_BASE}/api/v1/threats`, { signal: AbortSignal.timeout(3000) });
      if (!res.ok) return null;
      const data = await res.json();
      if (Array.isArray(data.threats) && data.threats.length > 0) {
        const mapped: ThreatEntity[] = data.threats.map((t: any) => ({
          id: t.id,
          value: t.value,
          type: t.type,
          status: t.confidence >= 95 ? 'VERIFIED_FRAUD' : t.confidence >= 85 ? 'REPORTED' : 'SUSPICIOUS',
          campaign: t.campaign,
          cluster: t.cluster,
          confidence: t.confidence,
          reportsCount: 0,
          firstSeen: 'Reference',
          lastSeen: 'Reference',
          riskScore: t.confidence,
          notes: t.source === 'demo_seed_intelligence' ? 'Seeded reference entity from backend.' : undefined,
          isDemoData: t.source === 'demo_seed_intelligence',
        }));
        const userAdded = threatEntities.filter((e) => !e.isDemoData);
        const seen = new Set(userAdded.map((e) => e.value.toLowerCase()));
        threatEntities = [...userAdded, ...mapped.filter((m) => !seen.has(m.value.toLowerCase()))];
        writeStorage(STORAGE_KEYS.threats, threatEntities);
        return [...threatEntities];
      }
    } catch {
      // Offline
    }
    return null;
  },

  async scan(formData: FormData): Promise<ScanResult> {
    try {
      const response = await fetch(`${API_BASE}/scan`, {
        method: 'POST',
        body: formData,
        signal: AbortSignal.timeout(35000),
      });

      if (!response.ok) {
        let detail = `Analysis failed (HTTP ${response.status}).`;
        try {
          const errJson = await response.json();
          if (errJson?.detail) detail = String(errJson.detail);
        } catch {
          // ignore
        }
        throw new Error(detail);
      }

      const data = await response.json();
      const result = mapBackendScan(data);
      scanHistory = [result, ...scanHistory.filter((s) => s.scan_id !== result.scan_id)];
      writeStorage(STORAGE_KEYS.history, scanHistory);
      return result;
    } catch (err: any) {
      if (
        err instanceof Error &&
        /(Unsupported image|Image size exceeds|empty|too long|Provide a suspicious|does not match|Rate limit|HTTP 4)/i.test(
          err.message
        )
      ) {
        throw err;
      }
      // Backend unreachable → clearly labelled offline heuristic estimate
    }

    const text = (formData.get('social_text') as string) || '';
    const platform = (formData.get('platform') as string) || 'Message';
    const hasImage = formData.has('image') && Boolean(formData.get('image'));
    const familyAlert = formData.get('family_alert') === 'true';

    const localResult = localScanEngine(text, platform, hasImage, familyAlert);
    scanHistory = [localResult, ...scanHistory];
    writeStorage(STORAGE_KEYS.history, scanHistory);
    return localResult;
  },

  async scanFileStatic(file: File, contextNote = ''): Promise<ScanResult> {
    if (file.size === 0) throw new Error('Selected file is empty.');
    if (file.size > 8 * 1024 * 1024) throw new Error('File size exceeds the 8 MB maximum.');

    const formData = new FormData();
    formData.append('file', file);
    if (contextNote.trim()) formData.append('context_note', contextNote.trim());

    try {
      const res = await fetch(`${API_BASE}/api/v1/scan/file`, {
        method: 'POST',
        body: formData,
        signal: AbortSignal.timeout(25000),
      });
      if (!res.ok) {
        let detail = `File analysis failed (HTTP ${res.status}).`;
        try {
          const j = await res.json();
          if (j?.detail) detail = String(j.detail);
        } catch {
          // ignore
        }
        throw new Error(detail);
      }
      const mapped = mapBackendScan(await res.json());
      scanHistory = [mapped, ...scanHistory.filter((s) => s.scan_id !== mapped.scan_id)];
      writeStorage(STORAGE_KEYS.history, scanHistory);
      return mapped;
    } catch (err: any) {
      if (err instanceof Error && /HTTP 4|empty|exceeds|Rate limit/i.test(err.message)) {
        throw err;
      }
    }

    // Honest offline static fallback: compute browser SHA-256 + double-extension check only
    const buf = await file.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-256', buf);
    const sha256 = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const doubleExt = /\.(?:pdf|jpg|png|docx|doc|txt)\.(?:apk|exe|bat|scr|js|vbs|cmd)$/i.test(file.name);
    const isApkOrExe = /\.(?:apk|exe|bat|scr|cmd)$/i.test(file.name);
    const risk = doubleExt ? 72 : isApkOrExe ? 38 : 0;
    const verdict: ThreatVerdict = doubleExt ? 'HIGH_RISK' : isApkOrExe ? 'SUSPICIOUS' : 'INCONCLUSIVE';
    const localFileResult: ScanResult = {
      scan_id: 'SP-FILE-' + Math.random().toString(36).slice(2, 8).toUpperCase(),
      timestamp: new Date().toISOString(),
      platform: 'File Upload',
      risk_score: risk,
      verdict,
      threat_status: doubleExt ? 'SUSPICIOUS' : 'INCONCLUSIVE',
      scam_type: doubleExt ? 'Suspicious double-extension file' : 'Static File Inspection (Offline)',
      confidence: doubleExt ? 72 : 30,
      analysis_coverage: 25,
      analysis_status: 'partial',
      engine_version: '5.0.0-local',
      limitations: [
        'Backend unreachable: only browser SHA-256 hashing and filename checks ran.',
        'APK manifest permissions, binary signatures, and malware reputation checks require the FastAPI backend.',
        'No file was executed.',
      ],
      analysis_mode: 'local_fallback',
      ai_available: false,
      input_types_analyzed: ['file'],
      summary: doubleExt
        ? `Filename '${file.name}' disguises an executable/installer as a document or image.`
        : `Computed SHA-256 locally for '${file.name}'. Connect the backend for full static APK/signature inspection.`,
      reason: doubleExt
        ? 'Suspicious double file extension detected.'
        : 'Offline static check only — inconclusive without backend inspection.',
      evidence: [
        `SHA-256: ${sha256}`,
        ...(doubleExt ? ['Double file extension masks an executable/installer.'] : []),
      ],
      red_flags: doubleExt
        ? ['Suspicious double file extension']
        : isApkOrExe
        ? ['Sideloadable installer/executable uploaded — do not install from unknown sources']
        : [],
      recommended_action: doubleExt || isApkOrExe
        ? 'Do not open or install this file from an unverified sender.'
        : 'Connect the FastAPI backend for static signature and APK manifest inspection.',
      recommended_actions: [
        'Do not install APKs or run executables sent over messaging apps.',
        'Check the file hash on an official threat-intelligence service if unsure.',
      ],
      file_analysis: {
        filename: file.name,
        size_bytes: file.size,
        declared_mime: file.type || 'application/octet-stream',
        detected_magic: 'offline_uninspected',
        sha256,
        md5: 'unavailable_offline',
        yara_status: 'backend_required',
        signature_hits: [],
        sandbox_note: 'Static metadata only. Never executed.',
      },
      upi_ids: [],
      phone_numbers: [],
      social_handles: [],
      detected_urls: [],
      website_analysis: [],
      community: { total: 0, scam_reports: 0, safe_reports: 0, unsure_reports: 0, community_verdict: 'NO_DATA' },
      family_shield: { requested: false, alert_sent: false, dispatched_via: 'unavailable_offline', threshold: 80 },
      isDemoData: false,
    };
    scanHistory = [localFileResult, ...scanHistory];
    writeStorage(STORAGE_KEYS.history, scanHistory);
    return localFileResult;
  },

  async submitFeedback(scanId: string, verdict: 'SCAM' | 'SAFE' | 'UNSURE', reason = ''): Promise<any> {
    try {
      const response = await fetch(`${API_BASE}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: scanId, verdict, reason }),
        signal: AbortSignal.timeout(5000),
      });
      if (response.ok) {
        const data = await response.json();
        const item = scanHistory.find((s) => s.scan_id === scanId);
        if (item && data.community) {
          item.community = data.community;
          writeStorage(STORAGE_KEYS.history, scanHistory);
        }
        return data;
      }
    } catch {
      // Offline fallback
    }

    const item = scanHistory.find((s) => s.scan_id === scanId);
    if (item) {
      item.community.total += 1;
      if (verdict === 'SCAM') item.community.scam_reports += 1;
      else if (verdict === 'SAFE') item.community.safe_reports += 1;
      else item.community.unsure_reports += 1;
      item.community.community_verdict =
        item.community.scam_reports / Math.max(item.community.total, 1) >= 0.7 ? 'HIGH_RISK' : 'MIXED';
      writeStorage(STORAGE_KEYS.history, scanHistory);
    }

    return {
      success: true,
      storage_backend: 'local_browser',
      scan_id: scanId,
      feedback: verdict,
      community: item?.community,
    };
  },

  async sendFamilyAlert(payload: {
    scan_id: string;
    risk_score: number;
    scam_type: string;
    platform: string;
  }): Promise<{ success: boolean; sent: boolean; dispatched_via: string; matchedCount: number }> {
    let dispatchedVia = 'local_browser_only';
    let sent = false;
    try {
      const res = await fetch(`${API_BASE}/family/alert`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) {
        const data = await res.json();
        dispatchedVia = data.dispatched_via || (data.sent ? 'aws_sns' : 'logged_locally');
        sent = Boolean(data.sent);
      }
    } catch {
      // Offline
    }

    const matched = familyMembers.filter((m) => payload.risk_score >= m.threshold);
    if (matched.length > 0) {
      familyMembers = familyMembers.map((m) =>
        payload.risk_score >= m.threshold
          ? {
              ...m,
              status: 'ALERT_TRIGGERED',
              alertsCount: m.alertsCount + 1,
              lastAlertTime: new Date().toISOString(),
            }
          : m
      );
      writeStorage(STORAGE_KEYS.family, familyMembers);
    }

    return {
      success: true,
      sent,
      dispatched_via: dispatchedVia,
      matchedCount: matched.length,
    };
  },

  getThreats(): ThreatEntity[] {
    return [...threatEntities];
  },

  addThreat(entity: Omit<ThreatEntity, 'id' | 'firstSeen' | 'lastSeen' | 'reportsCount'>): ThreatEntity {
    const newEntity: ThreatEntity = {
      ...entity,
      id: 'USR-' + String(threatEntities.length + 1).padStart(3, '0'),
      reportsCount: 1,
      firstSeen: new Date().toISOString().slice(0, 10),
      lastSeen: new Date().toISOString().slice(0, 10),
      isDemoData: false,
    };
    threatEntities = [newEntity, ...threatEntities];
    writeStorage(STORAGE_KEYS.threats, threatEntities);
    return newEntity;
  },

  getCampaigns(): CampaignCluster[] {
    return [...REFERENCE_CAMPAIGNS];
  },

  getCommunityReports(): CommunityReport[] {
    return [...communityReports];
  },

  voteCommunityReport(id: string, voteType: 'UP' | 'DOWN'): CommunityReport | null {
    const report = communityReports.find((r) => r.id === id);
    if (!report) return null;

    if (report.userVote === voteType) {
      if (voteType === 'UP') report.upvotes = Math.max(0, report.upvotes - 1);
      else report.downvotes = Math.max(0, report.downvotes - 1);
      report.userVote = undefined;
    } else {
      if (report.userVote === 'UP') report.upvotes = Math.max(0, report.upvotes - 1);
      if (report.userVote === 'DOWN') report.downvotes = Math.max(0, report.downvotes - 1);
      if (voteType === 'UP') report.upvotes += 1;
      else report.downvotes += 1;
      report.userVote = voteType;
    }

    report.consensus =
      report.upvotes >= 5 && report.upvotes >= report.downvotes * 3
        ? 'SCAM_CONFIRMED'
        : report.downvotes >= 5 && report.downvotes >= report.upvotes * 3
        ? 'SAFE_VERIFIED'
        : 'PENDING';

    writeStorage(STORAGE_KEYS.community, communityReports);
    return { ...report };
  },

  createCommunityReport(reportData: {
    title: string;
    description: string;
    platform: string;
    scamType: string;
    entity: string;
  }): CommunityReport {
    const newReport: CommunityReport = {
      id: 'REP-' + Math.random().toString(36).slice(2, 7).toUpperCase(),
      scanId: 'USER-REPORT',
      title: reportData.title,
      description: reportData.description,
      platform: reportData.platform,
      scamType: reportData.scamType,
      entity: reportData.entity,
      timestamp: new Date().toISOString(),
      upvotes: 1,
      downvotes: 0,
      consensus: 'PENDING',
      userVote: 'UP',
    };
    communityReports = [newReport, ...communityReports];
    writeStorage(STORAGE_KEYS.community, communityReports);
    return newReport;
  },

  getFamilyMembers(): FamilyMember[] {
    return [...familyMembers];
  },

  addFamilyMember(member: Omit<FamilyMember, 'id' | 'alertsCount'>): FamilyMember {
    const newMember: FamilyMember = {
      ...member,
      id: 'FAM-' + Math.random().toString(36).slice(2, 7).toUpperCase(),
      alertsCount: 0,
    };
    familyMembers = [...familyMembers, newMember];
    writeStorage(STORAGE_KEYS.family, familyMembers);
    return newMember;
  },

  removeFamilyMember(id: string): FamilyMember[] {
    familyMembers = familyMembers.filter((m) => m.id !== id);
    writeStorage(STORAGE_KEYS.family, familyMembers);
    return [...familyMembers];
  },

  resetFamilyStatus(id: string): FamilyMember[] {
    familyMembers = familyMembers.map((m) => (m.id === id ? { ...m, status: 'PROTECTED' } : m));
    writeStorage(STORAGE_KEYS.family, familyMembers);
    return [...familyMembers];
  },

  getHistory(): ScanResult[] {
    return [...scanHistory];
  },

  clearLocalHistory(): void {
    scanHistory = [];
    writeStorage(STORAGE_KEYS.history, []);
  },

  clearAllLocalData(): void {
    scanHistory = [];
    communityReports = [];
    familyMembers = [];
    threatEntities = [...REFERENCE_THREAT_ENTITIES];
    Object.values(STORAGE_KEYS).forEach((k) => {
      try {
        localStorage.removeItem(k);
      } catch {
        // ignore
      }
    });
  },

  getSettings(): SystemSettings {
    return { ...currentSettings };
  },

  updateSettings(settings: Partial<SystemSettings>): SystemSettings {
    currentSettings = { ...currentSettings, ...settings };
    writeStorage(STORAGE_KEYS.settings, currentSettings);
    return { ...currentSettings };
  },

  async fetchIntelProviders() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/intel/providers`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return (await res.json()).providers;
    } catch {
      // offline
    }
    return null;
  },

  async fetchIntelTaxonomy() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/intel/taxonomy`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return await res.json();
    } catch {
      // offline
    }
    return null;
  },

  async fetchIntelEntities(params?: { q?: string; entity_type?: string; status?: string }) {
    try {
      const qs = new URLSearchParams();
      if (params?.q) qs.set('q', params.q);
      if (params?.entity_type && params.entity_type !== 'ALL') qs.set('entity_type', params.entity_type);
      if (params?.status && params.status !== 'ALL') qs.set('status', params.status);
      const res = await fetch(`${API_BASE}/api/v1/intel/entities?${qs.toString()}`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return (await res.json()).entities;
    } catch {
      // offline
    }
    return null;
  },

  async fetchIntelCampaigns() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/intel/campaigns`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return (await res.json()).campaigns;
    } catch {
      // offline
    }
    return null;
  },

  async fetchIncidents() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/incidents`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return (await res.json()).incidents;
    } catch {
      // offline
    }
    return readStorage('sp_incidents_local_v1', []);
  },

  async createIncident(payload: {
    title: string;
    category: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    scan_id?: string | null;
    notes?: string;
  }) {
    try {
      const res = await fetch(`${API_BASE}/api/v1/incidents`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) {
        const data = await res.json();
        return data.incident;
      }
    } catch {
      // local fallback
    }
    const now = new Date().toISOString();
    const localInc = {
      incident_id: 'INC-LOC-' + Math.random().toString(36).slice(2, 7).toUpperCase(),
      scan_id: payload.scan_id || null,
      title: payload.title,
      category: payload.category,
      severity: payload.severity,
      status: 'open' as const,
      notes: payload.notes || '',
      created_at: now,
      updated_at: now,
      events: [{ event_id: 'EV-1', type: 'created', detail: 'Saved locally in browser (backend unreachable).', created_at: now }],
    };
    const existing = readStorage<any[]>('sp_incidents_local_v1', []);
    writeStorage('sp_incidents_local_v1', [localInc, ...existing]);
    return localInc;
  },

  async updateIncident(
    incidentId: string,
    payload: { status?: 'open' | 'investigating' | 'resolved'; notes?: string; event_note?: string }
  ) {
    if (!incidentId.startsWith('INC-LOC-')) {
      try {
        const res = await fetch(`${API_BASE}/api/v1/incidents/${encodeURIComponent(incidentId)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(5000),
        });
        if (res.ok) return (await res.json()).incident;
      } catch {
        // fallback below
      }
    }
    const existing = readStorage<any[]>('sp_incidents_local_v1', []);
    const now = new Date().toISOString();
    let updated: any = null;
    const next = existing.map((item) => {
      if (item.incident_id !== incidentId) return item;
      updated = {
        ...item,
        status: payload.status || item.status,
        notes: payload.notes !== undefined ? payload.notes : item.notes,
        updated_at: now,
        events: payload.event_note
          ? [{ event_id: 'EV-' + Math.random().toString(36).slice(2, 6), type: 'note_added', detail: payload.event_note, created_at: now }, ...(item.events || [])]
          : item.events,
      };
      return updated;
    });
    writeStorage('sp_incidents_local_v1', next);
    return updated;
  },

  async fetchThreatFeed(params?: { q?: string; category?: string; region?: string; media_type?: string; trending?: boolean }) {
    try {
      const qs = new URLSearchParams();
      if (params?.q) qs.set('q', params.q);
      if (params?.category && params.category !== 'All') qs.set('category', params.category);
      if (params?.region && params.region !== 'All') qs.set('region', params.region);
      if (params?.media_type && params.media_type !== 'All') qs.set('media_type', params.media_type);
      if (params?.trending) qs.set('trending', 'true');
      const res = await fetch(`${API_BASE}/api/threat-feed?${qs.toString()}`, { signal: AbortSignal.timeout(4500) });
      if (res.ok) return await res.json();
    } catch {
      // fallback below
    }
    return null;
  },

  async refreshThreatFeed() {
    try {
      const res = await fetch(`${API_BASE}/api/threat-feed/refresh`, {
        method: 'POST',
        signal: AbortSignal.timeout(18000),
      });
      if (res.ok) return await res.json();
    } catch {
      // offline
    }
    return null;
  },

  async cyraChat(formData: FormData) {
    try {
      const res = await fetch(`${API_BASE}/api/cyra/chat`, {
        method: 'POST',
        body: formData,
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) {
        let msg = `CYRA request failed (HTTP ${res.status}).`;
        try {
          const j = await res.json();
          if (j?.detail) msg = String(j.detail);
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      return await res.json();
    } catch (err: any) {
      if (err instanceof Error && /HTTP 4|exceeds|Unsupported|does not match/i.test(err.message)) {
        throw err;
      }
      // Honest offline fallback when backend is unreachable
      const text = String(formData.get('message') || '');
      const paid = /already paid|transferred|sent money|shared otp|got scammed|been scammed|installed anydesk/i.test(text);
      const now = new Date().toISOString();
      const convId = String(formData.get('conversation_id') || '') || `CYRA-LOCAL-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
      return {
        success: true,
        conversation_id: convId,
        mode: paid ? 'incident_response' : 'investigate',
        ai_powered: false,
        message: {
          message_id: 'MSG-LOC-' + Math.random().toString(36).slice(2, 8).toUpperCase(),
          role: 'assistant',
          content: paid
            ? 'The backend is currently unreachable, so I am showing offline emergency guidance: if money was transferred, call 1930 (India) and your bank immediately, preserve all screenshots, and file at cybercrime.gov.in.'
            : 'The backend is currently unreachable, so CYRA is running offline. Connect the FastAPI backend for live Gemini reasoning, OCR, and URL checks.',
          meta: {
            mode: paid ? 'incident_response' : 'general',
            ai_powered: false,
            recommended_actions: paid
              ? [
                  'Call 1930 immediately if funds were lost (India).',
                  'Contact your bank/UPI app via official channels to dispute the transaction.',
                  'File a complaint at cybercrime.gov.in.',
                ]
              : ['Connect the FastAPI backend to enable full CYRA AI investigations.'],
            uncertainty_note: 'Offline fallback — no external intelligence or AI call ran.',
            follow_up_questions: ['I already paid via UPI — what do I do?', 'How do I recognize a task scam?'],
            can_save_case: paid,
          },
          created_at: now,
        },
      };
    }
  },

  async fetchCyraConversations() {
    try {
      const res = await fetch(`${API_BASE}/api/cyra/conversations`, { signal: AbortSignal.timeout(4000) });
      if (res.ok) return (await res.json()).conversations;
    } catch {
      // offline
    }
    return [];
  },

  async fetchCyraConversation(conversationId: string) {
    try {
      const res = await fetch(`${API_BASE}/api/cyra/conversations/${encodeURIComponent(conversationId)}`, {
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok) return (await res.json()).conversation;
    } catch {
      // offline
    }
    return null;
  },

  async deleteCyraConversation(conversationId: string) {
    try {
      const res = await fetch(`${API_BASE}/api/cyra/conversations/${encodeURIComponent(conversationId)}`, {
        method: 'DELETE',
        signal: AbortSignal.timeout(4000),
      });
      return res.ok;
    } catch {
      return false;
    }
  },
};

// =========================================================================
// OFFLINE v5.0 BEHAVIORAL & NORMALIZATION ENGINE (HONESTLY LABELLED)
// Mirrors backend/detection/ guarantees for Netlify standalone users:
// - Unicode NFKC, zero-width stripping, Cyrillic/Greek homoglyph folding, de-spacing
// - Contextual educational & benign banking notification filtering
// - Multilingual EN / HI / Hinglish / BN / Banglish behavioral rules + sequences
// - NEVER returns 'SAFE' or 'Authentic'; returns 'INCONCLUSIVE' on ambiguity!
// =========================================================================

const LOCAL_CONFUSABLES: Record<string, string> = {
  '\u0430': 'a', '\u0410': 'A', '\u0435': 'e', '\u0415': 'E',
  '\u043e': 'o', '\u041e': 'O', '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C', '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X', '\u0456': 'i', '\u0406': 'I',
  '\u0455': 's', '\u0405': 'S', '\u043d': 'h', '\u041d': 'H',
  '\u03b1': 'a', '\u03bf': 'o', '\u03b5': 'e', '\u03c1': 'p', '\u03c5': 'u',
};

function normalizeLocalText(raw: string) {
  const original = (raw || '').replace(/\x00/g, ' ').trim().slice(0, 15000);
  const evasionSignals: string[] = [];

  const zwMatches = original.match(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]/g);
  if (zwMatches) evasionSignals.push(`Contains ${zwMatches.length} invisible/zero-width Unicode character(s)`);
  const noZw = original.replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]/g, '');

  let homoglyphs = 0;
  let folded = '';
  for (const ch of noZw) {
    if (LOCAL_CONFUSABLES[ch]) {
      homoglyphs += 1;
      folded += LOCAL_CONFUSABLES[ch];
    } else {
      folded += ch;
    }
  }
  if (homoglyphs > 0) evasionSignals.push(`Contains ${homoglyphs} mixed-script homoglyph character(s)`);

  let nfkc = folded.normalize('NFKC');
  if (/[\uFF01-\uFF5E]/.test(noZw)) evasionSignals.push('Uses fullwidth Unicode characters');
  try {
    if ((nfkc.match(/%[0-9a-fA-F]{2}/g) || []).length >= 2) {
      const dec = decodeURIComponent(nfkc);
      if (dec !== nfkc) {
        nfkc = dec;
        evasionSignals.push('Contains percent-encoded text/URL sequences');
      }
    }
  } catch {
    // ignore malformed percent sequences
  }

  const normalized = nfkc.replace(/[ \t\r\f\v]+/g, ' ').trim();
  const collapsed = normalized.replace(/\b(?:[a-zA-Z][\s._*-]){2,}[a-zA-Z]\b/g, (m) => m.replace(/[\s._*-]/g, ''));
  if (
    collapsed.toLowerCase() !== normalized.toLowerCase() &&
    /\b(?:otp|pin|cvv|kyc|upi|bank|password|click|link|pay|urgent|task|refund|bonus)\b/i.test(collapsed) &&
    !/\b(?:otp|pin|cvv|kyc|upi|bank|password|click|link|pay|urgent|task|refund|bonus)\b/i.test(normalized)
  ) {
    evasionSignals.push('Contains intentionally spaced or punctuated sensitive keywords');
  }

  return { original, normalized, collapsed, evasionSignals };
}

function localScanEngine(text: string, platform: string, hasImage: boolean, _familyAlert: boolean): ScanResult {
  const norm = normalizeLocalText(text);
  const views = norm.collapsed.toLowerCase() !== norm.normalized.toLowerCase() ? [norm.normalized, norm.collapsed] : [norm.normalized];
  const scanView = norm.collapsed || norm.normalized;

  // Parse upi://pay URIs directly
  const upiUriMatches = Array.from(new Set(scanView.match(/upi:\/\/pay\?[^\s<>"']+/gi) || [])).slice(0, 5);
  const parsedUpiUris = upiUriMatches.map((uri) => {
    const flags: string[] = [];
    let pa = '';
    let pn = '';
    let am: string | null = null;
    let tn = '';
    let mc: string | null = null;
    let cu = 'INR';
    try {
      const u = new URL(uri);
      pa = (u.searchParams.get('pa') || '').toLowerCase();
      pn = u.searchParams.get('pn') || '';
      am = u.searchParams.get('am');
      tn = u.searchParams.get('tn') || '';
      mc = u.searchParams.get('mc');
      cu = (u.searchParams.get('cu') || 'INR').toUpperCase();
      if (/\b(refund|cashback|prize|lottery|customs|clearance|kyc|registration|activation|task|verify|deposit|fine|bail|digital\s*arrest)\b/i.test(tn)) {
        flags.push(`Transaction note uses lure wording: '${tn.slice(0, 60)}'`);
      }
      if (am && Number(am) > 0 && flags.length) {
        flags.push(`Pre-filled amount (${cu} ${am}) paired with refund/task/customs wording — UPI payments always DEBIT your account`);
      }
      if (pa && !mc) flags.push('No merchant category code (mc) — appears to be a personal/P2P VPA');
    } catch {
      flags.push('Malformed UPI URI');
    }
    return { uri, payee_vpa: pa, payee_name: pn, amount: am, currency: cu, merchant_code: mc, note: tn, flags, severity: flags.length >= 2 ? 'high' : flags.length ? 'medium' : 'info' };
  });

  const upiMatches = Array.from(
    new Set([
      ...(scanView.match(/\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}\b/g) || [])
        .map((v) => v.toLowerCase())
        .filter((v) => !/@(gmail|yahoo|hotmail|outlook|icloud|proton)\./.test(v)),
      ...parsedUpiUris.map((p) => p.payee_vpa).filter(Boolean),
    ])
  );
  const phoneMatches = Array.from(new Set(scanView.match(/(?:\+91[\s-]?)?[6-9]\d{9}/g) || []));
  const handleMatches = Array.from(
    new Set(
      (scanView.match(/(?<![\w.])@[A-Za-z0-9_]{4,30}/g) || []).filter(
        (h) => !upiMatches.some((u) => u.endsWith(h.toLowerCase()))
      )
    )
  );
  const urlMatches = Array.from(new Set(scanView.match(/https?:\/\/[^\s<>"]+|www\.[^\s<>"]+/g) || []));

  const isEducational = /\b(how scammers (?:steal|use|trick|operate|work|target)|article explains|this guide explains|cyber(?:\s+)?safety tip|never (?:share|send|give|enter|disclose)(?:\s+your)?\s+(?:otp|pin|password|cvv|card)|do not (?:share|send|click|pay)(?:\s+your)?\s+(?:otp|pin|password|cvv)|protect yourself from|stay safe from|how to (?:spot|avoid|recognize|identify)|awareness (?:post|article|guide|message)|warning signs of|fraudsters often|scammers (?:often|usually|may|try to)|banks never ask for|rbi advises)\b/i.test(norm.normalized);
  const hasAction = /\b(send|share|give|tell|enter|type|provide|submit|forward|reply\s+with|verify|update|click|tap|open|install|download|pay|transfer|deposit|scan|approve|call\s+back|stay\s+on\s+call|bhejo|batao|karo|daalo|jama\s+karo|dao|pathao|koro|lagbe)\b|भेजें|बताएं|डालें|जमा\s+करें|पाठান|দিন|করুন/i.test(scanView);
  const isBenignTxn = /(?:rs\.?|inr|₹)\s*[\d,]+(?:\.\d{1,2})?\s+(?:has been\s+)?(?:debited|credited)\s+(?:from|to)\s+(?:your\s+)?(?:a\/c|account|bank|card)|available\s+bal(?:ance)?\s*(?:is|:)/i.test(norm.normalized) && !urlMatches.length && !upiMatches.length && !/\b(share\s+otp|click|update\s+kyc|blocked|suspended|pay\s+fee|anydesk)\b/i.test(scanView);

  const families: { id: string; label: string; weight: number; requiresAction?: boolean; re: RegExp }[] = [
    { id: 'otp_credential_harvesting', label: 'OTP & Credential Harvesting', weight: 42, requiresAction: true, re: /(?:send|share|enter|tell|provide|give|batao|bhejo|dao|pathao|भेजें|बताएं|পাঠান).{0,35}\b(?:otp|one[\s-]?time[\s-]?password|cvv|mpin|upi[\s-]?pin|atm[\s-]?pin|password|passcode|login\s*details|bank\s*details|credentials)\b|\b(?:otp|password|cvv|pin|credentials)\b.{0,35}(?:required|needed|enter|share|submit|immediately|bhejo|dao|lagbe)/i },
    { id: 'fake_kyc_account_suspension', label: 'Fake KYC / Account Blocking Threat', weight: 45, re: /(?:account|a\/c|card|sim|wallet|upi|netbanking|khata)\s+(?:will\s+be|has\s+been|is\s+going\s+to\s+be|getting)\s+(?:blocked|suspended|frozen|deactivated|closed|band)|(?:kyc|pan|aadhaar)\s+(?:is\s+)?(?:expired|pending|incomplete|suspended|not\s+updated).{0,60}(?:click|link|update|verify|blocked|suspended|hours|today|immediately)|(?:update|verify|complete)\s+(?:your\s+)?kyc.{0,45}(?:click|link|http|www|avoid|block|suspend)|(?:apnar|apni).{0,25}(?:account|khata|sim).{0,25}(?:bondho|block)/i },
    { id: 'task_job_scam', label: 'Job & Task-Based Earning Scam', weight: 34, re: /(?:like|subscribe|rate|review|watch).{0,25}(?:youtube|instagram|google|video|reel|hotel|app|product).{0,35}(?:earn|income|salary|daily|₹|rs\.?|inr|money|kamai|taka)|(?:earn|make|income).{0,20}(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*.{0,20}(?:per\s+day|daily|weekly|hourly|a\s+day)|(?:prepaid|vip|simple|online)\s+task|ghar\s+baithe.{0,25}(?:earn|kamai|paisa|income|job)|ghore\s+bose.{0,25}(?:earn|aay|taka|income|kaj)|घर\s+बैठे.{0,25}(?:कमाई|रुपए|पैसे)|ঘরে\s+বসে.{0,25}(?:আয়|টাকা|ইনকাম)/i },
    { id: 'advance_fee_fraud', label: 'Advance-Fee / Registration Deposit', weight: 38, re: /(?:refundable|security|registration|activation|joining|processing|clearance|release|unlock|withdrawal|customs|delivery)\s+(?:fee|deposit|charge|amount|payment)|(?:pay|deposit|send|transfer)\s+(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*.{0,40}(?:activate|unlock|withdraw|release|register|start|join|claim|receive)|(?:age|pehle|first)\s+(?:taka|paise|money|amount|fee).{0,20}(?:dao|bhejo|pay|deposit|send)|पंजीकरण\s+शुल्क|অগ্রিম\s+(?:টাকা|ফি)/i },
    { id: 'upi_qr_manipulation', label: 'UPI Collect / QR Payment Trap', weight: 48, re: /(?:scan|use).{0,25}qr(?:\s*code)?.{0,35}(?:receive|get|accept|claim|refund|credit|cashback|paise|taka)|(?:enter|type|put|dal|din).{0,25}(?:upi\s*)?pin.{0,35}(?:receive|get|accept|refund|credit|cashback)|(?:approve|accept).{0,25}(?:collect|payment)\s+request.{0,35}(?:receive|refund|credit|claim)/i },
    { id: 'investment_crypto_scam', label: 'Guaranteed-Return Investment / Crypto Fraud', weight: 38, re: /(?:guaranteed|assured|fixed|100%|zero[\s-]?risk|risk[\s-]?free)\s+(?:return|profit|income|earning)|double\s+your\s+(?:money|capital|investment|crypto)|\b(?:[2-9]|10|\d{2})x\s+(?:return|profit|money)|paisa\s+double|taka\s+digun|টাকা\s+দ্বিগুণ|गारंटीड\s+रिटर्न/i },
    { id: 'digital_arrest_impersonation', label: 'Digital Arrest / Law-Enforcement Impersonation', weight: 52, re: /digital\s+arrest|stay\s+on\s+(?:this\s+)?(?:video|skype|whatsapp)\s+call|(?:cbi|ed|ncb|trai|cyber\s*(?:cell|police)|narcotics|supreme\s+court).{0,60}(?:warrant|case|arrest|money\s+laundering|illegal|fine|transfer|safe\s+account)|डिजिटल\s+अरेस्ट|ডিজিটাল\s+অ্যারেস্ট/i },
    { id: 'courier_delivery_scam', label: 'Courier & Customs Hold Scam', weight: 34, re: /(?:parcel|package|courier|shipment).{0,45}(?:held|seized|stuck|on\s+hold|detained|customs|illegal|drugs|clearance|redelivery)|customs\s+(?:department|officer|clearance|duty|fine).{0,45}(?:pay|fee|upi|arrest|legal|seized)/i },
    { id: 'remote_access_malware', label: 'Remote-Access App / Suspicious APK Coercion', weight: 48, re: /\b(?:anydesk|teamviewer|quicksupport|rustdesk|airdroid)\b|(?:install|download|open).{0,30}(?:\.apk\b|apk\s+file|unknown\s+sources|accessibility\s+permission|screen\s*shar(?:e|ing))/i },
    { id: 'fake_support_impersonation', label: 'Fake Customer Support / Brand Impersonation', weight: 26, requiresAction: true, re: /(?:official\s+support|customer\s+care|helpline\s+executive|bank\s+manager).{0,45}(?:call|whatsapp|number|refund|verify|urgent|pay|install|link)|(?:electricity\s+bill|challan|income\s+tax|pm[\s-]?yojana).{0,45}(?:disconn|cut\s+off|penalty|refund|claim|update|pay|link|apk)/i },
    { id: 'lottery_prize_refund', label: 'Prize, Lottery, or Fake Refund Lure', weight: 28, re: /(?:you\s+have\s+won|congratulations.{0,25}winner|kbc\s+winner|lucky\s+draw\s+winner)|(?:claim|collect)\s+(?:your\s+)?(?:free\s+)?(?:prize|lottery|reward|refund|cashback|gift\s+card|bonus)/i },
    { id: 'loan_app_harassment', label: 'Predatory Loan / Extortion Threat', weight: 34, re: /instant\s+(?:cash\s+)?loan.{0,30}(?:no\s+(?:doc|cibil|verification)|pre[\s-]?approved.{0,20}fee)|(?:leak|send|share|morph).{0,25}(?:photos?|video|contacts?|family).{0,30}(?:unless|pay|repay|money)/i },
    { id: 'urgency_coercion', label: 'Urgency or Time-Pressure Coercion', weight: 12, re: /\b(?:act\s+now|urgent(?:ly)?|immediately|right\s+now|last\s+chance|expires?\s+(?:today|tonight|in\s+\d+)|within\s+\d+\s+(?:min|hour|hr)|only\s+\d+\s+slots?\s+left|hurry|jaldi\s+karo|turant|ekhoni|taratari)\b|तुरंत|এখনই|অবিলম্বে/i },
  ];

  let score = 0;
  const matchedIds = new Set<string>();
  const evidence: string[] = [];
  const redFlags: string[] = [];
  const matchedClusters: string[] = [];

  for (const fam of families) {
    if (!views.some((v) => fam.re.test(v))) continue;
    if (isEducational && !urlMatches.length && !upiMatches.length && ['otp_credential_harvesting', 'fake_support_impersonation', 'urgency_coercion'].includes(fam.id)) continue;
    if (fam.requiresAction && !hasAction && !urlMatches.length) continue;
    if (isBenignTxn && fam.id === 'urgency_coercion') continue;
    matchedIds.add(fam.id);
    score += fam.weight;
    evidence.push(`Behavioral signal matched: ${fam.label}.`);
    redFlags.push(fam.label);
  }

  // Sequence escalations
  if (matchedIds.has('task_job_scam') && (matchedIds.has('advance_fee_fraud') || upiMatches.length)) {
    score += 24;
    evidence.push('Coordinated sequence: job/task earning promise combined with upfront deposit or personal UPI ID.');
  }
  if (matchedIds.has('fake_kyc_account_suspension') && (urlMatches.length || matchedIds.has('otp_credential_harvesting'))) {
    score += 26;
    evidence.push('Coordinated sequence: account-suspension threat paired with link or credential request.');
  }
  if (matchedIds.has('urgency_coercion') && (matchedIds.has('advance_fee_fraud') || matchedIds.has('otp_credential_harvesting') || matchedIds.has('fake_kyc_account_suspension') || matchedIds.has('digital_arrest_impersonation'))) {
    score += 12;
  }

  if (norm.evasionSignals.length) {
    score += Math.min(norm.evasionSignals.length * 10, 20);
    evidence.push(...norm.evasionSignals);
    redFlags.push('Text obfuscation / evasion attempt');
  }

  for (const pu of parsedUpiUris) {
    if (pu.flags.length) {
      score += 28;
      evidence.push(...pu.flags);
      redFlags.push('Suspicious UPI payment URI');
    }
  }

  if (
    upiMatches.some((u) => ['earnquick99@okaxis', 'crypto_signals_vip@ybl', 'customs_clearance_fee@okicici'].includes(u)) ||
    urlMatches.some((u) => /fast-reward-claim\.online|task-revenue-hub\.online|sbi-card-verify\.net|amaz0n-secure-login\.top/i.test(u))
  ) {
    score = Math.max(score, 90);
    matchedClusters.push('Matched seeded reference dataset entity');
    evidence.push('Identifier matches the demo reference intelligence fixture.');
  }

  score = Math.max(0, Math.min(100, score));
  const tokens = norm.normalized.split(/\s+/).filter(Boolean).length;
  const isAmbiguousShort = score < 56 && matchedIds.size === 0 && !matchedClusters.length && (tokens < 4 || norm.normalized.length < 18);

  const verdict: ThreatVerdict =
    matchedClusters.length || score >= 82
      ? 'MALICIOUS'
      : score >= 56
      ? 'HIGH_RISK'
      : score >= 28
      ? 'SUSPICIOUS'
      : isAmbiguousShort || hasImage
      ? 'INCONCLUSIVE'
      : 'NO_THREAT_DETECTED';

  const threatStatus: VerificationStatus = matchedClusters.length
    ? 'VERIFIED_FRAUD'
    : verdict === 'MALICIOUS' || verdict === 'HIGH_RISK'
    ? 'SUSPICIOUS'
    : verdict === 'SUSPICIOUS'
    ? 'UNVERIFIED'
    : verdict === 'INCONCLUSIVE'
    ? 'INCONCLUSIVE'
    : 'NO_THREAT_DETECTED';

  let scamType = 'No Threat Indicators Detected';
  if (matchedIds.has('digital_arrest_impersonation')) scamType = 'Digital Arrest / Impersonation Scam';
  else if (matchedIds.has('remote_access_malware')) scamType = 'Remote-Access App / APK Scam';
  else if (matchedIds.has('upi_qr_manipulation')) scamType = 'UPI / QR Payment Trap';
  else if (matchedIds.has('fake_kyc_account_suspension') || matchedIds.has('otp_credential_harvesting')) scamType = 'Phishing / Credential Theft';
  else if (matchedIds.has('task_job_scam')) scamType = 'Task & Advance-Fee Scam';
  else if (matchedIds.has('investment_crypto_scam')) scamType = 'Investment / Crypto Fraud';
  else if (matchedIds.has('courier_delivery_scam')) scamType = 'Courier & Customs Scam';
  else if (matchedIds.has('advance_fee_fraud')) scamType = 'Advance-Fee Fraud';
  else if (verdict === 'INCONCLUSIVE') scamType = 'Inconclusive — Insufficient Evidence';

  const limitations = [
    'Analysis backend was unreachable — checks ran locally in your browser using deterministic rules only.',
    'AI semantic reasoning and live URL/domain reputation checks did not run.',
  ];
  if (hasImage) limitations.push('Screenshot OCR/QR image decoding requires the FastAPI backend and did not run.');
  if (verdict === 'NO_THREAT_DETECTED') {
    limitations.push('No threat detected does NOT certify the sender, link, or transaction as authentic.');
  }
  if (verdict === 'INCONCLUSIVE') {
    limitations.push('Insufficient context or unavailable analysis layers prevented a reliable conclusion.');
  }

  return {
    scan_id: 'SP-LOCAL-' + Math.random().toString(36).slice(2, 8).toUpperCase(),
    timestamp: new Date().toISOString(),
    platform,
    risk_score: score,
    verdict,
    threat_status: threatStatus,
    scam_type: scamType,
    confidence: matchedClusters.length ? 85 : verdict === 'INCONCLUSIVE' ? 28 : score >= 56 ? 68 : 45,
    analysis_coverage: hasImage ? 35 : 50,
    analysis_status: 'partial',
    limitations,
    engine_version: '5.0.0-local',
    categories: Array.from(matchedIds),
    evasion_signals: norm.evasionSignals,
    qr_analysis: { qr_decoder_status: hasImage ? 'decoder_unavailable' : 'not_needed', decoded_payloads: [], upi_uris: parsedUpiUris },
    analysis_mode: 'local_fallback',
    ai_available: false,
    input_types_analyzed: [
      ...(norm.normalized ? ['text'] : []),
      ...(urlMatches.length ? ['url'] : []),
      ...(upiMatches.length || parsedUpiUris.length ? ['payment'] : []),
      ...(hasImage ? ['image'] : []),
    ],
    summary:
      verdict === 'MALICIOUS' || verdict === 'HIGH_RISK'
        ? `Local v5.0 behavioral checks flagged strong scam indicators (${scamType}). Do not pay or share credentials.`
        : verdict === 'SUSPICIOUS'
        ? 'Warning signs detected locally. Pause and verify independently before acting.'
        : verdict === 'INCONCLUSIVE'
        ? 'Insufficient context or unavailable backend checks prevented a reliable determination.'
        : 'No active threat indicators matched local checks. This does NOT certify the sender or message as authentic.',
    reason: evidence.length ? evidence.join(' ') : 'No behavioral scam indicators triggered in offline checks.',
    evidence: evidence.length ? evidence : ['No offline behavioral indicators triggered.'],
    red_flags: redFlags,
    recommended_action:
      score >= 56
        ? 'Do not send money, share OTPs/PINs, install APKs, or open suspicious links. If already affected in India, call 1930.'
        : verdict === 'INCONCLUSIVE'
        ? 'Provide more context (full message, sender, URL, or connect backend) before acting.'
        : 'Verify unexpected requests independently; stay alert to follow-up payment or OTP demands.',
    recommended_actions:
      score >= 56
        ? [
            'Do not send money, deposits, or verification fees.',
            'Do not share OTPs, UPI PINs, passwords, or CVVs.',
            'Verify independently via an official app or website.',
            'Call 1930 or visit cybercrime.gov.in if money was sent in India.',
          ]
        : ['Verify unexpected financial or login requests independently.'],
    evidence_sources: {
      observed: evidence,
      ai_interpretation: [],
      external_intelligence: matchedClusters,
      uncertainty_notes: limitations,
    },
    upi_ids: upiMatches,
    phone_numbers: phoneMatches,
    social_handles: handleMatches,
    detected_urls: urlMatches,
    website_analysis: urlMatches.map((u) => ({
      url: u,
      reachable: false,
      status: null,
      https: u.startsWith('https://'),
      hostname: u.replace(/^https?:\/\//, '').split('/')[0],
      redirected: false,
      suspicious_signals: ['Offline mode: URL was not fetched or reputation-checked.'],
    })),
    community: { total: 0, scam_reports: 0, safe_reports: 0, unsure_reports: 0, community_verdict: 'NO_DATA' },
    ocr: {
      requested: hasImage,
      success: false,
      error: hasImage ? 'Screenshot OCR requires the FastAPI backend.' : null,
    },
    family_shield: {
      requested: false,
      alert_sent: false,
      dispatched_via: 'unavailable_offline',
      threshold: 80,
    },
    self_healing: {
      status: 'OFFLINE',
      brightdata_available: false,
      local_fallback_active: true,
      recovered: false,
      message: 'Backend unavailable. Local v5.0 behavioral rules were used.',
    },
    isDemoData: false,
  };
}
