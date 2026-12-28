import { ScanResult, ThreatVerdict } from '../types';

export type ThemePreference = 'light' | 'dark' | 'system';

const THEME_STORAGE_KEY = 'sp_theme_pref_v1';

export function getSavedTheme(): ThemePreference {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val === 'light' || val === 'dark' || val === 'system') return val;
  } catch {
    // ignore storage errors
  }
  return 'light'; // Light mode is strictly the default for new users
}

export function resolveTheme(pref: ThemePreference): 'light' | 'dark' {
  if (pref === 'light' || pref === 'dark') return pref;
  if (typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches) {
    return 'dark';
  }
  return 'light';
}

export function applyTheme(pref: ThemePreference): 'light' | 'dark' {
  const effective = resolveTheme(pref);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, pref);
  } catch {
    // ignore
  }
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-theme', effective);
    document.documentElement.style.colorScheme = effective;
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', effective === 'dark' ? '#0B1220' : '#F4F6FB');
    }
  }
  return effective;
}

/**
 * Normalizes disparate scam_type labels from backend rules, AI output, or legacy records
 * into one canonical category so dashboards, filters, and charts never duplicate entries.
 */
export function normalizeThreatCategory(rawType?: string | null): string {
  const t = (rawType || '').trim().toLowerCase();
  if (!t || t === 'none' || t.includes('no clear')) return 'No Clear Pattern';
  if (t.includes('task') || t.includes('job') || t.includes('work from home') || t.includes('recruit')) {
    return 'Job & Task Scams';
  }
  if (t.includes('crypto') || t.includes('invest') || t.includes('trading') || t.includes('ponzi') || t.includes('yield')) {
    return 'Investment Scams';
  }
  if (t.includes('upi') || t.includes('payment') || t.includes('refund') || t.includes('qr') || t.includes('advance')) {
    return 'UPI & Payment Fraud';
  }
  if (t.includes('phish') || t.includes('kyc') || t.includes('credential') || t.includes('otp') || t.includes('account takeover')) {
    return 'Phishing & Links';
  }
  if (t.includes('courier') || t.includes('parcel') || t.includes('customs') || t.includes('delivery')) {
    return 'Courier & Delivery Scams';
  }
  if (t.includes('digital arrest') || t.includes('impersonat') || t.includes('police') || t.includes('cbi') || t.includes('support')) {
    return 'Impersonation & Support';
  }
  if (t.includes('apk') || t.includes('remote') || t.includes('anydesk') || t.includes('malware')) {
    return 'Device & App Threats';
  }
  if (t.includes('lottery') || t.includes('prize') || t.includes('reward') || t.includes('giveaway')) {
    return 'Prize & Giveaway Scams';
  }
  if (t.includes('loan')) {
    return 'Loan App Scams';
  }
  if (t.includes('romance') || t.includes('sextort')) {
    return 'Social Media Scams';
  }
  return 'Suspicious Activity';
}

export function getDisplayVerdict(verdict: ThreatVerdict, score?: number): {
  label: string;
  shortLabel: string;
  headlinePrefix: string;
  tone: 'critical' | 'high' | 'warning' | 'neutral' | 'low';
} {
  if (verdict === 'MALICIOUS' || verdict === 'SCAM') {
    return { label: 'Malicious', shortLabel: 'Malicious', headlinePrefix: 'Strong evidence of', tone: 'critical' };
  }
  if (verdict === 'HIGH_RISK') {
    return { label: 'High Risk', shortLabel: 'High Risk', headlinePrefix: 'Multiple strong signs of', tone: 'high' };
  }
  if (verdict === 'SUSPICIOUS') {
    return { label: 'Suspicious', shortLabel: 'Suspicious', headlinePrefix: 'Warning signs of', tone: 'warning' };
  }
  if (verdict === 'INCONCLUSIVE') {
    return { label: 'Inconclusive', shortLabel: 'Inconclusive', headlinePrefix: 'Insufficient evidence for', tone: 'neutral' };
  }
  if (verdict === 'NO_THREAT_DETECTED' || verdict === 'LOW_RISK' || verdict === 'SAFE') {
    if (typeof score === 'number' && score >= 28) {
      return { label: 'Suspicious', shortLabel: 'Suspicious', headlinePrefix: 'Warning signs of', tone: 'warning' };
    }
    return {
      label: 'No Threat Detected',
      shortLabel: 'No Threat Detected',
      headlinePrefix: 'No active threat indicators for',
      tone: 'low',
    };
  }
  return { label: 'Inconclusive', shortLabel: 'Inconclusive', headlinePrefix: 'Could not confirm', tone: 'neutral' };
}

export function buildDownloadableReportText(result: ScanResult): string {
  const cat = normalizeThreatCategory(result.scam_type);
  const verdict = getDisplayVerdict(result.verdict, result.risk_score).label;
  return [
    'SocialProtect — Investigation Report',
    '====================================',
    `Case ID: ${result.scan_id}`,
    `Date: ${new Date(result.timestamp).toLocaleString()}`,
    `Platform: ${result.platform}`,
    `Category: ${cat}`,
    `Verdict: ${verdict}`,
    `Risk Score: ${result.risk_score}/100 (Confidence: ${result.confidence}% | Coverage: ${result.analysis_coverage ?? 'N/A'}%)`,
    `Analysis Status: ${result.analysis_status || 'unknown'} | Engine: ${result.engine_version || 'legacy'}`,
    `Analysis Mode: ${result.analysis_mode || 'deterministic_fallback'}`,
    '',
    'Limitations & Uncertainty',
    '-------------------------',
    ...(result.limitations?.length
      ? result.limitations.map((l) => `- ${l}`)
      : ['- No threat detected does NOT certify the sender, link, or transaction as authentic.']),
    '',
    'Plain-Language Summary',
    '----------------------',
    result.summary || result.reason,
    '',
    'Extracted Indicators',
    '--------------------',
    `UPI IDs: ${result.upi_ids.length ? result.upi_ids.join(', ') : 'None found'}`,
    `Phone Numbers: ${result.phone_numbers.length ? result.phone_numbers.join(', ') : 'None found'}`,
    `URLs: ${result.detected_urls.length ? result.detected_urls.join(', ') : 'None found'}`,
    `Social Handles: ${result.social_handles.length ? result.social_handles.join(', ') : 'None found'}`,
    '',
    'Key Red Flags',
    '-------------',
    ...(result.red_flags?.length ? result.red_flags.map((f) => `- ${f}`) : ['- No major red flags isolated.']),
    '',
    'Recommended Next Steps',
    '----------------------',
    result.recommended_action || 'Verify independently through an official channel before acting.',
    '',
    'Note: Absence of detected indicators does not guarantee safety.',
    'SocialProtect provides guidance only and does not replace law enforcement, banks, or official reporting services (1930 / cybercrime.gov.in / sancharsaathi.gov.in).',
  ].join('\n');
}
