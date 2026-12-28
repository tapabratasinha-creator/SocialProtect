import { ScanResult } from '../types';
import { StructuredEvidenceItem } from '../components/sp/EvidenceCard';
import { ExternalCheckState } from '../components/sp/VerificationStatus';

export function getPlainVerdictHeadline(result: ScanResult): string {
  const type = (result.scam_type || '').toLowerCase();

  if (result.verdict === 'MALICIOUS' || result.verdict === 'SCAM' || result.verdict === 'HIGH_RISK') {
    const prefix = result.verdict === 'MALICIOUS' || result.verdict === 'SCAM' ? 'Strong evidence of' : 'Multiple strong signs of';
    if (type.includes('task')) return `${prefix} a task scam`;
    if (type.includes('crypto') || type.includes('investment') || type.includes('yield')) {
      return `${prefix} investment fraud`;
    }
    if (type.includes('courier') || type.includes('customs')) {
      return `${prefix} a courier or customs scam`;
    }
    if (type.includes('impersonation')) return `${prefix} an impersonation attempt`;
    if (type.includes('phish') || type.includes('kyc') || type.includes('credential')) {
      return `${prefix} a phishing or account-takeover attempt`;
    }
    if (type.includes('advance')) return `${prefix} advance-payment fraud`;
    if (type.includes('lottery') || type.includes('prize')) return `${prefix} a prize or lottery scam`;
    return `${prefix} potentially fraudulent activity`;
  }

  if (result.verdict === 'SUSPICIOUS') {
    return 'Some suspicious indicators found';
  }

  if (result.verdict === 'INCONCLUSIVE') {
    return 'Insufficient evidence for a reliable conclusion';
  }

  if (result.verdict === 'NO_THREAT_DETECTED' || result.verdict === 'LOW_RISK') {
    return 'No active threat indicators detected (does not certify authenticity)';
  }

  return 'Insufficient evidence for a reliable conclusion';
}

export function getInputTypeLabel(result: ScanResult): string {
  const types = result.input_types_analyzed || [];
  if (types.includes('file')) return 'File / APK static check';
  if (types.includes('qr')) return 'QR / payment URI';
  if (types.includes('image') && types.includes('text')) return 'Message & screenshot';
  if (types.includes('image')) return 'Screenshot';
  if (types.includes('payment')) return 'Payment details';
  if (types.includes('url') && types.length === 1) return 'Website URL';
  if (result.platform && /instagram|telegram|facebook|x|twitter/i.test(result.platform) && types.includes('url')) {
    return 'Social profile / post';
  }
  if (types.includes('url')) return 'Message & URL';
  return 'Message';
}

export function buildStructuredEvidence(result: ScanResult): StructuredEvidenceItem[] {
  const items: StructuredEvidenceItem[] = [];
  const seen = new Set<string>();

  const add = (item: StructuredEvidenceItem) => {
    const key = `${item.source}:${item.title}:${item.excerpt || ''}`.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    items.push(item);
  };

  // 1. Directly observed identifiers
  if (result.upi_ids.length > 0) {
    add({
      title: 'Payment identifier found in content',
      explanation: 'A UPI Virtual Payment Address was extracted directly from the submitted text or screenshot.',
      excerpt: result.upi_ids.join(', '),
      source: 'observed',
      relevance: 'Info',
    });
  }
  if (result.phone_numbers.length > 0) {
    add({
      title: 'Phone number found in content',
      explanation: 'A phone number was extracted directly from the submitted material.',
      excerpt: result.phone_numbers.join(', '),
      source: 'observed',
      relevance: 'Info',
    });
  }
  if (result.social_handles.length > 0) {
    add({
      title: 'Social handle found in content',
      explanation: 'One or more social account handles were detected in the submitted text.',
      excerpt: result.social_handles.join(', '),
      source: 'observed',
      relevance: 'Info',
    });
  }

  // 2. External intelligence / reference dataset matches
  if (result.evidence_sources?.external_intelligence?.length) {
    for (const ext of result.evidence_sources.external_intelligence) {
      const isSeeded = /seed|demo|registry/i.test(ext);
      add({
        title: isSeeded ? 'Matched reference flagged record' : 'External check finding',
        explanation: ext,
        source: isSeeded ? 'reference' : 'external',
        relevance: isSeeded ? 'High' : 'Medium',
      });
    }
  }

  // 3. URL inspection outcomes
  if (result.website_analysis?.length) {
    for (const site of result.website_analysis) {
      if (site.blocked) {
        add({
          title: 'Link blocked by safety guard',
          explanation: site.suspicious_signals.join(' ') || 'This URL points to a restricted or invalid address.',
          excerpt: site.url,
          source: 'external',
          relevance: 'High',
        });
      } else if (site.suspicious_signals?.length) {
        const isOffline = site.suspicious_signals.some((s) => /offline/i.test(s));
        add({
          title: isOffline ? 'Link not fetched (offline mode)' : 'Suspicious link characteristics',
          explanation: site.suspicious_signals.join(' · '),
          excerpt: site.url,
          source: isOffline ? 'unverified' : 'external',
          relevance: isOffline ? 'Info' : 'Medium',
        });
      }
    }
  }

  // 4. Directly observed rule signals / text patterns
  if (result.evidence_sources?.observed?.length) {
    for (const obs of result.evidence_sources.observed) {
      if (/^Extracted (UPI|phone|handle|URL)/i.test(obs)) continue;
      add({
        title: 'Pattern detected in content',
        explanation: obs,
        source: 'observed',
        relevance: result.risk_score >= 60 ? 'High' : 'Medium',
      });
    }
  }

  // 5. AI interpretation (kept separate from observed facts)
  if (result.ai_available && result.evidence_sources?.ai_interpretation?.length) {
    for (const aiNote of result.evidence_sources.ai_interpretation) {
      add({
        title: 'Contextual risk indicator',
        explanation: aiNote,
        source: 'ai',
        relevance: result.risk_score >= 60 ? 'High' : 'Medium',
      });
    }
  }

  // 6. Fallback when evidence_sources is absent (e.g. older stored records)
  if (items.length === 0 && result.evidence?.length) {
    for (const ev of result.evidence) {
      add({
        title: 'Reported indicator',
        explanation: ev,
        source: result.ai_available ? 'ai' : 'observed',
        relevance: result.risk_score >= 60 ? 'High' : 'Medium',
      });
    }
  }

  // 7. Community reports
  if (result.community && result.community.total > 0) {
    add({
      title: 'Community feedback recorded',
      explanation: `${result.community.scam_reports} marked suspicious/scam, ${result.community.safe_reports} marked safe, ${result.community.unsure_reports} unsure. Community votes alone do not prove fraud.`,
      source: 'community',
      relevance: 'Info',
    });
  }

  return items;
}

export function getExternalVerificationSummary(result: ScanResult): {
  state: ExternalCheckState;
  title: string;
  description: string;
} {
  if (result.analysis_mode === 'local_fallback') {
    return {
      state: 'unavailable',
      title: 'External verification unavailable (local mode)',
      description:
        'The analysis backend could not be reached, so AI reasoning, screenshot reading, and live website checks did not run. Missing checks do not mean the content is safe.',
    };
  }

  if (result.website_analysis?.some((s) => s.blocked)) {
    return {
      state: 'blocked',
      title: 'Unsafe or restricted link blocked',
      description:
        'One or more links pointed to a private, local, or invalid address and were stopped by SocialProtect’s network guard.',
    };
  }

  if (result.ocr?.requested && !result.ocr.success) {
    return {
      state: 'incomplete',
      title: 'Screenshot text extraction did not complete',
      description:
        result.ocr.error || 'The uploaded image could not be read automatically. Verify any text in the screenshot manually.',
    };
  }

  if (result.self_healing?.brightdata_available) {
    return {
      state: 'retrieved',
      title: 'External information retrieved',
      description: result.self_healing.demo_simulated
        ? 'External page information was retrieved after a simulated recovery retry (demo mode).'
        : 'Public web context was retrieved and included in this analysis.',
    };
  }

  if (result.detected_urls.length > 0 && result.website_analysis?.some((s) => s.reachable)) {
    return {
      state: 'retrieved',
      title: 'Basic link check completed',
      description:
        'SocialProtect safely checked link reachability and HTTPS status. External reputation enrichment was unavailable or not configured.',
    };
  }

  if (result.detected_urls.length > 0) {
    return {
      state: 'unavailable',
      title: 'External link check could not verify the destination',
      description:
        'The link could not be reached or enriched externally. Missing external data does not confirm that a link is safe.',
    };
  }

  return {
    state: 'not_run',
    title: 'No external lookup required',
    description:
      'No public URLs were found in this submission. Results are based on the submitted content and available reference records.',
  };
}

export function getRecommendedActions(result: ScanResult): string[] {
  const actions: string[] = [];

  if (result.risk_score >= 60) {
    actions.push('Do not send money, deposits, or clearance fees.');
    actions.push('Do not share OTPs, PINs, passwords, or identity documents.');
    if (result.detected_urls.length > 0) {
      actions.push('Avoid opening the link or signing in through it.');
    }
    actions.push('Verify the person or organisation through an official website or published phone number.');
    actions.push('Block and report the sender on the platform where you received the message.');
  } else if (result.risk_score >= 35) {
    actions.push('Pause before responding, paying, or clicking any links.');
    actions.push('Confirm the request independently through a trusted channel.');
    actions.push('Never disclose OTPs, passwords, or card details over chat.');
  } else {
    actions.push('No strong scam patterns appeared here, but remain cautious with unexpected requests.');
    actions.push('Verify independently if someone later asks for urgent payment or login codes.');
  }

  if (result.analysis_mode === 'local_fallback') {
    actions.push('Run this check again with the backend connected for full AI and link verification.');
  }

  return actions;
}

export function formatShortDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return iso;
  }
}

export function formatDateTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function maskIdentifier(value: string, type: string, enabled: boolean): string {
  if (!enabled) return value;
  if (type === 'PHONE' && value.length >= 8) {
    return `${value.slice(0, 4)}•••••${value.slice(-2)}`;
  }
  if (type === 'UPI' && value.includes('@')) {
    const [local, domain] = value.split('@');
    return `${local.slice(0, 2)}•••@${domain}`;
  }
  return value;
}
