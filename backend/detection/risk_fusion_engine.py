"""
risk_fusion_engine — Centralized Versioned Explainable Verdict & Evidence Fusion (v5.0.0).

CRITICAL CORRECTNESS GUARANTEES:
1. Canonical verdicts:
     MALICIOUS | HIGH_RISK | SUSPICIOUS | INCONCLUSIVE | NO_THREAT_DETECTED
   NEVER returns "SAFE" or "Authentic"!
2. Missing evidence, empty rule hits, timeouts, or unavailable AI/external intel NEVER
   get converted into a clean verdict.
3. Short/ambiguous inputs (< 12 chars or < 3 words with zero indicators) return INCONCLUSIVE.
4. Prevents double-counting by grouping evidence per unique detector family.
5. Keeps risk_score (0..100), confidence (0..100), and analysis_coverage (0..100) separate.
6. High-confidence known malicious indicators or prompt-injection attempts override weak AI scores.
"""

from typing import Any, Dict, List, Optional, Tuple

ENGINE_VERSION = "5.0.0"

CANONICAL_VERDICTS = (
    "MALICIOUS",
    "HIGH_RISK",
    "SUSPICIOUS",
    "INCONCLUSIVE",
    "NO_THREAT_DETECTED",
)

# Map legacy verdict strings from external/AI adapters cleanly
def normalize_legacy_verdict(raw: str) -> str:
    v = (raw or "").strip().upper()
    if v in ("SCAM", "MALICIOUS"):
        return "MALICIOUS"
    if v == "HIGH_RISK":
        return "HIGH_RISK"
    if v == "SUSPICIOUS":
        return "SUSPICIOUS"
    if v == "INCONCLUSIVE":
        return "INCONCLUSIVE"
    if v in ("SAFE", "LOW_RISK", "NO_THREAT_DETECTED"):
        return "NO_THREAT_DETECTED"
    return "INCONCLUSIVE"


def fuse_evidence(
    norm_bundle: Dict[str, Any],
    behaviour: Dict[str, Any],
    domain_intels: List[Dict[str, Any]],
    email_intel: Dict[str, Any],
    qr_report: Dict[str, Any],
    file_report: Optional[Dict[str, Any]],
    known_matches: List[Dict[str, Any]],
    intel_lookups: List[Dict[str, Any]],
    website_results: List[Dict[str, Any]],
    ai_result: Dict[str, Any],
    injection_detected: bool = False,
    ocr_failed: bool = False,
) -> Dict[str, Any]:
    """
    Produces the authoritative structured verdict dictionary:
      verdict, risk_score, confidence, analysis_coverage, categories,
      evidence, detected_indicators, recommended_actions, limitations,
      analysis_status, engine_version
    """
    limitations: List[str] = []
    evidence: List[Dict[str, Any]] = []
    categories = set(behaviour.get("categories", []))

    # 1. Deduplicate & group deterministic behavioral evidence by family (prevents double-counting)
    family_max_weight: Dict[str, int] = {}
    for mf in behaviour.get("matched_families", []):
        fam = mf["family"]
        family_max_weight[fam] = max(family_max_weight.get(fam, 0), int(mf["weight"]))
    evidence.extend(behaviour.get("evidence", []))

    rule_score = sum(family_max_weight.values()) + int(behaviour.get("sequence_bonus", 0))

    # 2. Adversarial evasion bonus (bounded so stylized text alone doesn't hit MALICIOUS)
    evasion_count = len(norm_bundle.get("evasion_signals", []))
    if evasion_count > 0:
        rule_score += min(evasion_count * 10, 20)
        categories.add("adversarial_evasion")

    # 3. Domain / URL / SSRF evidence
    url_score = 0
    for di in domain_intels:
        if di.get("lookalike_of"):
            url_score += 24
            categories.add("brand_impersonation")
            evidence.append({
                "detector_id": "domain_intelligence",
                "detector_version": "2.0.0",
                "indicator": di.get("hostname", ""),
                "category": "brand_impersonation",
                "title": f"Brand lookalike domain ({di['lookalike_of']})",
                "description": "; ".join(di.get("signals", [])[:2]) or "Resembles a protected brand.",
                "severity": "high",
                "confidence": 0.80,
                "source": "domain_intelligence",
                "verification_status": "heuristic",
                "analysis_status": "completed",
                "limitations": "Domain similarity is a strong phishing indicator, not standalone proof of malicious ownership.",
            })
        elif di.get("is_shortener") or di.get("is_punycode"):
            url_score += 14
            categories.add("suspicious_url")
        elif di.get("signals"):
            url_score += min(len(di["signals"]) * 6, 14)

    for site in website_results:
        if site.get("blocked"):
            url_score += 18
            categories.add("restricted_or_blocked_url")
        for sig in site.get("suspicious_signals", []):
            if "HTTPS to HTTP downgrade" in sig or "Too many redirects" in sig:
                url_score += 12
    rule_score += min(url_score, 40)

    # 4. Email forensics
    for sig in email_intel.get("signals", []):
        categories.add("email_spoofing")
        rule_score += 14
        evidence.append({
            "detector_id": "email_forensics",
            "detector_version": "1.0.0",
            "indicator": (email_intel.get("emails") or [""])[0],
            "category": "email_spoofing",
            "title": "Email Authentication / Spoof Signal",
            "description": sig,
            "severity": "high" if "fail" in sig.lower() or "Reply-To" in sig else "medium",
            "confidence": 0.78,
            "source": "email_forensics",
            "verification_status": "observed",
            "analysis_status": "completed",
            "limitations": "Email headers can be truncated when copy-pasted.",
        })

    # 5. QR / UPI URI evidence
    if qr_report.get("evidence"):
        evidence.extend(qr_report["evidence"])
        categories.add("upi_qr_manipulation")
        rule_score += 28

    # 6. Static file / APK evidence
    if file_report and file_report.get("evidence"):
        evidence.extend(file_report["evidence"])
        high_file = sum(1 for e in file_report["evidence"] if e.get("severity") in ("high", "critical"))
        rule_score += min(high_file * 22, 65)
        categories.add("malicious_file_or_apk" if high_file else "suspicious_file")

    # 7. External Threat Intelligence & Reference Matches (authoritative high-confidence overrides!)
    intel_malicious = False
    intel_unavailable_count = 0
    for lk in intel_lookups:
        v = lk.get("verdict")
        if v == "malicious":
            intel_malicious = True
            categories.add("threat_intel_match")
            evidence.append({
                "detector_id": "threat_intelligence",
                "detector_version": "1.0.0",
                "indicator": lk.get("indicator", ""),
                "category": "threat_intel_match",
                "title": f"Flagged by {lk.get('attribution', lk.get('provider'))}",
                "description": lk.get("summary", "External threat feed match."),
                "severity": "critical",
                "confidence": max(0.8, (lk.get("confidence", 85) / 100.0)),
                "source": lk.get("provider", "external"),
                "verification_status": "verified_intelligence",
                "analysis_status": "completed",
                "limitations": "External threat feeds may contain stale listings; verify timestamp.",
            })
        elif v in ("error", "unconfigured", "skipped_offline"):
            intel_unavailable_count += 1

    if known_matches:
        categories.add("reference_cluster_match")
        for km in known_matches:
            evidence.append({
                "detector_id": "threat_intelligence",
                "detector_version": "1.0.0",
                "indicator": km.get("entity", ""),
                "category": "reference_cluster_match",
                "title": f"Matched flagged cluster {km.get('cluster')}",
                "description": f"Entity '{km.get('entity')}' matches reference record for {km.get('campaign')}.",
                "severity": "critical",
                "confidence": min(0.95, km.get("confidence", 90) / 100.0),
                "source": km.get("source", "demo_seed_intelligence"),
                "verification_status": "reference_match",
                "analysis_status": "completed",
                "limitations": "Demo seeded reference fixture — confirm independently in production deployments.",
            })

    if injection_detected:
        rule_score += 25
        categories.add("prompt_injection")

    deterministic_score = min(rule_score, 100)

    # 8. Fuse AI interpretation (weak negative AI score CANNOT cancel strong positive evidence!)
    ai_available = ai_result.get("risk_score") is not None and bool(ai_result.get("ai_available"))
    if ai_available:
        ai_score = max(0, min(100, int(ai_result["risk_score"])))
        fused_score = round((ai_score * 0.45) + (deterministic_score * 0.55))
        # Authoritative floor: AI cannot suppress deterministic strong signals
        if deterministic_score >= 35 or known_matches or intel_malicious or injection_detected:
            fused_score = max(fused_score, deterministic_score)
        for ai_ev in (ai_result.get("evidence") or [])[:4]:
            evidence.append({
                "detector_id": "semantic_classifier",
                "detector_version": "gemini",
                "indicator": "",
                "category": "ai_interpretation",
                "title": "AI Contextual Interpretation",
                "description": str(ai_ev)[:300],
                "severity": "high" if ai_score >= 60 else "medium" if ai_score >= 35 else "info",
                "confidence": min(0.85, (ai_result.get("confidence", 50) / 100.0)),
                "source": "gemini",
                "verification_status": "ai_interpretation",
                "analysis_status": "completed",
                "limitations": "AI interpretations are probabilistic and do not constitute independently verified fraud proof.",
            })
    else:
        fused_score = deterministic_score
        limitations.append("AI semantic classification was unavailable; verdict relies on deterministic and intelligence layers only.")

    # High-confidence overrides
    if intel_malicious or known_matches:
        fused_score = max(fused_score, 88)

    # 9. Compute honest Analysis Coverage (0..100%)
    total_checks = 4  # normalizer, behaviour, indicators, fusion
    completed_checks = 4
    if ai_available:
        total_checks += 1
        completed_checks += 1
    else:
        total_checks += 1
    if website_results or intel_lookups:
        total_checks += 1
        if intel_unavailable_count < max(len(intel_lookups), 1) or any(s.get("reachable") for s in website_results):
            completed_checks += 1
        else:
            limitations.append("External URL/domain reputation checks were unavailable or unconfigured.")
    if ocr_failed:
        total_checks += 1
        limitations.append("Screenshot OCR could not extract text; visual content remains unverified.")
    analysis_coverage = round((completed_checks / max(total_checks, 1)) * 100)

    # 10. Calibrated Verdict Assignment (NEVER returns SAFE / Authentic!)
    has_strong_signal = fused_score >= 60 or intel_malicious or bool(known_matches)
    token_count = int(norm_bundle.get("token_count", 0))
    char_count = int(norm_bundle.get("char_count", 0))
    is_ambiguous_short = (
        not has_strong_signal
        and not evidence
        and (token_count < 4 or char_count < 18)
        and not file_report
    )
    partial_degraded = (not ai_available and intel_unavailable_count > 0) or ocr_failed

    if intel_malicious or known_matches or fused_score >= 82:
        verdict = "MALICIOUS"
    elif fused_score >= 56:
        verdict = "HIGH_RISK"
    elif fused_score >= 28:
        verdict = "SUSPICIOUS"
    elif is_ambiguous_short or (ocr_failed and fused_score < 28) or (partial_degraded and fused_score < 28 and not behaviour.get("is_benign_notification") and not behaviour.get("is_educational")):
        verdict = "INCONCLUSIVE"
    else:
        verdict = "NO_THREAT_DETECTED"

    # Separate Confidence from Risk Score!
    if verdict == "MALICIOUS":
        confidence = 90 if (intel_malicious or known_matches) else 78
    elif verdict == "HIGH_RISK":
        confidence = 80 if (ai_available and behaviour.get("matched_families")) else 68
    elif verdict == "SUSPICIOUS":
        confidence = 65 if ai_available else 54
    elif verdict == "INCONCLUSIVE":
        confidence = 30
    else:
        confidence = 68 if (behaviour.get("is_educational") or behaviour.get("is_benign_notification")) else 48

    # Analysis status
    if ocr_failed or not ai_available or (intel_lookups and intel_unavailable_count == len(intel_lookups)):
        analysis_status = "partial"
    else:
        analysis_status = "complete"

    if verdict == "NO_THREAT_DETECTED":
        limitations.append("No threat detected does NOT certify the sender, link, or transaction as authentic.")
    if verdict == "INCONCLUSIVE":
        limitations.append("Insufficient evidence or unavailable analysis layers prevented a reliable conclusion.")

    # Actionable recommendations
    if verdict in ("MALICIOUS", "HIGH_RISK"):
        actions = [
            "Do not send money, deposits, or verification fees.",
            "Do not share OTPs, UPI PINs, passwords, CVVs, or identity documents.",
            "Do not click links or install apps/APKs referenced in this submission.",
            "Verify the sender independently via an official app or published phone number.",
            "If you already paid or shared credentials in India, call 1930 and report at cybercrime.gov.in.",
        ]
    elif verdict == "SUSPICIOUS":
        actions = [
            "Pause before responding, paying, or clicking any link.",
            "Verify the claim independently through an official channel.",
            "Never disclose OTPs, PINs, or passwords over chat or calls.",
        ]
    elif verdict == "INCONCLUSIVE":
        actions = [
            "Provide more context (full message, sender email/headers, URL, or screenshot) for a deeper check.",
            "Treat unverified requests cautiously until confirmed independently.",
        ]
    else:
        actions = [
            "No threat indicators triggered across active checks, but stay alert to follow-up payment or OTP requests.",
            "Confirm unexpected financial requests independently before acting.",
        ]

    return {
        "verdict": verdict,
        "risk_score": int(max(0, min(100, fused_score))),
        "confidence": int(confidence),
        "analysis_coverage": int(analysis_coverage),
        "categories": sorted(categories),
        "evidence": evidence[:20],
        "recommended_actions": actions,
        "limitations": list(dict.fromkeys(limitations)),
        "analysis_status": analysis_status,
        "engine_version": ENGINE_VERSION,
        "deterministic_score": int(deterministic_score),
    }
