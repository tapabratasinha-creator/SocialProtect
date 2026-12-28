"""
url_html_forensics — Static HTML/JS Phishing Inspection Helper.
Operates ONLY on bounded HTML bytes fetched via SSRF-safe `security.url_guard` (never executes JS!).
Detects credential-collection forms, OTP/card inputs, cross-origin form actions,
and obfuscated JavaScript indicators (`eval(atob(...))`, `String.fromCharCode`).
"""

import re
from typing import Any, Dict, List
from urllib.parse import urlparse

DETECTOR_ID = "url_html_forensics"
DETECTOR_VERSION = "1.0.0"

_PW_INPUT_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password['\"]?", re.I)
_CARD_OTP_RE = re.compile(r"<input[^>]+(?:name|id|placeholder)\s*=\s*['\"][^'\"]*(?:otp|cvv|pin|card|aadhaar|pan|mpin)[^'\"]*['\"]", re.I)
_FORM_ACTION_RE = re.compile(r"<form[^>]+action\s*=\s*['\"](https?://[^'\"]+)['\"]", re.I)
_OBFUSCATED_JS_RE = re.compile(r"(?:eval\s*\(\s*atob\s*\(|String\.fromCharCode\s*\(|unescape\s*\(\s*['\"]%)", re.I)


def inspect_html_static(html_text: str, page_url: str) -> Dict[str, Any]:
    if not html_text:
        return {"findings": [], "has_password_form": False, "has_otp_or_card_field": False, "evidence": []}

    sample = html_text[:200_000]
    page_host = (urlparse(page_url).hostname or "").lower().removeprefix("www.")
    findings: List[str] = []
    evidence: List[Dict[str, Any]] = []

    has_pw = bool(_PW_INPUT_RE.search(sample))
    has_card_otp = bool(_CARD_OTP_RE.search(sample))
    if has_pw:
        findings.append("Page contains a password input form")
    if has_card_otp:
        findings.append("Page contains OTP, PIN, card, or ID-number input fields")

    for act in _FORM_ACTION_RE.findall(sample)[:3]:
        act_host = (urlparse(act).hostname or "").lower().removeprefix("www.")
        if act_host and page_host and act_host != page_host:
            findings.append(f"Form submits credentials/data to a different external domain ({act_host})")
            break

    if _OBFUSCATED_JS_RE.search(sample):
        findings.append("Page contains obfuscated JavaScript patterns (eval/atob/fromCharCode)")

    for f in findings:
        evidence.append({
            "detector_id": DETECTOR_ID,
            "detector_version": DETECTOR_VERSION,
            "indicator": page_host or page_url[:80],
            "category": "phishing_html_form",
            "title": "HTML / Form Phishing Indicator",
            "description": f,
            "severity": "high" if ("different external domain" in f or has_card_otp) else "medium",
            "confidence": 0.72,
            "source": "url_html_forensics",
            "verification_status": "observed",
            "analysis_status": "completed",
            "limitations": "Static HTML inspection only; client-side JavaScript was never executed.",
        })

    return {
        "findings": findings,
        "has_password_form": has_pw,
        "has_otp_or_card_field": has_card_otp,
        "evidence": evidence,
    }
