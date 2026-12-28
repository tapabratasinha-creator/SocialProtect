"""
Specialized multi-modal indicator analyzers:
- Language detection (English, Hindi, Bengali, Hinglish)
- Domain intelligence (typosquatting / lookalike brands, punycode, shorteners, risky TLDs)
- Email intelligence (syntax, header SPF/DKIM/DMARC parsing, display-name mismatch)
- Phone number analysis (E.164 normalization, Indian numbering validity — never claims owner identity)
- UPI & payment analysis (syntax, provider handle parsing — never treats unfamiliar VPA as fraud)
"""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

PROTECTED_BRANDS = (
    "sbi", "hdfc", "icici", "axisbank", "kotak", "pnb", "bob", "paytm", "phonepe",
    "googlepay", "google", "amazon", "flipkart", "myntra", "indiapost", "bluedart",
    "delhivery", "fedex", "dhl", "uidai", "epfo", "incometax", "irctc", "npci", "whatsapp",
    "telegram", "instagram", "facebook", "microsoft", "apple",
)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "goo.gl",
    "ow.ly", "shorturl.at", "rebrand.ly", "tiny.cc", "t.ly",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "online", "site", "click", "link", "vip", "live", "club",
    "shop", "buzz", "rest", "zip", "mov", "support",
}

_HINGLISH_MARKERS = {
    "paisa", "paise", "bhejo", "karo", "karke", "milega", "milenge", "jaldi",
    "turant", "abhi", "aapka", "aapke", "khata", "ghar", "baithe", "kamai",
    "batao", "nahi", "bhai", "sirf", "pehle", "jama", "rupaye",
}

_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_BENGALI_RE = re.compile(r"[\u0980-\u09FF]")
_EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
_VPA_RE = re.compile(r"^([a-zA-Z0-9._-]{2,256})@([a-zA-Z0-9.-]{2,64})$")
_FREE_MAIL_DOMAINS = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "proton.me", "protonmail.com"}

KNOWN_UPI_PSP_HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm",
    "upi", "apl", "barodampay", "sbi", "hdfcbank", "icici", "kotak", "indus",
    "fbl", "federal", "airtel", "jio", "freecharge", "ikwik",
}


def detect_language(text: str) -> Dict[str, Any]:
    """Lightweight script & lexical detector for EN / HI / BN / Hinglish."""
    if not text or not text.strip():
        return {"code": "unknown", "label": "Unknown", "scripts": []}

    dev_count = len(_DEVANAGARI_RE.findall(text))
    ben_count = len(_BENGALI_RE.findall(text))
    alpha_count = sum(1 for c in text if c.isalpha()) or 1

    scripts: List[str] = []
    if dev_count > 0:
        scripts.append("Devanagari")
    if ben_count > 0:
        scripts.append("Bengali")
    if any("a" <= c.lower() <= "z" for c in text):
        scripts.append("Latin")

    if ben_count / alpha_count >= 0.25:
        return {"code": "bn", "label": "Bengali (Bangla)", "scripts": scripts}
    if dev_count / alpha_count >= 0.25:
        return {"code": "hi", "label": "Hindi (Devanagari)", "scripts": scripts}

    tokens = set(re.findall(r"[a-zA-Z]+", text.lower()))
    hinglish_hits = tokens.intersection(_HINGLISH_MARKERS)
    if len(hinglish_hits) >= 2:
        return {"code": "hinglish", "label": "Hinglish (Romanized Hindi)", "scripts": scripts}

    return {"code": "en", "label": "English", "scripts": scripts}


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (0 if ca == cb else 1)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def analyze_domain(url_or_host: str) -> Dict[str, Any]:
    raw = (url_or_host or "").strip()
    if "://" in raw:
        host = (urlparse(raw).hostname or "").lower()
    else:
        host = raw.split("/")[0].split(":")[0].lower()
    host = host.removeprefix("www.").rstrip(".")

    if not host:
        return {"hostname": "", "signals": [], "lookalike_of": None, "is_shortener": False}

    parts = host.split(".")
    tld = parts[-1] if len(parts) > 1 else ""
    sld = parts[-2] if len(parts) >= 2 else parts[0]

    signals: List[str] = []
    is_shortener = host in URL_SHORTENERS
    if is_shortener:
        signals.append("Uses URL shortener — final destination is hidden before resolution")

    is_punycode = host.startswith("xn--") or ".xn--" in host
    if is_punycode:
        signals.append("Internationalized (punycode) domain — possible homograph lookalike")

    if tld in SUSPICIOUS_TLDS:
        signals.append(f"High-abuse TLD commonly seen in disposable scam links (.{tld})")

    if len(parts) >= 4:
        signals.append("Deep subdomain nesting (often used to mask the true registered domain)")

    lookalike_of: Optional[str] = None
    compact = re.sub(r"[^a-z0-9]", "", sld)
    leetspeak_map = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})
    normalized_tokens = [re.sub(r"[^a-z0-9]", "", tok).translate(leetspeak_map) for tok in sld.split("-") if tok]
    compact_norm = compact.translate(leetspeak_map)
    for brand in PROTECTED_BRANDS:
        # Exact match inside a multi-word or homoglyph-normalized spoof domain (e.g., sbi-card-verify.net, amaz0n-secure-login.top)
        if (brand in compact or brand in compact_norm) and compact != brand and not host.endswith(f".{brand}.com") and not host.endswith(f".{brand}.co.in") and not host.endswith(f".{brand}.in") and not host.endswith(".gov.in"):
            lookalike_of = brand
            signals.append(f"Domain contains protected brand lookalike '{brand}' on an unverified host")
            break
        # Single-character typosquatting on any hyphenated token (e.g., paytmm-kyc / hdfcbnk-login)
        for tok in normalized_tokens:
            if len(brand) >= 5 and 0 < _levenshtein(tok, brand) <= 1:
                lookalike_of = brand
                signals.append(f"Possible typosquatting lookalike of '{brand}' ({tok})")
                break
        if lookalike_of:
            break

    return {
        "hostname": host,
        "tld": tld,
        "is_shortener": is_shortener,
        "is_punycode": is_punycode,
        "lookalike_of": lookalike_of,
        "signals": signals,
    }


def analyze_email(text: str, raw_headers: str = "") -> Dict[str, Any]:
    """Extracts email addresses and parses optional Authentication-Results headers (SPF/DKIM/DMARC)."""
    emails = sorted(set(m.lower() for m in _EMAIL_RE.findall(text or "")))
    signals: List[str] = []
    auth_results: Dict[str, str] = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}

    for addr in emails:
        domain = addr.split("@", 1)[1]
        if domain in _FREE_MAIL_DOMAINS:
            # Check if claiming to be an official bank/govt authority
            if re.search(r"\b(sbi|hdfc|icici|rbi|customs|police|income\s*tax|support|hr|careers|kyc)\b", addr):
                signals.append(f"Official-sounding email address on free provider ({domain})")
        else:
            dom_info = analyze_domain(domain)
            if dom_info["lookalike_of"]:
                signals.append(f"Email domain resembles brand '{dom_info['lookalike_of']}' ({domain})")

    if raw_headers:
        for proto in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{proto}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", raw_headers, re.I)
            if m:
                status = m.group(1).lower()
                auth_results[proto] = status
                if status in ("fail", "softfail", "permerror"):
                    signals.append(f"Email header authentication {proto.upper()}={status}")

        from_m = re.search(r"^From:.*?([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))", raw_headers, re.I | re.M)
        reply_m = re.search(r"^Reply-To:.*?([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))", raw_headers, re.I | re.M)
        if from_m and reply_m and from_m.group(2).lower() != reply_m.group(2).lower():
            signals.append(
                f"Reply-To domain ({reply_m.group(2).lower()}) does not match From domain ({from_m.group(2).lower()})"
            )

    return {
        "emails": emails[:10],
        "auth_results": auth_results,
        "signals": signals,
        "note": "Email syntax and header checks cannot prove real-world sender identity alone.",
    }


def analyze_phones(phones: List[str]) -> List[Dict[str, Any]]:
    """Normalizes and validates Indian/E.164 phone syntax. Never fabricates owner identity."""
    items: List[Dict[str, Any]] = []
    for p in phones[:10]:
        digits = re.sub(r"\D", "", p)
        valid_india_mobile = (
            (len(digits) == 12 and digits.startswith("91") and digits[2] in "6789")
            or (len(digits) == 10 and digits[0] in "6789")
        )
        normalized = f"+91{digits[-10:]}" if valid_india_mobile else p
        items.append({
            "raw": p,
            "normalized": normalized,
            "country_hint": "IN (+91)" if valid_india_mobile else "Unknown",
            "valid_numbering_format": valid_india_mobile,
            "owner_verified": False,
            "note": "Numbering validation only — SocialProtect does not identify or publish private phone owners.",
        })
    return items


def analyze_upis(upis: List[str]) -> List[Dict[str, Any]]:
    """Checks UPI VPA format & PSP handle recognition without labeling unfamiliar VPAs as fraud."""
    items: List[Dict[str, Any]] = []
    for vpa in upis[:10]:
        m = _VPA_RE.match(vpa.strip().lower())
        if not m:
            continue
        user_part, psp = m.group(1), m.group(2)
        known_psp = psp in KNOWN_UPI_PSP_HANDLES
        lure_terms = [t for t in ("refund", "customs", "clearance", "prize", "lottery", "verify", "kyc", "reward", "earn", "profit", "bonus") if t in user_part]
        signals: List[str] = []
        if lure_terms:
            signals.append(f"UPI handle contains lure/pretext wording ({', '.join(lure_terms[:3])})")
        if not known_psp:
            signals.append(f"Unfamiliar PSP handle (@{psp}) — not conclusive on its own")
        items.append({
            "vpa": vpa.lower(),
            "psp_handle": psp,
            "known_psp_format": known_psp,
            "lure_terms": lure_terms,
            "signals": signals,
            "account_owner_verified": False,
        })
    return items
