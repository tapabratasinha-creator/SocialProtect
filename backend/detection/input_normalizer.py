"""
input_normalizer — Layer 1 Normalization & Adversarial Evasion Detection.
Handles:
- Unicode NFKC normalization
- Zero-width & invisible control character detection/stripping
- Cyrillic/Greek homoglyph confusable detection & Latin folding
- Spaced-out / punctuated obfuscation collapse (e.g., 'O T P' -> 'otp', 'p.a.y' -> 'pay')
- Safe percent-URL decoding (without double-unescaping exploits)
- Language identification: en, hi, hinglish, bn, banglish
- Preserves original raw text for traceable evidence
"""

import re
import unicodedata
from typing import Any, Dict, List
from urllib.parse import unquote

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_MULTISPACE_RE = re.compile(r"[ \t\r\f\v]+")

# Common Cyrillic / Greek homoglyphs targeting Latin phishing/scam words
_CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0410": "A",  # Cyrillic а/А
    "\u0435": "e", "\u0415": "E",  # Cyrillic е/Е
    "\u043e": "o", "\u041e": "O",  # Cyrillic о/О
    "\u0440": "p", "\u0420": "P",  # Cyrillic р/Р
    "\u0441": "c", "\u0421": "C",  # Cyrillic с/С
    "\u0443": "y", "\u0423": "Y",  # Cyrillic у/У
    "\u0445": "x", "\u0425": "X",  # Cyrillic х/Х
    "\u0456": "i", "\u0406": "I",  # Cyrillic і/І
    "\u0455": "s", "\u0405": "S",  # Cyrillic ѕ/Ѕ
    "\u043d": "h", "\u041d": "H",  # Cyrillic н/Н
    "\u03b1": "a", "\u03bf": "o", "\u03b5": "e", "\u03c1": "p", "\u03c5": "u",  # Greek
})

_CONFUSABLE_CHARS = set(chr(k) for k in _CONFUSABLE_MAP.keys())

_DECODE_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_SPACED_WORD_RE = re.compile(r"\b(?:[a-zA-Z][\s._*-]){2,}[a-zA-Z]\b")
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_BENGALI_RE = re.compile(r"[\u0980-\u09FF]")

_HINGLISH_MARKERS = {
    "paisa", "paise", "bhejo", "karo", "karke", "milega", "milenge", "jaldi",
    "turant", "abhi", "aapka", "aapke", "khata", "ghar", "baithe", "kamai",
    "batao", "nahi", "bhai", "sirf", "pehle", "jama", "rupaye", "bhej", "dijiye",
    "band", "hojayega", "hoga", "warna", "kijiye", "ruko",
}

_BANGLISH_MARKERS = {
    "taka", "dao", "pathao", "koro", "kore", "paben", "pabe", "ekhoni",
    "ghore", "bose", "aay", "income", "lagbe", "nahole", "bondho", "hobe",
    "apnar", "amar", "bhai", "didimoni", "didi", "aage", "pore", "jinis",
    "khata", "ekta", "korte", "dite", "kharap", "shob", "taratari",
}


def detect_language_v2(text: str) -> Dict[str, Any]:
    if not text or not text.strip():
        return {"code": "unknown", "label": "Unknown", "scripts": []}

    dev = len(_DEVANAGARI_RE.findall(text))
    ben = len(_BENGALI_RE.findall(text))
    alpha = sum(1 for c in text if c.isalpha()) or 1

    scripts: List[str] = []
    if dev > 0:
        scripts.append("Devanagari")
    if ben > 0:
        scripts.append("Bengali")
    if any("a" <= c.lower() <= "z" for c in text):
        scripts.append("Latin")

    if ben / alpha >= 0.20:
        return {"code": "bn", "label": "Bengali", "scripts": scripts}
    if dev / alpha >= 0.20:
        return {"code": "hi", "label": "Hindi", "scripts": scripts}

    tokens = set(re.findall(r"[a-zA-Z]+", text.lower()))
    bn_hits = len(tokens.intersection(_BANGLISH_MARKERS))
    hi_hits = len(tokens.intersection(_HINGLISH_MARKERS))

    if bn_hits >= 2 and bn_hits >= hi_hits:
        return {"code": "banglish", "label": "Banglish (Romanized Bengali)", "scripts": scripts}
    if hi_hits >= 2:
        return {"code": "hinglish", "label": "Hinglish (Romanized Hindi)", "scripts": scripts}

    return {"code": "en", "label": "English", "scripts": scripts}


def _collapse_spaced(match: re.Match) -> str:
    collapsed = re.sub(r"[\s._*-]", "", match.group(0))
    return collapsed


def normalize_input(raw_text: str) -> Dict[str, Any]:
    """
    Produces a rich normalization bundle while preserving `original`.
    Flags adversarial obfuscation signals cleanly.
    """
    original = (raw_text or "").replace("\x00", " ").strip()[:15000]
    evasion_signals: List[str] = []

    if not original:
        return {
            "original": "",
            "normalized": "",
            "collapsed": "",
            "language": {"code": "unknown", "label": "Unknown", "scripts": []},
            "evasion_signals": [],
            "percent_decoded": False,
            "homoglyph_count": 0,
            "zero_width_count": 0,
            "token_count": 0,
            "char_count": 0,
        }

    # 1. Detect invisible / zero-width characters
    zw_matches = _ZERO_WIDTH_RE.findall(original)
    if zw_matches:
        evasion_signals.append(f"Contains {len(zw_matches)} invisible/zero-width Unicode character(s)")
    no_zw = _ZERO_WIDTH_RE.sub("", original)

    # 2. Detect homoglyph confusables BEFORE folding
    homoglyph_count = sum(1 for ch in no_zw if ch in _CONFUSABLE_CHARS)
    if homoglyph_count > 0:
        evasion_signals.append(f"Contains {homoglyph_count} mixed-script homoglyph character(s) mimicking Latin letters")
    folded = no_zw.translate(_CONFUSABLE_MAP)

    # 3. Unicode NFKC normalization (converts fullwidth/mathematical bold tricks e.g. 𝐎𝐓𝐏 -> OTP)
    nfkc = unicodedata.normalize("NFKC", folded)
    if re.search(r"[\U0001D400-\U0001D7FF\uFF01-\uFF5E]", no_zw):
        evasion_signals.append("Uses stylized or fullwidth Unicode characters (common filter-evasion technique)")

    # 4. Safe single-pass percent decoding for obfuscated links/words
    percent_decoded = False
    if len(_DECODE_PERCENT_RE.findall(nfkc)) >= 2:
        try:
            decoded_candidate = unquote(nfkc)
            if decoded_candidate != nfkc:
                nfkc = decoded_candidate
                percent_decoded = True
                evasion_signals.append("Contains percent-encoded text/URL sequences")
        except Exception:
            pass

    # 5. Collapse unusual whitespace
    normalized = _MULTISPACE_RE.sub(" ", nfkc).strip()

    # 6. Build de-spaced / de-punctuated variant for obfuscated scam keywords (e.g. "O T P", "p.a.y.m.e.n.t")
    collapsed = _SPACED_WORD_RE.sub(_collapse_spaced, normalized)
    if collapsed.lower() != normalized.lower():
        if re.search(r"(?i)\b(?:otp|pin|cvv|kyc|upi|bank|password|click|link|pay|urgent|task|refund|bonus)\b", collapsed) and not re.search(
            r"(?i)\b(?:otp|pin|cvv|kyc|upi|bank|password|click|link|pay|urgent|task|refund|bonus)\b", normalized
        ):
            evasion_signals.append("Contains intentionally spaced or punctuated sensitive keywords")

    # Detect leetspeak-disguised tokens inside scam words
    leetspeak_norm = collapsed.lower().replace("0", "o").replace("1", "i").replace("3", "e").replace("@", "a").replace("$", "s")
    if re.search(r"\b(?:0tp|kvc|p4ssword|b4nk|winn3r|l0ttery)\b", normalized.lower()):
        evasion_signals.append("Contains leetspeak character substitutions inside sensitive keywords")

    lang = detect_language_v2(normalized)
    tokens = [t for t in re.findall(r"\S+", normalized) if t]

    return {
        "original": original,
        "normalized": normalized,
        "collapsed": collapsed,
        "leetspeak_view": leetspeak_norm,
        "language": lang,
        "evasion_signals": evasion_signals,
        "percent_decoded": percent_decoded,
        "homoglyph_count": homoglyph_count,
        "zero_width_count": len(zw_matches),
        "token_count": len(tokens),
        "char_count": len(normalized),
    }
