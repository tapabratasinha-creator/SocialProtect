"""
Privacy, data minimization, sensitive-data redaction, and secret scrubbing.
Never allow raw OTPs, PINs, passwords, CVVs, full card numbers, or API keys
to reach persistent storage, logs, or external LLM prompts.
"""

import hashlib
import os
import re
from typing import Any, Dict, Tuple, List

_OTP_PATTERN = re.compile(
    r"(?i)\b(otp|one[- ]?time[- ]?password|verification code|auth code)\s*(?:is|:|=|-)?\s*([0-9]{4,8})\b"
)
_PIN_PATTERN = re.compile(
    r"(?i)\b(upi\s*pin|atm\s*pin|mpin|pin|cvv|cvc)\s*(?:is|:|=|-)?\s*([0-9]{3,6})\b"
)
_PASSWORD_PATTERN = re.compile(
    r"(?i)\b(password|passwd|passcode|pwd)\s*(?:is|:|=|-)\s*([^\s,;\"']{4,})"
)
_CARD_CANDIDATE_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SECRET_TOKEN_PATTERN = re.compile(
    r"(AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z\-_]{20,}|Bearer\s+[0-9A-Za-z\.\-_]{16,})"
)

SENSITIVE_KEY_NAMES = {
    "authorization", "api_key", "apikey", "gemini_api_key", "brightdata_api_key",
    "secret", "token", "password", "passwd", "otp", "pin", "cvv", "cookie",
    "set-cookie", "x-api-key", "api_admin_key",
}


def _passes_luhn(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_sensitive_text(text: str) -> Tuple[str, List[str]]:
    """
    Returns (redacted_text, redaction_flags).
    Redacts OTP codes, PINs, CVVs, passwords, Luhn-valid card numbers, and API tokens.
    """
    if not text:
        return "", []

    flags: List[str] = []
    out = text

    if _OTP_PATTERN.search(out):
        out = _OTP_PATTERN.sub(r"\1 [REDACTED_OTP]", out)
        flags.append("otp_redacted")

    if _PIN_PATTERN.search(out):
        out = _PIN_PATTERN.sub(r"\1 [REDACTED_SECRET]", out)
        flags.append("pin_or_cvv_redacted")

    if _PASSWORD_PATTERN.search(out):
        out = _PASSWORD_PATTERN.sub(r"\1 [REDACTED_PASSWORD]", out)
        flags.append("password_redacted")

    def _redact_card(match: re.Match) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if _passes_luhn(digits):
            flags.append("card_number_redacted")
            return f"[REDACTED_CARD_LAST4:{digits[-4:]}]"
        return raw

    out = _CARD_CANDIDATE_PATTERN.sub(_redact_card, out)

    if _SECRET_TOKEN_PATTERN.search(out):
        out = _SECRET_TOKEN_PATTERN.sub("[REDACTED_TOKEN]", out)
        flags.append("token_redacted")

    return out, sorted(set(flags))


def mask_identifier(value: str, kind: str) -> str:
    if not value:
        return ""
    if kind.upper() == "PHONE" and len(value) >= 8:
        return f"{value[:4]}*****{value[-2:]}"
    if kind.upper() == "UPI" and "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:2]}***@{domain}"
    return value


def hash_client_id(raw_value: str) -> str:
    """One-way salted hash for IP/voter anonymization in storage and logs."""
    salt = os.getenv("PRIVACY_HASH_SALT", "socialprotect-default-local-salt")
    digest = hashlib.sha256(f"{salt}:{raw_value}".encode("utf-8")).hexdigest()
    return digest[:16]


def scrub_log_fields(fields: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively scrub sensitive key names and token patterns from log payloads."""
    cleaned: Dict[str, Any] = {}
    for key, val in fields.items():
        if key.lower() in SENSITIVE_KEY_NAMES:
            cleaned[key] = "[REDACTED]"
        elif isinstance(val, dict):
            cleaned[key] = scrub_log_fields(val)
        elif isinstance(val, list):
            cleaned[key] = [
                redact_sensitive_text(item)[0][:300] if isinstance(item, str) else item
                for item in val[:20]
            ]
        elif isinstance(val, str):
            cleaned[key] = redact_sensitive_text(val)[0][:500]
        else:
            cleaned[key] = val
    return cleaned
