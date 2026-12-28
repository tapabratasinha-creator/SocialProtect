"""
qr_payment_analyzer — UPI URI Parser & Payment Destination Analyzer.
Parses `upi://pay?...` URIs from messages or QR payloads, inspects merchant/amount/note anomalies,
and provides a clean adapter for image QR decoding when `pyzbar`/`cv2` is installed
(never pretends QR decoding ran when the native decoder isn't available!).
"""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

DETECTOR_ID = "qr_payment_analyzer"
DETECTOR_VERSION = "1.0.0"

_UPI_URI_RE = re.compile(r"(?i)upi://pay\?[^\s<>\"']+")
_SUSPICIOUS_TN_RE = re.compile(r"(?i)\b(refund|cashback|prize|lottery|customs|clearance|kyc|registration|activation|task|verify|deposit|fine|bail|digital\s*arrest)\b")


def extract_upi_uris(text: str) -> List[str]:
    if not text:
        return []
    return list(dict.fromkeys(_UPI_URI_RE.findall(text)))[:5]


def parse_upi_uri(uri: str) -> Dict[str, Any]:
    parsed = urlparse(uri.strip())
    qs = parse_qs(parsed.query)

    def _one(key: str) -> Optional[str]:
        vals = qs.get(key)
        return vals[0].strip() if vals else None

    pa = (_one("pa") or "").lower()
    pn = _one("pn") or ""
    am = _one("am")
    tn = _one("tn") or ""
    mc = _one("mc")
    cu = (_one("cu") or "INR").upper()

    flags: List[str] = []
    if tn and _SUSPICIOUS_TN_RE.search(tn):
        flags.append(f"Transaction note uses high-risk lure wording: '{tn[:60]}'")
    if am:
        try:
            amt = float(am)
            if amt >= 10000:
                flags.append(f"High pre-filled payment amount ({cu} {amt:,.2f}) embedded in QR/URI")
            elif amt > 0 and _SUSPICIOUS_TN_RE.search(tn):
                flags.append(f"Pre-filled amount ({cu} {amt:,.2f}) paired with refund/task/customs wording — remember QR/UPI payments always DEBIT your account")
        except ValueError:
            flags.append("Malformed amount field in UPI URI")
    if pa and not mc:
        flags.append("No merchant category code (mc) present — appears to be a peer-to-peer / personal VPA")
    if pa and any(w in pa for w in ("refund", "customs", "clearance", "kyc", "verify", "prize", "earn", "task")):
        flags.append(f"VPA handle '{pa}' contains lure/impersonation terminology")

    return {
        "uri": uri[:300],
        "payee_vpa": pa,
        "payee_name": pn[:80],
        "amount": am,
        "currency": cu,
        "merchant_code": mc,
        "note": tn[:120],
        "flags": flags,
        "severity": "high" if any("lure" in f or "DEBIT" in f for f in flags) else "medium" if flags else "info",
    }


def analyze_qr_and_payment_uris(text: str, image_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    decoded_payloads: List[str] = []
    qr_decoder_status = "not_needed"

    if image_bytes:
        try:
            import io
            from PIL import Image
            from pyzbar.pyzbar import decode as zbar_decode

            img = Image.open(io.BytesIO(image_bytes))
            for obj in zbar_decode(img)[:5]:
                val = obj.data.decode("utf-8", errors="ignore").strip()
                if val:
                    decoded_payloads.append(val)
            qr_decoder_status = "decoded" if decoded_payloads else "no_qr_found"
        except ImportError:
            qr_decoder_status = "decoder_unavailable"
        except Exception:
            qr_decoder_status = "decode_error"

    all_text = "\n".join([text or ""] + decoded_payloads)
    uris = extract_upi_uris(all_text)
    parsed_uris = [parse_upi_uri(u) for u in uris]

    evidence: List[Dict[str, Any]] = []
    for p in parsed_uris:
        for flag in p["flags"]:
            evidence.append({
                "detector_id": DETECTOR_ID,
                "detector_version": DETECTOR_VERSION,
                "indicator": p["payee_vpa"] or p["uri"][:80],
                "category": "upi_qr_manipulation",
                "title": "UPI URI / QR Payment Signal",
                "description": flag,
                "severity": p["severity"],
                "confidence": 0.80 if p["severity"] == "high" else 0.60,
                "source": "qr_payment_analyzer",
                "verification_status": "observed",
                "analysis_status": "completed",
                "limitations": "URI syntax cannot verify the legal identity of the receiving bank account holder.",
            })

    return {
        "qr_decoder_status": qr_decoder_status,
        "decoded_payloads": decoded_payloads[:5],
        "upi_uris": parsed_uris,
        "evidence": evidence,
    }
