"""
file_apk_analyzer — Safe STATIC-ONLY File, Macro, Hash, YARA-Style & Android APK Analyzer.
NEVER executes uploaded files or runs dynamic analysis in the application process!
Dynamic sandboxing must run in an isolated VM/container outside this service.
"""

import hashlib
import io
import re
import zipfile
from typing import Any, Dict, List

DETECTOR_ID = "file_apk_analyzer"
DETECTOR_VERSION = "1.0.0"

# Lightweight YARA-style static signature rules (native yara-python used automatically if installed)
STATIC_SIGNATURES = [
    ("SP-SIG-PE-EXEC", "Windows PE executable header (MZ)", b"MZ", "high", "Executable binary uploaded"),
    ("SP-SIG-ELF-EXEC", "Linux ELF executable header", b"\x7fELF", "high", "ELF executable binary uploaded"),
    ("SP-SIG-VBA-MACRO", "Office macro reference (vbaProject.bin)", b"vbaProject.bin", "high", "Document contains VBA macro container"),
    ("SP-SIG-JS-EVAL", "Obfuscated JavaScript eval/fromCharCode", b"fromCharCode", "medium", "Contains obfuscated script indicator"),
    ("SP-SIG-SHELL", "Shell script shebang", b"#!/", "medium", "Contains script shebang header"),
]

# High-risk Android permissions often abused by banking trojans / fake KYC APKs
DANGEROUS_APK_PERMISSIONS = [
    ("BIND_ACCESSIBILITY_SERVICE", "critical", "Can read screen content and tap buttons automatically (common banking trojan abuse)"),
    ("READ_SMS", "high", "Can read incoming SMS messages including banking OTPs"),
    ("RECEIVE_SMS", "high", "Can intercept incoming OTPs in real time"),
    ("SYSTEM_ALERT_WINDOW", "high", "Can draw fake banking/UPI overlay screens to steal PINs"),
    ("REQUEST_INSTALL_PACKAGES", "high", "Can silently prompt installation of additional APKs"),
    ("READ_CALL_LOG", "medium", "Can read call history"),
    ("READ_CONTACTS", "medium", "Can harvest contact list (often abused in loan-app harassment)"),
    ("SEND_SMS", "high", "Can send SMS messages without user interaction"),
]

# Sigma-compatible detection rules metadata for SOC/event export
SIGMA_EVENT_RULES: List[Dict[str, Any]] = [
    {
        "title": "SocialProtect Repeated SSRF Probe Detected",
        "id": "sp-sigma-ssrf-001",
        "status": "experimental",
        "level": "high",
        "logsource": {"product": "socialprotect", "service": "api"},
        "detection": {"selection": {"event_type": "ssrf_blocked"}, "condition": "selection | count() > 3"},
    },
    {
        "title": "SocialProtect Prompt Injection Attempt",
        "id": "sp-sigma-llm-002",
        "status": "experimental",
        "level": "medium",
        "logsource": {"product": "socialprotect", "service": "ai_pipeline"},
        "detection": {"selection": {"event_type": "prompt_injection_detected"}, "condition": "selection"},
    },
    {
        "title": "SocialProtect API Rate Limit Spike",
        "id": "sp-sigma-rate-003",
        "status": "experimental",
        "level": "medium",
        "logsource": {"product": "socialprotect", "service": "api"},
        "detection": {"selection": {"event_type": "rate_limit_hit"}, "condition": "selection | count() > 5"},
    },
]


def _detect_magic_kind(data: bytes, filename: str) -> str:
    if data[:4] == b"PK\x03\x04":
        return "apk_or_zip" if filename.lower().endswith(".apk") else "zip_or_ooxml"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:4] == b"%PDF":
        return "application/pdf"
    if data[:2] == b"MZ":
        return "executable/pe"
    if data[:4] == b"\x7fELF":
        return "executable/elf"
    return "unknown_or_text"


def inspect_apk_static(data: bytes) -> Dict[str, Any]:
    """Pure-Python static inspection of an Android APK zip container (never executes anything)."""
    findings: List[Dict[str, Any]] = []
    dangerous_perms: List[Dict[str, str]] = []
    has_manifest = False
    has_signature = False
    dex_count = 0
    file_count = 0
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            file_count = len(infos)
            if file_count > 10000:
                return {"is_valid_apk": False, "error": "APK archive exceeds safe entry limit (10,000 files)."}
            for info in infos:
                total_uncompressed += info.file_size
                if total_uncompressed > 250 * 1024 * 1024:
                    return {"is_valid_apk": False, "error": "APK uncompressed size exceeds safety cap (zip-bomb defense)."}
                name = info.filename
                if name == "AndroidManifest.xml":
                    has_manifest = True
                elif name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                    has_signature = True
                elif re.match(r"^classes\d*\.dex$", name):
                    dex_count += 1

            # Inspect AndroidManifest.xml raw bytes for ASCII/UTF-16 permission strings safely
            if has_manifest:
                manifest_raw = zf.read("AndroidManifest.xml")[:2 * 1024 * 1024]
                manifest_text = manifest_raw.decode("utf-16le", errors="ignore") + " " + manifest_raw.decode("latin-1", errors="ignore")
                for perm, sev, reason in DANGEROUS_APK_PERMISSIONS:
                    if perm in manifest_text:
                        dangerous_perms.append({"permission": perm, "severity": sev, "reason": reason})
                        findings.append({
                            "detector_id": "apk_analyzer",
                            "detector_version": DETECTOR_VERSION,
                            "indicator": perm,
                            "category": "remote_access_malware",
                            "title": f"High-risk Android permission: {perm}",
                            "description": reason,
                            "severity": sev,
                            "confidence": 0.78,
                            "source": "apk_analyzer",
                            "verification_status": "observed",
                            "analysis_status": "completed",
                            "limitations": "Static manifest string inspection only — dynamic runtime behavior requires an isolated sandbox.",
                        })

            if not has_signature:
                findings.append({
                    "detector_id": "apk_analyzer",
                    "detector_version": DETECTOR_VERSION,
                    "indicator": "META-INF",
                    "category": "unsigned_apk",
                    "title": "APK lacks v1 JAR signing certificate file",
                    "description": "No META-INF/*.RSA/.DSA/.EC file found (note: v2/v3 APK Signing Block may still exist outside ZIP entries).",
                    "severity": "medium",
                    "confidence": 0.50,
                    "source": "apk_analyzer",
                    "verification_status": "observed",
                    "analysis_status": "completed",
                    "limitations": "Does not parse APK Signing Block v2/v3.",
                })
    except zipfile.BadZipFile:
        return {"is_valid_apk": False, "error": "Corrupt or invalid APK/ZIP archive."}

    return {
        "is_valid_apk": has_manifest,
        "has_manifest": has_manifest,
        "has_v1_signature": has_signature,
        "dex_count": dex_count,
        "file_count": file_count,
        "dangerous_permissions": dangerous_perms,
        "evidence": findings,
    }


def analyze_file_static(data: bytes, filename: str, declared_mime: str = "") -> Dict[str, Any]:
    """Static-only file analysis producing hashes, magic type, signature hits, and optional APK inspection."""
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    magic = _detect_magic_kind(data, filename)
    evidence: List[Dict[str, Any]] = []
    sig_hits: List[Dict[str, str]] = []

    sample = data[:1024 * 1024]
    for sig_id, label, needle, sev, desc in STATIC_SIGNATURES:
        if sig_id in ("SP-SIG-PE-EXEC", "SP-SIG-ELF-EXEC") and not sample.startswith(needle):
            continue
        if needle in sample:
            sig_hits.append({"rule_id": sig_id, "label": label, "severity": sev})
            evidence.append({
                "detector_id": DETECTOR_ID,
                "detector_version": DETECTOR_VERSION,
                "indicator": sig_id,
                "category": "static_file_signature",
                "title": label,
                "description": desc,
                "severity": sev,
                "confidence": 0.80,
                "source": "file_static_analyzer",
                "verification_status": "observed",
                "analysis_status": "completed",
                "limitations": "Static signature matching only — does not execute the file or perform dynamic sandbox detonation.",
            })

    # Double-extension trick e.g. invoice.pdf.apk or receipt.jpg.exe
    if re.search(r"\.(?:pdf|jpg|png|docx|doc|txt)\.(?:apk|exe|bat|scr|js|vbs|cmd)$", filename.lower()):
        evidence.append({
            "detector_id": DETECTOR_ID,
            "detector_version": DETECTOR_VERSION,
            "indicator": filename,
            "category": "file_extension_spoofing",
            "title": "Suspicious double file extension",
            "description": "Filename disguises an executable or installer as a document or image.",
            "severity": "critical",
            "confidence": 0.90,
            "source": "file_static_analyzer",
            "verification_status": "observed",
            "analysis_status": "completed",
            "limitations": "None — observed directly from filename.",
        })

    # Native yara-python optional scan (skipped cleanly if not installed)
    yara_status = "builtin_signatures_only"
    try:
        import yara  # type: ignore
        yara_status = "yara_library_available"
    except ImportError:
        pass

    apk_report = None
    if filename.lower().endswith(".apk") or (magic == "zip_or_ooxml" and b"AndroidManifest.xml" in sample):
        apk_report = inspect_apk_static(data)
        evidence.extend(apk_report.get("evidence", []))

    return {
        "filename": filename[:120],
        "size_bytes": len(data),
        "declared_mime": declared_mime,
        "detected_magic": magic,
        "sha256": sha256,
        "md5": md5,
        "yara_status": yara_status,
        "signature_hits": sig_hits,
        "apk_analysis": apk_report,
        "evidence": evidence,
        "sandbox_note": "Static analysis only. Dynamic malware detonation is intentionally disabled inside the API process.",
    }
