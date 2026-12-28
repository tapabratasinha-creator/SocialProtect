"""
Provider-independent Threat Intelligence Adapter Registry & SQLite TTL Cache.
Every provider returns a standardized dict with:
  provider, indicator, indicator_type, verdict ('malicious'|'suspicious'|'clean'|'unknown'|'error'|'unconfigured'),
  summary, source_url, retrieved_at, cache_hit, confidence, attribution.
Never fabricates external intelligence when credentials are missing or lookups fail.
"""

import asyncio
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx

DEFAULT_CACHE_TTL_SECONDS = int(os.getenv("INTEL_CACHE_TTL_SECONDS", "3600"))
PROVIDER_TIMEOUT = float(os.getenv("INTEL_PROVIDER_TIMEOUT", "5.0"))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_now() -> str:
    return _utc_now().isoformat()


def init_intel_cache(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS intel_cache (
                cache_key TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                indicator TEXT NOT NULL,
                indicator_type TEXT NOT NULL,
                result_json TEXT NOT NULL,
                retrieved_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_intel_cache_exp ON intel_cache(expires_at)")
        conn.commit()
    finally:
        conn.close()


def _cache_get(db_path: str, cache_key: str) -> Optional[Dict[str, Any]]:
    try:
        conn = sqlite3.connect(db_path)
        try:
            row = conn.execute(
                "SELECT result_json, expires_at FROM intel_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if row[1] < _iso_now():
                return None
            data = json.loads(row[0])
            data["cache_hit"] = True
            return data
        finally:
            conn.close()
    except Exception:
        return None


def _cache_set(
    db_path: str,
    cache_key: str,
    result: Dict[str, Any],
    ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
) -> None:
    try:
        exp = (_utc_now() + timedelta(seconds=ttl_seconds)).isoformat()
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO intel_cache (
                    cache_key, provider, indicator, indicator_type, result_json, retrieved_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cache_key,
                    result["provider"],
                    result["indicator"],
                    result["indicator_type"],
                    json.dumps(result, ensure_ascii=False),
                    result["retrieved_at"],
                    exp,
                ),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def get_provider_registry() -> List[Dict[str, Any]]:
    """Honest, live configuration status for every threat-intelligence adapter."""
    return [
        {
            "id": "reference_seed",
            "name": "Local Reference Seed Dataset",
            "types": ["UPI", "PHONE", "DOMAIN", "HANDLE"],
            "auth_required": False,
            "configured": True,
            "status": "active_demo_seed",
            "license_note": "Synthetic demo fixtures for testing known-cluster matching only.",
            "reliability": "demo_fixture",
        },
        {
            "id": "rdap",
            "name": "RDAP Domain Registration",
            "types": ["DOMAIN"],
            "auth_required": False,
            "configured": True,
            "status": "adapter_ready_public",
            "license_note": "Public ICANN/registry RDAP JSON endpoints (subject to registry rate limits).",
            "reliability": "high",
        },
        {
            "id": "urlhaus",
            "name": "abuse.ch URLhaus",
            "types": ["URL", "DOMAIN"],
            "auth_required": False,
            "configured": True,
            "status": "adapter_ready_public",
            "license_note": "Public malware URL feed API (non-commercial / attribution required).",
            "reliability": "high",
        },
        {
            "id": "virustotal",
            "name": "VirusTotal API v3",
            "types": ["URL", "DOMAIN", "IP"],
            "auth_required": True,
            "configured": bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip()),
            "status": "configured" if os.getenv("VIRUSTOTAL_API_KEY", "").strip() else "awaiting_credentials",
            "env_var": "VIRUSTOTAL_API_KEY",
            "license_note": "Free tier is strictly non-commercial; commercial use requires paid license.",
            "reliability": "high",
        },
        {
            "id": "google_web_risk",
            "name": "Google Web Risk",
            "types": ["URL"],
            "auth_required": True,
            "configured": bool(os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip()),
            "status": "configured" if os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip() else "awaiting_credentials",
            "env_var": "GOOGLE_WEB_RISK_API_KEY",
            "license_note": "Commercial-friendly Google API for phishing/malware URL checks (quota/billing applies).",
            "reliability": "high",
        },
        {
            "id": "abuseipdb",
            "name": "AbuseIPDB",
            "types": ["IP"],
            "auth_required": True,
            "configured": bool(os.getenv("ABUSEIPDB_API_KEY", "").strip()),
            "status": "configured" if os.getenv("ABUSEIPDB_API_KEY", "").strip() else "awaiting_credentials",
            "env_var": "ABUSEIPDB_API_KEY",
            "license_note": "Check IP abuse reports only for legitimately observed public IPs.",
            "reliability": "medium",
        },
        {
            "id": "phishtank",
            "name": "PhishTank",
            "types": ["URL"],
            "auth_required": True,
            "configured": bool(os.getenv("PHISHTANK_API_KEY", "").strip()),
            "status": "configured" if os.getenv("PHISHTANK_API_KEY", "").strip() else "awaiting_credentials",
            "env_var": "PHISHTANK_API_KEY",
            "license_note": "Community phishing verification database; requires app key for reliable polling.",
            "reliability": "medium",
        },
        {
            "id": "brightdata",
            "name": "Bright Data Web Collector",
            "types": ["URL", "SOCIAL"],
            "auth_required": True,
            "configured": bool(os.getenv("BRIGHTDATA_API_KEY", "").strip() and os.getenv("BRIGHTDATA_COLLECTOR_ID", "").strip()),
            "status": "configured" if (os.getenv("BRIGHTDATA_API_KEY", "").strip() and os.getenv("BRIGHTDATA_COLLECTOR_ID", "").strip()) else "awaiting_credentials",
            "env_var": "BRIGHTDATA_API_KEY",
            "license_note": "Public web enrichment with retry + batch fallback.",
            "reliability": "medium",
        },
    ]


def _std_result(
    provider: str,
    indicator: str,
    indicator_type: str,
    verdict: str,
    summary: str,
    confidence: int = 0,
    attribution: str = "",
    raw_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "provider": provider,
        "indicator": indicator,
        "indicator_type": indicator_type,
        "verdict": verdict,
        "summary": summary,
        "confidence": confidence,
        "retrieved_at": _iso_now(),
        "cache_hit": False,
        "attribution": attribution or provider,
        "meta": raw_meta or {},
    }


async def _query_urlhaus(url: str) -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=PROVIDER_TIMEOUT, trust_env=False) as http:
            resp = await http.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
        if resp.status_code != 200:
            return _std_result("urlhaus", url, "URL", "error", f"URLhaus returned HTTP {resp.status_code}.")
        data = resp.json()
        qstatus = data.get("query_status")
        if qstatus == "ok":
            return _std_result(
                "urlhaus",
                url,
                "URL",
                "malicious",
                f"Listed in URLhaus (threat: {data.get('threat', 'malware')}, status: {data.get('url_status', 'unknown')}).",
                confidence=90,
                attribution="abuse.ch URLhaus",
                raw_meta={"threat": data.get("threat"), "date_added": data.get("date_added")},
            )
        if qstatus == "no_results":
            return _std_result(
                "urlhaus",
                url,
                "URL",
                "unknown",
                "Not listed in URLhaus malware database (absence does not prove safety).",
                confidence=25,
                attribution="abuse.ch URLhaus",
            )
        return _std_result("urlhaus", url, "URL", "unknown", f"URLhaus query status: {qstatus}.")
    except Exception as exc:
        return _std_result("urlhaus", url, "URL", "error", f"URLhaus lookup unavailable ({type(exc).__name__}).")


async def _query_rdap(domain: str) -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=PROVIDER_TIMEOUT, trust_env=False, follow_redirects=True) as http:
            resp = await http.get(f"https://rdap.org/domain/{domain}")
        if resp.status_code == 404:
            return _std_result("rdap", domain, "DOMAIN", "unknown", "RDAP record not found for domain.", attribution="RDAP")
        if resp.status_code != 200:
            return _std_result("rdap", domain, "DOMAIN", "error", f"RDAP returned HTTP {resp.status_code}.", attribution="RDAP")
        data = resp.json()
        events = data.get("events", [])
        reg_date = next((e.get("eventDate") for e in events if e.get("eventAction") == "registration"), None)
        age_days = None
        summary = "RDAP registration metadata retrieved."
        verdict = "unknown"
        if reg_date:
            try:
                parsed = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
                age_days = (_utc_now() - parsed).days
                summary = f"Domain registered on {reg_date[:10]} ({age_days} days old)."
                if age_days < 30:
                    verdict = "suspicious"
                    summary += " Newly registered domains carry elevated phishing risk."
            except Exception:
                pass
        return _std_result(
            "rdap",
            domain,
            "DOMAIN",
            verdict,
            summary,
            confidence=75 if reg_date else 30,
            attribution="Public RDAP",
            raw_meta={"registration_date": reg_date, "age_days": age_days},
        )
    except Exception as exc:
        return _std_result("rdap", domain, "DOMAIN", "error", f"RDAP lookup unavailable ({type(exc).__name__}).", attribution="RDAP")


async def _query_google_web_risk(url: str) -> Dict[str, Any]:
    key = os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip()
    if not key:
        return _std_result("google_web_risk", url, "URL", "unconfigured", "GOOGLE_WEB_RISK_API_KEY not set.", attribution="Google Web Risk")
    try:
        params = [
            ("uri", url),
            ("threatTypes", "MALWARE"),
            ("threatTypes", "SOCIAL_ENGINEERING"),
            ("threatTypes", "UNWANTED_SOFTWARE"),
            ("key", key),
        ]
        async with httpx.AsyncClient(timeout=PROVIDER_TIMEOUT, trust_env=False) as http:
            resp = await http.get("https://webrisk.googleapis.com/v1/uris:search", params=params)
        if resp.status_code != 200:
            return _std_result("google_web_risk", url, "URL", "error", f"Web Risk HTTP {resp.status_code}.", attribution="Google Web Risk")
        data = resp.json()
        threat = data.get("threat")
        if threat:
            return _std_result(
                "google_web_risk",
                url,
                "URL",
                "malicious",
                f"Flagged by Google Web Risk: {', '.join(threat.get('threatTypes', []))}.",
                confidence=95,
                attribution="Google Web Risk",
            )
        return _std_result("google_web_risk", url, "URL", "unknown", "Not flagged by Google Web Risk at check time.", confidence=40, attribution="Google Web Risk")
    except Exception as exc:
        return _std_result("google_web_risk", url, "URL", "error", f"Google Web Risk unavailable ({type(exc).__name__}).", attribution="Google Web Risk")


async def _query_virustotal_url(url: str) -> Dict[str, Any]:
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        return _std_result("virustotal", url, "URL", "unconfigured", "VIRUSTOTAL_API_KEY not set.", attribution="VirusTotal")
    import base64
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        async with httpx.AsyncClient(timeout=PROVIDER_TIMEOUT, trust_env=False) as http:
            resp = await http.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": key},
            )
        if resp.status_code == 404:
            return _std_result("virustotal", url, "URL", "unknown", "URL not yet indexed by VirusTotal.", attribution="VirusTotal")
        if resp.status_code != 200:
            return _std_result("virustotal", url, "URL", "error", f"VirusTotal HTTP {resp.status_code}.", attribution="VirusTotal")
        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        if mal > 0:
            return _std_result("virustotal", url, "URL", "malicious", f"Flagged malicious by {mal} engine(s) on VirusTotal.", confidence=85, attribution="VirusTotal", raw_meta=stats)
        if susp > 0:
            return _std_result("virustotal", url, "URL", "suspicious", f"Flagged suspicious by {susp} engine(s) on VirusTotal.", confidence=60, attribution="VirusTotal", raw_meta=stats)
        return _std_result("virustotal", url, "URL", "clean", "No engines flagged this URL in the latest VirusTotal report.", confidence=50, attribution="VirusTotal", raw_meta=stats)
    except Exception as exc:
        return _std_result("virustotal", url, "URL", "error", f"VirusTotal unavailable ({type(exc).__name__}).", attribution="VirusTotal")


async def enrich_urls_and_domains(
    db_path: str,
    urls: List[str],
    enable_live_public_lookups: bool = False,
) -> List[Dict[str, Any]]:
    """
    Runs configured/public threat-intel adapters with SQLite TTL caching.
    In unit tests or offline mode (`enable_live_public_lookups=False`), avoids
    unexpected outbound calls while still reporting provider readiness honestly.
    """
    if not urls:
        return []

    live_enabled = enable_live_public_lookups or os.getenv("ENABLE_LIVE_INTEL_LOOKUPS", "false").lower() == "true"
    results: List[Dict[str, Any]] = []

    for url in urls[:3]:
        from urllib.parse import urlparse
        domain = (urlparse(url).hostname or "").lower().removeprefix("www.")
        if not live_enabled:
            results.append(_std_result(
                "google_web_risk",
                url,
                "URL",
                "unconfigured" if not os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip() else "skipped_offline",
                "Live external reputation lookups disabled (set ENABLE_LIVE_INTEL_LOOKUPS=true).",
                attribution="Google Web Risk",
            ))
            results.append(_std_result(
                "virustotal",
                url,
                "URL",
                "unconfigured" if not os.getenv("VIRUSTOTAL_API_KEY", "").strip() else "skipped_offline",
                "Live VirusTotal lookups disabled (set VIRUSTOTAL_API_KEY and ENABLE_LIVE_INTEL_LOOKUPS=true).",
                attribution="VirusTotal",
            ))
            continue

        # Cache-first lookups
        tasks = []
        for provider, target, coro_fn in (
            ("urlhaus", url, _query_urlhaus),
            ("rdap", domain, _query_rdap),
            ("google_web_risk", url, _query_google_web_risk),
            ("virustotal", url, _query_virustotal_url),
        ):
            if not target:
                continue
            ckey = f"{provider}:{target.lower()}"
            cached = _cache_get(db_path, ckey)
            if cached:
                results.append(cached)
            else:
                tasks.append((ckey, coro_fn(target)))

        if tasks:
            fetched = await asyncio.gather(*(t[1] for t in tasks))
            for (ckey, _), res in zip(tasks, fetched):
                if res["verdict"] not in ("error", "unconfigured"):
                    _cache_set(db_path, ckey, res)
                results.append(res)

    return results
