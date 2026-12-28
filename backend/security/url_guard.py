"""
Isolated SSRF-resistant URL validation and IP-pinned HTTP inspection.
Controls:
- Scheme allowlist (http, https) and port allowlist (80, 443)
- Rejects embedded credentials, control characters, decimal/hex/octal IP obfuscation
- Resolves and validates BOTH IPv4 and IPv6 DNS records (including ipv4_mapped)
- Blocks private, loopback, link-local, reserved, multicast, unspecified, and cloud metadata IPs
- Pins the validated IP directly at connect time (mitigates DNS rebinding TOCTOU)
- Preserves HTTP Host header and TLS SNI hostname
- Revalidates every redirect hop (max 5 redirects, flags HTTPS→HTTP downgrade)
- Streams response body with hard byte cap (256 KB) and strict timeout
"""

import asyncio
import ipaddress
import os
import re
import socket
import unicodedata
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urljoin, urlunparse

import httpx

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_OUTBOUND_PORTS = {80, 443}
MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = int(os.getenv("MAX_RESPONSE_BYTES", str(256 * 1024)))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "6.0"))

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

SUSPICIOUS_DOMAIN_TERMS = (
    "login", "verify", "claim", "reward", "bonus", "wallet",
    "free", "gift", "payment", "otp", "crypto", "kyc", "secure-",
)

_OBFUSCATED_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)
_OCTAL_PART_RE = re.compile(r"^0[0-7]+$")


def _clean_raw_url(url: str) -> str:
    url = unicodedata.normalize("NFKC", url or "").strip()
    url = re.sub(r"[\x00-\x1f\x7f]", "", url)
    url = url.rstrip(".,!?;:'\")]}>")
    if url.startswith("www."):
        return "https://" + url
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        return "https://" + url
    return url


def _is_obfuscated_ip(hostname: str) -> bool:
    host = hostname.strip("[]")
    if _OBFUSCATED_IPV4_RE.match(host):
        return True
    parts = host.split(".")
    if len(parts) in (2, 3, 4) and all(re.match(r"^(?:0x[0-9a-f]+|\d+)$", p, re.I) for p in parts):
        if any(_OCTAL_PART_RE.match(p) or p.lower().startswith("0x") for p in parts):
            return True
    return False


def is_blocked_ip(address: str) -> bool:
    clean = address.strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return True

    # Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_blocked_ip(str(ip.ipv4_mapped))

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def validate_and_canonicalize_url(raw_url: str) -> str:
    if not raw_url or not str(raw_url).strip():
        raise ValueError("URL is required.")

    url = _clean_raw_url(str(raw_url))
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL exceeds maximum allowed length.")

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only http and https URLs are supported.")

    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are blocked.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("URL must include a valid hostname.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise ValueError("Internal or metadata hostname is blocked.")

    if _is_obfuscated_ip(hostname):
        raise ValueError("Obfuscated IP literal hostnames are blocked.")

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        if is_blocked_ip(hostname):
            raise ValueError("Non-public IP address is blocked.")
    except ValueError as exc:
        if "blocked" in str(exc):
            raise

    port = parsed.port
    if port is not None and port not in ALLOWED_OUTBOUND_PORTS:
        raise ValueError("Non-standard outbound ports are blocked.")

    netloc = hostname if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f"{hostname}:{port}"
    return urlunparse((scheme, netloc, parsed.path or "/", parsed.params, parsed.query, ""))


def _sync_resolve_all(hostname: str, port: int) -> List[Tuple[int, str]]:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    seen = set()
    results: List[Tuple[int, str]] = []
    for info in infos:
        family = info[0]
        addr = info[4][0]
        if family in (socket.AF_INET, socket.AF_INET6) and addr not in seen:
            seen.add(addr)
            results.append((family, addr))
    return results


async def resolve_and_validate_ips(hostname: str, port: int = 443) -> List[Tuple[int, str]]:
    if hostname.lower().rstrip(".") in BLOCKED_HOSTNAMES or _is_obfuscated_ip(hostname):
        return []

    # Direct literal IP
    bare = hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(bare)
        if is_blocked_ip(bare):
            return []
        fam = socket.AF_INET6 if isinstance(ip_obj, ipaddress.IPv6Address) else socket.AF_INET
        return [(fam, bare)]
    except ValueError:
        pass

    records = await asyncio.to_thread(_sync_resolve_all, hostname, port)
    if not records:
        return []

    # Reject if ANY resolved address is private/blocked (defends against dual-stack/multi-record bypass)
    for _, addr in records:
        if is_blocked_ip(addr):
            return []

    return records


def extract_domain_signals(hostname: str) -> List[str]:
    signals: List[str] = []
    lower = hostname.lower()
    for term in SUSPICIOUS_DOMAIN_TERMS:
        if term in lower:
            signals.append(f"Suspicious keyword in domain: {term}")
    if lower.startswith("xn--") or ".xn--" in lower:
        signals.append("Internationalized/punycode domain")
    if len(lower) > 45:
        signals.append("Unusually long domain name")
    if lower.count("-") >= 3:
        signals.append("Multiple hyphens in domain name")
    return signals


def _build_pinned_url(parsed, pinned_ip: str, port: int) -> str:
    ip_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    netloc = ip_netloc if port == default_port else f"{ip_netloc}:{port}"
    return urlunparse((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.params, parsed.query, ""))


async def inspect_url_safe(raw_url: str, active_fetch: bool = True) -> Dict[str, Any]:
    """
    Reputation-first, SSRF-safe, IP-pinned URL inspection.
    Never issues unrestricted requests.get() calls.
    """
    skip_active = os.getenv("SKIP_ACTIVE_URL_FETCH", "false").lower() == "true"
    result: Dict[str, Any] = {
        "url": raw_url,
        "canonical_url": None,
        "reachable": False,
        "status": None,
        "https": False,
        "hostname": None,
        "pinned_ip": None,
        "redirected": False,
        "final_url": None,
        "content_type": None,
        "bytes_read": 0,
        "suspicious_signals": [],
        "blocked": False,
        "active_fetch_performed": False,
    }

    try:
        current_url = validate_and_canonicalize_url(raw_url)
        result["canonical_url"] = current_url
    except ValueError as exc:
        result["blocked"] = True
        result["suspicious_signals"].append(f"Invalid/blocked URL: {exc}")
        return result

    parsed0 = urlparse(current_url)
    result["hostname"] = parsed0.hostname
    result["https"] = parsed0.scheme.lower() == "https"
    result["suspicious_signals"].extend(extract_domain_signals(parsed0.hostname or ""))

    if not active_fetch or skip_active:
        return result

    try:
        redirect_count = 0
        prev_scheme = parsed0.scheme.lower()

        while True:
            parsed = urlparse(current_url)
            hostname = parsed.hostname or ""
            scheme = parsed.scheme.lower()
            port = parsed.port or (443 if scheme == "https" else 80)

            result["hostname"] = hostname
            result["https"] = scheme == "https"
            for sig in extract_domain_signals(hostname):
                if sig not in result["suspicious_signals"]:
                    result["suspicious_signals"].append(sig)

            resolved = await resolve_and_validate_ips(hostname, port)
            if not resolved:
                result["blocked"] = True
                result["suspicious_signals"].append("Private, unresolvable, or restricted destination blocked by SSRF guard")
                return result

            _, pinned_ip = resolved[0]
            result["pinned_ip"] = pinned_ip
            pinned_url = _build_pinned_url(parsed, pinned_ip, port)

            # Connect directly to validated IP with original Host header and TLS SNI
            extensions: Dict[str, Any] = {}
            if scheme == "https":
                extensions["sni_hostname"] = hostname

            timeout = httpx.Timeout(HTTP_TIMEOUT, connect=3.0)
            headers = {
                "Host": hostname if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{hostname}:{port}",
                "User-Agent": "SocialProtect-SecurityScanner/3.3",
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.1",
            }

            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
            ) as http:
                request = http.build_request("GET", pinned_url, headers=headers, extensions=extensions)
                response = await http.send(request, stream=True)
                try:
                    result["active_fetch_performed"] = True
                    result["reachable"] = True
                    result["status"] = response.status_code
                    result["final_url"] = current_url
                    result["content_type"] = (response.headers.get("content-type") or "").split(";", 1)[0].strip().lower()

                    read_bytes = 0
                    html_chunks: List[bytes] = []
                    async for chunk in response.aiter_bytes():
                        read_bytes += len(chunk)
                        if len(html_chunks) < 64:
                            html_chunks.append(chunk)
                        if read_bytes >= MAX_RESPONSE_BYTES:
                            break
                    result["bytes_read"] = min(read_bytes, MAX_RESPONSE_BYTES)

                    status_code = response.status_code
                    location = response.headers.get("location")
                    if html_chunks and result["content_type"] in ("text/html", "application/xhtml+xml"):
                        try:
                            from detection.url_html_forensics import inspect_html_static
                            raw_html = b"".join(html_chunks)[:200_000].decode("utf-8", errors="ignore")
                            html_forensics = inspect_html_static(raw_html, current_url)
                            result["html_forensics"] = html_forensics
                            for f in html_forensics.get("findings", [])[:4]:
                                if f not in result["suspicious_signals"]:
                                    result["suspicious_signals"].append(f)
                        except Exception:
                            pass
                finally:
                    await response.aclose()

            if 300 <= status_code < 400 and location:
                redirect_count += 1
                if redirect_count > MAX_REDIRECTS:
                    result["suspicious_signals"].append("Too many redirects (>5)")
                    break
                try:
                    next_url = validate_and_canonicalize_url(urljoin(current_url, location))
                except ValueError as exc:
                    result["blocked"] = True
                    result["suspicious_signals"].append(f"Blocked redirect target: {exc}")
                    break
                next_scheme = urlparse(next_url).scheme.lower()
                if prev_scheme == "https" and next_scheme == "http":
                    result["suspicious_signals"].append("HTTPS to HTTP downgrade on redirect")
                prev_scheme = next_scheme
                current_url = next_url
                result["redirected"] = True
                continue

            break
    except Exception:
        # Do not leak internal network details in response
        return result

    return result
