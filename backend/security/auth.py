"""
Real, server-side authorization helpers suited to SocialProtect's architecture.
- Does NOT fabricate mock login UI or insecure client-side role checks.
- Supports optional API_ADMIN_KEY (constant-time Bearer check) for privileged/admin routes.
- Supports optional X-Owner-Token object-level scoping for per-client scan history isolation.
"""

import hmac
import os
import re
from typing import Optional

from fastapi import HTTPException, Request

from .privacy import hash_client_id

SCAN_ID_REGEX = re.compile(r"^SP-[A-Z0-9-]{4,40}$")


def validate_scan_id(scan_id: str) -> str:
    candidate = (scan_id or "").strip().upper()
    if not SCAN_ID_REGEX.match(candidate):
        raise HTTPException(status_code=400, detail="Invalid scan ID format.")
    return candidate


def extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return ""


def require_admin_if_configured(request: Request, strict: bool = False) -> bool:
    """
    If API_ADMIN_KEY is configured in the environment (or strict=True),
    requires `Authorization: Bearer <API_ADMIN_KEY>` checked in constant time.
    Returns True when authorized.
    """
    expected = os.getenv("API_ADMIN_KEY", "").strip()
    if not expected:
        if strict:
            raise HTTPException(
                status_code=503,
                detail="Admin access is not configured on this server (set API_ADMIN_KEY).",
            )
        return True

    provided = extract_bearer_token(request)
    if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Valid admin bearer token required.")
    return True


def is_admin_request(request: Request) -> bool:
    expected = os.getenv("API_ADMIN_KEY", "").strip()
    if not expected:
        return False
    provided = extract_bearer_token(request)
    return bool(provided and hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")))


def resolve_owner_key(request: Request) -> Optional[str]:
    """
    Derives a privacy-preserving owner hash from an explicit X-Owner-Token header.
    Returns None when no token is supplied (anonymous single-user local mode).
    """
    token = request.headers.get("x-owner-token", "").strip()
    if not token:
        return None
    if len(token) < 12 or len(token) > 128:
        raise HTTPException(status_code=400, detail="Invalid X-Owner-Token length.")
    return hash_client_id(f"owner:{token}")


def check_object_access(record_owner_key: Optional[str], request: Request) -> None:
    """
    Enforces object-level authorization when records carry an owner_key.
    Admin requests with valid API_ADMIN_KEY may inspect/delete any record.
    """
    if not record_owner_key:
        return
    if is_admin_request(request):
        return
    caller_owner = resolve_owner_key(request)
    if not caller_owner or not hmac.compare_digest(caller_owner, record_owner_key):
        raise HTTPException(status_code=403, detail="You do not have permission to access this resource.")
