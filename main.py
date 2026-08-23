"""
SocialProtect
-------------
AI-powered social-media scam intelligence backend.

Architecture
------------
1. Input validation and normalization
2. Deterministic entity/signal extraction
3. Bright Data public-intelligence collection
4. Self-healing external intelligence pipeline
5. Gemini analysis
6. Deterministic + AI evidence fusion
7. FastAPI response

Design goals
------------
- Small, explicit functions
- No duplicated business logic
- Safe fallbacks
- Clear external-service boundaries
- Predictable API responses
- Easy local development and demo mode
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from google import genai
from google.genai import types


# ============================================================
# CONFIGURATION
# ============================================================

load_dotenv()

APP_NAME = "SocialProtect"
APP_VERSION = "3.2.0"

GEMINI_MODEL = os.getenv(
    "GEMINI_MODEL",
    "gemini-3.6-flash",
).strip()

GEMINI_API_KEY = os.getenv(
    "GEMINI_API_KEY",
    "",
).strip()

BRIGHTDATA_API_KEY = os.getenv(
    "BRIGHTDATA_API_KEY",
    "",
).strip()

BRIGHTDATA_COLLECTOR_ID = os.getenv(
    "BRIGHTDATA_COLLECTOR_ID",
    "",
).strip()

SELF_HEAL_TEST = (
    os.getenv(
        "SELF_HEAL_TEST",
        "false",
    ).strip().lower()
    == "true"
)

BRIGHTDATA_BASE_URL = (
    "https://api.brightdata.com"
)

MAX_TEXT_LENGTH = 15_000
MAX_IMAGE_SIZE = 8 * 1024 * 1024
MAX_URLS_TO_INSPECT = 5
MAX_URLS_TO_SCRAPE = 2

HTTP_TIMEOUT_SECONDS = 8.0
BRIGHTDATA_TIMEOUT_SECONDS = 15.0
BRIGHTDATA_MAX_WAIT_SECONDS = 45.0
BRIGHTDATA_POLL_INTERVAL_SECONDS = 2.5

BRIGHTDATA_RECOVERY_RETRIES = 2

ALLOWED_IMAGE_TYPES = {
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/webp",
}


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format=(
        "%(asctime)s | "
        "%(levelname)s | "
        "%(name)s | "
        "%(message)s"
    ),
)

logger = logging.getLogger(APP_NAME)


# ============================================================
# STARTUP VALIDATION
# ============================================================

if not GEMINI_API_KEY:
    raise RuntimeError(
        "GEMINI_API_KEY is missing. "
        "Add it to .env before starting SocialProtect."
    )


# ============================================================
# EXTERNAL CLIENTS
# ============================================================

gemini_client = genai.Client(
    api_key=GEMINI_API_KEY,
)


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI(
    title=APP_NAME,
    description=(
        "AI-powered social media scam "
        "intelligence platform."
    ),
    version=APP_VERSION,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# KNOWN SCAM INTELLIGENCE
# ============================================================

KNOWN_SCAM_ENTITIES: dict[str, dict[str, Any]] = {
    "earnquick99@okaxis": {
        "type": "UPI",
        "campaign": "Task Scam",
        "cluster": "TaskScam-Mule-101",
        "confidence": 98,
    },

    "crypto_signals_vip@ybl": {
        "type": "UPI",
        "campaign": "Fake Investment Scam",
        "cluster": "TradingTrap-204",
        "confidence": 96,
    },

    "customs_clearance_fee@okicici": {
        "type": "UPI",
        "campaign": "Courier / Impersonation Scam",
        "cluster": "CourierFraud-309",
        "confidence": 97,
    },

    "+919876543210": {
        "type": "PHONE",
        "campaign": "Task Scam",
        "cluster": "TaskScam-Mule-101",
        "confidence": 98,
    },
}


# ============================================================
# EXTRACTION PATTERNS
# ============================================================

UPI_REGEX = re.compile(
    r"\b[a-zA-Z0-9._-]{2,}"
    r"@[a-zA-Z0-9.-]{2,}\b"
)

PHONE_REGEX = re.compile(
    r"(?<!\d)"
    r"(?:\+91[\s-]?)?"
    r"[6-9]\d{9}"
    r"(?!\d)"
)

URL_REGEX = re.compile(
    r"(?i)\b("
    r"https?://[^\s<>\"]+"
    r"|www\.[^\s<>\"]+"
    r"|[a-z0-9.-]+\.[a-z]{2,}"
    r"(?:/[^\s<>\"]*)?"
    r")"
)

HANDLE_REGEX = re.compile(
    r"(?<![\w])@[A-Za-z0-9_]{4,30}"
)


# ============================================================
# SCAM SIGNAL PATTERNS
# ============================================================

SCAM_SIGNAL_PATTERNS: dict[
    str,
    list[str],
] = {
    "advance_fee": [
        r"security deposit",
        r"registration fee",
        r"activation fee",
        r"processing fee",
        r"pay.*deposit",
        r"refundable.*fee",
        r"refundable.*deposit",
        r"send.*money.*first",
    ],

    "task_scam": [
        r"like.*instagram",
        r"like.*youtube",
        r"watch.*video.*earn",
        r"simple task",
        r"complete.*task.*earn",
        r"work from home.*daily",
        r"earn.*per day",
    ],

    "investment": [
        r"guaranteed return",
        r"guaranteed profit",
        r"double your money",
        r"risk[- ]free investment",
        r"fixed return",
        r"100% profit",
        r"crypto.*profit",
    ],

    "urgency": [
        r"only \d+ slots",
        r"limited time",
        r"act now",
        r"urgent",
        r"expires today",
        r"hurry",
        r"last chance",
    ],

    "impersonation": [
        r"official support",
        r"customer care",
        r"bank representative",
        r"police officer",
        r"government officer",
        r"customs officer",
        r"courier department",
        r"account will be blocked",
    ],

    "credential_theft": [
        r"send.*otp",
        r"share.*otp",
        r"password",
        r"login.*verify",
        r"verify.*account",
        r"enter.*card",
        r"cvv",
        r"pin",
    ],

    "reward_prize": [
        r"you have won",
        r"congratulations.*winner",
        r"claim.*reward",
        r"free prize",
        r"cash prize",
        r"lottery",
    ],
}


# ============================================================
# SHARED HELPERS
# ============================================================

def normalize_text(value: str) -> str:
    """Remove null bytes, trim whitespace, and enforce limits."""

    if not value:
        return ""

    return (
        value.replace("\x00", " ")
        .strip()
    )[:MAX_TEXT_LENGTH]


def unique_strings(
    values: list[Any],
) -> list[str]:
    """Return normalized unique strings in stable order."""

    return sorted(
        {
            str(value).strip()
            for value in values
            if value is not None
            and str(value).strip()
        }
    )


def clean_url(url: str) -> str:
    """Normalize a URL without changing its destination."""

    value = url.strip().rstrip(
        ".,!?;:'\")]}>\n"
    )

    if value.startswith("www."):
        return f"https://{value}"

    if not re.match(
        r"^https?://",
        value,
        re.IGNORECASE,
    ):
        return f"https://{value}"

    return value


def safe_json(
    value: Any,
    limit: int = 10_000,
) -> str:
    """Serialize data for prompts/logging without exploding size."""

    try:
        return json.dumps(
            value,
            ensure_ascii=False,
        )[:limit]
    except Exception:
        return "{}"


# ============================================================
# ENTITY EXTRACTION
# ============================================================

def extract_upi(
    text: str,
) -> list[str]:

    results: list[str] = []

    ignored_domains = {
        "@gmail.com",
        "@yahoo.com",
        "@hotmail.com",
        "@outlook.com",
    }

    for match in UPI_REGEX.findall(
        text or "",
    ):

        value = match.lower()

        if any(
            domain in value
            for domain in ignored_domains
        ):
            continue

        results.append(value)

    return unique_strings(results)


def extract_phones(
    text: str,
) -> list[str]:

    results: list[str] = []

    for value in PHONE_REGEX.findall(
        text or "",
    ):

        digits = re.sub(
            r"\D",
            "",
            value,
        )

        if len(digits) == 10:
            results.append(
                f"+91{digits}"
            )

        elif (
            len(digits) == 12
            and digits.startswith("91")
        ):
            results.append(
                f"+{digits}"
            )

    return unique_strings(results)


def extract_handles(
    text: str,
) -> list[str]:

    return unique_strings(
        HANDLE_REGEX.findall(
            text or "",
        )
    )


def extract_urls(
    text: str,
) -> list[str]:

    results: list[str] = []

    for raw_url in URL_REGEX.findall(
        text or "",
    ):

        try:

            url = clean_url(
                raw_url
            )

            if urlparse(url).hostname:
                results.append(url)

        except Exception:
            continue

    return unique_strings(results)


# ============================================================
# DETERMINISTIC SIGNAL ENGINE
# ============================================================

def detect_text_signals(
    text: str,
) -> dict[str, Any]:

    lowered = text.lower()

    categories: set[str] = set()
    signals: list[str] = []

    for category, patterns in (
        SCAM_SIGNAL_PATTERNS.items()
    ):

        for pattern in patterns:

            try:

                matched = re.search(
                    pattern,
                    lowered,
                    re.IGNORECASE,
                )

            except re.error:
                matched = False

            if not matched:
                continue

            categories.add(category)

            signals.append(
                f"{category.replace('_', ' ').title()} "
                "signal detected"
            )

            break

    return {
        "categories": sorted(categories),
        "signals": unique_strings(signals),
    }


# ============================================================
# KNOWN ENTITY MATCHING
# ============================================================

def check_known_entities(
    upis: list[str],
    phones: list[str],
) -> list[dict[str, Any]]:

    matches = []

    for entity in upis + phones:

        information = (
            KNOWN_SCAM_ENTITIES.get(
                entity.lower()
            )
        )

        if not information:
            continue

        matches.append(
            {
                "entity": entity,
                "entity_type": information["type"],
                "campaign": information["campaign"],
                "cluster": information["cluster"],
                "confidence": information["confidence"],
            }
        )

    return matches


# ============================================================
# URL SAFETY INSPECTION
# ============================================================

def resolves_to_private_network(
    hostname: str,
) -> bool:
    """
    Block local/private destinations.

    This keeps the website inspector from becoming
    an SSRF mechanism.
    """

    try:

        addresses = socket.getaddrinfo(
            hostname,
            None,
        )

    except Exception:
        return False

    for address in addresses:

        try:

            ip = ipaddress.ip_address(
                address[4][0]
            )

        except ValueError:
            continue

        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
        ):
            return True

    return False


async def inspect_url(
    url: str,
) -> dict[str, Any]:

    result = {
        "url": url,
        "reachable": False,
        "status": None,
        "https": False,
        "hostname": None,
        "redirected": False,
        "final_url": None,
        "suspicious_signals": [],
    }

    try:

        parsed = urlparse(url)

        hostname = parsed.hostname

        if not hostname:
            return result

        result["hostname"] = hostname

        result["https"] = (
            parsed.scheme.lower()
            == "https"
        )

        hostname_lower = (
            hostname.lower()
        )

        suspicious_terms = (
            "login",
            "verify",
            "claim",
            "reward",
            "bonus",
            "wallet",
            "free",
            "gift",
            "payment",
            "otp",
            "crypto",
        )

        for term in suspicious_terms:

            if term in hostname_lower:

                result[
                    "suspicious_signals"
                ].append(
                    "Suspicious keyword in domain: "
                    + term
                )

        if hostname_lower.startswith(
            "xn--"
        ):

            result[
                "suspicious_signals"
            ].append(
                "Internationalized/punycode domain"
            )

        if len(hostname_lower) > 45:

            result[
                "suspicious_signals"
            ].append(
                "Unusually long domain"
            )

        private_destination = (
            await asyncio.to_thread(
                resolves_to_private_network,
                hostname,
            )
        )

        if private_destination:

            result[
                "suspicious_signals"
            ].append(
                "Private/local destination blocked"
            )

            return result

        timeout = httpx.Timeout(
            HTTP_TIMEOUT_SECONDS,
            connect=3.0,
        )

        headers = {
            "User-Agent":
                "SocialProtect-SecurityScanner/3.2"
        }

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            max_redirects=5,
            headers=headers,
        ) as client:

            response = await client.get(
                url
            )

        result["reachable"] = True

        result["status"] = (
            response.status_code
        )

        result["final_url"] = str(
            response.url
        )

        result["redirected"] = (
            result["final_url"].rstrip("/")
            != url.rstrip("/")
        )

    except Exception as exc:

        logger.debug(
            "URL inspection failed for %s: %s",
            url,
            exc,
        )

    return result


async def inspect_urls(
    urls: list[str],
) -> list[dict[str, Any]]:

    limited = urls[
        :MAX_URLS_TO_INSPECT
    ]

    if not limited:
        return []

    return list(
        await asyncio.gather(
            *(
                inspect_url(url)
                for url in limited
            )
        )
    )


# ============================================================
# BRIGHT DATA CLIENT
# ============================================================

@dataclass(slots=True)
class BrightDataResult:
    """
    Normalized Bright Data result.

    The API layer should not need to know
    how Bright Data internally works.
    """

    success: bool
    data: list[Any]
    mode: str
    healed: bool
    attempts: list[str]
    snapshot_id: Optional[str]
    message: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "data": self.data,
            "mode": self.mode,
            "self_healing": True,
            "healed": self.healed,
            "attempts": self.attempts,
            "snapshot_id": self.snapshot_id,
            "message": self.message,
        }


class BrightDataClient:
    """Small boundary around Bright Data Scraper Studio."""

    def __init__(
        self,
        api_key: str,
        collector_id: str,
    ) -> None:

        self.api_key = api_key
        self.collector_id = collector_id

    @property
    def configured(self) -> bool:
        return bool(
            self.api_key
            and self.collector_id
        )

    def headers(self) -> dict[str, str]:
        return {
            "Authorization":
                f"Bearer {self.api_key}",
            "Content-Type":
                "application/json",
            "Accept":
                "application/json",
            "User-Agent":
                "SocialProtect/3.2",
        }

    async def post(
        self,
        path: str,
        *,
        params: Optional[
            dict[str, str]
        ] = None,
        payload: Any = None,
    ) -> httpx.Response:

        timeout = httpx.Timeout(
            BRIGHTDATA_TIMEOUT_SECONDS,
            connect=5.0,
        )

        async with httpx.AsyncClient(
            timeout=timeout,
        ) as client:

            return await client.post(
                f"{BRIGHTDATA_BASE_URL}{path}",
                params=params,
                headers=self.headers(),
                json=payload,
            )

    async def get(
        self,
        path: str,
        *,
        params: dict[str, str],
    ) -> httpx.Response:

        timeout = httpx.Timeout(
            BRIGHTDATA_TIMEOUT_SECONDS,
            connect=5.0,
        )

        async with httpx.AsyncClient(
            timeout=timeout,
        ) as client:

            return await client.get(
                f"{BRIGHTDATA_BASE_URL}{path}",
                params=params,
                headers=self.headers(),
            )

    @staticmethod
    def json_payload(
        response: httpx.Response,
    ) -> Any:

        try:

            return response.json()

        except Exception as exc:

            raise RuntimeError(
                "Bright Data returned invalid JSON."
            ) from exc

    @staticmethod
    def rows_from_payload(
        payload: Any,
    ) -> list[Any]:

        if isinstance(
            payload,
            list,
        ):
            return payload

        if not isinstance(
            payload,
            dict,
        ):
            return []

        for key in (
            "data",
            "results",
            "records",
            "items",
            "dataset",
        ):

            value = payload.get(key)

            if isinstance(
                value,
                list,
            ):
                return value

        return []

    async def start_realtime(
        self,
        url: str,
    ) -> str:

        response = await self.post(
            "/dca/trigger_immediate",
            params={
                "collector":
                    self.collector_id,
            },
            payload={
                "url": url,
            },
        )

        if response.status_code >= 400:

            raise RuntimeError(
                "Bright Data realtime trigger "
                f"HTTP {response.status_code}: "
                f"{response.text[:500]}"
            )

        payload = self.json_payload(
            response
        )

        response_id = (
            payload.get("response_id")
            if isinstance(
                payload,
                dict,
            )
            else None
        )

        if not response_id:

            raise RuntimeError(
                "Bright Data realtime trigger "
                "did not return response_id."
            )

        return response_id

    async def get_realtime_result(
        self,
        response_id: str,
    ) -> Any:

        response = await self.get(
            "/dca/get_result",
            params={
                "response_id":
                    response_id,
            },
        )

        if response.status_code >= 400:

            raise RuntimeError(
                "Bright Data realtime result "
                f"HTTP {response.status_code}: "
                f"{response.text[:500]}"
            )

        return self.json_payload(
            response
        )

    async def wait_for_realtime(
        self,
        response_id: str,
    ) -> list[Any]:

        started = (
            asyncio.get_running_loop()
            .time()
        )

        while True:

            elapsed = (
                asyncio.get_running_loop()
                .time()
                - started
            )

            if (
                elapsed
                >= BRIGHTDATA_MAX_WAIT_SECONDS
            ):

                raise TimeoutError(
                    "Bright Data realtime "
                    "collection timed out."
                )

            payload = (
                await self.get_realtime_result(
                    response_id
                )
            )

            rows = self.rows_from_payload(
                payload
            )

            if rows:
                return rows

            if isinstance(
                payload,
                dict,
            ):

                status = str(
                    payload.get(
                        "status",
                        "",
                    )
                ).lower()

                pending = (
                    payload.get(
                        "pending"
                    )
                    is True
                )

                if pending or status in {
                    "pending",
                    "queued",
                    "running",
                    "building",
                    "processing",
                }:

                    await asyncio.sleep(
                        BRIGHTDATA_POLL_INTERVAL_SECONDS
                    )

                    continue

                if status in {
                    "failed",
                    "error",
                    "cancelled",
                    "canceled",
                }:

                    raise RuntimeError(
                        "Bright Data realtime "
                        "collection failed: "
                        + safe_json(
                            payload,
                            1000,
                        )
                    )

            await asyncio.sleep(
                BRIGHTDATA_POLL_INTERVAL_SECONDS
            )

    async def realtime(
        self,
        url: str,
    ) -> tuple[list[Any], str]:

        response_id = (
            await self.start_realtime(
                url
            )
        )

        logger.info(
            "Bright Data realtime job: %s",
            response_id,
        )

        rows = (
            await self.wait_for_realtime(
                response_id
            )
        )

        return rows, response_id

    async def start_batch(
        self,
        url: str,
    ) -> str:

        response = await self.post(
            "/dca/trigger",
            params={
                "collector":
                    self.collector_id,
                "queue_next":
                    "1",
            },
            payload=[
                {
                    "url": url,
                }
            ],
        )

        if response.status_code >= 400:

            raise RuntimeError(
                "Bright Data batch trigger "
                f"HTTP {response.status_code}: "
                f"{response.text[:500]}"
            )

        payload = self.json_payload(
            response
        )

        collection_id = (
            payload.get(
                "collection_id"
            )
            if isinstance(
                payload,
                dict,
            )
            else None
        )

        if not collection_id:

            raise RuntimeError(
                "Bright Data batch trigger "
                "did not return collection_id."
            )

        return collection_id

    async def get_batch(
        self,
        collection_id: str,
    ) -> list[Any]:

        response = await self.get(
            "/dca/dataset",
            params={
                "id":
                    collection_id,
            },
        )

        if response.status_code >= 400:

            raise RuntimeError(
                "Bright Data batch dataset "
                f"HTTP {response.status_code}: "
                f"{response.text[:500]}"
            )

        payload = self.json_payload(
            response
        )

        return self.rows_from_payload(
            payload
        )

    async def batch(
        self,
        url: str,
    ) -> tuple[list[Any], str]:

        collection_id = (
            await self.start_batch(
                url
            )
        )

        started = (
            asyncio.get_running_loop()
            .time()
        )

        while True:

            elapsed = (
                asyncio.get_running_loop()
                .time()
                - started
            )

            if (
                elapsed
                >= BRIGHTDATA_MAX_WAIT_SECONDS
            ):

                raise TimeoutError(
                    "Bright Data batch collection timed out."
                )

            rows = await self.get_batch(
                collection_id
            )

            if rows:
                return rows, collection_id

            await asyncio.sleep(
                BRIGHTDATA_POLL_INTERVAL_SECONDS
            )


# ============================================================
# BRIGHT DATA SERVICE
# ============================================================

brightdata_client = BrightDataClient(
    api_key=BRIGHTDATA_API_KEY,
    collector_id=BRIGHTDATA_COLLECTOR_ID,
)


async def scrape_with_self_healing(
    url: str,
) -> BrightDataResult:
    """
    External-intelligence orchestration.

    Normal path:
        realtime

    Recovery path:
        realtime retry(s)
        -> batch fallback

    Final path:
        local scam engine continues
    """

    if not brightdata_client.configured:

        return BrightDataResult(
            success=False,
            data=[],
            mode="unconfigured",
            healed=False,
            attempts=[],
            snapshot_id=None,
            message=(
                "Bright Data is not configured."
            ),
        )


    attempts: list[str] = []


    # --------------------------------------------------------
    # Controlled hackathon fault injection
    # --------------------------------------------------------

    if SELF_HEAL_TEST:

        attempts.append(
            "demo: simulated primary failure"
        )

    else:

        # ----------------------------------------------------
        # Primary realtime path
        # ----------------------------------------------------

        try:

            rows, response_id = (
                await brightdata_client.realtime(
                    url
                )
            )

            attempts.append(
                "realtime attempt 1: success"
            )

            return BrightDataResult(
                success=True,
                data=rows,
                mode="realtime",
                healed=False,
                attempts=attempts,
                snapshot_id=response_id,
                message=(
                    "Bright Data realtime "
                    "collection succeeded."
                ),
            )

        except Exception as exc:

            error = str(exc)

            logger.warning(
                "Bright Data primary path failed: %s",
                error,
            )

            attempts.append(
                "realtime attempt 1: "
                + error[:500]
            )


    # --------------------------------------------------------
    # Self-healing realtime retries
    # --------------------------------------------------------

    for retry in range(
        1,
        BRIGHTDATA_RECOVERY_RETRIES + 1,
    ):

        try:

            await asyncio.sleep(
                0.75 * retry
            )

            rows, response_id = (
                await brightdata_client.realtime(
                    url
                )
            )

            attempts.append(
                f"realtime recovery attempt "
                f"{retry}: success"
            )

            logger.info(
                "Bright Data self-healing succeeded."
            )

            return BrightDataResult(
                success=True,
                data=rows,
                mode="realtime_retry",
                healed=True,
                attempts=attempts,
                snapshot_id=response_id,
                message=(
                    "Recovered using automatic "
                    "realtime retry."
                ),
            )

        except Exception as exc:

            error = str(exc)

            logger.warning(
                "Bright Data recovery attempt failed: %s",
                error,
            )

            attempts.append(
                f"realtime recovery attempt "
                f"{retry}: "
                f"{error[:500]}"
            )


    # --------------------------------------------------------
    # Alternate batch recovery path
    # --------------------------------------------------------

    try:

        rows, collection_id = (
            await brightdata_client.batch(
                url
            )
        )

        attempts.append(
            "batch fallback: success"
        )

        logger.info(
            "Bright Data batch recovery succeeded."
        )

        return BrightDataResult(
            success=True,
            data=rows,
            mode="batch_fallback",
            healed=True,
            attempts=attempts,
            snapshot_id=collection_id,
            message=(
                "Recovered using automatic "
                "batch fallback."
            ),
        )

    except Exception as exc:

        error = str(exc)

        logger.warning(
            "Bright Data batch fallback failed: %s",
            error,
        )

        attempts.append(
            "batch fallback: "
            + error[:500]
        )


    # --------------------------------------------------------
    # Local fallback
    # --------------------------------------------------------

    return BrightDataResult(
        success=False,
        data=[],
        mode="local_fallback",
        healed=False,
        attempts=attempts,
        snapshot_id=None,
        message=(
            "Bright Data could not retrieve "
            "the target after automatic recovery "
            "attempts. Local scam intelligence "
            "remains active."
        ),
    )


# ============================================================
# SCRAPED DATA -> ANALYSIS TEXT
# ============================================================

def scraped_data_to_text(
    rows: list[Any],
) -> str:

    if not rows:
        return ""

    blocks: list[str] = []

    preferred_fields = (
        "username",
        "display_name",
        "bio",
        "profile_url",
        "external_link",
        "follower_count",
        "following_count",
        "verified",
        "caption",
        "description",
        "text",
        "content",
        "post_url",
        "recent_posts",
    )

    for row in rows[:20]:

        if not isinstance(
            row,
            dict,
        ):

            blocks.append(
                str(row)[:3000]
            )

            continue

        selected = {
            key: row[key]
            for key in preferred_fields
            if key in row
            and row[key] is not None
        }

        if not selected:
            selected = row

        blocks.append(
            safe_json(
                selected,
                5000,
            )
        )

    return "\n".join(
        blocks
    )[:12000]


# ============================================================
# IMAGE ANALYSIS
# ============================================================

async def analyze_image(
    image_bytes: bytes,
    mime_type: str,
) -> str:

    prompt = """
You are SocialProtect's visual security
extraction engine.

Analyze this screenshot ONLY for visible evidence.

Extract:

- exact visible text
- UPI IDs
- phone numbers
- social handles
- URLs
- payment instructions
- suspicious claims
- OTP/password requests
- fake support or authority claims
- investment promises
- job/task promises
- urgency or threats
- QR/payment information

Do NOT invent information.

Return concise plain text.
"""

    try:

        response = await asyncio.to_thread(
            gemini_client.models.generate_content,
            model=GEMINI_MODEL,
            contents=[
                prompt,
                types.Part.from_bytes(
                    data=image_bytes,
                    mime_type=mime_type,
                ),
            ],
            config=types.GenerateContentConfig(
                thinking_config=types.ThinkingConfig(
                    thinking_level="low"
                )
            ),
        )

        return response.text or ""

    except Exception as exc:

        logger.warning(
            "Image analysis unavailable: %s",
            exc,
        )

        return ""


# ============================================================
# GEMINI SCHEMA
# ============================================================

AI_SCHEMA = {
    "type": "OBJECT",

    "properties": {

        "risk_score": {
            "type": "INTEGER",
        },

        "verdict": {
            "type": "STRING",
            "enum": [
                "SAFE",
                "LOW_RISK",
                "SUSPICIOUS",
                "HIGH_RISK",
                "SCAM",
            ],
        },

        "scam_type": {
            "type": "STRING",
        },

        "summary": {
            "type": "STRING",
        },

        "reason": {
            "type": "STRING",
        },

        "evidence": {
            "type": "ARRAY",
            "items": {
                "type": "STRING",
            },
        },

        "red_flags": {
            "type": "ARRAY",
            "items": {
                "type": "STRING",
            },
        },

        "recommended_action": {
            "type": "STRING",
        },

        "confidence": {
            "type": "INTEGER",
        },
    },

    "required": [
        "risk_score",
        "verdict",
        "scam_type",
        "summary",
        "reason",
        "evidence",
        "red_flags",
        "recommended_action",
        "confidence",
    ],
}


# ============================================================
# AI RESULT NORMALIZATION
# ============================================================

def normalize_ai_result(
    result: Any,
) -> dict[str, Any]:

    if not isinstance(
        result,
        dict,
    ):
        result = {}


    try:

        risk_score = int(
            result.get(
                "risk_score",
                50,
            )
        )

    except Exception:

        risk_score = 50


    try:

        confidence = int(
            result.get(
                "confidence",
                50,
            )
        )

    except Exception:

        confidence = 50


    return {
        "risk_score":
            max(
                0,
                min(
                    100,
                    risk_score,
                ),
            ),

        "verdict":
            str(
                result.get(
                    "verdict",
                    "SUSPICIOUS",
                )
            ),

        "scam_type":
            str(
                result.get(
                    "scam_type",
                    "Unknown",
                )
            ),

        "summary":
            str(
                result.get(
                    "summary",
                    "",
                )
            ),

        "reason":
            str(
                result.get(
                    "reason",
                    "Insufficient explanation.",
                )
            ),

        "evidence":
            [
                str(item)
                for item in result.get(
                    "evidence",
                    [],
                )
            ][:10],

        "red_flags":
            [
                str(item)
                for item in result.get(
                    "red_flags",
                    [],
                )
            ][:10],

        "recommended_action":
            str(
                result.get(
                    "recommended_action",
                    (
                        "Verify independently "
                        "before taking action."
                    ),
                )
            ),

        "confidence":
            max(
                0,
                min(
                    100,
                    confidence,
                ),
            ),
    }


# ============================================================
# GEMINI ANALYSIS
# ============================================================

async def analyze_with_ai(
    *,
    platform: str,
    content: str,
    upis: list[str],
    phones: list[str],
    handles: list[str],
    urls: list[str],
    text_signals: dict[str, Any],
    known_matches: list[dict[str, Any]],
    website_results: list[dict[str, Any]],
    brightdata_results: list[dict[str, Any]],
) -> dict[str, Any]:

    prompt = f"""
You are SocialProtect, a careful digital-fraud
analysis engine.

Analyze the evidence below.

Identify possible scams across social media
and messaging platforms.

Possible scam families include:

- task/job scams
- advance-fee scams
- investment/crypto scams
- phishing
- credential theft
- OTP scams
- impersonation
- courier/customs scams
- fake customer support
- romance/social engineering
- giveaway/prize scams
- loan scams
- shopping/e-commerce scams
- charity scams
- account takeover
- malware/download scams
- QR/payment scams
- fake websites
- other fraud

IMPORTANT RULES:

1. Do not declare something a scam merely because
   it contains a URL, phone number or UPI ID.

2. Combine multiple signals.

3. A known intelligence match is strong evidence,
   but explain it as an intelligence match.

4. Never invent identities, criminal records,
   victims, organizations or financial facts.

5. Never claim an unfamiliar website is malicious
   without supporting evidence.

6. HTTPS does not prove trustworthiness.

7. If evidence is insufficient, use SUSPICIOUS
   or LOW_RISK.

8. Risk score must be 0-100.

9. Confidence must be 0-100.

10. Give practical protective advice.

PLATFORM:
{platform}

CONTENT:
{content[:15000]}

UPI IDS:
{safe_json(upis)}

PHONE NUMBERS:
{safe_json(phones)}

SOCIAL HANDLES:
{safe_json(handles)}

URLS:
{safe_json(urls)}

DETERMINISTIC SIGNALS:
{safe_json(text_signals)}

KNOWN INTELLIGENCE:
{safe_json(known_matches)}

WEBSITE INSPECTION:
{safe_json(website_results, 7000)}

BRIGHT DATA PUBLIC INTELLIGENCE:
{safe_json(brightdata_results, 10000)}

Return ONLY the requested JSON structure.
"""

    try:

        response = await asyncio.to_thread(
            gemini_client.models.generate_content,
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=AI_SCHEMA,
                thinking_config=types.ThinkingConfig(
                    thinking_level="low"
                ),
            ),
        )

        return normalize_ai_result(
            json.loads(
                response.text or "{}"
            )
        )

    except Exception as exc:

        logger.warning(
            "Gemini analysis failed: %s",
            exc,
        )

        return {
            "risk_score": None,
            "verdict": "ANALYSIS_UNAVAILABLE",
            "scam_type": "Unknown",
            "summary":
                "AI analysis could not be completed.",
            "reason":
                (
                    "Deterministic security checks "
                    "completed, but the AI analysis "
                    "service was unavailable."
                ),
            "evidence": [],
            "red_flags": [],
            "recommended_action":
                (
                    "Do not send money, OTPs, "
                    "passwords or identity documents "
                    "until independently verified."
                ),
            "confidence": 0,
        }


# ============================================================
# DETERMINISTIC RISK
# ============================================================

def deterministic_risk(
    signals: dict[str, Any],
    known_matches: list[dict[str, Any]],
    website_results: list[dict[str, Any]],
) -> dict[str, Any]:

    categories = signals[
        "categories"
    ]

    score = 0
    reasons: list[str] = []


    if known_matches:

        score += 65

        reasons.append(
            "Matched known scam intelligence."
        )


    score += min(
        len(categories) * 8,
        35,
    )


    if (
        "advance_fee" in categories
        and (
            "task_scam" in categories
            or "investment" in categories
        )
    ):

        score += 20

        reasons.append(
            "Upfront payment combined with "
            "an earning or investment claim."
        )


    if "credential_theft" in categories:

        score += 20

        reasons.append(
            "Credential or OTP request detected."
        )


    for website in website_results:

        suspicious = website.get(
            "suspicious_signals",
            [],
        )

        if not suspicious:
            continue

        score += min(
            len(suspicious) * 5,
            20,
        )

        reasons.extend(
            suspicious[:3]
        )


    score = min(
        score,
        100,
    )


    if score >= 80:

        verdict = "SCAM"

    elif score >= 60:

        verdict = "HIGH_RISK"

    elif score >= 35:

        verdict = "SUSPICIOUS"

    elif score >= 15:

        verdict = "LOW_RISK"

    else:

        verdict = "SAFE"


    return {
        "risk_score": score,
        "verdict": verdict,
        "reasons": unique_strings(
            reasons
        ),
    }


# ============================================================
# RESULT FUSION
# ============================================================

def fuse_results(
    ai_result: dict[str, Any],
    rule_result: dict[str, Any],
) -> dict[str, Any]:

    if ai_result[
        "risk_score"
    ] is None:

        return {
            "risk_score":
                rule_result[
                    "risk_score"
                ],

            "verdict":
                rule_result[
                    "verdict"
                ],

            "scam_type":
                "Rule-based detection",

            "summary":
                (
                    "AI analysis was unavailable. "
                    "The result is based on deterministic "
                    "security signals."
                ),

            "reason":
                "; ".join(
                    rule_result[
                        "reasons"
                    ]
                )
                or
                "No strong scam indicators detected.",

            "evidence":
                rule_result[
                    "reasons"
                ],

            "red_flags":
                rule_result[
                    "reasons"
                ],

            "recommended_action":
                (
                    "Do not transfer money or disclose "
                    "OTP/password information until "
                    "independently verified."
                ),

            "confidence":
                60,

            "analysis_mode":
                "fallback",
        }


    ai_score = ai_result[
        "risk_score"
    ]

    rule_score = rule_result[
        "risk_score"
    ]


    final_score = round(
        (
            ai_score * 0.70
            +
            rule_score * 0.30
        )
    )


    final_score = max(
        0,
        min(
            100,
            final_score,
        ),
    )


    if rule_score >= 80:

        final_score = max(
            final_score,
            80,
        )


    if final_score >= 80:

        verdict = "SCAM"

    elif final_score >= 60:

        verdict = "HIGH_RISK"

    elif final_score >= 35:

        verdict = "SUSPICIOUS"

    elif final_score >= 15:

        verdict = "LOW_RISK"

    else:

        verdict = "SAFE"


    ai_result["risk_score"] =
        final_score

    ai_result["verdict"] =
        verdict

    ai_result["evidence"] =
        unique_strings(
            ai_result.get(
                "evidence",
                [],
            )
            +
            rule_result.get(
                "reasons",
                [],
            )
        )[:10]

    ai_result[
        "analysis_mode"
    ] = "ai_plus_rules"


    return ai_result


# ============================================================
# RESILIENCE STATE
# ============================================================

def build_resilience_state(
    brightdata_results: list[dict[str, Any]],
) -> dict[str, Any]:

    if not brightdata_results:

        return {
            "enabled": True,
            "status": "NOT_NEEDED",
            "triggered": False,
            "recovered": False,
            "brightdata_available": False,
            "local_fallback_active": False,
            "message":
                "External intelligence was not required.",
        }


    recovered = any(
        item.get(
            "success",
            False,
        )
        and item.get(
            "healed",
            False,
        )
        for item in brightdata_results
    )


    successful = any(
        item.get(
            "success",
            False,
        )
        for item in brightdata_results
    )


    if recovered:

        return {
            "enabled": True,
            "status": "RECOVERED",
            "triggered": True,
            "recovered": True,
            "brightdata_available": True,
            "local_fallback_active": False,
            "message":
                "External intelligence recovered automatically.",
        }


    if successful:

        return {
            "enabled": True,
            "status": "NORMAL",
            "triggered": False,
            "recovered": False,
            "brightdata_available": True,
            "local_fallback_active": False,
            "message":
                "External intelligence available.",
        }


    return {
        "enabled": True,
        "status": "FALLBACK_ACTIVE",
        "triggered": False,
        "recovered": False,
        "brightdata_available": False,
        "local_fallback_active": True,
        "message":
            (
                "External intelligence unavailable; "
                "local scam intelligence remains active."
            ),
    }


# ============================================================
# HOME
# ============================================================

@app.get("/")
async def home():

    index_path = os.path.join(
        os.path.dirname(__file__),
        "index.html",
    )

    if os.path.exists(
        index_path
    ):

        return FileResponse(
            index_path
        )

    return {
        "app": APP_NAME,
        "version": APP_VERSION,
        "status": "running",
    }


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
async def health():

    return {
        "status": "healthy",
        "app": APP_NAME,
        "version": APP_VERSION,
        "model": GEMINI_MODEL,

        "brightdata": {
            "configured":
                brightdata_client.configured,

            "collector_configured":
                bool(
                    BRIGHTDATA_COLLECTOR_ID
                ),

            "api_key_configured":
                bool(
                    BRIGHTDATA_API_KEY
                ),

            "self_healing":
                True,

            "fast_path":
                "realtime",

            "recovery_path":
                (
                    "realtime_retry_then_batch"
                ),

            "local_fallback":
                True,

            "demo_self_healing":
                SELF_HEAL_TEST,
        },

        "features": [
            "multi-scam detection",
            "UPI extraction",
            "phone extraction",
            "social handle extraction",
            "URL detection",
            "website inspection",
            "screenshot analysis",
            "QR-aware screenshot analysis",
            "known scam intelligence",
            "Bright Data social intelligence",
            "automatic retries",
            "self-healing recovery",
            "AI + deterministic fusion",
            "local fallback",
        ],
    }


# ============================================================
# DIRECT BRIGHT DATA TEST
# ============================================================

@app.post("/scrape")
async def scrape(
    url: str = Form(...),
):

    target_url = clean_url(
        url
    )

    if not urlparse(
        target_url
    ).hostname:

        raise HTTPException(
            status_code=400,
            detail="Invalid URL.",
        )


    result = (
        await scrape_with_self_healing(
            target_url
        )
    )


    return {
        "success":
            result.success,

        "url":
            target_url,

        "brightdata":
            result.as_dict(),

        "scraped_text":
            scraped_data_to_text(
                result.data
            ),
    }


# ============================================================
# SCAN
# ============================================================

@app.post("/scan")
async def scan(
    social_text: str = Form(
        default=""
    ),

    platform: str = Form(
        default="Instagram"
    ),

    image: Optional[
        UploadFile
    ] = File(
        default=None
    ),
):

    social_text =
        normalize_text(
            social_text
        )

    platform =
        platform.strip() or "Unknown"


    # --------------------------------------------------------
    # Validate input
    # --------------------------------------------------------

    if not social_text and not image:

        raise HTTPException(
            status_code=400,
            detail=(
                "Provide a suspicious message "
                "or upload a screenshot."
            ),
        )


    # --------------------------------------------------------
    # Screenshot
    # --------------------------------------------------------

    image_text = ""


    if image:

        if (
            image.content_type
            not in ALLOWED_IMAGE_TYPES
        ):

            raise HTTPException(
                status_code=400,
                detail=(
                    "Unsupported image format. "
                    "Use JPG, JPEG, PNG or WEBP."
                ),
            )


        image_bytes =
            await image.read()


        if not image_bytes:

            raise HTTPException(
                status_code=400,
                detail="Uploaded image is empty.",
            )


        if (
            len(image_bytes)
            >
            MAX_IMAGE_SIZE
        ):

            raise HTTPException(
                status_code=413,
                detail=(
                    "Image is too large. "
                    "Maximum size is 8 MB."
                ),
            )


        image_text =
            await analyze_image(
                image_bytes,
                image.content_type,
            )


    # --------------------------------------------------------
    # Combine evidence
    # --------------------------------------------------------

    content_parts = [
        f"Platform: {platform}",
        social_text,
    ]

    if image_text:

        content_parts.extend(
            [
                "Screenshot evidence:",
                image_text,
            ]
        )


    combined_content =
        normalize_text(
            "\n".join(
                part
                for part
                in content_parts
                if part
            )
        )


    # --------------------------------------------------------
    # Extract entities
    # --------------------------------------------------------

    upis =
        extract_upi(
            combined_content
        )

    phones =
        extract_phones(
            combined_content
        )

    handles =
        extract_handles(
            combined_content
        )

    urls =
        extract_urls(
            combined_content
        )


    # --------------------------------------------------------
    # Deterministic signals
    # --------------------------------------------------------

    text_signals =
        detect_text_signals(
            combined_content
        )

    known_matches =
        check_known_entities(
            upis,
            phones,
        )


    # --------------------------------------------------------
    # Website inspection
    # --------------------------------------------------------

    website_results =
        await inspect_urls(
            urls
        )


    # --------------------------------------------------------
    # Bright Data
    #
    # Only runs when a URL is present.
    # No URL = NOT_NEEDED, not FALLBACK.
    # --------------------------------------------------------

    brightdata_results: list[
        dict[str, Any]
    ] = []


    if urls:

        target_urls =
            urls[
                :MAX_URLS_TO_SCRAPE
            ]


        async def collect(
            target_url: str,
        ) -> dict[str, Any]:

            return (
                await scrape_with_self_healing(
                    target_url
                )
            ).as_dict()


        brightdata_results =
            list(
                await asyncio.gather(
                    *(
                        collect(url)
                        for url in target_urls
                    )
                )
            )


    # --------------------------------------------------------
    # Merge Bright Data public intelligence
    # --------------------------------------------------------

    scraped_blocks = []

    for item in brightdata_results:

        text =
            scraped_data_to_text(
                item.get(
                    "data",
                    [],
                )
            )

        if text:

            scraped_blocks.append(
                text
            )


    if scraped_blocks:

        combined_content += (
            "\n\n"
            "Bright Data public intelligence:\n"
            +
            "\n".join(
                scraped_blocks
            )
        )

        combined_content =
            normalize_text(
                combined_content
            )


        # Re-run extraction on merged evidence.
        upis =
            extract_upi(
                combined_content
            )

        phones =
            extract_phones(
                combined_content
            )

        handles =
            extract_handles(
                combined_content
            )

        text_signals =
            detect_text_signals(
                combined_content
            )

        known_matches =
            check_known_entities(
                upis,
                phones,
            )


    # --------------------------------------------------------
    # AI
    # --------------------------------------------------------

    ai_result =
        await analyze_with_ai(
            platform=platform,
            content=combined_content,
            upis=upis,
            phones=phones,
            handles=handles,
            urls=urls,
            text_signals=text_signals,
            known_matches=known_matches,
            website_results=website_results,
            brightdata_results=brightdata_results,
        )


    # --------------------------------------------------------
    # Deterministic risk
    # --------------------------------------------------------

    rule_result =
        deterministic_risk(
            signals=text_signals,
            known_matches=known_matches,
            website_results=website_results,
        )


    # --------------------------------------------------------
    # Final fusion
    # --------------------------------------------------------

    final_analysis =
        fuse_results(
            ai_result,
            rule_result,
        )


    # --------------------------------------------------------
    # Resilience state
    # --------------------------------------------------------

    resilience =
        build_resilience_state(
            brightdata_results
        )


    # --------------------------------------------------------
    # API response
    # --------------------------------------------------------

    return {

        "success": True,

        "app": APP_NAME,

        "platform": platform,

        "ai_analysis":
            final_analysis,

        "detected_vpa":
            (
                upis[0]
                if upis
                else None
            ),

        "upi_ids":
            upis,

        "phone_numbers":
            phones,

        "telegram_handles":
            handles,

        "social_handles":
            handles,

        "detected_urls":
            urls,

        "website_analysis":
            website_results,

        "known_scam_matches":
            known_matches,

        "deterministic_signals":
            text_signals,

        "brightdata":
            brightdata_results,

        "self_healing":
            resilience,

        "scanner": {
            "image_analyzed":
                bool(image),

            "urls_checked":
                len(urls),

            "brightdata_urls":
                len(
                    brightdata_results
                ),

            "entities_found":
                (
                    len(upis)
                    +
                    len(phones)
                    +
                    len(handles)
                ),

            "known_matches":
                len(
                    known_matches
                ),
        },
    }


# ============================================================
# LOCAL DEVELOPMENT
# ============================================================

if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )
