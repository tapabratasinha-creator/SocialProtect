import os
import re
import json
import socket
import ipaddress
import asyncio
from urllib.parse import urlparse
from typing import Optional

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from google import genai
from google.genai import types


# ============================================================
# CONFIG
# ============================================================

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

if not GEMINI_API_KEY:
    raise RuntimeError(
        "GEMINI_API_KEY is missing. Add it to your .env file."
    )

MODEL_NAME = "gemini-3.6-flash"

client = genai.Client(
    api_key=GEMINI_API_KEY
)


# ============================================================
# APP
# ============================================================

app = FastAPI(
    title="SocialProtect",
    description="AI-powered social media scam intelligence platform",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# LIMITS / SAFETY
# ============================================================

MAX_TEXT_LENGTH = 15000
MAX_IMAGE_SIZE = 8 * 1024 * 1024
HTTP_TIMEOUT = 5.0

ALLOWED_IMAGE_TYPES = {
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/webp",
}


# ============================================================
# KNOWN SCAM INTELLIGENCE
#
# Demo intelligence only.
# Replace/extend with verified threat-intelligence data.
# ============================================================

KNOWN_SCAM_ENTITIES = {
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
# REGEX
# ============================================================

UPI_REGEX = re.compile(
    r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}\b"
)

PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"
)

URL_REGEX = re.compile(
    r"(?i)\b("
    r"https?://[^\s<>\"]+"
    r"|www\.[^\s<>\"]+"
    r"|[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s<>\"]*)?"
    r")"
)

HANDLE_REGEX = re.compile(
    r"(?<![\w])@[A-Za-z0-9_]{4,30}"
)


# ============================================================
# COMMON SCAM SIGNALS
# ============================================================

SCAM_SIGNAL_PATTERNS = {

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
# BASIC UTILITIES
# ============================================================

def normalize_text(text: str) -> str:
    if not text:
        return ""

    text = text.replace("\x00", " ")
    text = text.strip()

    return text[:MAX_TEXT_LENGTH]


def unique(items):
    return sorted(set(
        item.strip()
        for item in items
        if item and item.strip()
    ))


def extract_upi(text: str):
    matches = UPI_REGEX.findall(text or "")

    valid = []

    for value in matches:
        value = value.lower()

        # Avoid treating normal email addresses as UPI IDs.
        if any(domain in value for domain in [
            "@gmail.com",
            "@yahoo.com",
            "@hotmail.com",
            "@outlook.com",
        ]):
            continue

        valid.append(value)

    return unique(valid)


def extract_phones(text: str):
    matches = PHONE_REGEX.findall(text or "")

    normalized = []

    for phone in matches:
        digits = re.sub(r"\D", "", phone)

        if len(digits) == 10:
            digits = "+91" + digits

        elif len(digits) == 12 and digits.startswith("91"):
            digits = "+" + digits

        if len(digits) == 13 and digits.startswith("+91"):
            normalized.append(digits)

    return unique(normalized)


def extract_handles(text: str):
    return unique(
        HANDLE_REGEX.findall(text or "")
    )


def clean_url(url: str) -> str:
    url = url.strip()

    url = url.rstrip(
        ".,!?;:'\")]}>"
    )

    if url.startswith("www."):
        url = "https://" + url

    elif not re.match(
        r"^https?://",
        url,
        re.IGNORECASE
    ):
        url = "https://" + url

    return url


def extract_urls(text: str):
    matches = URL_REGEX.findall(text or "")

    urls = []

    for value in matches:
        value = clean_url(value)

        parsed = urlparse(value)

        if parsed.hostname:
            urls.append(value)

    return unique(urls)


# ============================================================
# DETERMINISTIC SCAM SIGNAL ENGINE
# ============================================================

def detect_text_signals(text: str):
    lowered = text.lower()

    signals = []
    categories = set()

    for category, patterns in SCAM_SIGNAL_PATTERNS.items():

        for pattern in patterns:

            if re.search(
                pattern,
                lowered,
                re.IGNORECASE
            ):

                categories.add(category)

                readable = category.replace(
                    "_",
                    " "
                ).title()

                signals.append(
                    f"{readable} signal detected"
                )

                break

    return {
        "categories": sorted(categories),
        "signals": unique(signals),
    }


# ============================================================
# KNOWN ENTITY MATCHING
# ============================================================

def check_known_entities(
    upis,
    phones
):

    matches = []

    for value in upis + phones:

        key = value.lower()

        if key in KNOWN_SCAM_ENTITIES:

            information = KNOWN_SCAM_ENTITIES[key]

            matches.append({
                "entity": value,
                "entity_type": information["type"],
                "campaign": information["campaign"],
                "cluster": information["cluster"],
                "confidence": information["confidence"],
            })

    return matches


# ============================================================
# SAFE URL ANALYSIS
# ============================================================

def inspect_url_safety(url: str):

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

        result["hostname"] = hostname
        result["https"] = (
            parsed.scheme.lower() == "https"
        )

        if not hostname:
            return result

        hostname_lower = hostname.lower()

        # ----------------------------------------------------
        # Never access obvious local/private targets.
        # This prevents the scanner from becoming an SSRF tool.
        # ----------------------------------------------------

        try:

            ip = ipaddress.ip_address(
                socket.gethostbyname(hostname)
            )

            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
            ):

                result["suspicious_signals"].append(
                    "Private or local network destination blocked"
                )

                return result

        except Exception:
            pass

        # ----------------------------------------------------
        # URL heuristics
        # ----------------------------------------------------

        suspicious_terms = [
            "login",
            "verify",
            "claim",
            "reward",
            "bonus",
            "wallet",
            "free",
            "gift",
            "secure",
            "update",
            "payment",
            "otp",
            "crypto",
        ]

        for term in suspicious_terms:

            if term in hostname_lower:
                result["suspicious_signals"].append(
                    f"Suspicious keyword in domain: {term}"
                )

        if hostname_lower.startswith("xn--"):

            result["suspicious_signals"].append(
                "Internationalized/punycode domain"
            )

        if len(hostname_lower) > 45:

            result["suspicious_signals"].append(
                "Unusually long domain"
            )

        # ----------------------------------------------------
        # Lightweight network inspection
        # ----------------------------------------------------

        async def request():

            timeout = httpx.Timeout(
                HTTP_TIMEOUT
            )

            headers = {
                "User-Agent":
                "SocialProtect-SecurityScanner/2.0"
            }

            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=True,
                max_redirects=5,
                headers=headers,
            ) as http:

                response = await http.get(
                    url
                )

                return response

        try:

            response = asyncio.run(request())

            result["reachable"] = True
            result["status"] = response.status_code
            result["final_url"] = str(
                response.url
            )

            result["redirected"] = (
                str(response.url).rstrip("/")
                != url.rstrip("/")
            )

        except RuntimeError:

            # Event loop already running.
            # FastAPI normally doesn't reach this path,
            # but keep the function safe.

            pass

        except Exception:
            pass

    except Exception:
        pass

    return result


async def inspect_urls(urls):

    if not urls:
        return []

    # Keep scans fast and bounded.
    urls = urls[:5]

    async def inspect_one(url):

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

            result["hostname"] = hostname

            if not hostname:
                return result

            result["https"] = (
                parsed.scheme.lower() == "https"
            )

            hostname_lower = hostname.lower()

            suspicious_terms = [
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
            ]

            for term in suspicious_terms:

                if term in hostname_lower:

                    result["suspicious_signals"].append(
                        f"Suspicious keyword in domain: {term}"
                    )

            if hostname_lower.startswith("xn--"):

                result["suspicious_signals"].append(
                    "Internationalized/punycode domain"
                )

            if len(hostname_lower) > 45:

                result["suspicious_signals"].append(
                    "Unusually long domain"
                )

            try:

                resolved = await asyncio.to_thread(
                    socket.gethostbyname,
                    hostname
                )

                ip = ipaddress.ip_address(
                    resolved
                )

                if (
                    ip.is_private
                    or ip.is_loopback
                    or ip.is_link_local
                    or ip.is_reserved
                ):

                    result["suspicious_signals"].append(
                        "Private/local destination"
                    )

                    return result

            except Exception:
                pass

            timeout = httpx.Timeout(
                HTTP_TIMEOUT
            )

            headers = {
                "User-Agent":
                "SocialProtect-SecurityScanner/2.0"
            }

            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=True,
                max_redirects=5,
                headers=headers,
            ) as http:

                response = await http.get(
                    url
                )

                result["reachable"] = True
                result["status"] = response.status_code
                result["final_url"] = str(
                    response.url
                )

                result["redirected"] = (
                    str(response.url).rstrip("/")
                    != url.rstrip("/")
                )

        except Exception:
            pass

        return result

    return await asyncio.gather(
        *(inspect_one(url) for url in urls)
    )


# ============================================================
# IMAGE ANALYSIS
# ============================================================

async def analyze_image(
    image_bytes: bytes,
    mime_type: str
):

    prompt = """
You are SocialProtect's visual security extraction engine.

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
            client.models.generate_content,
            model=MODEL_NAME,
            contents=[
                prompt,
                types.Part.from_bytes(
                    data=image_bytes,
                    mime_type=mime_type
                ),
            ],
            config=types.GenerateContentConfig(
                thinking_config=types.ThinkingConfig(
                    thinking_level="low"
                )
            )
        )

        return response.text or ""

    except Exception as exc:

        return (
            "Image analysis unavailable: "
            + str(exc)
        )


# ============================================================
# GEMINI STRUCTURED ANALYSIS
# ============================================================

AI_SCHEMA = {
    "type": "OBJECT",
    "properties": {

        "risk_score": {
            "type": "INTEGER"
        },

        "verdict": {
            "type": "STRING",
            "enum": [
                "SAFE",
                "LOW_RISK",
                "SUSPICIOUS",
                "HIGH_RISK",
                "SCAM"
            ]
        },

        "scam_type": {
            "type": "STRING"
        },

        "summary": {
            "type": "STRING"
        },

        "reason": {
            "type": "STRING"
        },

        "evidence": {
            "type": "ARRAY",
            "items": {
                "type": "STRING"
            }
        },

        "red_flags": {
            "type": "ARRAY",
            "items": {
                "type": "STRING"
            }
        },

        "recommended_action": {
            "type": "STRING"
        },

        "confidence": {
            "type": "INTEGER"
        }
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
        "confidence"
    ]
}


async def analyze_with_ai(
    platform: str,
    content: str,
    upis,
    phones,
    handles,
    urls,
    text_signals,
    known_matches,
    website_results
):

    website_summary = json.dumps(
        website_results,
        ensure_ascii=False
    )[:7000]

    known_summary = json.dumps(
        known_matches,
        ensure_ascii=False
    )

    prompt = f"""
You are SocialProtect, a careful digital-fraud
analysis engine.

Analyze the evidence below.

Your job is to identify possible scams across
social media and messaging platforms.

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
- sextortion/extortion
- QR/payment scams
- fake websites
- other fraud

IMPORTANT SAFETY RULES:

1. Do not declare something a scam merely because
   it contains a URL, phone number or UPI ID.

2. Combine multiple signals.

3. A verified internal intelligence match is strong
   evidence, but clearly explain that it is an
   intelligence match.

4. Never invent identities, criminal records,
   victims, organizations or financial facts.

5. Never claim a website is malicious merely because
   it is unfamiliar.

6. HTTPS does NOT mean a website is trustworthy.

7. If evidence is insufficient, use SUSPICIOUS or
   LOW_RISK instead of inventing certainty.

8. Risk score must be 0-100.

9. Confidence must be 0-100.

10. Give practical protective advice.

PLATFORM:
{platform}

CONTENT:
{content[:15000]}

UPI IDS:
{json.dumps(upis)}

PHONE NUMBERS:
{json.dumps(phones)}

SOCIAL HANDLES:
{json.dumps(handles)}

URLS:
{json.dumps(urls)}

DETERMINISTIC SIGNALS:
{json.dumps(text_signals)}

KNOWN INTELLIGENCE MATCHES:
{known_summary}

WEBSITE INSPECTION:
{website_summary}

Return ONLY the requested JSON structure.
"""

    try:

        response = await asyncio.to_thread(
            client.models.generate_content,
            model=MODEL_NAME,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=AI_SCHEMA,
                thinking_config=types.ThinkingConfig(
                    thinking_level="low"
                ),
            )
        )

        raw = response.text or "{}"

        result = json.loads(raw)

        return normalize_ai_result(
            result
        )

    except Exception as exc:

        return {
            "risk_score": None,
            "verdict": "ANALYSIS_UNAVAILABLE",
            "scam_type": "Unknown",
            "summary": "AI analysis could not be completed.",
            "reason": (
                "The deterministic security checks "
                "completed, but the AI analysis service "
                "was unavailable."
            ),
            "evidence": [],
            "red_flags": [],
            "recommended_action": (
                "Do not send money, OTPs, passwords or "
                "identity documents until the content "
                "is independently verified."
            ),
            "confidence": 0,
            "ai_error": str(exc),
        }


# ============================================================
# RESULT NORMALIZATION
# ============================================================

def normalize_ai_result(result):

    if not isinstance(result, dict):
        result = {}

    try:
        score = int(
            result.get(
                "risk_score",
                50
            )
        )
    except Exception:
        score = 50

    score = max(
        0,
        min(100, score)
    )

    try:
        confidence = int(
            result.get(
                "confidence",
                50
            )
        )
    except Exception:
        confidence = 50

    confidence = max(
        0,
        min(100, confidence)
    )

    return {
        "risk_score": score,

        "verdict": str(
            result.get(
                "verdict",
                "SUSPICIOUS"
            )
        ),

        "scam_type": str(
            result.get(
                "scam_type",
                "Unknown"
            )
        ),

        "summary": str(
            result.get(
                "summary",
                ""
            )
        ),

        "reason": str(
            result.get(
                "reason",
                "Insufficient explanation."
            )
        ),

        "evidence": [
            str(x)
            for x in result.get(
                "evidence",
                []
            )
        ][:10],

        "red_flags": [
            str(x)
            for x in result.get(
                "red_flags",
                []
            )
        ][:10],

        "recommended_action": str(
            result.get(
                "recommended_action",
                "Verify independently before taking action."
            )
        ),

        "confidence": confidence,
    }


# ============================================================
# FALLBACK RISK ENGINE
# ============================================================

def deterministic_risk(
    signals,
    known_matches,
    website_results,
    urls
):

    score = 0
    reasons = []

    categories = signals["categories"]

    # Strong known intelligence.
    if known_matches:

        score += 65

        reasons.append(
            "Matched known scam intelligence."
        )

    # Multiple scam categories.
    score += min(
        len(categories) * 8,
        35
    )

    # Payment + task/fee combination.
    if (
        "advance_fee" in categories
        and (
            "task_scam" in categories
            or "investment" in categories
        )
    ):

        score += 20

        reasons.append(
            "Upfront payment combined with an earning/investment claim."
        )

    # Credential theft.
    if "credential_theft" in categories:

        score += 20

        reasons.append(
            "Credential or OTP request detected."
        )

    # URLs.
    for website in website_results:

        suspicious = website.get(
            "suspicious_signals",
            []
        )

        if suspicious:

            score += min(
                len(suspicious) * 5,
                20
            )

            reasons.extend(
                suspicious[:3]
            )

    score = min(
        score,
        100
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
        "reasons": unique(reasons),
    }


# ============================================================
# FINAL FUSION
# ============================================================

def fuse_results(
    ai_result,
    deterministic
):

    # If AI was unavailable, use deterministic result.
    if ai_result["risk_score"] is None:

        return {
            "risk_score": deterministic["risk_score"],
            "verdict": deterministic["verdict"],
            "scam_type": "Rule-based detection",
            "summary": (
                "AI analysis was unavailable. "
                "The result is based on deterministic "
                "security signals."
            ),
            "reason": "; ".join(
                deterministic["reasons"]
            ) or "No strong scam indicators detected.",
            "evidence": deterministic["reasons"],
            "red_flags": deterministic["reasons"],
            "recommended_action": (
                "Do not transfer money or disclose "
                "OTP/password information until independently verified."
            ),
            "confidence": 60,
            "analysis_mode": "fallback",
        }

    ai_score = ai_result["risk_score"]
    rule_score = deterministic["risk_score"]

    # Evidence fusion:
    # AI carries more weight, deterministic engine
    # prevents the model from ignoring strong signals.
    final_score = round(
        (ai_score * 0.70)
        + (rule_score * 0.30)
    )

    final_score = max(
        0,
        min(100, final_score)
    )

    # Strong known intelligence should not be ignored.
    if rule_score >= 80:
        final_score = max(
            final_score,
            80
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

    ai_result["risk_score"] = final_score
    ai_result["verdict"] = verdict

    ai_result["evidence"] = unique(
        ai_result.get("evidence", [])
        + deterministic.get("reasons", [])
    )[:10]

    ai_result["analysis_mode"] = "ai_plus_rules"

    return ai_result


# ============================================================
# HOME
# ============================================================

@app.get("/")
async def home():

    index_path = os.path.join(
        os.path.dirname(__file__),
        "index.html"
    )

    if os.path.exists(index_path):

        return FileResponse(
            index_path
        )

    return {
        "app": "SocialProtect",
        "status": "running",
        "message": (
            "Backend is running. "
            "Place index.html beside main.py."
        ),
    }


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
async def health():

    return {
        "status": "healthy",
        "app": "SocialProtect",
        "model": MODEL_NAME,
        "features": [
            "multi-scam detection",
            "UPI extraction",
            "phone extraction",
            "social handle extraction",
            "URL detection",
            "website inspection",
            "image intelligence",
            "QR-aware screenshot analysis",
            "known scam intelligence",
            "AI + deterministic evidence fusion",
            "fallback detection",
        ],
    }


# ============================================================
# SCAN
# ============================================================

@app.post("/scan")
async def scan(
    social_text: str = Form(default=""),
    platform: str = Form(default="Instagram"),
    image: Optional[UploadFile] = File(default=None),
):

    social_text = normalize_text(
        social_text
    )

    platform = (
        platform.strip()
        or "Unknown"
    )

    if not social_text and not image:

        raise HTTPException(
            status_code=400,
            detail=(
                "Provide a suspicious message "
                "or upload a screenshot."
            ),
        )

    # --------------------------------------------------------
    # IMAGE
    # --------------------------------------------------------

    image_text = ""

    if image:

        if image.content_type not in ALLOWED_IMAGE_TYPES:

            raise HTTPException(
                status_code=400,
                detail=(
                    "Unsupported image format. "
                    "Use JPG, JPEG, PNG or WEBP."
                ),
            )

        image_bytes = await image.read()

        if not image_bytes:

            raise HTTPException(
                status_code=400,
                detail="Uploaded image is empty.",
            )

        if len(image_bytes) > MAX_IMAGE_SIZE:

            raise HTTPException(
                status_code=413,
                detail=(
                    "Image is too large. "
                    "Maximum size is 8 MB."
                ),
            )

        image_text = await analyze_image(
            image_bytes,
            image.content_type
        )

    # --------------------------------------------------------
    # COMBINE CONTENT
    # --------------------------------------------------------

    combined_content = "\n".join(
        value
        for value in [
            f"Platform: {platform}",
            social_text,
            "Screenshot evidence:",
            image_text,
        ]
        if value
    )

    combined_content = normalize_text(
        combined_content
    )

    # --------------------------------------------------------
    # EXTRACT
    # --------------------------------------------------------

    upis = extract_upi(
        combined_content
    )

    phones = extract_phones(
        combined_content
    )

    handles = extract_handles(
        combined_content
    )

    urls = extract_urls(
        combined_content
    )

    # --------------------------------------------------------
    # RULE ENGINE
    # --------------------------------------------------------

    text_signals = detect_text_signals(
        combined_content
    )

    known_matches = check_known_entities(
        upis,
        phones
    )

    # --------------------------------------------------------
    # WEBSITE INSPECTION
    # --------------------------------------------------------

    website_results = await inspect_urls(
        urls
    )

    # --------------------------------------------------------
    # AI ANALYSIS
    # --------------------------------------------------------

    ai_result = await analyze_with_ai(
        platform=platform,
        content=combined_content,
        upis=upis,
        phones=phones,
        handles=handles,
        urls=urls,
        text_signals=text_signals,
        known_matches=known_matches,
        website_results=website_results,
    )

    # --------------------------------------------------------
    # DETERMINISTIC RESULT
    # --------------------------------------------------------

    deterministic = deterministic_risk(
        signals=text_signals,
        known_matches=known_matches,
        website_results=website_results,
        urls=urls,
    )

    # --------------------------------------------------------
    # FUSION
    # --------------------------------------------------------

    final_analysis = fuse_results(
        ai_result,
        deterministic
    )

    # --------------------------------------------------------
    # RESPONSE
    # --------------------------------------------------------

    return {
        "success": True,

        "app": "SocialProtect",

        "platform": platform,

        "ai_analysis": final_analysis,

        "detected_vpa": (
            upis[0]
            if upis
            else None
        ),

        "upi_ids": upis,

        "phone_numbers": phones,

        "telegram_handles": handles,

        "social_handles": handles,

        "detected_urls": urls,

        "website_analysis": website_results,

        "known_scam_matches": known_matches,

        "deterministic_signals": text_signals,

        "scanner": {
            "image_analyzed": bool(image),
            "urls_checked": len(urls),
            "entities_found": (
                len(upis)
                + len(phones)
                + len(handles)
            ),
            "known_matches": len(
                known_matches
            ),
        },
    }


# ============================================================
# DIRECT RUN
# ============================================================

if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )