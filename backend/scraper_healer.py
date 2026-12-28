"""
Isolated self-healing scraper helper.
Reuses security.url_guard (SSRF blocking + IP pinning + response caps).
Never performs unrestricted requests.get() calls.
"""

import asyncio
import json
import os

from dotenv import load_dotenv
from google import genai
from google.genai import types

from security.url_guard import inspect_url_safe, validate_and_canonicalize_url, resolve_and_validate_ips

load_dotenv()

SELECTORS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "selectors.json")
DEFAULT_SELECTORS = {
    "generic": {
        "text": "article, p, div.post-content, span",
        "links": "a[href]",
    }
}


def _get_client():
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    return genai.Client(api_key=api_key)


def load_selectors():
    if os.path.exists(SELECTORS_FILE):
        with open(SELECTORS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return dict(DEFAULT_SELECTORS)


def save_selectors(selectors):
    with open(SELECTORS_FILE, "w", encoding="utf-8") as f:
        json.dump(selectors, f, indent=2)


def heal_broken_selector(html_snippet: str, field: str):
    client = _get_client()
    if not client:
        return None
    model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    prompt = (
        f"Inspect this untrusted HTML snippet. The selector for '{field}' did not match. "
        'Return ONLY JSON: {"new_selector": "css_selector_here"}\n'
        f"<untrusted_html>{html_snippet[:3500]}</untrusted_html>"
    )
    try:
        res = client.models.generate_content(
            model=model_name,
            contents=[prompt],
            config=types.GenerateContentConfig(response_mime_type="application/json"),
        )
        data = json.loads(res.text or "{}")
        return data.get("new_selector")
    except Exception:
        return None


async def safe_inspect_metadata(url: str):
    """Safe async metadata inspection delegated to the IP-pinned url_guard."""
    return await inspect_url_safe(url)


def self_healing_scrape(url: str):
    """Synchronous compatibility wrapper enforcing SSRF checks via security.url_guard."""
    try:
        canon = validate_and_canonicalize_url(url)
    except ValueError as exc:
        return {"error": f"Blocked invalid URL: {exc}"}

    inspection = asyncio.run(inspect_url_safe(canon))
    if inspection.get("blocked"):
        return {"error": "Blocked non-public or restricted URL.", "inspection": inspection}
    return {"inspection": inspection, "note": "Unrestricted HTML scraping disabled in favor of isolated URL guard."}
