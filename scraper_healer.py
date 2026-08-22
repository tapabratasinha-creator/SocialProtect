import os, json, requests
from bs4 import BeautifulSoup
from google import genai
from google.genai import types
from dotenv import load_dotenv

load_dotenv()
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

SELECTORS_FILE = "selectors.json"
DEFAULT_SELECTORS = {
    "generic": {
        "text": "article, p, div.post-content, span",
        "links": "a[href]"
    }
}

def load_selectors():
    if os.path.exists(SELECTORS_FILE):
        with open(SELECTORS_FILE, "r") as f:
            return json.load(f)
    return DEFAULT_SELECTORS

def save_selectors(selectors):
    with open(SELECTORS_FILE, "w") as f:
        json.dump(selectors, f, indent=2)

def heal_broken_selector(html_snippet: str, field: str):
    prompt = f'''Inspect this HTML snippet. The selector for '{field}' broke. Return ONLY a valid CSS selector in JSON format: {{\"new_selector\": \"css_selector_here\"}}
    Snippet:
    {html_snippet[:3500]}
    '''
    try:
        res = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=[prompt],
            config=types.GenerateContentConfig(response_mime_type="application/json")
        )
        data = json.loads(res.text)
        return data.get("new_selector")
    except Exception:
        return None

def self_healing_scrape(url: str):
    selectors = load_selectors()
    target_selectors = selectors.get("generic", {})
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    try:
        res = requests.get(url, headers=headers, timeout=8)
        soup = BeautifulSoup(res.text, "html.parser")
    except Exception as e:
        return {"error": str(e)}

    extracted = {}
    updated = False
    for field, selector in target_selectors.items():
        element = soup.select_one(selector)
        if not element:
            new_sel = heal_broken_selector(res.text, field)
            if new_sel:
                element = soup.select_one(new_sel)
                target_selectors[field] = new_sel
                updated = True
        extracted[field] = element.get_text(strip=True) if element else ""

    if updated:
        selectors["generic"] = target_selectors
        save_selectors(selectors)

    return extracted
