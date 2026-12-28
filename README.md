# SocialProtect

**AI-Powered Scam Detection & Everyday Digital Safety Platform**

SocialProtect helps ordinary people identify potentially fraudulent digital interactions before they lose money, reveal sensitive information, or fall victim to social engineering.

Built around three core principles: **Detection → Explanation → Protection**.

---

## Problem Statement

Scams on WhatsApp, Telegram, Instagram, SMS, and social media increasingly combine psychological pressure, fake job/task offers, guaranteed-return crypto pitches, courier/customs impersonation, and phishing domains. Users need more than a black-box risk score — they need clear, evidence-backed explanations and immediate next steps.

## Solution

SocialProtect combines:
1. **Multimodal Input Analysis** — text messages, screenshot uploads (OCR via Gemini Vision), suspicious URLs, social handles, and payment identifiers (Indian UPI VPAs & phone numbers).
2. **Evidence-Based AI + Deterministic Risk Fusion** — Google Gemini structured reasoning (70% weight) fused with deterministic rule scoring and known entity cluster matching (30% weight, floored at 80 when confirmed cluster matches hit).
3. **Transparent Uncertainty Attribution** — every scan clearly separates directly observed evidence, AI interpretation, external intelligence, and uncertainty notes. Heuristic/offline estimates are never presented as live AI results.
4. **Resilient Fallback Pipeline** — Bright Data enrichment uses real-time → fast retry → batch fallback → local intelligence without infinite loops. When the backend is unreachable, the frontend clearly flags offline heuristic mode.

---

## Key Features

- **Overview Dashboard**: KPI summary, 7-day trend chart, scam category donut, platform vector chart, and live threat marquee.
- **Scan & Analyze**: Text, URL, UPI/phone, and screenshot OCR scanning with validation, 4-stage pipeline feedback, animated risk gauge, evidence attribution, SSRF-safe URL inspection, community voting, and report copy.
- **Threat Intelligence Registry**: Searchable catalog of UPI VPAs, phone numbers, domains, and handles with verification status (`VERIFIED_FRAUD`, `REPORTED`, `SUSPICIOUS`, `UNVERIFIED`, `SAFE`) and PII masking.
- **Campaign Network**: Radial topology graph visualizing demo syndicate clusters (`TaskScam-Mule-101`, `TradingTrap-204`, `CourierFraud-309`).
- **Community Reports**: Crowdsourced reporting feed with upvoting/downvoting, consensus badges, and duplicate-vote handling on the backend.
- **Family Shield**: Trusted contact registry, risk threshold policy (default `≥ 80`), and AWS SNS / local alert logging.
- **Scan History**: Persistent scan history stored in AWS DynamoDB (when configured) or local SQLite (`backend/socialprotect_local.db`), plus JSON audit export.
- **Settings**: RBAC persona switcher (`Admin`, `Security Analyst`, `Viewer`), PII masking preview, Gemini model info, and SSRF guard status.
- **Mobile View Simulator**: Interactive bottom-tab preview (`Home`, `Scan`, `Intel`, `Crowd`, `Profile`) inside the web app.

---

## Technology Stack

- **Frontend**: React 19, Vite 8, Tailwind CSS v4, Lucide React, Recharts, Framer Motion, TypeScript
- **Backend**: Python FastAPI, Pydantic v2, httpx, Uvicorn, Mangum (AWS Lambda adapter)
- **AI**: Google Gemini (`google-genai` SDK) for screenshot OCR & structured JSON reasoning
- **External Intelligence**: Bright Data collector API with retry/batch fallback
- **Storage**: AWS DynamoDB / S3 / SNS (optional) with automatic local SQLite fallback
- **Deployment**: GitHub Pages (`.github/workflows/deploy-pages.yml`) & Cloudflare Pages ready

---

## Architecture

```text
React + Vite Frontend (src/)
        │
        ├── HTTP / FormData (VITE_API_BASE)
        ▼
FastAPI Backend (backend/main_aws.py)
  ├── Security headers & per-IP sliding-window rate limiter
  ├── Magic-byte image validation & URL SSRF guard (private/metadata IP block + 256 KB stream cap)
  ├── Entity extraction (UPI, phone, handles, URLs) + seeded cluster matching
  ├── Concurrent Gemini OCR + SSRF-safe URL inspection + Bright Data self-healing enrichment
  ├── Gemini structured JSON reasoning + 70/30 deterministic risk fusion
  └── Persistence: AWS DynamoDB / S3 / SNS  OR  local SQLite fallback
```

---

## Local Setup

### 1. Backend

```powershell
cd backend
pip install -r requirements.txt
copy .env.example .env
# Edit .env to add GEMINI_API_KEY (and optional BRIGHTDATA_* / AWS_* vars)
python -m uvicorn main_aws:app --host 127.0.0.1 --port 8000
```

- Health check: `http://127.0.0.1:8000/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### 2. Frontend

```powershell
npm install
copy .env.example .env
npm run dev
```

Open `http://localhost:5173`.

---

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | System health, model, storage, and integration status |
| `POST` | `/scan` | Multipart scan (`social_text`, `platform`, `family_alert`, optional `image`) |
| `GET` | `/scans` / `/history` | List persisted scan records |
| `GET` | `/scans/{scan_id}` | Fetch single scan record |
| `GET` | `/stats` | Aggregated scan counts by verdict and platform |
| `GET` | `/api/v1/threats` | List seeded/known flagged entities |
| `POST` | `/feedback` | Submit or update community vote (`SCAM`, `SAFE`, `UNSURE`) |
| `GET` | `/feedback/{scan_id}` | Get community vote summary for a scan |
| `POST` | `/family/alert` | Trigger Family Shield alert if `risk_score >= threshold` |

---

## Testing

### Backend Automated Tests

```powershell
python -m unittest backend/test_backend.py -v
```

Covers: health & security headers, missing input, unsupported/spoofed image uploads, harmless message, task scam (`TaskScam-Mule-101`), crypto scam (`TradingTrap-204`), courier fraud (`CourierFraud-309`), SSRF blocking (`127.0.0.1`, `localhost`, `169.254.169.254`, `10.0.0.1`, embedded credentials), malformed AI response normalization, Gemini outage fallback, Bright Data failure fallback, SQLite history & duplicate-vote handling, stats/threats APIs, Family Shield threshold, and URL extraction filtering.

### Frontend Production Build

```powershell
npm run build
```

---

## Deployment

### GitHub Pages (Included Workflow)

1. Push this repository to GitHub with `main` as the default branch (make sure `.env` is **not** committed).
2. In **Settings → Pages**, set **Source** to **GitHub Actions**.
3. Optionally set repository variable `VITE_API_BASE` to your deployed FastAPI URL.
4. The workflow at `.github/workflows/deploy-pages.yml` builds with `base: './'` and deploys `./dist` to GitHub Pages.

### Cloudflare Pages

- Build command: `npm run build`
- Build output directory: `dist`
- Environment variable: `VITE_API_BASE=https://your-backend-url`

---

## Known Limitations & Honest Notes

- **Demo / Seeded Intelligence**: `INITIAL_THREAT_ENTITIES`, `INITIAL_CAMPAIGNS`, `INITIAL_COMMUNITY_REPORTS`, and `KNOWN_SCAM_ENTITIES` contain curated demo fixtures (`TaskScam-Mule-101`, `TradingTrap-204`, `CourierFraud-309`) for demonstration and testing — they are **not** a live law-enforcement feed.
- **Offline Frontend Mode**: When deployed statically to GitHub Pages without a reachable `VITE_API_BASE` backend, the web app still works using a clearly labelled offline heuristic estimate; Gemini AI, screenshot OCR, and external URL fetching require the live FastAPI backend.
- **In-Memory Rate Limiter**: The backend's sliding-window rate limiter is per-process; use Redis or an API Gateway throttle in multi-instance production deployments.
- **AWS Optional**: DynamoDB, S3, and SNS are only used when `AWS_REGION` and the corresponding resource names are configured; otherwise local SQLite is used.
- **Authentication**: RBAC persona switching in Settings is a UI demonstration; real production deployment should enforce server-side authentication (e.g., JWT/Cognito/OIDC) and resource-level authorization.
