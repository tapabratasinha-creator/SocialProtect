# ScamRadar

1-day MVP: a **Risk Assessment** dashboard for publicly visible Instagram profile data. It does **not** claim that an account is a scam.

## What it does

1. Validates an Instagram profile URL (or a fictional `demo:*` key).
2. Optionally calls your Bright Data Scraper Studio collector (`c_mt3e6v7l24l35ukmg6`).
3. Normalizes collector JSON.
4. Runs a deterministic, explainable rule engine.
5. Returns a 0–100 score, level, signals, and public account fields.

## Run locally

```bash
cd %USERPROFILE%\Projects\scamradar
copy .env.example .env.local
npm install
npm test
npm run dev
```

Open http://localhost:3000

### Demo mode (no API key)

Use the chips on the dashboard or POST:

- `demo:low` — fictional bakery
- `demo:medium` — fictional gig pitch
- `demo:high` — fictional forex/Telegram pitch
- `demo:critical` — fictional wallet-claim pitch

These datasets are labeled **FICTIONAL DEMO ACCOUNT** and are not real people.

### Live collector

Set `BRIGHT_DATA_API_TOKEN` in `.env.local`. Collector ID defaults to `c_mt3e6v7l24l35ukmg6`.

```bash
curl -X POST http://localhost:3000/api/analyze -H "Content-Type: application/json" -d "{\"url\":\"https://www.instagram.com/instagram/\"}"
```

Live runs can take a few minutes while the collector finishes.

## API

`POST /api/analyze`

```json
{ "url": "https://www.instagram.com/example/" }
```

Response includes `risk_score`, `risk_level` (`LOW|MEDIUM|HIGH|CRITICAL`), `signals`, `account`, `disclaimer`, and `data_gaps`. Missing fields are listed in `data_gaps` and are **not** invented as signals.

## Architecture for later

Disabled stubs live in `lib/analyzers/future.ts`: UPI, QR, phone, domain, network graph. Add a real analyzer, export it, and register it in `lib/analyzers/index.ts`.
