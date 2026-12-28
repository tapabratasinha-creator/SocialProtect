# SocialProtect — Intelligence Source Register

| Provider ID | Source Name | Indicator Types | Auth Required | Current Integration Status | Licensing / Terms Notes | Reliability |
| --- | --- | --- | --- | --- | --- | --- |
| `reference_seed` | Local Reference Seed Dataset | UPI, PHONE, DOMAIN, HANDLE | No | **Active (Demo Seed)** | Synthetic demo fixtures only (`demo_seed_intelligence`) | Demo fixture |
| `gemini` | Google Gemini API (`google-genai`) | Text, OCR Image | `GEMINI_API_KEY` | **Integrated & live-tested** | Subject to Google API billing/quota; untrusted prompts redacted & delimited | Interpretation only |
| `rdap` | Public RDAP Domain Registration | DOMAIN | No | **Adapter implemented** (disabled unless `ENABLE_LIVE_INTEL_LOOKUPS=true`) | Public ICANN/registry RDAP JSON; respect registry rate limits | High (age/metadata) |
| `urlhaus` | abuse.ch URLhaus | URL, DOMAIN | No | **Adapter implemented** (disabled unless `ENABLE_LIVE_INTEL_LOOKUPS=true`) | Public malware URL feed; attribution required, check commercial terms | High |
| `virustotal` | VirusTotal API v3 | URL, DOMAIN, IP | `VIRUSTOTAL_API_KEY` | **Integrated, awaiting credentials** | Free tier is strictly non-commercial; paid license required for commercial use | High |
| `google_web_risk` | Google Web Risk | URL | `GOOGLE_WEB_RISK_API_KEY` | **Integrated, awaiting credentials** | Commercial-friendly phishing/malware API; billing/quota applies | High |
| `abuseipdb` | AbuseIPDB | IP | `ABUSEIPDB_API_KEY` | **Registered, awaiting credentials** | Only query legitimately observed public IPs | Medium |
| `phishtank` | PhishTank | URL | `PHISHTANK_API_KEY` | **Registered, awaiting credentials** | Community phishing DB; app key required for reliable polling | Medium |
| `brightdata` | Bright Data Web Collector | URL, SOCIAL | `BRIGHTDATA_API_KEY` + `BRIGHTDATA_COLLECTOR_ID` | **Integrated, fallback tested** | Public collection only; retry + batch fallback | Medium |
| `cert_in_feeds` | CERT-In / Cybercrime.gov.in advisories | Advisories | Manual/RSS | **Not yet implemented** | Respect robots/terms; require human curation before indicator promotion | High (curated) |
