# SocialProtect — Security Architecture

> **Reference Frameworks:** OWASP ASVS 5.0, OWASP API Security Top 10 (2023), OWASP LLM Top 10 (2025), and NIST SSDF (SP 800-218).  
> **Important Note:** This document describes implemented engineering controls and known residual risks. It is **not** a compliance certification.

---

## 1. Architecture Overview

```text
+-------------------------------------------------------------------------+
|  Browser (React 19 + Vite + Tailwind CSS v4 + Framer Motion)            |
|  - Hosted on Netlify (CSP, HSTS, X-Frame-Options, nosniff, COOP)        |
|  - Zero backend API keys in client bundle                               |
|  - Explicit save_content consent checkbox (default: false)              |
|  - Protection & Recovery Centre (1930 / cybercrime.gov.in / Chakshu)    |
+----------------------------------+--------------------------------------+
                                   | HTTPS (CORS allowlist, JSON / multipart)
                                   v
+-------------------------------------------------------------------------+
|  FastAPI Backend (backend/main_aws.py v3.3.0)                           |
|  Middleware:                                                            |
|   - Early Content-Length cap (MAX_REQUEST_BYTES = 10 MB -> 413)         |
|   - Per-actor rate limiter (/scan: 20/min, other writes: 60/min -> 429) |
|   - Security headers (CSP default-src 'none', no-store, XFO, nosniff)   |
|   - Generic exception handler (no stack traces leaked)                  |
|                                                                         |
|  Modular Security Package (backend/security/)                           |
|   - privacy.py     : OTP/PIN/CVV/password/Luhn card/token redaction     |
|   - auth.py        : scan_id regex, API_ADMIN_KEY bearer, X-Owner-Token |
|   - url_guard.py   : canonicalize, IPv4/IPv6/mapped block, IP pinning   |
|   - file_guard.py  : magic bytes, dims cap, UUID quarantine, ClamAV     |
|   - llm_defense.py : delimiter escape, prompt-injection, Pydantic JSON  |
|   - audit.py       : SQLite audit_logs with scrubbed metadata           |
+-----------+------------------------+------------------------+-----------+
            |                        |                        |
            v                        v                        v
   +-----------------+     +------------------+     +-------------------+
   | Persistence     |     | External Intel   |     | AI Analysis       |
   | - Local SQLite  |     | - url_guard      |     | - Google Gemini   |
   |   scans         |     |   (IP-pinned,    |     |   (system_instr,  |
   |   evidence_items|     |   256 KB cap,    |     |   JSON schema,    |
   |   feedback      |     |   max 5 redir.)  |     |   daily quota,    |
   |   community_    |     | - Bright Data    |     |   timeout,        |
   |    reports      |     |   (retry + batch |     |   deterministic   |
   |   family_alerts |     |   fallback)      |     |   score floor)    |
   |   audit_logs    |     +------------------+     +-------------------+
   | - Optional AWS  |
   |   DynamoDB/S3/  |
   |   SNS (AES256)  |
   +-----------------+
```

---

## 2. Defense-in-Depth Layers & Control Mapping

| Layer | Control Implemented | Module / Location | Reference |
| --- | --- | --- | --- |
| **Input & Transport** | Early 10 MB payload cap, platform allowlist, scan ID regex (`^SP-[A-Z0-9-]{4,40}$`), strict CORS allowlist, `allow_credentials=False` | `backend/main_aws.py`, `backend/security/auth.py` | ASVS V4/V5, API8 |
| **HTTP Security Headers** | Backend: `CSP: default-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `COOP: same-origin`, optional `ENABLE_HSTS`. Frontend: Netlify CSP, HSTS, `XFO`, `Referrer-Policy`, `Permissions-Policy`. | `backend/main_aws.py`, `netlify.toml` | ASVS V14 |
| **Authentication & AuthZ** | Constant-time `hmac.compare_digest` bearer auth via `API_ADMIN_KEY` for admin routes (`/audit-logs`, `/scans/cleanup`, moderation, unowned `DELETE`). Optional `X-Owner-Token` object scoping for `GET /scans`, `GET /scans/{id}`, `DELETE /scans/{id}`. | `backend/security/auth.py` | API1, API2, API5 |
| **Rate Limiting & Quotas** | Per-hashed-IP sliding-window limits (`SCAN_RATE_LIMIT_PER_MINUTE=20`, `RATE_LIMIT_PER_MINUTE=60`) with bucket pruning; daily Gemini call quota (`GEMINI_DAILY_QUOTA`); daily community report cap (`COMMUNITY_DAILY_REPORT_LIMIT=10`). | `backend/main_aws.py`, `backend/security/llm_defense.py` | API4, LLM10 |
| **SSRF Resistance** | Canonicalization, http/https scheme & 80/443 port allowlist, rejection of embedded credentials, decimal/hex/octal IP obfuscation rejection, IPv4/IPv6 + `ipv4_mapped` blocking, DNS resolution validation, IP-pinned `httpx` connection with `Host` + TLS `sni_hostname`, manual redirect revalidation (max 5), HTTPS→HTTP downgrade flag, 256 KB stream cap, `SKIP_ACTIVE_URL_FETCH` toggle. | `backend/security/url_guard.py`, `backend/scraper_healer.py` | API7, ASVS V12 |
| **File Upload Safety** | Content-type allowlist (`png`, `jpeg`, `webp`), magic-byte signature verification, 8 MB cap, pure-Python PNG/JPEG/WEBP dimension parsing (`<= 4096×4096`, `<= 16 MP`), optional ClamAV `INSTREAM` scanner, random UUID quarantine temp directory (`0o700`) deleted immediately after OCR. | `backend/security/file_guard.py` | ASVS V12, NIST SSDF |
| **Defensive AI (LLM)** | Immediate redaction of OTP/PIN/CVV/password/card/tokens before prompts; XML-style untrusted data escaping; privileged `system_instruction`; prompt-injection detection; strict Pydantic JSON coercion (`validate_ai_output`); timeout (`GEMINI_TIMEOUT_SECONDS`); deterministic score floor preventing AI suppression of known clusters or injection attempts. | `backend/security/llm_defense.py`, `backend/main_aws.py` | LLM01, LLM02, LLM05, LLM06, LLM09 |
| **Evidence Provenance** | Persistent `evidence_items` table separating `observed`, `rule`, `reference`, `external`, and `ai` records linked to `scan_id`. AI suspicion is explicitly separated from confirmed matches. | `backend/main_aws.py` (`evidence_items` table) | ASVS V7 |
| **Privacy & Retention** | Regex + Luhn redaction prior to AI/storage; salted SHA-256 client hashing (`PRIVACY_HASH_SALT`); identifier masking in community reports; `save_content` opt-in consent; `RETENTION_DAYS` expiry; `DELETE /scans/{scan_id}` & `POST /scans/cleanup` cascade deletes. | `backend/security/privacy.py`, `backend/main_aws.py` | DPDP Act 2023 principles |
| **Audit Logging** | Dedicated `audit_logs` table recording security events (`upload_rejected`, `ssrf_blocked`, `prompt_injection_detected`, `rate_limit_hit`, `scan_completed`, `scan_deleted`, `retention_cleanup`, moderation) with automatic field scrubbing. | `backend/security/audit.py` | ASVS V7, CERT-In readiness |
| **Community Integrity** | `UNIQUE(entity_hash, reporter_hash)` deduplication, daily per-actor cap, masked identifiers, abuse flagging (`>=3` flags → `abuse_flagged`), admin moderation endpoint. | `backend/main_aws.py` (`community_reports` table) | API6 |

---

## 3. Database Schema Summary

1. **`scans`** — scan metadata and JSON payload, extended with `expires_at`, `owner_key`, and `raw_text_saved` (safe `ALTER TABLE` migration for pre-existing DBs).
2. **`evidence_items`** — normalized evidence provenance (`evidence_id`, `scan_id` FK cascade, `source_type`, `title`, `detail`, `relevance`, `created_at`).
3. **`feedback`** — scan accuracy votes (`feedback_id`, `scan_id`, `created_at`, `verdict`, redacted `reason`, `voter_key`).
4. **`community_reports`** — deduplicated community allegations (`report_id`, `entity_hash`, `entity_masked`, `entity_type`, `platform`, `category`, redacted `summary`, `reporter_hash`, `status`, `abuse_flags`, `created_at`).
5. **`family_alerts`** — alert dispatch log (`alert_id`, `scan_id`, `created_at`, `risk_score`, `scam_type`, `platform`, `dispatched_via`).
6. **`audit_logs`** — scrubbed security audit trail (`event_id`, `timestamp`, `event_type`, `severity`, `actor_hash`, `details_json`).

---

## 4. Indian DPDP Act 2023 & CERT-In Considerations

This is an engineering readiness assessment, **not legal advice or certification**:

- **DPDP Act 2023 alignment measures implemented:**
  - *Purpose limitation & data minimization:* OTPs, PINs, CVVs, passwords, Luhn-valid cards, and bearer/API tokens are redacted before AI processing and persistence; `save_content` defaults to `false`.
  - *Retention & erasure:* `expires_at` is set using `RETENTION_DAYS`; `DELETE /scans/{scan_id}` and `POST /scans/cleanup` erase scans along with cascading `evidence_items` and `feedback`.
  - *De-identification:* Client IPs are never stored raw in `audit_logs` or `community_reports`; salted SHA-256 hashes are used.
  - *Gaps before public launch:* Formal privacy notice/consent ledger, grievance redressal officer contact, verifiable parental consent flow (if minors are served), and encryption at rest (e.g. RDS/SQLCipher/KMS) with managed backup retention.
- **CERT-In Directions (2022) considerations (if applicable to operating entity):**
  - Security event logging exists in `audit_logs` (`timestamp` in UTC ISO-8601), though default `RETENTION_DAYS=30` is shorter than CERT-In's 180-day log retention mandate — configure rolling archive export/SIEM retention of ≥180 days in production.
  - Production hosts require NTP clock sync and an internal incident-response runbook to meet 6-hour incident reporting obligations where applicable.

---

## 5. Known Architectural Gaps & Production Blockers

1. **Multi-user Authentication:** `API_ADMIN_KEY` + optional `X-Owner-Token` protect admin actions and scoped history, but full multi-tenant SaaS requires OIDC/JWT (e.g., AWS Cognito, Auth0, or Supabase Auth) with MFA and server-side RBAC.
2. **Distributed Rate Limiting & Quota:** Current rate limits and `GEMINI_DAILY_QUOTA` are in-memory per process; multi-worker/serverless production requires Redis or DynamoDB atomic counters.
3. **Worker Network Isolation:** `url_guard.py` enforces strong application-layer SSRF controls, and `file_guard.py` quarantines uploads to a temp dir, but running active URL fetch and image OCR inside separate network-isolated worker containers/Lambdas with egress firewalls provides stronger defense-in-depth.
4. **Malware Scanning:** ClamAV `INSTREAM` adapter is wired (`CLAMAV_HOST`, `CLAMAV_PORT`), but no live ClamAV daemon is bundled locally.
5. **Local SQLite Encryption:** Local SQLite file is unencrypted at rest on disk (suitable for local dev); production should use encrypted PostgreSQL/RDS or DynamoDB with KMS.
6. **External Secrets / Hosting:** `backend/main_aws.py` is currently run locally; remote HTTPS backend hosting and `VITE_API_BASE` configuration on Netlify are required for public end-to-end usage.
