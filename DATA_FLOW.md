# SocialProtect — Data Flow & Trust Boundaries

## 1. End-to-End Scan Data Flow

```text
[Trust Boundary 0: User Device / Browser]
  User submits message / URL / screenshot / social handle / payment info
  + optional save_content consent (default: false)
  + optional family_alert request (default: false)
  + optional X-Owner-Token header (if scoped)
        |
        | HTTPS POST /scan (multipart/form-data)
        v
[Trust Boundary 1: FastAPI Perimeter]
  1. Content-Length <= MAX_REQUEST_BYTES (10 MB) -> else 413
  2. Sliding-window rate limit (hashed IP) -> else 429
  3. Normalize & bound lengths (text <= 15,000 chars, platform allowlist)
        |
        v
[Trust Boundary 2: Privacy Redaction & Quarantine]
  4. redact_sensitive_text(): masks OTP, PIN, CVV, password, Luhn cards, tokens
  5. Image (if provided):
     - MIME + magic-byte + 8 MB + PNG/JPEG/WEBP dimension validation
     - Optional ClamAV INSTREAM check (if CLAMAV_HOST set)
     - Written to random UUID path in 0o700 temp dir -> deleted immediately after OCR
        |
        +-------------------------------+-------------------------------+
        |                               |                               |
        v                               v                               v
[Trust Boundary 3A: URL Worker] [Trust Boundary 3B: AI Provider] [Trust Boundary 3C: External Intel]
  url_guard.inspect_url_safe()    Gemini API (google-genai)       Bright Data API
  - Canonicalize, block private   - Daily quota check             - Only for validated public URLs
  - IPv4/IPv6/mapped + DNS pin    - system_instruction separation - Timeout, 1 retry, batch fallback
  - Manual redirect revalidate    - XML-escaped redacted content  - Never passes secrets or raw OTPs
  - Max 256 KB, timeout bounded   - Pydantic JSON validation      - Graceful fallback if unconfigured
        |                               |                               |
        +-------------------------------+-------------------------------+
                                        |
                                        v
[Trust Boundary 4: Deterministic Fusion & Evidence Store]
  6. detect_prompt_injection() across text + OCR
  7. deterministic_risk() + check_known_entities()
  8. fuse_results() with authoritative floor (known cluster / injection / rule >= 60)
  9. Persist to SQLite (or DynamoDB when AWS configured):
     - scans (redacted summary + expires_at + owner_key + raw_text_saved)
     - evidence_items (observed / rule / reference / external / ai)
     - audit_logs (scrubbed metadata, salted IP hash only)
     - Optional S3 screenshot ONLY when STORE_SCREENSHOTS=true & AWS configured
     - Optional SNS alert ONLY when requested & score >= threshold & SNS configured
```

## 2. Data Classification

| Data Type | Classification | Stored? | Redaction / Protection |
| --- | --- | --- | --- |
| OTP, PIN, CVV, passwords | Highly sensitive (credentials) | **No** | Stripped by `redact_sensitive_text()` prior to AI/DB |
| Credit/debit card numbers (Luhn-valid) | Highly sensitive (financial) | **No** | Replaced with `[REDACTED_CARD]` |
| API keys / Bearer tokens | Secret | **No** | Replaced with `[REDACTED_TOKEN]` |
| Client IP address | Personal data | **No (raw)** | Salted SHA-256 hash (`PRIVACY_HASH_SALT`) only |
| Uploaded screenshot bytes | Sensitive user content | **No by default** | Processed in `0o700` UUID temp dir & deleted immediately; S3 archival requires explicit `STORE_SCREENSHOTS=true` |
| Extracted UPI / phone / domain / handle | Potentially personal | Summary only | Masked in `community_reports` via `mask_identifier()` |
| Scan verdict, score, evidence items | Application data | Yes (TTL `RETENTION_DAYS`) | Owner-scoped if `X-Owner-Token` supplied; deletable via `DELETE /scans/{scan_id}` |
| Audit events | Security telemetry | Yes (TTL `RETENTION_DAYS`) | Scrubbed via `scrub_log_fields()`; no raw inputs or secrets |

## 3. Third-Party Data Sharing

- **Google Gemini (`GEMINI_API_KEY`):** Receives redacted text, extracted indicators, OCR image bytes (when screenshot submitted), and deterministic signal metadata. Not sent OTPs/PINs/cards caught by regex redaction, `API_ADMIN_KEY`, or raw client IPs.
- **Bright Data (`BRIGHTDATA_API_KEY`):** Receives only validated public HTTP/HTTPS URLs (no private/loopback/metadata destinations).
- **AWS (optional — DynamoDB / S3 / SNS):** Used only when `AWS_REGION` and target resource names are explicitly configured. S3 uploads use `ServerSideEncryption="AES256"` and UUID keys.
- **Netlify (frontend hosting):** Serves static `dist/` assets with CSP/HSTS headers. No backend secrets are stored in Netlify build output.

## 4. Deletion & Retention Lifecycle

- Each scan record receives `expires_at = created_at + RETENTION_DAYS` (default `30` days).
- Manual single-record erasure: `DELETE /scans/{scan_id}` cascades to `evidence_items` and `feedback` and records `scan_deleted` in `audit_logs`.
- Batch expiry purge: `POST /scans/cleanup` (protected by `API_ADMIN_KEY` when configured) deletes expired scans, orphaned `evidence_items`/`feedback`, and expired `audit_logs`.
