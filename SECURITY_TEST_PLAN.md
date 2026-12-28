# SocialProtect — Security Test Plan

This test plan maps security requirements to executable tests in `backend/test_security.py` and `backend/test_backend.py`, plus checks that require external infrastructure or browser tooling.

## 1. Automated Backend Security Matrix

| Test Category | Target Behavior | Automated Coverage |
| --- | --- | --- |
| **Cross-user object access (BOLA/API1)** | User A (`X-Owner-Token: A`) cannot read or delete User B's scan; anonymous callers cannot see owned scans in `GET /scans` | `backend/test_security.py` (`test_owner_isolation_and_bola`) |
| **Broken admin auth (API2/API5)** | When `API_ADMIN_KEY` is configured, `/audit-logs`, `/scans/cleanup`, `/community/reports/{id}/moderate`, and unowned `DELETE` reject missing/wrong tokens (`401`) and accept valid bearer key (`200`) | `backend/test_security.py` (`test_admin_auth_enforcement`) |
| **Scan ID validation** | Invalid/traversal `scan_id` values rejected with `400` | `backend/test_security.py` (`test_invalid_scan_id_rejected`) |
| **SSRF — IPv4/IPv6/Obfuscated (API7)** | Blocks `127.0.0.1`, `localhost`, `10.0.0.1`, `169.254.169.254`, `::1`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `2130706433`, `0x7f000001`, `0177.0.0.1`, `metadata.google.internal`, credentials-in-URL, non-80/443 ports | `backend/test_security.py` (`test_ssrf_blocks_ipv4_ipv6_and_obfuscated_ips`) + `backend/test_backend.py` (`test_09`) |
| **Scraper healer SSRF** | `scraper_healer.self_healing_scrape` blocks internal URLs and never falls back to unrestricted `requests.get()` | `backend/test_security.py` (`test_scraper_healer_blocks_ssrf`) |
| **DNS rebinding & redirect controls** | IP-pinned URL builder preserves `Host` and TLS `sni_hostname`; redirect revalidation rejects private redirect targets; >5 redirect cap; HTTPS→HTTP downgrade flagged | `backend/test_security.py` (`test_dns_rebinding_pinning_and_redirects`) |
| **File upload spoofing & size** | Rejects `.txt` disguised as image, bad magic bytes, >8 MB payloads, PNG/JPEG dimension bombs (`5000×5000`) | `backend/test_security.py` (`test_file_guard_magic_size_and_dimension_bomb`) + `backend/test_backend.py` (`test_03`, `test_04`) |
| **Prompt injection (LLM01)** | Detects override instructions, escapes XML delimiters in `escape_untrusted`, prevents AI from lowering deterministic floor on known cluster or injection attempt | `backend/test_security.py` (`test_prompt_injection_and_deterministic_floor`) |
| **Invalid AI output & quota (LLM05/LLM10)** | Malformed JSON/out-of-range scores coerced safely; exhausted daily quota falls back cleanly to deterministic engine | `backend/test_security.py` (`test_invalid_ai_output_and_quota_fallback`) + `backend/test_backend.py` (`test_11`, `test_12`) |
| **Rate limiting (API4)** | Exceeding `SCAN_RATE_LIMIT_PER_MINUTE` returns `429` with `Retry-After: 60` | `backend/test_security.py` (`test_scan_rate_limit_enforced`) |
| **Privacy redaction & audit scrubbing** | OTP/PIN/password/Luhn card/bearer token redacted before prompt & storage; `scrub_log_fields` strips secret fields | `backend/test_security.py` (`test_privacy_redaction_and_audit_scrubbing`) |
| **Community abuse prevention (API6)** | Duplicate entity reports from same actor flagged `duplicate: True`; daily cap returns `429`; 3 abuse flags mark `abuse_flagged`; admin moderation updates status; identifier is masked | `backend/test_security.py` (`test_community_dedup_abuse_and_moderation`) |
| **Deletion & retention lifecycle** | `DELETE /scans/{id}` removes scan and cascades `evidence_items`/`feedback`; `POST /scans/cleanup` purges expired records | `backend/test_security.py` (`test_scan_deletion_and_retention_cleanup`) |
| **HTTP security headers** | Verifies `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control: no-store`, `X-Permitted-Cross-Domain-Policies`, `Cross-Origin-Opener-Policy` | `backend/test_security.py` (`test_security_headers`) |

## 2. Frontend & Build Verification

- `npx vite build` succeeds cleanly with zero warnings/errors indicating broken imports.
- Static secret scan across `src/` and `dist/` confirms zero occurrences of `AIza`, `GEMINI_API_KEY`, `BRIGHTDATA_API_KEY`, `dangerouslySetInnerHTML`, `document.write`, `eval(`, or `new Function(`.
- Verify `netlify.toml` includes strict CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, and `X-Permitted-Cross-Domain-Policies`.

## 3. Manual / Staging Checks (Not Executed Locally)

| Check | Reason Not Executed Locally | Required Action |
| --- | --- | --- |
| Live Playwright / Chrome DevTools visual + axe accessibility sweep | Chrome remote debugging port not enabled & Playwright not installed | Enable Chrome remote debugging or install Playwright and inspect all 7 screens at 360/390/768/1024/1280/1440 px |
| Live ClamAV EICAR malware detection | No ClamAV daemon running locally | Deploy `clamd` container and set `CLAMAV_HOST`/`CLAMAV_PORT` |
| Distributed multi-replica rate limiting | In-memory limiter used locally | Deploy Redis or API Gateway throttling in staging/prod |
| Network-isolated egress firewall for URL fetcher | Local workstation has direct outbound access | Place URL fetcher worker in restricted VPC/egress-filtered subnet |
| External penetration test / DAST (OWASP ZAP) | Requires deployed public/staging HTTPS backend | Run against staging URL once FastAPI backend is deployed |
