# SocialProtect — Threat Intelligence Architecture

## 1. Logical Layers

1. **Application Layer (`src/`)** — Investigation workspace (`ScanScreen`), structured results (`ScanResultView`), Threat Intelligence Explorer (`ThreatIntelScreen`), Incident Management (`IncidentsScreen`), Community Intelligence, Family Protection, Safety & Recovery Centre, and Settings.
2. **Core Orchestration Layer (`backend/main_aws.py` v3.4.0)** — Coordinates normalization, redaction, indicator extraction, deterministic taxonomy rules, external intelligence lookups, Gemini interpretation, relational correlation, risk fusion, and audit logging.
3. **Threat Intelligence Package (`backend/intel/`)**:
   - `taxonomy.py` — 7-group fraud taxonomy (A–G) and versioned multilingual rule engine (`SP-RULE-*`).
   - `analyzers.py` — Language detection (`en`, `hi`, `bn`, `hinglish`), domain lookalike/typosquatting/punycode/shortener checks, email SPF/DKIM/DMARC header parser, E.164 phone validator, and UPI VPA analyzer.
   - `providers.py` — Standardised adapter registry + SQLite TTL cache (`intel_cache`).
   - `correlation.py` — Relational `threat_entities`, `entity_relationships`, `scam_campaigns`, `campaign_indicators`, `incidents`, and `incident_events` store (SQLite-backed, portable to PostgreSQL).
4. **Defensive Security Package (`backend/security/`)** — Privacy redaction, owner/admin authorization, IP-pinned SSRF guard, upload quarantine, LLM prompt-injection defense, and scrubbed audit logging.

## 2. Trust Separation Principles

- **Risk severity**, **detection confidence**, **verification status**, **evidence strength**, and **intelligence freshness** are computed and returned as distinct fields.
- An absent external record (`unknown`) or offline provider (`unconfigured` / `skipped_offline`) is **never** treated as proof that an entity is safe.
- Community reports and AI interpretations never independently promote an entity to `VERIFIED_FRAUD`.
- Shared hosting IPs or phone prefixes never automatically merge unrelated records into a scam campaign.

## 3. Portable Upgrade Path

All intelligence and correlation tables use standard relational SQL (PK/FK/UNIQUE constraints, UTC ISO-8601 timestamps) so moving from local SQLite to managed PostgreSQL (RDS/Supabase/Neon) plus a durable worker queue (Celery/SQS) requires no schema redesign.
