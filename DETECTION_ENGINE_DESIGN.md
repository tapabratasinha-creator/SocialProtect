# SocialProtect — Detection Engine Design

## 1. Multi-Stage Pipeline

```text
INPUT (text / URL / screenshot / social / email+headers / phone / UPI)
  -> Normalisation & Privacy Redaction (privacy.py)
  -> Language Detection (en / hi / bn / hinglish) & Indicator Extraction
  -> Versioned Deterministic Rules (intel/taxonomy.py: SP-RULE-*)
  -> Domain / Email / Phone / UPI Analyzers (intel/analyzers.py)
  -> Safe URL Inspection (url_guard.py) + External Intel Adapters (providers.py)
  -> Defensive AI Interpretation (Gemini + system_instruction + Pydantic JSON)
  -> Relational Entity & Campaign Correlation (intel/correlation.py)
  -> Authoritative Risk Fusion (deterministic floor enforced)
  -> Separate Verdict / Confidence / Verification / Evidence Strength / Freshness
  -> Persistent Evidence Ledger (evidence_items) + Audit Log (audit_logs)
```

## 2. Fraud Taxonomy Groups (v1.0.0)

- **A** — Financial & Investment Fraud (Ponzi, pyramid, crypto, advance-fee, loan, refund, recovery)
- **B** — Employment & Task Fraud (task-earning, registration fee, WFH, prepaid task)
- **C** — Digital Communication Fraud (phishing, smishing, vishing, spoofing, OTP/credential theft)
- **D** — E-commerce & Delivery Fraud (fake courier, customs hold, delivery fee)
- **E** — Identity & Social Media Fraud (impersonation, romance, sextortion, giveaways)
- **F** — Device & Technical Threats (malicious APK, remote-access apps, screen-sharing scams)
- **G** — Emerging & India-Specific Threats (digital arrest, UPI collect/QR deception, loan-app abuse, fake legal notices, deepfake indicators)

## 3. Multilingual Support

`SP-RULE-*` rules include patterns across **English**, **Hindi (Devanagari)**, **Bengali (Bangla)**, and **Hinglish (Romanized Hindi)** — covering phrases such as `पंजीकरण शुल्क`, `घर बैठे कमाई`, `ओटीपी`, `डिजिटल अरेस्ट`, `অগ্রিম ফি`, `ঘরে বসে আয়`, `ওটিপি`, `ডিজিটাল অ্যারেস্ট`, `paise pehle`, and `qr code scan karke paise lo`.

## 4. Risk Fusion & Calibration

- Deterministic score combines reference cluster matches (`+65`), rule category count (`<= 35`), high-risk combinations (`advance_fee + task_scam/investment/impersonation`, `credential_theft`), prompt-injection detection (`+25`), and URL/domain signals.
- When Gemini is available, base fusion is `round(0.70 * ai_score + 0.30 * rule_score)`.
- **Authoritative floor:** If a reference cluster matched, prompt injection was detected, or `rule_score >= 60`, the model cannot lower `final_score` below `rule_score`.
- Output keeps `risk_score`, `confidence`, `verification_status`, `evidence_strength`, and `intelligence_freshness` explicitly separate.
