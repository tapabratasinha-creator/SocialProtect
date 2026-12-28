"""
SocialProtect Multi-Layer Modular Detection Engine (v5.0.0).
Services:
- input_normalizer
- scam_behaviour_analyzer (contextual, multilingual EN/HI/Hinglish/BN/Banglish, educational suppression)
- qr_payment_analyzer (UPI URI parsing & payment destination inspection)
- url_html_forensics (brand lookalikes, homographs, HTML/JS credential-form analysis)
- file_apk_analyzer (safe static inspection, hashes, YARA-style signatures, APK permissions, Sigma rules)
- risk_fusion_engine (explainable fusion, non-double-counting, safe failure handling, calibrated thresholds)
- stix_exporter (STIX 2.1 bundle & TAXII 2.1 metadata)
"""
ENGINE_VERSION = "5.0.0"
