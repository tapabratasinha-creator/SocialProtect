"""
Automated tests for SocialProtect v3.4.0 Threat Intelligence, Taxonomy,
Multilingual Analysis, Correlation, Incidents, and Ops Monitoring.
Run: python -m unittest backend/test_intel.py -v
"""

import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["LOCAL_DB_PATH"] = _tmp_db.name
os.environ["GEMINI_API_KEY"] = ""
os.environ["BRIGHTDATA_API_KEY"] = ""
os.environ["BRIGHTDATA_COLLECTOR_ID"] = ""
os.environ["DEMO_SELF_HEALING"] = "false"
os.environ["ENABLE_DEMO_FIXTURES"] = "true"
os.environ["ENABLE_LIVE_INTEL_LOOKUPS"] = "false"
os.environ["RATE_LIMIT_PER_MINUTE"] = "200"
os.environ["SCAN_RATE_LIMIT_PER_MINUTE"] = "200"

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_aws  # noqa: E402
from intel import analyzers, correlation, providers, taxonomy  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


class SocialProtectIntelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main_aws.app)

    @classmethod
    def tearDownClass(cls):
        try:
            os.unlink(_tmp_db.name)
        except OSError:
            pass

    def test_01_taxonomy_groups_and_rules_endpoint(self):
        r = self.client.get("/api/v1/intel/taxonomy")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(len(data["groups"]), 7)
        codes = {g["code"] for g in data["groups"]}
        self.assertEqual(codes, {"A", "B", "C", "D", "E", "F", "G"})
        self.assertGreaterEqual(len(data["rules"]), 10)
        for rule in data["rules"]:
            self.assertTrue(rule["rule_id"].startswith("SP-RULE-"))
            self.assertIn("false_positive_notes", rule)

    def test_02_multilingual_detection_en_hi_bn_hinglish(self):
        hi_text = "घर बैठे कमाई करें! पंजीकरण शुल्क जमा करें और ओटीपी तुरंत भेजें।"
        bn_text = "ঘরে বসে আয় করুন। অগ্রিম ফি দিন এবং ওটিপি পাঠান। ডিজিটাল অ্যারেস্ট!"
        hl_text = "Bhai ghar baithe paisa double karo, jaldi karo paise pehle bhejo aur qr code scan karke receive karo"
        en_text = "Digital arrest warrant issued by CBI. Install AnyDesk for verification immediately."

        self.assertEqual(analyzers.detect_language(hi_text)["code"], "hi")
        self.assertEqual(analyzers.detect_language(bn_text)["code"], "bn")
        self.assertEqual(analyzers.detect_language(hl_text)["code"], "hinglish")
        self.assertEqual(analyzers.detect_language(en_text)["code"], "en")

        hi_eval = taxonomy.evaluate_rules(hi_text)
        self.assertIn("advance_fee", hi_eval["categories"])
        self.assertIn("credential_theft", hi_eval["categories"])

        bn_eval = taxonomy.evaluate_rules(bn_text)
        self.assertIn("digital_arrest", bn_eval["categories"])
        self.assertIn("advance_fee", bn_eval["categories"])

        en_eval = taxonomy.evaluate_rules(en_text)
        self.assertIn("digital_arrest", en_eval["categories"])
        self.assertIn("remote_access_apk", en_eval["categories"])

    def test_03_domain_lookalike_punycode_and_shortener(self):
        d1 = analyzers.analyze_domain("https://sbi-card-verify.net/login")
        self.assertEqual(d1["lookalike_of"], "sbi")

        d2 = analyzers.analyze_domain("https://bit.ly/3xAbCdE")
        self.assertTrue(d2["is_shortener"])

        d3 = analyzers.analyze_domain("https://xn--pypal-4ve.xyz/verify")
        self.assertTrue(d3["is_punycode"])
        self.assertTrue(any("high-abuse tld" in s.lower() for s in d3["signals"]))

        d4 = analyzers.analyze_domain("https://amaz0n-secure-login.top")
        self.assertEqual(d4["lookalike_of"], "amazon")

    def test_04_email_header_spf_dkim_dmarc_and_spoof(self):
        body = "Contact sbi-support-help@gmail.com or verify at sbi-card-verify.net"
        headers = (
            "From: SBI Alert <alerts@sbi-card-verify.net>\n"
            "Reply-To: collect@evil-domain.xyz\n"
            "Authentication-Results: spf=fail dkim=none dmarc=fail"
        )
        res = analyzers.analyze_email(body, headers)
        self.assertEqual(res["auth_results"]["spf"], "fail")
        self.assertEqual(res["auth_results"]["dmarc"], "fail")
        self.assertTrue(any("Reply-To domain" in s for s in res["signals"]))
        self.assertTrue(any("free provider" in s for s in res["signals"]))

    def test_05_phone_and_upi_nuanced_analyzers(self):
        phones = analyzers.analyze_phones(["9876543210", "+919876543210", "12345"])
        self.assertTrue(phones[0]["valid_numbering_format"])
        self.assertEqual(phones[0]["normalized"], "+919876543210")
        self.assertFalse(phones[0]["owner_verified"])
        self.assertFalse(phones[2]["valid_numbering_format"])

        upis = analyzers.analyze_upis(["customs_clearance_fee@okicici", "friend@custompsp"])
        self.assertTrue(upis[0]["known_psp_format"])
        self.assertIn("customs", upis[0]["lure_terms"])
        self.assertFalse(upis[1]["known_psp_format"])
        self.assertFalse(upis[1]["account_owner_verified"])

    def test_06_provider_registry_and_cache_ttl(self):
        r = self.client.get("/api/v1/intel/providers")
        self.assertEqual(r.status_code, 200)
        provs = {p["id"]: p for p in r.json()["providers"]}
        self.assertIn("reference_seed", provs)
        self.assertIn("virustotal", provs)
        self.assertIn("google_web_risk", provs)
        self.assertIn("rdap", provs)
        self.assertIn("urlhaus", provs)
        self.assertEqual(provs["virustotal"]["status"], "awaiting_credentials")

        # Verify SQLite TTL cache write/hit/expiry
        rec = providers._std_result("urlhaus", "https://example.org", "URL", "unknown", "Not listed", attribution="URLhaus")
        providers._cache_set(_tmp_db.name, "urlhaus:https://example.org", rec, ttl_seconds=60)
        hit = providers._cache_get(_tmp_db.name, "urlhaus:https://example.org")
        self.assertIsNotNone(hit)
        self.assertTrue(hit["cache_hit"])

        providers._cache_set(_tmp_db.name, "urlhaus:expired", rec, ttl_seconds=-10)
        self.assertIsNone(providers._cache_get(_tmp_db.name, "urlhaus:expired"))

    def test_07_scan_enrichment_entities_and_campaigns(self):
        r = self.client.post(
            "/scan",
            data={
                "social_text": (
                    "Work from home daily Rs 4000! Pay deposit to earnquick99@okaxis "
                    "and check https://sbi-card-verify.net/login"
                ),
                "platform": "Email",
                "email_headers": "Authentication-Results: spf=fail dmarc=fail",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["language"]["code"], "en")
        self.assertIn("evidence_strength", data)
        self.assertIn("intelligence_freshness", data)
        self.assertGreaterEqual(len(data["rule_hits"]), 1)
        self.assertEqual(data["email_intel"]["auth_results"]["spf"], "fail")
        self.assertGreaterEqual(len(data["related_campaigns"]), 1)
        self.assertGreaterEqual(len(data["upi_intel"]), 1)

        ents = self.client.get("/api/v1/intel/entities?q=earnquick99").json()
        self.assertGreaterEqual(ents["count"], 1)

        camps = self.client.get("/api/v1/intel/campaigns").json()
        self.assertGreaterEqual(camps["count"], 4)
        self.assertGreater(len(camps["campaigns"][0]["nodes"]), 1)

    def test_08_incidents_crud_and_owner_isolation(self):
        tok_a = "incident-owner-alpha-1111"
        tok_b = "incident-owner-beta-2222"
        cr = self.client.post(
            "/api/v1/incidents",
            json={
                "title": "Fake customs parcel SMS",
                "category": "Courier fraud",
                "severity": "high",
                "notes": "OTP is 123456 should be redacted",
            },
            headers={"X-Owner-Token": tok_a},
        )
        self.assertEqual(cr.status_code, 200)
        inc = cr.json()["incident"]
        iid = inc["incident_id"]
        self.assertNotIn("123456", inc["notes"])

        # Owner B cannot mutate Owner A's incident
        self.assertEqual(
            self.client.patch(
                f"/api/v1/incidents/{iid}",
                json={"status": "resolved"},
                headers={"X-Owner-Token": tok_b},
            ).status_code,
            403,
        )

        # Owner A can update status and add timeline event
        up = self.client.patch(
            f"/api/v1/incidents/{iid}",
            json={"status": "investigating", "event_note": "Reported to 1930"},
            headers={"X-Owner-Token": tok_a},
        )
        self.assertEqual(up.status_code, 200)
        self.assertEqual(up.json()["incident"]["status"], "investigating")
        self.assertGreaterEqual(len(up.json()["incident"]["events"]), 2)

        # Owner B listing excludes Owner A's incident
        list_b = self.client.get("/api/v1/incidents", headers={"X-Owner-Token": tok_b}).json()["incidents"]
        self.assertFalse(any(x["incident_id"] == iid for x in list_b))

    def test_09_ops_security_summary_auth_protected(self):
        with patch.dict(os.environ, {"API_ADMIN_KEY": "ops-admin-secret-999"}):
            self.assertEqual(self.client.get("/api/v1/ops/security-summary").status_code, 401)
            ok = self.client.get(
                "/api/v1/ops/security-summary",
                headers={"Authorization": "Bearer ops-admin-secret-999"},
            )
            self.assertEqual(ok.status_code, 200)
            self.assertIn("by_type", ok.json())
            self.assertIn("providers_total", ok.json())


if __name__ == "__main__":
    unittest.main(verbosity=2)
