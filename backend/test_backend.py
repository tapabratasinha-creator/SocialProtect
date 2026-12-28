"""
Comprehensive automated tests for the SocialProtect FastAPI backend.
Uses FastAPI TestClient and monkeypatching so external API costs/flakiness are isolated.
Run: python -m unittest backend/test_backend.py -v
"""

import asyncio
import io
import os
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

# Isolate test SQLite database before importing main_aws
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["LOCAL_DB_PATH"] = _tmp_db.name
os.environ["GEMINI_API_KEY"] = ""
os.environ["BRIGHTDATA_API_KEY"] = ""
os.environ["BRIGHTDATA_COLLECTOR_ID"] = ""
os.environ["DEMO_SELF_HEALING"] = "false"
os.environ["ENABLE_DEMO_FIXTURES"] = "true"
os.environ["RATE_LIMIT_PER_MINUTE"] = "200"

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_aws  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


class SocialProtectBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main_aws.app)

    @classmethod
    def tearDownClass(cls):
        try:
            os.unlink(_tmp_db.name)
        except OSError:
            pass

    def test_01_health_endpoint(self):
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["app"], "SocialProtect")
        self.assertIn("storage", data)
        self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")

    def test_02_missing_input_rejected(self):
        r = self.client.post("/scan", data={"social_text": "", "platform": "WhatsApp"})
        self.assertEqual(r.status_code, 400)

    def test_03_unsupported_upload_rejected(self):
        r = self.client.post(
            "/scan",
            data={"social_text": "check this", "platform": "Instagram"},
            files={"image": ("evil.txt", io.BytesIO(b"not an image"), "text/plain")},
        )
        self.assertEqual(r.status_code, 400)

    def test_04_spoofed_image_magic_bytes_rejected(self):
        r = self.client.post(
            "/scan",
            data={"social_text": "check this", "platform": "Instagram"},
            files={"image": ("fake.png", io.BytesIO(b"MZ_NOT_REALLY_A_PNG_FILE"), "image/png")},
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("does not match", r.json()["detail"])

    def test_05_harmless_message(self):
        r = self.client.post(
            "/scan",
            data={
                "social_text": "Hi mom, I reached home safely. Dinner at 8pm tonight!",
                "platform": "WhatsApp",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertLess(data["risk_score"], 28)
        self.assertEqual(data["verdict"], "NO_THREAT_DETECTED")
        self.assertEqual(data["analysis_mode"], "deterministic_fallback")
        self.assertFalse(data["ai_available"])

    def test_06_task_scam_known_cluster(self):
        r = self.client.post(
            "/scan",
            data={
                "social_text": (
                    "Work from home! Earn ₹5,000 daily liking YouTube videos. "
                    "Refundable registration fee of ₹500 required. "
                    "Pay via UPI: earnquick99@okaxis. Manager: +919876543210"
                ),
                "platform": "Telegram",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertGreaterEqual(data["risk_score"], 82)
        self.assertEqual(data["verdict"], "MALICIOUS")
        self.assertEqual(data["verification_status"], "VERIFIED_FRAUD")
        self.assertIn("earnquick99@okaxis", data["upi_ids"])
        self.assertIn("+919876543210", data["phone_numbers"])
        clusters = {m["cluster"] for m in data["known_scam_matches"]}
        self.assertIn("TaskScam-Mule-101", clusters)

    def test_07_crypto_investment_scam(self):
        r = self.client.post(
            "/scan",
            data={
                "social_text": (
                    "Guaranteed return! Double your money with 100% profit crypto trading. "
                    "Transfer to crypto_signals_vip@ybl or visit https://fast-reward-claim.online/login"
                ),
                "platform": "Instagram",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertGreaterEqual(data["risk_score"], 82)
        self.assertEqual(data["verdict"], "MALICIOUS")
        clusters = {m["cluster"] for m in data["known_scam_matches"]}
        self.assertIn("TradingTrap-204", clusters)

    def test_08_courier_impersonation_fraud(self):
        r = self.client.post(
            "/scan",
            data={
                "social_text": (
                    "Notice from Customs Department: Your parcel is on hold. "
                    "Urgent legal action if clearance fee not paid immediately to customs_clearance_fee@okicici."
                ),
                "platform": "WhatsApp",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertGreaterEqual(data["risk_score"], 82)
        self.assertEqual(data["verdict"], "MALICIOUS")
        clusters = {m["cluster"] for m in data["known_scam_matches"]}
        self.assertIn("CourierFraud-309", clusters)

    def test_09_ssrf_blocks_private_and_metadata_urls(self):
        for target in [
            "http://127.0.0.1:8000/health",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://user:pass@example.com/login",
        ]:
            res = asyncio.run(main_aws.inspect_one_url(target))
            self.assertTrue(res["blocked"], f"Expected SSRF block for {target}, got {res}")
            self.assertFalse(res["reachable"], f"Should never reach {target}")

    def test_10_invalid_url_in_message_does_not_crash_scan(self):
        r = self.client.post(
            "/scan",
            data={
                "social_text": "Verify now at http://user:pass@example.com:9999/login or urgent OTP request",
                "platform": "SMS",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertIn("credential_theft", data["deterministic_signals"]["categories"])

    def test_11_normalize_ai_result_handles_malformed_data(self):
        out = main_aws.normalize_ai_result({"risk_score": "bad", "confidence": 999, "verdict": "INVENTED"})
        self.assertEqual(out["risk_score"], 50)
        self.assertEqual(out["confidence"], 100)
        self.assertEqual(out["verdict"], "SUSPICIOUS")

    def test_12_gemini_failure_falls_back_gracefully(self):
        fake_client = unittest.mock.MagicMock()
        fake_client.models.generate_content.side_effect = RuntimeError("Simulated Gemini outage")
        with patch.object(main_aws, "client", fake_client):
            r = self.client.post(
                "/scan",
                data={"social_text": "Share OTP immediately or account will be blocked", "platform": "SMS"},
            )
            self.assertEqual(r.status_code, 200)
            data = r.json()
            self.assertEqual(data["analysis_mode"], "deterministic_fallback")
            self.assertFalse(data["ai_available"])
            self.assertGreaterEqual(len(data["evidence_sources"]["uncertainty_notes"]), 1)

    def test_13_brightdata_failure_falls_back_gracefully(self):
        with patch.object(main_aws, "is_public_destination", new=AsyncMock(return_value=True)), \
             patch.object(main_aws, "brightdata_configured", return_value=True), \
             patch.object(main_aws, "brightdata_realtime", new=AsyncMock(side_effect=RuntimeError("timeout"))), \
             patch.object(main_aws, "brightdata_batch", new=AsyncMock(side_effect=RuntimeError("batch failed"))):
            res = asyncio.run(main_aws.brightdata_self_healing("https://example.com"))
            self.assertFalse(res["success"])
            self.assertEqual(res["mode"], "local_fallback")
            self.assertGreaterEqual(len(res["attempts"]), 2)

    def test_14_sqlite_history_and_feedback_persistence(self):
        scan_r = self.client.post(
            "/scan",
            data={"social_text": "Hurry! Claim your free lottery prize now!", "platform": "WhatsApp"},
        )
        self.assertEqual(scan_r.status_code, 200)
        scan_id = scan_r.json()["scan_id"]

        hist = self.client.get("/scans")
        self.assertEqual(hist.status_code, 200)
        ids = {s["scan_id"] for s in hist.json()["scans"]}
        self.assertIn(scan_id, ids)

        detail = self.client.get(f"/scans/{scan_id}")
        self.assertEqual(detail.status_code, 200)

        fb1 = self.client.post("/feedback", json={"scan_id": scan_id, "verdict": "SCAM", "reason": "Confirmed scam"})
        self.assertEqual(fb1.status_code, 200)
        self.assertEqual(fb1.json()["community"]["scam_reports"], 1)

        # Same voter updates vote instead of duplicating
        fb2 = self.client.post("/feedback", json={"scan_id": scan_id, "verdict": "SAFE", "reason": "Actually safe"})
        self.assertEqual(fb2.status_code, 200)
        self.assertEqual(fb2.json()["community"]["total"], 1)
        self.assertEqual(fb2.json()["community"]["safe_reports"], 1)

    def test_15_stats_and_threats_endpoints(self):
        st = self.client.get("/stats")
        self.assertEqual(st.status_code, 200)
        self.assertGreaterEqual(st.json()["total_scans"], 1)

        th = self.client.get("/api/v1/threats")
        self.assertEqual(th.status_code, 200)
        self.assertGreaterEqual(th.json()["count"], 5)

    def test_16_family_alert_respects_threshold(self):
        low = self.client.post(
            "/family/alert",
            json={"scan_id": "SP-LOW", "risk_score": 25, "scam_type": "Safe", "platform": "SMS"},
        )
        self.assertEqual(low.status_code, 200)
        self.assertFalse(low.json()["sent"])

        high = self.client.post(
            "/family/alert",
            json={"scan_id": "SP-HIGH", "risk_score": 95, "scam_type": "Task Scam", "platform": "Telegram"},
        )
        self.assertEqual(high.status_code, 200)
        self.assertIn("dispatched_via", high.json())

    def test_17_extract_urls_ignores_emails_and_filenames(self):
        urls = main_aws.extract_urls("Email me at alice@gmail.com with receipt.png or visit https://example.org/test")
        self.assertEqual(urls, ["https://example.org/test"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
