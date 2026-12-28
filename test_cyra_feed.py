"""
Automated tests for CYRA AI Assistant and Live Threat Intelligence Feed (v4.1.0).
Run: python -m unittest backend/test_cyra_feed.py -v
"""

import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["LOCAL_DB_PATH"] = _tmp_db.name
os.environ["GEMINI_API_KEY"] = ""
os.environ["BRIGHTDATA_API_KEY"] = ""
os.environ["YOUTUBE_API_KEY"] = ""
os.environ["ENABLE_DEMO_FIXTURES"] = "true"
os.environ["RATE_LIMIT_PER_MINUTE"] = "200"

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_aws  # noqa: E402
from intel import threat_feed  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


SAMPLE_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <title>Test Security Feed</title>
    <item>
      <title>New UPI QR code phishing scam targets online sellers in India</title>
      <link>https://example.org/upi-qr-scam</link>
      <description><![CDATA[Attackers send fake collect requests pretending to issue refunds.]]></description>
      <pubDate>Mon, 28 Dec 2026 06:00:00 GMT</pubDate>
      <media:thumbnail url="https://example.org/thumb.jpg" />
    </item>
  </channel>
</rss>"""


class SocialProtectCyraAndFeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main_aws.app)

    @classmethod
    def tearDownClass(cls):
        try:
            os.unlink(_tmp_db.name)
        except OSError:
            pass

    def test_01_cyra_task_scam_and_redaction(self):
        r = self.client.post(
            "/api/cyra/chat",
            data={
                "message": "Someone offered me Rs 5000 daily for Telegram tasks. OTP is 654321. Pay earnquick99@okaxis.",
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["mode"], "investigate")
        msg = data["message"]
        self.assertIn("earnquick99@okaxis", msg["meta"]["indicators"]["upi_ids"])
        self.assertIn("otp_redacted", msg["meta"]["redactions_applied"])
        self.assertNotIn("654321", json.dumps(data))

    def test_02_cyra_switches_to_incident_response_on_paid(self):
        r = self.client.post(
            "/api/cyra/chat",
            data={"message": "I already paid them 5000 via UPI. What should I do right now?"},
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["mode"], "incident_response")
        self.assertTrue(any("1930" in a for a in data["message"]["meta"]["recommended_actions"]))

    def test_03_cyra_media_context_does_not_claim_watching_video(self):
        ctx = json.dumps({
            "item_id": "EDU-JOB-001",
            "headline": "Fake WhatsApp job offers",
            "description": "Task scam warning graphic.",
            "source_name": "SocialProtect Education",
        })
        r = self.client.post(
            "/api/cyra/chat",
            data={"message": "Tell me about this scam", "media_context_json": ctx},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["mode"], "educate")
        self.assertIn("not watched", r.json()["message"]["content"].lower())

    def test_04_cyra_conversation_owner_isolation_and_delete(self):
        tok_a = "cyra-owner-alpha-1234"
        tok_b = "cyra-owner-beta-5678"
        cr = self.client.post(
            "/api/cyra/chat",
            data={"message": "Check suspicious link https://sbi-card-verify.net/login"},
            headers={"X-Owner-Token": tok_a},
        )
        cid = cr.json()["conversation_id"]
        self.assertEqual(
            self.client.get(f"/api/cyra/conversations/{cid}", headers={"X-Owner-Token": tok_b}).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(f"/api/cyra/conversations/{cid}", headers={"X-Owner-Token": tok_a}).status_code,
            200,
        )
        self.assertEqual(
            self.client.delete(f"/api/cyra/conversations/{cid}", headers={"X-Owner-Token": tok_a}).status_code,
            200,
        )

    def test_05_cyra_text_and_unsupported_attachment(self):
        r1 = self.client.post(
            "/api/cyra/chat",
            data={"message": "Review this email file"},
            files={"attachment": ("suspicious.txt", io.BytesIO(b"Send OTP 999888 now"), "text/plain")},
        )
        self.assertEqual(r1.status_code, 200)
        self.assertNotIn("999888", json.dumps(r1.json()))

        r2 = self.client.post(
            "/api/cyra/chat",
            data={"message": "Can you open this file?"},
            files={"attachment": ("report.pdf", io.BytesIO(b"%PDF-1.4 fake"), "application/pdf")},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertIn("unavailable", r2.json()["message"]["content"].lower())

    def test_06_threat_feed_educational_catalog_and_filters(self):
        r = self.client.get("/api/threat-feed")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertGreaterEqual(data["count"], 4)
        self.assertEqual(data["live_feed_count"], 0)  # honest: no live RSS pulled yet

        india = self.client.get("/api/threat-feed?region=India").json()
        self.assertTrue(all(it["region"] == "India" for it in india["items"]))

        cats = self.client.get("/api/threat-feed/categories").json()["categories"]
        self.assertIn("Task scams", cats)

        guides = self.client.get("/api/protection/guides").json()
        self.assertGreaterEqual(guides["count"], 4)

    def test_07_rss_parser_extracts_thumbnail_and_blocks_entity_xxe(self):
        src = {"id": "test", "name": "Test Feed", "region": "Global", "media_type": "article", "credibility": "Test"}
        parsed = threat_feed._parse_rss_xml(SAMPLE_RSS, src, "2026-12-28T07:00:00+00:00")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["category"], "Payments")
        self.assertEqual(parsed[0]["region"], "India")
        self.assertEqual(parsed[0]["thumbnail_url"], "https://example.org/thumb.jpg")

        xxe = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss></rss>'
        self.assertEqual(threat_feed._parse_rss_xml(xxe, src, "2026-12-28T07:00:00+00:00"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
