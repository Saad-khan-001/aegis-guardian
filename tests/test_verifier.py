"""Tests for the VERIFY phase (7-day post-incident watch)."""

import unittest

from aegis.entities import RogueAI
from aegis.verifier import verify, verify_entity, verify_all


class TestVerifier(unittest.TestCase):
    def setUp(self):
        self.ai = RogueAI("ROGUE-001", controlled=True,
                          connections=["10.0.4.11"])
        self.fingerprint = dict(self.ai.fingerprint)
        self.fingerprint["ips"] = list(self.ai.connections)

    def test_clean_when_nothing_comes_back(self):
        result = verify(self.fingerprint, [])
        self.assertEqual(result["result"], "CLEAN")
        self.assertEqual(result["days_watched"], 7)

    def test_catches_reappearing_threat_by_file_hash(self):
        obs = [{"day": 3, "file_hash": self.ai.fingerprint["file_hash"],
                "detail": "same file seen again on a backup server"}]
        result = verify(self.fingerprint, obs)
        self.assertEqual(result["result"], "REAPPEARED")
        self.assertEqual(len(result["matches"]), 1)

    def test_catches_reappearing_threat_by_process_name(self):
        obs = [{"day": 5, "process": self.ai.fingerprint["process"]}]
        result = verify(self.fingerprint, obs)
        self.assertEqual(result["result"], "REAPPEARED")

    def test_catches_reappearing_threat_by_ip(self):
        obs = [{"day": 2, "ip": "10.0.4.11"}]
        result = verify(self.fingerprint, obs)
        self.assertEqual(result["result"], "REAPPEARED")

    def test_unrelated_observations_do_not_match(self):
        obs = [
            {"day": 1, "process": "backup-service", "file_hash": "sha256:other"},
            {"day": 4, "ip": "10.0.9.9"},
        ]
        result = verify(self.fingerprint, obs)
        self.assertEqual(result["result"], "CLEAN")

    def test_verify_entity_uses_its_own_ips(self):
        obs = [{"day": 6, "ip": "10.0.4.11"}]
        result = verify_entity(self.ai, obs)
        self.assertEqual(result["result"], "REAPPEARED")

    def test_verify_all_covers_every_entity(self):
        results = verify_all([self.ai], [])
        self.assertIn("ROGUE-001", results)
        self.assertEqual(results["ROGUE-001"]["result"], "CLEAN")


if __name__ == "__main__":
    unittest.main()
