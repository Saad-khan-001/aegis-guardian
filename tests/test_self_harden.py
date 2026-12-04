"""Tests for self-hardening (v1.7): the security level rises when
a NEW attack on AEGIS itself appears, and never goes down."""

import json
import os
import tempfile
import unittest

from aegis import config
from aegis.self_harden import (
    harden, load_state, match_self_attack, register_self_tripwire,
)
from aegis.threat_intel import run_daily_watch

SUPPLY_CHAIN_ITEM = {
    "source": "SIMULATED feed",
    "title": "Malicious PyPI package targets Python developers in "
             "supply chain attack",
    "url": "https://example.invalid/threat/pypi-supply-chain",
    "summary": "A malicious package on PyPI steals developer "
               "credentials in a supply chain attack.",
    "published": "2026-12-04",
}

AGENT_ATTACK_ITEM = {
    "source": "SIMULATED feed",
    "title": "Autonomous AI agent hijack uses prompt injection to "
             "take over developer tools",
    "url": "https://example.invalid/threat/agent-hijack-tools",
    "summary": "An autonomous AI agent is hijacked by prompt "
               "injection. Hosted at evil-agent.example.com.",
    "published": "2026-12-04",
}

ORDINARY_ITEM = {
    "source": "SIMULATED feed",
    "title": "New drone flight rules after an autonomous flight "
             "test near a city",
    "url": "https://example.invalid/threat/drone-flight-test",
    "summary": "A routine autonomous flight test near a city "
               "prompts a review of local drone flight rules.",
    "published": "2026-12-04",
}


class TestSelfHarden(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_match_supply_chain_pattern(self):
        matched = match_self_attack(SUPPLY_CHAIN_ITEM)
        self.assertIn("supply-chain", matched)
        self.assertIn("supply chain", matched["supply-chain"])
        self.assertIn("pypi", matched["supply-chain"])

    def test_match_nothing_for_ordinary_threat(self):
        self.assertEqual(match_self_attack(ORDINARY_ITEM), {})

    def test_level_rises_on_new_pattern(self):
        summary = harden(self.tmpdir, [SUPPLY_CHAIN_ITEM], [],
                         today="2026-12-04")
        self.assertTrue(summary["rose"])
        self.assertEqual(summary["level_before"], 1)
        self.assertEqual(summary["level"], 2)
        self.assertIn("new supply-chain attack pattern",
                      summary["reasons"])
        self.assertIn("SELF_SUPPLY_CHAIN", config.TRIPWIRES)

    def test_level_does_not_rise_on_ordinary_threat(self):
        summary = harden(self.tmpdir, [ORDINARY_ITEM], [],
                         today="2026-12-04")
        self.assertFalse(summary["rose"])
        self.assertEqual(summary["level"], 1)
        self.assertEqual(summary["reasons"], [])

    def test_no_rise_on_repeat_of_same_attack(self):
        harden(self.tmpdir, [SUPPLY_CHAIN_ITEM], [],
               today="2026-12-04")
        again = harden(self.tmpdir, [SUPPLY_CHAIN_ITEM], [],
                       today="2026-12-05")
        self.assertFalse(again["rose"])
        self.assertEqual(again["level"], 2)

    def test_new_variant_of_known_pattern_rises(self):
        harden(self.tmpdir, [SUPPLY_CHAIN_ITEM], [],
               today="2026-12-04")
        variant = dict(SUPPLY_CHAIN_ITEM)
        variant["title"] = ("Typosquat packages trick Python "
                            "developers in supply chain attack")
        variant["url"] = "https://example.invalid/threat/typosquat"
        variant["summary"] = ("Typosquat packages on PyPI steal "
                              "developer credentials.")
        summary = harden(self.tmpdir, [variant], [],
                         today="2026-12-05")
        self.assertTrue(summary["rose"])
        self.assertEqual(summary["level"], 3)
        self.assertIn("new variant of the supply-chain attack pattern",
                      summary["reasons"])

    def test_tampered_vault_raises_level(self):
        summary = harden(self.tmpdir, [], ["evidence/2026-12-04-x.json"],
                         today="2026-12-04")
        self.assertTrue(summary["rose"])
        self.assertEqual(summary["level"], 2)
        self.assertTrue(any("TAMPERED" in r
                            for r in summary["reasons"]))
        state = load_state(self.tmpdir)
        self.assertIn("2026-12-04", state["tampered_days"])

    def test_tripwire_registered_for_new_pattern(self):
        # account-takeover is not used by any other test or
        # scenario, so the tripwire is genuinely new here.
        item = dict(AGENT_ATTACK_ITEM)
        item["title"] = ("Stolen API keys lead to account takeover "
                         "of developer accounts")
        item["url"] = "https://example.invalid/threat/acct-takeover"
        item["summary"] = ("Attackers use stolen credentials for "
                           "account takeover.")
        summary = harden(self.tmpdir, [item], [], today="2026-12-04")
        self.assertIn("SELF_ACCOUNT_TAKEOVER",
                      summary["tripwires_added"])
        self.assertIn("SELF_ACCOUNT_TAKEOVER", config.TRIPWIRES)
        self.assertEqual(config.TRIPWIRES["SELF_ACCOUNT_TAKEOVER"]
                         ["weight"], 40)

    def test_blocklist_grows_from_self_attack(self):
        summary = harden(self.tmpdir, [AGENT_ATTACK_ITEM], [],
                         today="2026-12-04")
        self.assertTrue(summary["rose"])
        self.assertGreaterEqual(summary["indicators_blocked"], 1)
        with open(os.path.join(self.tmpdir, "blocklist.json"),
                  encoding="utf-8") as f:
            blocklist = json.load(f)
        self.assertIn("evil-agent.example.com", blocklist["entries"])

    def test_state_persists_across_runs(self):
        harden(self.tmpdir, [SUPPLY_CHAIN_ITEM], [],
               today="2026-12-04")
        state = load_state(self.tmpdir)
        self.assertEqual(state["level"], 2)
        self.assertEqual(len(state["history"]), 1)
        self.assertTrue(state["history"][0]["rose"])

    def test_daily_watch_reports_vault_and_hardening(self):
        # Seed one evidence pack, so the vault has something to
        # seal (an empty vault writes no manifest at all).
        evidence_dir = os.path.join(self.tmpdir, "evidence")
        os.makedirs(evidence_dir)
        with open(os.path.join(evidence_dir, "2026-12-04-seed.json"),
                  "w", encoding="utf-8") as f:
            json.dump({"title": "Seed pack", "evidence_score": 80}, f)

        def fetcher(url):
            if "nvd.nist.gov" in url:
                return json.dumps({"vulnerabilities": []}).encode()
            if "cisa.gov" in url:
                return json.dumps({"vulnerabilities": []}).encode()
            return ("<?xml version='1.0'?><rss version='2.0'>"
                    "<channel><item>"
                    "<title>Malicious PyPI package in supply chain "
                    "attack on Python developers</title>"
                    "<link>https://example.invalid/threat/pypi-watch"
                    "</link><description>A malicious package on PyPI "
                    "steals developer credentials in a supply chain "
                    "attack.</description></item>"
                    "</channel></rss>").encode()

        summary = run_daily_watch(self.tmpdir, fetcher=fetcher)
        integrity = summary["integrity"]
        self.assertTrue(integrity["ok"])
        self.assertTrue(integrity["chain_ok"])
        hardening = summary["self_hardening"]
        self.assertTrue(hardening["rose"])
        self.assertEqual(hardening["level"], 2)
        self.assertIn("new supply-chain attack pattern",
                      hardening["reasons"])
        with open(summary["briefing_path"], encoding="utf-8") as f:
            briefing = f.read()
        self.assertIn("## Evidence vault integrity (v1.7)", briefing)
        self.assertIn("Vault integrity: OK", briefing)
        self.assertIn("## Self-hardening (v1.7)", briefing)
        self.assertIn("Security level today: 2 (rose from 1",
                      briefing)
        # The vault manifest and the hardening state are runtime
        # outputs, written next to the briefing.
        self.assertTrue(os.path.exists(
            os.path.join(self.tmpdir, "vault-manifest.json")))
        self.assertTrue(os.path.exists(
            os.path.join(self.tmpdir, "self_harden_state.json")))


if __name__ == "__main__":
    unittest.main()
