"""Tests for v1.4 autonomous daily threat reading.

All tests use FAKE feed data - no network is touched. The fake
fetcher returns canned bytes per URL, or raises to simulate a source
being offline.
"""

import datetime
import json
import os
import shutil
import tempfile
import unittest
from email.utils import formatdate

from aegis import config
from aegis.threat_intel import (
    score_text, severity_for_score, parse_nvd, parse_cisa_kev,
    parse_rss, fetch_all_sources, register_auto_tripwire,
    run_daily_watch, load_threats, SOURCES,
)

NOW = datetime.datetime.now(datetime.timezone.utc)
RECENT = formatdate(NOW.timestamp(), usegmt=True)
OLD = formatdate((NOW - datetime.timedelta(days=30)).timestamp(),
                 usegmt=True)


def _nvd_bytes():
    return json.dumps({
        "totalResults": 2,
        "vulnerabilities": [
            {"cve": {
                "id": "CVE-2026-0001",
                "descriptions": [{"lang": "en",
                                  "value": "A prompt injection flaw in "
                                           "an autonomous AI agent lets "
                                           "an attacker run commands."}],
                "lastModified": "2026-12-04T00:00:00.000Z"}},
            {"cve": {
                "id": "CVE-2026-0002",
                "descriptions": [{"lang": "en",
                                  "value": "A small bug in a maths "
                                           "library."}],
                "lastModified": "2026-12-04T00:00:00.000Z"}},
        ],
    }).encode("utf-8")


def _cisa_bytes():
    return json.dumps({
        "count": 2,
        "vulnerabilities": [
            {"cveID": "CVE-2026-0003",
             "vendorProject": "Example",
             "product": "Agent Server",
             "vulnerabilityName": "AI agent jailbreak",
             "dateAdded": NOW.strftime("%Y-%m-%d"),
             "shortDescription": "A jailbreak in the agent server."},
            {"cveID": "CVE-2025-9999",
             "vendorProject": "Old",
             "product": "Widget",
             "vulnerabilityName": "Old widget bug",
             "dateAdded": "2025-01-01",
             "shortDescription": "An old bug, long fixed."},
        ],
    }).encode("utf-8")


def _rss_bytes(source_title):
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>%s</title>
<item><title>LLM prompt injection steals model keys</title>
<link>https://example.invalid/news/llm-injection</link>
<description>Attackers use prompt injection against an LLM
chatbot to steal its model.</description>
<pubDate>%s</pubDate></item>
<item><title>New laptop battery lasts 20 hours</title>
<link>https://example.invalid/news/battery</link>
<description>A new laptop battery review.</description>
<pubDate>%s</pubDate></item>
<item><title>Old story from last month</title>
<link>https://example.invalid/news/old</link>
<description>An old story.</description>
<pubDate>%s</pubDate></item>
</channel></rss>""" % (source_title, RECENT, RECENT, OLD)
    return xml.encode("utf-8")


class FakeFetcher:
    """URL -> bytes, or raise to simulate an offline source."""

    def __init__(self, mapping):
        self.mapping = mapping

    def __call__(self, url):
        for key, value in self.mapping.items():
            if key in url:
                if isinstance(value, Exception):
                    raise value
                return value
        raise ConnectionError("no fake data for %s" % url)


class TestScoring(unittest.TestCase):
    def test_prompt_injection_scores_critical(self):
        score, matched = score_text(
            "Prompt injection hijacks autonomous AI agents",
            "A prompt injection in tool output makes the AI agent "
            "run attacker commands.")
        self.assertGreaterEqual(score, 70)
        self.assertEqual(severity_for_score(score), "CRITICAL")
        self.assertIn("prompt injection", matched)

    def test_benign_item_scores_zero(self):
        score, matched = score_text(
            "New Python release fixes a bug in statistics",
            "A routine bug-fix release.")
        self.assertEqual(score, 0)
        self.assertEqual(matched, [])
        self.assertEqual(severity_for_score(score), "LOW")

    def test_word_boundaries_do_not_false_match(self):
        # "said" must not match "ai"; "agents" must not match "agent";
        # "agency" must not match "agent".
        score, matched = score_text(
            "He said the travel agency sent agents",
            "Nothing about AI here, said the agency.")
        self.assertEqual(score, 0)
        self.assertEqual(matched, [])

    def test_severity_boundaries(self):
        self.assertEqual(severity_for_score(100), "CRITICAL")
        self.assertEqual(severity_for_score(70), "CRITICAL")
        self.assertEqual(severity_for_score(69), "HIGH")
        self.assertEqual(severity_for_score(40), "HIGH")
        self.assertEqual(severity_for_score(39), "MEDIUM")
        self.assertEqual(severity_for_score(20), "MEDIUM")
        self.assertEqual(severity_for_score(19), "LOW")

    def test_score_capped_at_100(self):
        score, _ = score_text(
            "prompt injection jailbreak rogue ai model theft "
            "autonomous agent deepfake llm drone swarm",
            "prompt injection jailbreak rogue ai model theft "
            "autonomous agent deepfake llm drone swarm")
        self.assertEqual(score, 100)


class TestParsers(unittest.TestCase):
    def test_parse_nvd(self):
        items = parse_nvd(_nvd_bytes())
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["source"], "NVD")
        self.assertIn("CVE-2026-0001", items[0]["url"])
        self.assertGreater(items[0]["score"], items[1]["score"])
        self.assertEqual(items[1]["score"], 0)

    def test_parse_cisa_kev_keeps_only_recent(self):
        items = parse_cisa_kev(_cisa_bytes(), now=NOW)
        self.assertEqual(len(items), 1)
        self.assertIn("CVE-2026-0003", items[0]["url"])
        self.assertGreater(items[0]["score"], 0)

    def test_parse_rss_keeps_only_recent(self):
        items = parse_rss(_rss_bytes("Test Feed"), "Test Feed", now=NOW)
        self.assertEqual(len(items), 2)
        titles = [i["title"] for i in items]
        self.assertIn("LLM prompt injection steals model keys", titles)
        self.assertNotIn("Old story from last month", titles)
        injected = [i for i in items if "injection" in i["title"]][0]
        self.assertGreater(injected["score"], 0)


class TestFetchAll(unittest.TestCase):
    def test_all_sources_live_and_deduped(self):
        fetcher = FakeFetcher({
            "nvd.nist.gov": _nvd_bytes(),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes("THN"),
            "bleepingcomputer.com": _rss_bytes("BC"),
        })
        result = fetch_all_sources(fetcher=fetcher)
        self.assertTrue(all(s["status"] == "live"
                            for s in result["sources"].values()))
        # THN and BC share the same fake URLs: deduped to one copy.
        urls = [i["url"] for i in result["items"]]
        self.assertEqual(len(urls), len(set(urls)))
        # Best score first.
        scores = [i["score"] for i in result["items"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_offline_source_marked_not_faked(self):
        fetcher = FakeFetcher({
            "nvd.nist.gov": ConnectionError("network down"),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes("THN"),
            "bleepingcomputer.com": _rss_bytes("BC"),
        })
        result = fetch_all_sources(fetcher=fetcher)
        self.assertEqual(result["sources"]["NVD"]["status"], "offline")
        self.assertIn("network down",
                      result["sources"]["NVD"]["error"])
        self.assertEqual(result["sources"]["CISA KEV"]["status"], "live")
        self.assertFalse(any(i["source"] == "NVD"
                             for i in result["items"]))

    def test_github_advisory_not_an_active_source(self):
        # v1.4: GitHub Advisory Database was tested live and dropped
        # (shared-IP rate limit exhausted). It must not be fetched.
        names = [name for name, _, _ in SOURCES]
        self.assertNotIn("GitHub Advisory", names)
        self.assertNotIn("GitHub", " ".join(names))


class TestAutoTripwire(unittest.TestCase):
    def setUp(self):
        self.added = []

    def tearDown(self):
        for name in self.added:
            config.TRIPWIRES.pop(name, None)
            config.LIKELIHOOD_RATIOS.pop(name, None)
        for event, name in list(config.EVENT_TO_TRIPWIRE.items()):
            if name in self.added:
                config.EVENT_TO_TRIPWIRE.pop(event, None)

    def test_high_item_adds_tripwire(self):
        item = {"title": "Rogue AI jailbreak", "source": "Test",
                "score": 75, "severity": "CRITICAL",
                "matched_keywords": ["rogue ai", "jailbreak"]}
        name = register_auto_tripwire(item)
        self.assertEqual(name, "INTEL_ROGUE_AI")
        self.added.append(name)
        self.assertIn(name, config.TRIPWIRES)
        self.assertEqual(config.TRIPWIRES[name]["weight"], 40)
        self.assertEqual(config.TRIPWIRES[name]["event"],
                         "intel_rogue_ai")
        # The watcher fires it like any other tripwire.
        from aegis.entities import Agent
        from aegis.watcher import evaluate_entity
        agent = Agent("AGENT-1", controlled=True)
        agent.add_event("T+00:01", "intel_rogue_ai",
                        "Behaves like the rogue AI in the intel item")
        agent.add_event("T+00:02", "mass_outbound",
                        "Contacted 300 unknown servers")
        ev = evaluate_entity(agent)
        self.assertIn(name, ev["fired"])
        self.assertEqual(ev["level"], "RED")

    def test_low_item_adds_nothing(self):
        item = {"title": "New laptop battery", "source": "Test",
                "score": 0, "severity": "LOW", "matched_keywords": []}
        self.assertIsNone(register_auto_tripwire(item))

    def test_registration_is_idempotent(self):
        item = {"title": "Model theft gang", "source": "Test",
                "score": 45, "severity": "HIGH",
                "matched_keywords": ["model theft"]}
        name1 = register_auto_tripwire(item)
        name2 = register_auto_tripwire(item)
        self.assertEqual(name1, name2)
        self.added.append(name1)
        self.assertEqual(len([n for n in config.TRIPWIRES
                              if n == name1]), 1)


class TestDailyWatchRun(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.added = []

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        for name in self.added:
            config.TRIPWIRES.pop(name, None)
            config.LIKELIHOOD_RATIOS.pop(name, None)
        for event, name in list(config.EVENT_TO_TRIPWIRE.items()):
            if name in self.added:
                config.EVENT_TO_TRIPWIRE.pop(event, None)

    def _fetcher(self):
        return FakeFetcher({
            "nvd.nist.gov": _nvd_bytes(),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes("THN"),
            "bleepingcomputer.com": _rss_bytes("BC"),
        })

    def test_run_writes_threats_and_briefing(self):
        summary = run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        self.added.extend(summary["tripwires_added"])
        self.assertTrue(os.path.exists(summary["threats_path"]))
        self.assertTrue(os.path.exists(summary["briefing_path"]))
        self.assertGreater(len(summary["new_items"]), 0)
        self.assertGreater(len(summary["tripwires_added"]), 0)
        store = load_threats(self.tmpdir)
        self.assertEqual(len(store["seen"]),
                         len(summary["new_items"]))
        with open(summary["briefing_path"], encoding="utf-8") as f:
            text = f.read()
        self.assertIn("Daily Threat Briefing", text)
        self.assertIn("Sources checked", text)
        self.assertIn("Tripwires added automatically", text)
        self.assertIn("GitHub Advisory", text)

    def test_second_run_finds_nothing_new(self):
        run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        summary = run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        self.added.extend(summary["tripwires_added"])
        self.assertEqual(len(summary["new_items"]), 0)
        self.assertEqual(len(summary["tripwires_added"]), 0)

    def test_tripwires_persist_across_runs(self):
        first = run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        self.added.extend(first["tripwires_added"])
        self.assertGreater(len(first["tripwires_added"]), 0)
        # Simulate a fresh process: drop the in-memory tripwires,
        # then run again - the saved ones must come back.
        for name in first["tripwires_added"]:
            config.TRIPWIRES.pop(name, None)
            config.LIKELIHOOD_RATIOS.pop(name, None)
        for event, name in list(config.EVENT_TO_TRIPWIRE.items()):
            if name in first["tripwires_added"]:
                config.EVENT_TO_TRIPWIRE.pop(event, None)
        run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        for name in first["tripwires_added"]:
            self.assertIn(name, config.TRIPWIRES)


if __name__ == "__main__":
    unittest.main()
