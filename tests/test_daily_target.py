"""Tests for v1.5 daily target and eliminate.

All tests use FAKE feed data and a temporary directory - no network
is touched. The fake fetcher returns canned bytes per URL, or raises
to simulate a source being offline.
"""

import datetime
import json
import os
import shutil
import tempfile
import unittest
from email.utils import formatdate

from aegis import config
from aegis.daily_target import (
    STATUS_ELIMINATED, STATUS_OUT_OF_REACH,
    add_indicators, blocklist_hit, build_threat_entity,
    check_reappearances, classify_reach, extract_indicators,
    load_blocklist, plan_for_threat, recommended_action,
    save_blocklist, target_intel_item, target_intel_items,
)
from aegis.threat_intel import (
    run_daily_watch, score_text, severity_for_score,
)

NOW = datetime.datetime.now(datetime.timezone.utc)
TODAY = NOW.strftime("%Y-%m-%d")
RECENT = formatdate(NOW.timestamp(), usegmt=True)


def _kit_item():
    """CRITICAL fake agent kit - ELIMINATED (simulated)."""
    title = ("Autonomous AI agent kit uses prompt injection to steal "
             "developers' API keys")
    summary = ("A fake AI agent kit on GitHub uses prompt injection "
               "hidden in tool output to steal developers' API keys "
               "and send them to attacker servers. Hosted at "
               "github.com/evil-kit/stealer.")
    score, matched = score_text(title, summary)
    return {"source": "SIMULATED feed", "title": title,
            "url": "https://example.invalid/threat/fake-agent-kit",
            "summary": summary, "published": TODAY,
            "score": score, "severity": severity_for_score(score),
            "matched_keywords": matched}


def _breach_item():
    """HIGH attack on another company's cloud - OUT OF REACH.

    Scores 40 (HIGH): only "rogue ai" matches. The title says
    "Rogue AI" (no "agent") on purpose - "AI agent" would add 30
    and push it to CRITICAL.
    """
    title = ("Rogue AI breaches cloud company and steals customer "
             "data")
    summary = ("A rogue AI attack breached a cloud company; the "
               "company discloses a data breach and customer data "
               "stolen.")
    score, matched = score_text(title, summary)
    return {"source": "SIMULATED feed", "title": title,
            "url": "https://example.invalid/threat/cloud-breach",
            "summary": summary, "published": TODAY,
            "score": score, "severity": severity_for_score(score),
            "matched_keywords": matched}


def _low_item():
    title = "New Python release fixes a small bug in statistics"
    summary = "A routine bug-fix release with no security impact."
    score, matched = score_text(title, summary)
    return {"source": "SIMULATED feed", "title": title,
            "url": "https://example.invalid/threat/python-release",
            "summary": summary, "published": TODAY,
            "score": score, "severity": severity_for_score(score),
            "matched_keywords": matched}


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


def _rss_bytes(items):
    """Build a tiny RSS feed from (title, link, description) triples."""
    body = ""
    for title, link, desc in items:
        body += ("<item><title>%s</title><link>%s</link>"
                 "<description>%s</description><pubDate>%s</pubDate>"
                 "</item>" % (title, link, desc, RECENT))
    xml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
           "<rss version=\"2.0\"><channel><title>Test</title>%s"
           "</channel></rss>" % body)
    return xml.encode("utf-8")


def _nvd_bytes(items):
    """Build a tiny NVD response from (cve_id, description) pairs."""
    vulns = []
    for cve_id, desc in items:
        vulns.append({"cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": desc}],
            "lastModified": "2026-12-04T00:00:00.000Z"}})
    return json.dumps({"vulnerabilities": vulns}).encode("utf-8")


def _cisa_bytes():
    return json.dumps({"vulnerabilities": []}).encode("utf-8")


class _TripwireCleanup(unittest.TestCase):
    """Base: remove any INTEL_ tripwires created by the test."""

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


class TestClassifyReach(unittest.TestCase):
    def test_fake_agent_kit_is_eliminated(self):
        item = _kit_item()
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(classify_reach(item), STATUS_ELIMINATED)

    def test_cloud_breach_is_out_of_reach(self):
        item = _breach_item()
        self.assertEqual(item["severity"], "HIGH")
        self.assertEqual(classify_reach(item), STATUS_OUT_OF_REACH)

    def test_fake_mcp_servers_are_eliminated(self):
        # A tool to block (fake servers), not an attack that already
        # happened on a victim - ELIMINATED in simulation.
        title = ("Fake MCP server targets agent users with "
                 "crypto-stealing malware")
        score, matched = score_text(title, "")
        item = {"title": title, "summary": "", "score": score,
                "matched_keywords": matched}
        self.assertEqual(severity_for_score(score), "HIGH")
        self.assertEqual(classify_reach(item), STATUS_ELIMINATED)

    def test_discloses_is_out_of_reach(self):
        item = {"title": "Company discloses breach after AI attack",
                "summary": "Customer data was stolen.", "score": 50,
                "matched_keywords": []}
        self.assertEqual(classify_reach(item), STATUS_OUT_OF_REACH)


class TestRecommendedAction(unittest.TestCase):
    def test_docker_action(self):
        item = {"title": "Docker AI agent kit flaw lets attackers "
                         "steal API keys",
                "summary": "A flaw in a Docker AI agent kit lets "
                           "attackers steal API keys.",
                "score": 40, "matched_keywords": ["ai agent"]}
        self.assertIn("Docker", recommended_action(item))

    def test_mcp_action(self):
        item = {"title": "Fake MCP Servers on GitHub",
                "summary": "Fake mcp servers steal crypto wallets.",
                "score": 40, "matched_keywords": ["mcp"]}
        self.assertIn("MCP", recommended_action(item))

    def test_copilot_action(self):
        item = {"title": "Zero-Click attacks in Microsoft 365 Copilot",
                "summary": "Prompt injection in copilot steals data.",
                "score": 60, "matched_keywords": ["prompt injection"]}
        self.assertIn("Copilot", recommended_action(item))

    def test_cve_action_names_the_cve(self):
        item = {"title": "CVE-2026-1234: flaw in agent server",
                "summary": "A flaw in the agent server.",
                "score": 45, "matched_keywords": ["agent"]}
        self.assertIn("CVE-2026-1234", recommended_action(item))

    def test_out_of_reach_action_names_the_owner(self):
        action = recommended_action(_breach_item())
        self.assertIn("Owner", action)
        self.assertIn("cannot act on their systems", action)


class TestIndicators(unittest.TestCase):
    def test_extracts_domains_repos_ips_cves(self):
        item = {
            "title": "Fake MCP server evil-mcp.example.com steals keys",
            "summary": "Repo github.com/evil-user/bad-mcp, see "
                       "CVE-2026-1234, server 1.2.3.4.",
            "url": "https://thehackernews.com/2026/12/fake-mcp.html",
        }
        found = extract_indicators(item)
        self.assertIn("evil-mcp.example.com", found["domains"])
        self.assertIn("github.com/evil-user/bad-mcp", found["repos"])
        self.assertIn("1.2.3.4", found["ips"])
        self.assertIn("CVE-2026-1234", found["cves"])
        # The news site itself is NOT an indicator.
        self.assertNotIn("thehackernews.com", found["domains"])

    def test_rejects_bad_ips(self):
        item = {"title": "Version 999.999.999.999 is not an IP",
                "summary": "", "url": ""}
        self.assertEqual(extract_indicators(item)["ips"], [])


class TestBlocklist(_TripwireCleanup):
    def test_add_save_load_roundtrip(self):
        store = load_blocklist(self.tmpdir)
        added = add_indicators(self.tmpdir, store, _kit_item(),
                               targeted_url=_kit_item()["url"],
                               today=TODAY)
        save_blocklist(self.tmpdir, store)
        loaded = load_blocklist(self.tmpdir)
        for value in added:
            self.assertIn(value, loaded["entries"])
            self.assertEqual(
                loaded["entries"][value]["from_targeted_url"],
                _kit_item()["url"])

    def test_add_is_idempotent(self):
        store = load_blocklist(self.tmpdir)
        first = add_indicators(self.tmpdir, store, _kit_item(),
                               today=TODAY)
        second = add_indicators(self.tmpdir, store, _kit_item(),
                                today=TODAY)
        self.assertGreater(len(first), 0)
        self.assertEqual(second, [])

    def test_hit_finds_value_in_later_item(self):
        store = load_blocklist(self.tmpdir)
        store["entries"]["evilkit.example.com"] = {
            "type": "domain", "first_seen": TODAY, "source": "Test",
            "threat": "kit", "from_targeted_url": None}
        later = {"title": "evilkit.example.com is back",
                 "summary": "The domain is spreading again.",
                 "url": "https://example.invalid/news/again"}
        hits = blocklist_hit(later, store["entries"])
        self.assertIn("evilkit.example.com", hits)

    def test_no_hit_on_unrelated_item(self):
        store = load_blocklist(self.tmpdir)
        add_indicators(self.tmpdir, store, _kit_item(), today=TODAY)
        self.assertEqual(blocklist_hit(_low_item(), store["entries"]),
                         [])


class TestBuildEntity(_TripwireCleanup):
    def test_kit_becomes_controlled_agent_and_reaches_red(self):
        from aegis.watcher import evaluate_entity
        entity, reach = build_threat_entity(_kit_item())
        self.assertEqual(reach, STATUS_ELIMINATED)
        self.assertTrue(entity.controlled)
        self.assertEqual(entity.kind, "agent")
        ev = evaluate_entity(entity)
        self.assertEqual(ev["level"], "RED")
        self.added.extend(
            [n for n in ev["fired"] if n.startswith("INTEL_")])

    def test_breach_becomes_uncontrolled_agent(self):
        entity, reach = build_threat_entity(_breach_item())
        self.assertEqual(reach, STATUS_OUT_OF_REACH)
        self.assertFalse(entity.controlled)
        # "rogue ai" is the matched keyword, so the entity is a
        # RogueAI - still an uncontrolled agent on someone else's
        # system.
        self.assertEqual(entity.kind, "rogue_ai")


class TestPlanForThreat(_TripwireCleanup):
    def test_agent_kit_gets_c2_isolation_plan(self):
        entity, _ = build_threat_entity(_kit_item())
        self.added.extend(
            [n for n in config.TRIPWIRES if n.startswith("INTEL_")
             and n not in ("INTEL_PROMPT_INJECTION",
                           "INTEL_ROGUE_AI")])
        plan = plan_for_threat(entity, _kit_item())
        self.assertIsNotNone(plan)
        self.assertIn("C2", plan["name"])
        self.assertEqual(plan["legality"], "CIVILIAN_LEGAL")
        self.assertEqual(plan["gate_status"], "EXECUTABLE")
        self.assertIn("SIMULATED", plan["simulation_outcome"])


class TestTargetItem(_TripwireCleanup):
    def _store(self):
        return {"updated_at": "", "seen": {}, "tripwires": {}}

    def test_kit_targeted_end_to_end_is_eliminated(self):
        store = self._store()
        record = target_intel_item(_kit_item(), self.tmpdir, store,
                                   TODAY)
        self.assertEqual(record["status"], "ELIMINATED")
        self.assertEqual(record["reach"], STATUS_ELIMINATED)
        self.assertEqual(record["threat_level"], "RED")
        self.assertIsNotNone(record["plan"])
        # The kit hides prompt injection in tool output - the
        # recommended action says to treat tool output as untrusted.
        self.assertIn("untrusted", record["recommended_action"])
        self.assertEqual(record["verify_until"],
                         (datetime.date.fromisoformat(TODAY)
                          + datetime.timedelta(days=7)).isoformat())
        # One incident file per threat, with the daily-target status.
        incident_path = os.path.join(
            self.tmpdir, "incidents", record["incident_id"] + ".json")
        self.assertTrue(os.path.exists(incident_path))
        with open(incident_path, encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved["status"], "ELIMINATED")
        self.assertEqual(saved["daily_target"]["status"], "ELIMINATED")
        text_path = os.path.join(
            self.tmpdir, "incidents", record["incident_id"] + ".txt")
        with open(text_path, encoding="utf-8") as f:
            self.assertIn("ELIMINATED", f.read())
        # The threat is recorded, so a second run never re-targets it.
        self.assertIn(_kit_item()["url"], store["targeted"])

    def test_breach_targeted_is_alerted_with_evidence(self):
        store = self._store()
        record = target_intel_item(_breach_item(), self.tmpdir, store,
                                   TODAY)
        self.assertEqual(record["status"], "ALERTED_WITH_EVIDENCE")
        self.assertEqual(record["reach"], STATUS_OUT_OF_REACH)
        incident_path = os.path.join(
            self.tmpdir, "incidents", record["incident_id"] + ".json")
        with open(incident_path, encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved["status"], "ALERTED_WITH_EVIDENCE")
        self.assertTrue(any(a["action"] == "evidence_report_sent"
                            for a in saved["actions"]))
        text_path = os.path.join(
            self.tmpdir, "incidents", record["incident_id"] + ".txt")
        with open(text_path, encoding="utf-8") as f:
            self.assertIn("ALERTED_WITH_EVIDENCE", f.read())

    def test_targeting_is_idempotent(self):
        store = self._store()
        first = target_intel_items([_kit_item(), _breach_item()],
                                   self.tmpdir, store, TODAY)
        self.assertEqual(len(first), 2)
        second = target_intel_items([_kit_item(), _breach_item()],
                                    self.tmpdir, store, TODAY)
        self.assertEqual(second, [])

    def test_low_item_is_never_targeted(self):
        store = self._store()
        records = target_intel_items([_low_item()], self.tmpdir, store,
                                     TODAY)
        self.assertEqual(records, [])


class TestDailyWatchTargeting(_TripwireCleanup):
    def _fetcher(self):
        kit = _kit_item()
        breach = _breach_item()
        low = _low_item()
        return FakeFetcher({
            "nvd.nist.gov": _nvd_bytes([
                ("CVE-2026-0001", kit["title"] + ". " + kit["summary"]),
            ]),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes([
                (breach["title"], breach["url"], breach["summary"]),
            ]),
            "bleepingcomputer.com": _rss_bytes([
                (low["title"], low["url"], low["summary"]),
            ]),
        })

    def test_run_targets_both_and_writes_action_lines(self):
        summary = run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        self.added.extend(summary["tripwires_added"])
        self.assertEqual(len(summary["targeted"]), 2)
        by_status = {r["status"] for r in summary["targeted"]}
        self.assertEqual(by_status, {"ELIMINATED",
                                     "ALERTED_WITH_EVIDENCE"})
        self.assertTrue(os.path.exists(summary["blocklist_path"]))
        self.assertGreater(len(summary["blocklist_added"]), 0)
        with open(summary["briefing_path"], encoding="utf-8") as f:
            text = f.read()
        self.assertIn("AEGIS action:", text)
        self.assertIn("ELIMINATED (simulated)", text)
        self.assertIn("OUT OF REACH - ALERTED WITH EVIDENCE", text)
        self.assertIn("Recommended action:", text)
        self.assertIn("Plan (SIMULATED):", text)
        self.assertIn("Defence updates", text)
        # Old v1.4 briefing strings are still there.
        self.assertIn("Daily Threat Briefing", text)
        self.assertIn("Sources checked", text)
        self.assertIn("Tripwires added automatically", text)
        self.assertIn("GitHub Advisory", text)

    def test_second_run_targets_nothing(self):
        run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        summary = run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        self.added.extend(summary["tripwires_added"])
        self.assertEqual(len(summary["new_items"]), 0)
        self.assertEqual(len(summary["targeted"]), 0)
        self.assertEqual(len(summary["tripwires_added"]), 0)

    def test_upgrade_path_targets_seen_but_untargeted(self):
        # v1.4-style threats.json: a HIGH item seen before, never
        # targeted, with the OLD seen schema (no summary/keywords).
        store = {"updated_at": "", "seen": {
            "https://example.invalid/threat/old-high": {
                "title": "Autonomous AI agent kit steals API keys",
                "score": 70, "severity": "HIGH",
                "source": "The Hacker News",
                "first_seen": TODAY,
            }}, "tripwires": {}}
        with open(os.path.join(self.tmpdir, "threats.json"), "w",
                  encoding="utf-8") as f:
            json.dump(store, f)
        empty = FakeFetcher({
            "nvd.nist.gov": _nvd_bytes([]),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes([]),
            "bleepingcomputer.com": _rss_bytes([]),
        })
        summary = run_daily_watch(self.tmpdir, fetcher=empty)
        self.added.extend(summary["tripwires_added"])
        self.assertEqual(len(summary["new_items"]), 0)
        self.assertEqual(len(summary["targeted"]), 1)
        self.assertEqual(summary["targeted"][0]["status"], "ELIMINATED")

    def test_blocklist_hit_raises_score(self):
        # Pre-seed the blocklist with a CVE, then feed an item about
        # it with a base score of 0 - the hit must raise it by 25.
        store = load_blocklist(self.tmpdir)
        store["entries"]["cve-2026-0001"] = {
            "type": "cve", "first_seen": TODAY, "source": "Test",
            "threat": "old cve", "from_targeted_url": None}
        save_blocklist(self.tmpdir, store)
        fetcher = FakeFetcher({
            "nvd.nist.gov": _nvd_bytes([
                ("CVE-2026-0001", "A small bug in a maths library."),
            ]),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes([]),
            "bleepingcomputer.com": _rss_bytes([]),
        })
        summary = run_daily_watch(self.tmpdir, fetcher=fetcher)
        self.added.extend(summary["tripwires_added"])
        self.assertEqual(len(summary["new_items"]), 1)
        item = summary["new_items"][0]
        self.assertEqual(item["score"], 25)
        self.assertEqual(item["severity"], "MEDIUM")
        self.assertEqual(item["blocklist_hit"], ["cve-2026-0001"])
        self.assertEqual(summary["targeted"], [])


class TestReappearance(unittest.TestCase):
    def test_hit_inside_verify_window_marks_reappeared(self):
        store = {"targeted": {
            "https://example.invalid/threat/old": {
                "url": "https://example.invalid/threat/old",
                "title": "Old kit",
                "verify_until": (datetime.date.fromisoformat(TODAY)
                                 + datetime.timedelta(days=7)).isoformat(),
                "reappeared_on": None,
            }}}
        blocklist = {"entries": {
            "evilkit.example.com": {
                "type": "domain", "first_seen": TODAY,
                "from_targeted_url":
                    "https://example.invalid/threat/old"}}}
        new_items = [{"title": "evilkit.example.com is back",
                      "summary": "The domain is spreading again.",
                      "url": "https://example.invalid/news/again"}]
        found = check_reappearances(store, blocklist, new_items,
                                    today=TODAY)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][0],
                         "https://example.invalid/threat/old")
        self.assertEqual(found[0][1], "evilkit.example.com")
        self.assertEqual(
            store["targeted"]["https://example.invalid/threat/old"]
            ["reappeared_on"], TODAY)

    def test_expired_window_does_not_count(self):
        store = {"targeted": {
            "https://example.invalid/threat/old": {
                "url": "https://example.invalid/threat/old",
                "title": "Old kit",
                "verify_until": "2026-01-01",
                "reappeared_on": None,
            }}}
        blocklist = {"entries": {
            "evilkit.example.com": {
                "type": "domain", "first_seen": "2026-01-01",
                "from_targeted_url":
                    "https://example.invalid/threat/old"}}}
        new_items = [{"title": "evilkit.example.com is back",
                      "summary": "", "url": "https://example.invalid/x"}]
        self.assertEqual(
            check_reappearances(store, blocklist, new_items,
                                today=TODAY), [])


if __name__ == "__main__":
    unittest.main()
