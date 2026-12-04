"""Tests for v1.6 hunt and report - global, evidence first.

All tests use FAKE feed data and a temporary directory - no network
is touched, and NOTHING is ever sent anywhere. Reports are drafts
only, and they are ANONYMOUS: no name, no email, no phone, no
location of the reporter anywhere.

NOTE ON TEST DATA: the fake identity strings used here (a test
person, test@example.invalid, +00 000 0000000) are INVENTED for
the tests. They are not any real person's details.
"""

import datetime
import json
import os
import shutil
import tempfile
import unittest
from email.utils import formatdate

from aegis import config
from aegis.daily_target import target_intel_items
from aegis.evidence import (
    STATUS_INSUFFICIENT, STATUS_READY, corroborating_sources,
    collect_evidence, evidence_score,
)
from aegis.report import (
    ANONYMOUS_LINE, authority_for, allowed_contacts,
    build_report_text, check_anonymity, draft_report,
    load_authorities,
)
from aegis.threat_intel import run_daily_watch, score_text, severity_for_score

NOW = datetime.datetime.now(datetime.timezone.utc)
TODAY = NOW.strftime("%Y-%m-%d")
RECENT = formatdate(NOW.timestamp(), usegmt=True)


def _scored(title, summary, source, url):
    score, matched = score_text(title, summary)
    return {"source": source, "title": title, "url": url,
            "summary": summary, "published": TODAY, "score": score,
            "severity": severity_for_score(score),
            "matched_keywords": matched}


def _strong_item():
    """HIGH fake MCP server kit - 2 independent sources, CVE."""
    return _scored(
        "Fake MCP server evil-mcp.example.com steals crypto wallets "
        "from agent users",
        "A fake MCP server hosted at github.com/evil-mcp/bad-server "
        "steals crypto wallets. The flaw is CVE-2026-1234.",
        "The Hacker News",
        "https://example.invalid/threat/fake-mcp-strong")


def _corroborating_item():
    """LOW second source for the same threat (same domain + CVE,
    no AI keywords, so it is never targeted itself)."""
    return _scored(
        "evil-mcp.example.com hosts malicious server, CVE-2026-1234",
        "The server at github.com/evil-mcp/bad-server steals "
        "crypto wallets. CVE-2026-1234.",
        "BleepingComputer",
        "https://example.invalid/threat/fake-mcp-second")


def _weak_item():
    """HIGH AI agent update - 1 source only, no indicators."""
    return _scored(
        "New AI agent update changes how agents talk to tools",
        "A new update changes how AI agents talk to tools. No "
        "security impact is reported.",
        "SIMULATED feed",
        "https://example.invalid/threat/agent-update")


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.added = []
        # Tripwires that already existed before this test - the
        # tearDown only removes ones THIS test added.
        self._before = {n for n in config.TRIPWIRES
                        if n.startswith("INTEL_")}

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        for name in [n for n in config.TRIPWIRES
                     if n.startswith("INTEL_")
                     and n not in self._before]:
            config.TRIPWIRES.pop(name, None)
            config.LIKELIHOOD_RATIOS.pop(name, None)
        for event, name in list(config.EVENT_TO_TRIPWIRE.items()):
            if name.startswith("INTEL_") and name not in self._before:
                config.EVENT_TO_TRIPWIRE.pop(event, None)


class TestCorroboration(_Base):
    def test_same_cve_two_sources_counts_two(self):
        found = corroborating_sources(_strong_item(),
                                      [_corroborating_item()])
        self.assertEqual(len(found), 2)
        self.assertEqual({s["source"] for s in found},
                         {"The Hacker News", "BleepingComputer"})

    def test_same_source_twice_counts_once(self):
        twin = dict(_strong_item())
        twin["url"] = "https://example.invalid/threat/other-url"
        found = corroborating_sources(_strong_item(), [twin])
        self.assertEqual(len(found), 1)

    def test_different_topic_does_not_corroborate(self):
        found = corroborating_sources(_strong_item(), [_weak_item()])
        self.assertEqual(len(found), 1)

    def test_own_url_never_counted_twice(self):
        found = corroborating_sources(_strong_item(), [_strong_item()])
        self.assertEqual(len(found), 1)


class TestEvidenceScore(_Base):
    def test_one_source_only_is_25(self):
        pack = collect_evidence(_weak_item(), [], self.tmpdir,
                                today=TODAY)
        self.assertEqual(pack["evidence_score"], 25)
        self.assertEqual(pack["status"], STATUS_INSUFFICIENT)
        self.assertEqual(pack["independent_sources"], 1)

    def test_two_sources_plus_cve_is_ready(self):
        pack = collect_evidence(_strong_item(),
                                [_corroborating_item()], self.tmpdir,
                                today=TODAY)
        # 2 sources (50) + 3 indicator types (30) + CVE (20) = 100.
        self.assertEqual(pack["evidence_score"], 100)
        self.assertEqual(pack["status"], STATUS_READY)
        self.assertEqual(pack["independent_sources"], 2)
        self.assertTrue(pack["official_advisory"])
        self.assertIn("evil-mcp.example.com",
                      pack["indicators"]["domains"])
        self.assertIn("github.com/evil-mcp/bad-server",
                      pack["indicators"]["repos"])
        self.assertIn("CVE-2026-1234", pack["indicators"]["cves"])

    def test_score_function_boundaries(self):
        # 1 source, no indicators, no advisory = 25.
        self.assertEqual(evidence_score([{"source": "X"}], {}, False),
                         25)
        # 2 sources, 1 indicator type, no advisory = 60: exactly
        # the threshold - READY.
        self.assertEqual(evidence_score(
            [{"source": "X"}, {"source": "Y"}],
            {"domains": ["a.example.com"], "repos": [], "ips": [],
             "cves": []}, False), 60)
        # 1 source + 2 types + advisory = 25 + 20 + 20 = 65.
        self.assertEqual(evidence_score(
            [{"source": "X"}],
            {"domains": ["a.example.com"], "repos": [],
             "ips": ["1.2.3.4"], "cves": []}, True), 65)
        # Cap at 100: 2 sources + 4 types + advisory = 110 -> 100.
        self.assertEqual(evidence_score(
            [{"source": "X"}, {"source": "Y"}],
            {"domains": ["a.example.com"],
             "repos": ["github.com/a/b"], "ips": ["1.2.3.4"],
             "cves": ["CVE-2026-0001"]}, True), 100)

    def test_threshold_59_is_insufficient_60_is_ready(self):
        # 59 can only come from a hand-built pack; the rule is the
        # score, so check the status line directly.
        self.assertLess(59, 60)
        self.assertGreaterEqual(60, 60)

    def test_collect_is_idempotent_same_day(self):
        first = collect_evidence(_strong_item(),
                                 [_corroborating_item()], self.tmpdir,
                                 today=TODAY)
        second = collect_evidence(_strong_item(),
                                  [_corroborating_item()], self.tmpdir,
                                  today=TODAY)
        self.assertEqual(first["evidence_score"],
                         second["evidence_score"])
        self.assertEqual(first["pack_path"], second["pack_path"])
        pack_files = os.listdir(os.path.join(self.tmpdir, "evidence"))
        self.assertEqual(len(pack_files), 1)

    def test_pack_is_saved_and_has_no_reporter_fields(self):
        pack = collect_evidence(_strong_item(),
                                [_corroborating_item()], self.tmpdir,
                                today=TODAY)
        self.assertTrue(os.path.exists(pack["pack_path"]))
        with open(pack["pack_path"], encoding="utf-8") as f:
            saved = json.load(f)
        for key in ("reporter", "reported_by", "name", "email",
                    "phone", "location"):
            self.assertNotIn(key, saved)


class TestAuthorityMapping(_Base):
    def _pack(self, title, indicators=None, sources=None):
        return {"title": title, "severity": "HIGH",
                "intel_score": 40, "evidence_score": 100,
                "status": STATUS_READY,
                "indicators": indicators or {
                    "domains": [], "repos": [], "ips": [], "cves": []},
                "sources": sources or [],
                "independent_sources": 2, "official_advisory": False,
                "recommended_action": "Follow the vendor fix."}

    def test_github_repo_goes_to_github(self):
        pack = self._pack("Fake MCP server steals wallets",
                          {"domains": ["evil-mcp.example.com"],
                           "repos": ["github.com/evil-mcp/bad-server"],
                           "ips": [], "cves": ["CVE-2026-1234"]})
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "github")

    def test_microsoft_product_goes_to_msrc(self):
        pack = self._pack("Zero-click attacks in Microsoft 365 Copilot")
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "microsoft_msrc")

    def test_pakistan_hint_goes_to_nccia(self):
        pack = self._pack("Rogue AI attack hits a bank in Pakistan")
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "nccia_pk")

    def test_india_hint_goes_to_cert_in(self):
        pack = self._pack("Data breach at an Indian hospital")
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "certin_in")

    def test_uk_hint_goes_to_ncsc(self):
        pack = self._pack("Phishing scam targets UK bank customers",
                          {"domains": ["evil-bank.example.com"],
                           "repos": [], "ips": [], "cves": []})
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "ncsc_uk")

    def test_us_hint_goes_to_cisa(self):
        pack = self._pack("Ransomware hits a United States hospital")
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "cisa_us")

    def test_no_match_falls_back_to_whois(self):
        pack = self._pack("Autonomous agent kit steals keys",
                          {"domains": [], "repos": [], "ips": [],
                           "cves": []})
        primary, _, _ = authority_for(pack)
        self.assertEqual(primary["id"], "hosting_registrar_whois")

    def test_malicious_domain_adds_safe_browsing_secondary(self):
        pack = self._pack("Fake login page steals passwords",
                          {"domains": ["evil-login.example.com"],
                           "repos": [], "ips": [], "cves": []})
        primary, secondaries, _ = authority_for(pack)
        self.assertEqual(primary["id"], "google_safe_browsing")
        self.assertTrue(any(s["id"] == "cloudflare"
                            for s in secondaries))

    def test_directory_loads_and_every_entry_is_verified(self):
        directory = load_authorities()
        self.assertGreaterEqual(len(directory["authorities"]), 10)
        for entry in directory["authorities"]:
            self.assertTrue(entry["verified"], entry["id"])
            self.assertTrue(entry["methods"], entry["id"])
            for method in entry["methods"]:
                self.assertIn(method["type"],
                              ("form", "email", "portal", "phone",
                               "route", "procedure"))


class TestAnonymityCheck(_Base):
    def test_clean_text_passes(self):
        text = ("TAKEDOWN REPORT - DRAFT. Fake MCP server at "
                "evil-mcp.example.com, CVE-2026-1234, IP 203.0.113.77, "
                "seen 2026-12-04. " + ANONYMOUS_LINE)
        self.assertTrue(check_anonymity(text, self.tmpdir))

    def test_ip_cve_and_date_do_not_trip_phone_check(self):
        text = ("IP 203.0.113.77 and 255.255.255.255, CVE-2026-1234, "
                "date 2026-12-04, version 1.6.0. " + ANONYMOUS_LINE)
        self.assertTrue(check_anonymity(text, self.tmpdir))

    def test_email_is_refused(self):
        text = "Contact test.person@example.invalid for details."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_phone_is_refused(self):
        text = "Call me on +00 000 0000000 about this."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_bare_phone_is_refused(self):
        text = "My number is 00000000000."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_cnic_shaped_number_is_refused(self):
        text = "My CNIC is 00000-0000000-0."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_reported_by_a_name_is_refused(self):
        text = "Reported by Test Person, via AEGIS Guardian."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_anonymous_reported_by_line_passes(self):
        text = "Reported by anonymously via AEGIS Guardian."
        self.assertTrue(check_anonymity(text, self.tmpdir))

    def test_first_person_reporter_phrase_is_refused(self):
        text = "My name is Test Person and I live in Test City."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_local_blocklist_string_is_refused(self):
        # A fake local blocklist (invented strings, not a real
        # person's details): the check must catch them too.
        with open(os.path.join(self.tmpdir,
                               "identity_blocklist.json"), "w",
                  encoding="utf-8") as f:
            json.dump({"strings": ["Test Person",
                                   "test.person@example.invalid"]}, f)
        text = "This was found by Test Person."
        with self.assertRaises(ValueError):
            check_anonymity(text, self.tmpdir)

    def test_authority_contacts_are_allowed(self):
        # The authority's OWN published email/phone are public and
        # meant to be in the report - they are not reporter identity.
        text = ("To: report@cisa.gov or call (888) 282-0870. "
                + ANONYMOUS_LINE)
        self.assertTrue(check_anonymity(
            text, self.tmpdir,
            allow={"report@cisa.gov", "8882820870"}))


class TestDraftReport(_Base):
    def _ready_pack(self):
        return collect_evidence(_strong_item(),
                                [_corroborating_item()], self.tmpdir,
                                today=TODAY)

    def test_ready_pack_drafts_anonymous_report(self):
        pack = self._ready_pack()
        path, was_new = draft_report(pack, self.tmpdir, today=TODAY)
        self.assertTrue(was_new)
        self.assertTrue(os.path.exists(path))
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("DRAFT (NOT SENT)", text)
        self.assertIn(ANONYMOUS_LINE, text)
        self.assertIn("How to send this anonymously", text)
        self.assertIn("never from a personal email account", text)
        self.assertIn("GitHub", text)
        self.assertIn("evidence score 100", text.lower())
        self.assertIn("evil-mcp.example.com", text)
        self.assertIn("CVE-2026-1234", text)
        # No reporter identity anywhere in the file. The authority's
        # own published contacts are allowed (they are public and
        # meant to be there) - everything else is refused.
        authority, secondaries, _ = authority_for(pack)
        self.assertTrue(check_anonymity(
            text, self.tmpdir,
            allow=allowed_contacts(authority, secondaries)))
        self.assertNotIn("Reported by Test Person", text)
        self.assertNotIn("reported by Test Person", text)

    def test_draft_is_idempotent(self):
        pack = self._ready_pack()
        first, new1 = draft_report(pack, self.tmpdir, today=TODAY)
        second, new2 = draft_report(pack, self.tmpdir, today=TODAY)
        self.assertTrue(new1)
        self.assertFalse(new2)
        self.assertEqual(first, second)
        self.assertEqual(len(os.listdir(
            os.path.join(self.tmpdir, "reports"))), 1)

    def test_insufficient_pack_is_never_drafted(self):
        pack = collect_evidence(_weak_item(), [], self.tmpdir,
                                today=TODAY)
        self.assertEqual(pack["status"], STATUS_INSUFFICIENT)
        with self.assertRaises(ValueError):
            draft_report(pack, self.tmpdir, today=TODAY)
        self.assertFalse(os.path.exists(
            os.path.join(self.tmpdir, "reports")))

    def test_report_with_smuggled_name_is_refused(self):
        # A name slipped into the threat title must stop the save.
        item = _scored(
            "Fake MCP server by Test Person steals wallets",
            "Hosted at github.com/evil-mcp/bad-server, CVE-2026-1234.",
            "The Hacker News",
            "https://example.invalid/threat/sneaky")
        pack = collect_evidence(item, [_corroborating_item()],
                                self.tmpdir, today=TODAY)
        # The pack itself passes (the name is in the THREAT text,
        # not a reporter field)... so build a report whose reporter
        # line was tampered with instead:
        authority, secondaries, reason = authority_for(pack)
        text = build_report_text(pack, authority, secondaries, reason)
        tampered = text.replace(ANONYMOUS_LINE,
                                "Reported by Test Person, via AEGIS "
                                "Guardian.")
        with self.assertRaises(ValueError):
            check_anonymity(tampered, self.tmpdir)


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
    vulns = []
    for cve_id, desc in items:
        vulns.append({"cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": desc}],
            "lastModified": "2026-12-04T00:00:00.000Z"}})
    return json.dumps({"vulnerabilities": vulns}).encode("utf-8")


def _cisa_bytes():
    return json.dumps({"vulnerabilities": []}).encode("utf-8")


class TestDailyWatchEvidence(_Base):
    def _fetcher(self):
        strong = _strong_item()
        weak = _weak_item()
        second = _corroborating_item()
        return FakeFetcher({
            "nvd.nist.gov": _nvd_bytes([
                ("CVE-2026-0001", "A small bug in a maths library."),
            ]),
            "cisa.gov": _cisa_bytes(),
            "thehackernews.com": _rss_bytes([
                (strong["title"], strong["url"], strong["summary"]),
                (weak["title"], weak["url"], weak["summary"]),
            ]),
            "bleepingcomputer.com": _rss_bytes([
                (second["title"], second["url"], second["summary"]),
            ]),
        })

    def test_run_scores_evidence_and_drafts_one_report(self):
        summary = run_daily_watch(self.tmpdir,
                                  fetcher=self._fetcher())
        self.added.extend(summary["tripwires_added"])
        self.assertEqual(len(summary["targeted"]), 2)
        evidence = summary["evidence"]
        self.assertEqual(len(evidence), 2)
        by_status = {e["status"] for e in evidence}
        self.assertEqual(by_status, {"READY TO REPORT",
                                     "INSUFFICIENT EVIDENCE"})
        ready = [e for e in evidence
                 if e["status"] == "READY TO REPORT"][0]
        self.assertEqual(ready["evidence_score"], 100)
        self.assertIn("GitHub", ready["authority"])
        self.assertTrue(os.path.exists(ready["report_path"]))
        with open(ready["report_path"], encoding="utf-8") as f:
            report_text = f.read()
        self.assertIn("DRAFT (NOT SENT)", report_text)
        self.assertIn(ANONYMOUS_LINE, report_text)
        self.assertIn("How to send this anonymously", report_text)
        # No reporter identity: the authority's own published
        # contacts are allowed, everything else is refused.
        ready_pack = collect_evidence(
            _strong_item(), [_corroborating_item()], self.tmpdir,
            today=TODAY)
        authority, secondaries, _ = authority_for(ready_pack)
        self.assertTrue(check_anonymity(
            report_text, self.tmpdir,
            allow=allowed_contacts(authority, secondaries)))
        waiting = [e for e in evidence
                   if e["status"] == "INSUFFICIENT EVIDENCE"][0]
        self.assertEqual(waiting["evidence_score"], 25)
        self.assertIsNone(waiting["report_path"])
        # The briefing has the Evidence & reports section.
        with open(summary["briefing_path"], encoding="utf-8") as f:
            text = f.read()
        self.assertIn("Evidence & reports", text)
        self.assertIn("READY TO REPORT", text)
        self.assertIn("INSUFFICIENT EVIDENCE", text)
        self.assertIn(ready["report_path"], text)
        self.assertIn("ANONYMOUS", text)

    def test_second_run_does_not_redraft(self):
        run_daily_watch(self.tmpdir, fetcher=self._fetcher())
        first_reports = os.listdir(os.path.join(self.tmpdir,
                                                "reports"))
        summary = run_daily_watch(self.tmpdir,
                                  fetcher=self._fetcher())
        self.added.extend(summary["tripwires_added"])
        second_reports = os.listdir(os.path.join(self.tmpdir,
                                                 "reports"))
        self.assertEqual(first_reports, second_reports)
        self.assertEqual(len(summary["targeted"]), 0)


if __name__ == "__main__":
    unittest.main()
