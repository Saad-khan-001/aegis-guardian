"""Daily autonomous threat reading - v1.4 "Autonomous Daily Watch".

AEGIS reads NEW AI threats every day ON ITS OWN, without any help
from a human. It fetches public, no-key, no-sign-in sources, scores
each item for AI / autonomous-agent danger, dedupes by URL, stores
what it has seen, and automatically adds a tripwire to the watcher
for every HIGH or CRITICAL new item - no human approval, just an
audit log entry (review-after, not approval-before).

Sources (public only, no keys, no sign-ins, no payments):
- NVD CVE API 2.0 - CVEs modified in the last 2 days.
- CISA Known Exploited Vulnerabilities - entries added in the
  last 7 days.
- The Hacker News RSS feed - items published in the last 3 days.
- BleepingComputer RSS feed - items published in the last 3 days.

DROPPED source: GitHub Advisory Database (api.github.com/advisories).
It was tested live on 4 Dec 2026 and answered 403 "API rate limit
exceeded" - the shared egress IP of this machine had already used
its whole unauthenticated quota (60 requests/hour, remaining 0).
Authenticated requests would work, but AEGIS uses no keys by
design, so the source is dropped from the daily watch. If the quota
is ever free again it can be re-added; the daily briefing says so.

HONEST LIMITS:
- A source that cannot be reached is marked OFFLINE in the
  briefing. AEGIS never fakes live data and never invents a threat.
- Scores come from keyword matching on public titles and
  descriptions, not from a human analyst. A HIGH score means "look
  at this", not "this will hurt you".
- NVD without a key allows 5 requests per 30 seconds; the daily
  watch makes ONE NVD request per run, so it stays inside the limit.
- Everything is read-only: AEGIS fetches and reads. It sends
  nothing, signs in nowhere, and pays nothing.

Standard library only (urllib, json, re, xml, datetime).
"""

import datetime
import json
import os
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from aegis import config

USER_AGENT = "AEGIS-threat-watch/1.4 (defensive research, no key)"

NVD_URL = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
           "?lastModStartDate={start}&lastModEndDate={end}"
           "&resultsPerPage=50")
CISA_KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json")
THN_RSS_URL = "https://thehackernews.com/feeds/posts/default"
BC_RSS_URL = "https://www.bleepingcomputer.com/feed/"

# How far back each source is read (days). The daily watch wants NEW
# threats, not the whole archive.
NVD_WINDOW_DAYS = 2
CISA_WINDOW_DAYS = 7
RSS_WINDOW_DAYS = 3

# ---------------------------------------------------------------------------
# Keyword scoring. Each phrase carries a weight; an item's score is the
# sum of the weights of the DIFFERENT phrases it matches (each phrase
# counts once per item), capped at 100. Matching is case-insensitive
# and uses word boundaries, so "said" never matches "ai" and
# "agent" never matches "agency".
# ---------------------------------------------------------------------------
KEYWORDS = [
    ("prompt injection", 40),
    ("autonomous agent", 40),
    ("agent hijack", 40),
    ("rogue ai", 40),
    ("model theft", 35),
    ("jailbreak", 35),
    ("ai agent", 30),
    ("large language model", 30),
    ("model context protocol", 30),
    ("mcp", 30),
    ("deepfake", 25),
    ("voice cloning", 25),
    ("llm", 25),
    ("drone swarm", 20),
    ("autonomous drone", 20),
    ("artificial intelligence", 15),
    ("ai-powered", 15),
    ("chatgpt", 15),
    ("drone", 15),
    ("autonomous", 15),
    ("machine learning", 10),
    ("chatbot", 10),
    ("copilot", 10),
    ("prompt", 10),
    ("agent", 10),
]

_KEYWORD_PATTERNS = [
    (phrase, weight, re.compile(r"\b" + re.escape(phrase) + r"\b",
                                re.IGNORECASE))
    for phrase, weight in KEYWORDS
]

# A HIGH or CRITICAL item automatically becomes a tripwire.
AUTO_TRIPWIRE_MIN_SCORE = 40

# v1.5: a blocklist hit adds this much to an item's score (capped
# at 100) - a threat seen before is more dangerous the second time.
BLOCKLIST_HIT_BONUS = 25


def score_text(title, summary):
    """Score one item. Returns (score 0-100, [matched phrases]).

    The matched list is best-weight first, so the first entry is the
    strongest signal - the auto-tripwire is named after it.
    """
    text = "%s\n%s" % (title or "", summary or "")
    matched = []
    score = 0
    for phrase, weight, pattern in _KEYWORD_PATTERNS:
        if pattern.search(text):
            matched.append((phrase, weight))
            score += weight
    matched.sort(key=lambda p: (-p[1], p[0]))
    return min(100, score), [p[0] for p in matched]


def severity_for_score(score):
    """CRITICAL >= 70, HIGH >= 40, MEDIUM >= 20, else LOW."""
    if score >= 70:
        return "CRITICAL"
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def _new_item(source, title, url, summary, published):
    score, matched = score_text(title, summary)
    return {
        "source": source,
        "title": title,
        "url": url,
        "summary": summary,
        "published": published,
        "score": score,
        "severity": severity_for_score(score),
        "matched_keywords": matched,
    }


# ---------------------------------------------------------------------------
# Fetching (urllib, no keys). `fetcher` is an injectable callable
# url -> bytes, so tests can feed fake data without the network.
# ---------------------------------------------------------------------------
def default_fetcher(url, timeout=20):
    """Fetch one URL. Returns bytes. Raises on any failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _fetch(fetcher, url):
    fetch = fetcher or default_fetcher
    return fetch(url)


# ---------------------------------------------------------------------------
# Parsers: each takes raw bytes and returns a list of item dicts.
# ---------------------------------------------------------------------------
def parse_nvd(raw):
    """Parse an NVD CVE API 2.0 response."""
    data = json.loads(raw.decode("utf-8"))
    items = []
    for entry in data.get("vulnerabilities", []):
        cve = entry.get("cve", {})
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions", [])
        english = [d.get("value", "") for d in descriptions
                   if d.get("lang") == "en"]
        desc = english[0] if english else ""
        items.append(_new_item(
            "NVD",
            "%s: %s" % (cve_id, desc[:160]) if desc else cve_id,
            "https://nvd.nist.gov/vuln/detail/%s" % cve_id,
            desc,
            cve.get("lastModified", "")))
    return items


def parse_cisa_kev(raw, window_days=CISA_WINDOW_DAYS, now=None):
    """Parse the CISA Known Exploited Vulnerabilities JSON.

    Only entries added in the last `window_days` count as new.
    """
    data = json.loads(raw.decode("utf-8"))
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(days=window_days)
    items = []
    for vuln in data.get("vulnerabilities", []):
        added = vuln.get("dateAdded", "")
        try:
            added_dt = datetime.datetime.strptime(
                added, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
        except (ValueError, TypeError):
            added_dt = None
        if added_dt is not None and added_dt < cutoff:
            continue
        cve_id = vuln.get("cveID", "")
        name = vuln.get("vulnerabilityName", "")
        product = "%s %s" % (vuln.get("vendorProject", ""),
                             vuln.get("product", ""))
        items.append(_new_item(
            "CISA KEV",
            "%s: %s (%s)" % (cve_id, name, product.strip()),
            "https://nvd.nist.gov/vuln/detail/%s" % cve_id,
            vuln.get("shortDescription", ""),
            added))
    return items


def _strip_html(text):
    """Remove HTML tags from an RSS description (plain text only)."""
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"\s+", " ", text).strip()
    return text


def parse_rss(raw, source, window_days=RSS_WINDOW_DAYS, now=None):
    """Parse an RSS 2.0 feed (stdlib xml only).

    Only items published in the last `window_days` count as new.
    Items with no readable date are kept (the feed itself is fresh).
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(days=window_days)
    root = ET.fromstring(raw.decode("utf-8"))
    items = []
    for entry in root.iter("item"):
        title = (entry.findtext("title") or "").strip()
        link = (entry.findtext("link") or "").strip()
        desc = _strip_html(entry.findtext("description") or "")
        pub = (entry.findtext("pubDate") or "").strip()
        if pub:
            try:
                from email.utils import parsedate_to_datetime
                pub_dt = parsedate_to_datetime(pub)
                if pub_dt.tzinfo is None:
                    pub_dt = pub_dt.replace(tzinfo=datetime.timezone.utc)
                if pub_dt < cutoff:
                    continue
            except (ValueError, TypeError):
                pass
        if not title or not link:
            continue
        items.append(_new_item(source, title, link, desc, pub))
    return items


# ---------------------------------------------------------------------------
# Sources: (name, url builder, parser). NVD needs a date window, so
# its URL is built per run.
# ---------------------------------------------------------------------------
def _nvd_url():
    now = datetime.datetime.now(datetime.timezone.utc)
    start = (now - datetime.timedelta(days=NVD_WINDOW_DAYS)).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z")
    end = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return NVD_URL.format(start=start, end=end)


SOURCES = [
    ("NVD", _nvd_url, parse_nvd),
    ("CISA KEV", lambda: CISA_KEV_URL,
     lambda raw: parse_cisa_kev(raw)),
    ("The Hacker News", lambda: THN_RSS_URL,
     lambda raw: parse_rss(raw, "The Hacker News")),
    ("BleepingComputer", lambda: BC_RSS_URL,
     lambda raw: parse_rss(raw, "BleepingComputer")),
]


def fetch_all_sources(fetcher=None):
    """Fetch every source. Returns {"items", "sources"}.

    items: deduped by URL (highest score wins), best score first.
    sources: {name: {"status": "live"/"offline", "fetched": n,
    "error": str or None}}. A failed source is OFFLINE - never
    faked, never silently skipped.
    """
    by_url = {}
    statuses = {}
    for name, url_fn, parser in SOURCES:
        try:
            raw = _fetch(fetcher, url_fn())
            parsed = parser(raw)
            statuses[name] = {"status": "live", "fetched": len(parsed),
                              "error": None}
            for item in parsed:
                old = by_url.get(item["url"])
                if old is None or item["score"] > old["score"]:
                    by_url[item["url"]] = item
        except Exception as exc:  # noqa: BLE001 - any fetch/parse failure
            statuses[name] = {"status": "offline", "fetched": 0,
                              "error": "%s: %s" % (type(exc).__name__, exc)}
    items = sorted(by_url.values(), key=lambda i: (-i["score"], i["title"]))
    return {"items": items, "sources": statuses}


# ---------------------------------------------------------------------------
# Auto-tripwires: a HIGH/CRITICAL item becomes a watcher tripwire.
# The watcher reads config.TRIPWIRES / EVENT_TO_TRIPWIRE /
# LIKELIHOOD_RATIOS by reference, so mutating those dicts in place
# makes the new tripwire live immediately, in this process.
# Registration is idempotent: re-registering the same name updates
# it instead of duplicating it.
# ---------------------------------------------------------------------------
def _tripwire_name_for(keyword):
    clean = re.sub(r"[^A-Z0-9]+", "_", keyword.upper()).strip("_")
    return "INTEL_" + clean


def register_auto_tripwire(item):
    """Add a tripwire for a HIGH/CRITICAL item. Returns its name, or
    None when the item is not dangerous enough. No human approval:
    the registration is logged by the caller (review-after)."""
    if item["score"] < AUTO_TRIPWIRE_MIN_SCORE:
        return None
    keyword = item["matched_keywords"][0] if item["matched_keywords"] \
        else "threat intel"
    name = _tripwire_name_for(keyword)
    event = "intel_" + name[len("INTEL_"):].lower()
    weight = 40 if item["score"] >= 70 else 30
    description = (
        "Threat-intel keyword '%s' (score %d, %s) from %s: %s"
        % (keyword, item["score"], item["severity"], item["source"],
           item["title"][:120]))
    config.TRIPWIRES[name] = {
        "event": event,
        "weight": weight,
        "description": description,
    }
    config.EVENT_TO_TRIPWIRE[event] = name
    config.LIKELIHOOD_RATIOS[name] = 15
    return name


def load_persisted_tripwires(threats):
    """Re-register tripwires saved in threats.json (from past runs)."""
    names = []
    for name, record in (threats.get("tripwires") or {}).items():
        config.TRIPWIRES[name] = {
            "event": record["event"],
            "weight": record["weight"],
            "description": record["description"],
        }
        config.EVENT_TO_TRIPWIRE[record["event"]] = name
        config.LIKELIHOOD_RATIOS[name] = 15
        names.append(name)
    return names


# ---------------------------------------------------------------------------
# Storage: threats.json (seen items + tripwires) at the project root.
# Runtime output - never committed (see .gitignore).
# ---------------------------------------------------------------------------
def threats_path(project_root):
    return os.path.join(project_root, "threats.json")


def blocklist_path(project_root):
    """aegis/blocklist.json - the v1.5 defence blocklist (runtime
    output, never committed - see .gitignore). Defined here next to
    threats_path so the daily watch can report it; daily_target.py
    imports it from here."""
    return os.path.join(project_root, "blocklist.json")


def load_threats(project_root):
    """Load threats.json, or an empty store when it does not exist."""
    path = threats_path(project_root)
    if not os.path.exists(path):
        return {"updated_at": "", "seen": {}, "tripwires": {}}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_threats(project_root, store):
    """Write threats.json (sorted keys, so diffs stay readable)."""
    path = threats_path(project_root)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(store, f, indent=2, sort_keys=True)


# ---------------------------------------------------------------------------
# The daily watch: fetch, score, dedupe, auto-tripwire, brief.
# ---------------------------------------------------------------------------
def briefings_dir(project_root):
    return os.path.join(project_root, "briefings")


def write_briefing(project_root, briefing):
    """Write briefings/YYYY-MM-DD.md. Returns the path."""
    day = briefing["date"]
    directory = briefings_dir(project_root)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "%s.md" % day)
    lines = [
        "# AEGIS Daily Threat Briefing - %s" % day,
        "",
        "AEGIS read new AI threats on its own today. No human helped.",
        "",
        "## Sources checked",
        "",
    ]
    for name, st in briefing["sources"].items():
        if st["status"] == "live":
            lines.append("- %s: LIVE - %d items fetched"
                         % (name, st["fetched"]))
        else:
            lines.append("- %s: OFFLINE - %s"
                         % (name, st["error"] or "unreachable"))
    lines.append("")
    lines.append("DROPPED source: GitHub Advisory Database - unauthenticated "
                 "requests from this machine are rate-limited to 0 by the "
                 "shared egress IP (60/hour quota already used). AEGIS uses "
                 "no keys by design, so the source stays dropped until the "
                 "quota is free.")
    lines.append("")
    lines.append("## New threats (%d)" % len(briefing["new_items"]))
    lines.append("")
    if briefing["new_items"]:
        for item in briefing["new_items"]:
            lines.append("- [%s] score %d - %s (%s)"
                         % (item["severity"], item["score"],
                            item["title"], item["source"]))
            lines.append("  %s" % item["url"])
            if item["matched_keywords"]:
                lines.append("  Keywords: %s"
                             % ", ".join(item["matched_keywords"]))
            if item.get("blocklist_hit"):
                lines.append("  BLOCKLIST HIT: %s - seen before, score "
                             "raised by %d."
                             % (", ".join(item["blocklist_hit"]),
                                BLOCKLIST_HIT_BONUS))
    else:
        lines.append("No new threats today.")
    lines.append("")
    # v1.5: what AEGIS DID about the dangerous ones - one action
    # line per CRITICAL/HIGH threat, with the exact status words.
    lines.append("## AEGIS action today - targeted threats (%d)"
                 % len(briefing.get("targeted") or []))
    lines.append("")
    targeted = briefing.get("targeted") or []
    if targeted:
        for record in targeted:
            lines.append("- [%s] score %d - %s"
                         % (record["severity"], record["score"],
                            record["title"]))
            if record["status"] == "ELIMINATED":
                lines.append("  AEGIS action: ELIMINATED (simulated) - "
                             "AEGIS isolated the simulated instance in "
                             "its sandbox and stopped it (incident %s)."
                             % record["incident_id"])
            else:
                lines.append("  AEGIS action: OUT OF REACH - ALERTED WITH "
                             "EVIDENCE - this attack happened on someone "
                             "else's system, so AEGIS built an evidence "
                             "report for the owner instead of acting on "
                             "their machines (incident %s)."
                             % record["incident_id"])
            lines.append("  Recommended action: %s"
                         % record["recommended_action"])
            plan = record.get("plan") or {}
            if plan:
                lines.append("  Plan (SIMULATED): %s (score %.1f, "
                             "legality %s - %s)"
                             % (plan.get("name"), plan.get("score", 0),
                                plan.get("legality"),
                                plan.get("gate_status")))
                lines.append("    %s" % plan.get("simulation_outcome"))
            if record.get("blocklist_indicators"):
                lines.append("  Added to blocklist: %s"
                             % ", ".join(record["blocklist_indicators"]))
            lines.append("  Verify until: %s - if this threat pattern "
                         "appears again before then, AEGIS targets it "
                         "again." % record["verify_until"])
    else:
        lines.append("No CRITICAL or HIGH threat to target today - "
                     "nothing was eliminated and nothing was alerted.")
    lines.append("")
    # v1.6: hard evidence first - one line per CRITICAL/HIGH
    # threat, with its evidence score, its status (READY TO REPORT
    # with the draft report file, or INSUFFICIENT EVIDENCE -
    # watching) and the authority the report goes to.
    lines.append("## Evidence & reports (%d)"
                 % len(briefing.get("evidence") or []))
    lines.append("")
    lines.append("Hard evidence first: AEGIS reports a threat only "
                 "when its evidence score reaches 60 - the same "
                 "threat confirmed by 2+ independent sources, with "
                 "exact indicators (URL, domain, IP, repo, CVE). "
                 "Below 60 the threat stays on the 7-day watch and "
                 "is re-checked tomorrow; a second source can raise "
                 "its score. Reports are ANONYMOUS - no name, no "
                 "email, no phone, no location of the reporter - and "
                 "DRAFT ONLY: AEGIS never sends anything.")
    lines.append("")
    evidence = briefing.get("evidence") or []
    if evidence:
        for entry in evidence:
            lines.append("- [%s] evidence score %d - %s"
                         % (entry["status"], entry["evidence_score"],
                            entry["title"]))
            if entry["status"] == "READY TO REPORT":
                lines.append("  READY TO REPORT - anonymous draft report "
                             "ready at %s (DRAFT ONLY - AEGIS never "
                             "sends it). Report to: %s."
                             % (entry["report_path"],
                                entry["authority"] or "see the report"))
                lines.append("  Evidence pack: %s"
                             % entry["pack_path"])
            else:
                lines.append("  INSUFFICIENT EVIDENCE - watching until "
                             "%s; a second source tomorrow may raise "
                             "the score."
                             % entry.get("verify_until", "unknown"))
                lines.append("  Evidence pack: %s"
                             % entry["pack_path"])
    else:
        lines.append("No targeted threat has an evidence pack yet - "
                     "nothing was strong enough to report today.")
    lines.append("")
    # v1.7: the evidence vault - every pack and draft report is
    # sealed (SHA-256 + hash chain, mode 0600) and the whole vault
    # is verified every morning. A seal mismatch is a TAMPERED
    # result: an attack on AEGIS itself.
    integrity = briefing.get("integrity") or {}
    lines.append("## Evidence vault integrity (v1.7)")
    lines.append("")
    lines.append("Every evidence pack and draft report is sealed "
                 "with SHA-256 in a hash chain (change one file and "
                 "its seal breaks; change one ledger entry and every "
                 "later seal breaks) and set to mode 0600. Sealing "
                 "PROVES tampering - it does not stop an attacker "
                 "with full machine access - but any change is "
                 "caught the next morning, and the alarm is raised.")
    lines.append("")
    sealed = briefing.get("sealed") or []
    lines.append("- Sealed today: %d new file(s)%s."
                 % (len(sealed),
                    (" - " + ", ".join(sealed)) if sealed else ""))
    if integrity:
        lines.append("- Vault check: %d sealed file(s) checked."
                     % integrity.get("checked", 0))
        if integrity.get("ok"):
            lines.append("- Vault integrity: OK - all seals match, "
                         "hash chain intact, nothing was changed.")
        else:
            for rel in integrity.get("tampered") or []:
                lines.append("- TAMPERED ALERT: the seal on %s does "
                             "NOT match the vault ledger - the file "
                             "was changed after it was sealed. Treat "
                             "as an attack on AEGIS itself."
                             % rel)
            for rel in integrity.get("missing") or []:
                lines.append("- MISSING: sealed file %s is gone from "
                             "the vault." % rel)
            if not integrity.get("chain_ok", True):
                lines.append("- HASH CHAIN BROKEN: a ledger entry was "
                             "changed - the seals after it cannot be "
                             "trusted.")
            lines.append("- Tamper incident: %s (status "
                         "TAMPERED_DETECTED) - AEGIS treats a changed "
                         "seal as an attack on itself and hardens its "
                         "defences (see Self-hardening below)."
                         % (briefing.get("tamper_incident_id")
                            or "not recorded"))
    if integrity.get("unsealed"):
        lines.append("- Unsealed files in the vault (written outside "
                     "the vault, now noted): %s"
                     % ", ".join(integrity["unsealed"]))
    lines.append("")
    # v1.7: self-hardening - the security level rises by one when
    # a NEW attack on AEGIS itself appears (a new pattern, a new
    # variant, or a tampered vault). The level never goes down.
    hardening = briefing.get("self_hardening") or {}
    lines.append("## Self-hardening (v1.7)")
    lines.append("")
    lines.append("Every morning AEGIS reviews attacks against ITSELF "
                 "and its operator - supply-chain attacks on the "
                 "tools it uses (Python, PyPI, GitHub), AI-agent "
                 "attacks, account-takeover patterns, and any "
                 "tampered evidence vault. When something NEW "
                 "appears, the security level rises by one and the "
                 "defences tighten (a new tripwire, the attack's "
                 "indicators on the blocklist). The level never goes "
                 "down on its own - the guardian only ever gets "
                 "harder.")
    lines.append("")
    if hardening:
        if hardening.get("rose"):
            lines.append("- Security level today: %d (rose from %d - "
                         "AEGIS hardened itself today)."
                         % (hardening["level"],
                            hardening["level_before"]))
        else:
            lines.append("- Security level today: %d (unchanged - no "
                         "new attack on AEGIS itself today)."
                         % hardening["level"])
        for reason in hardening.get("reasons") or []:
            lines.append("  - Hardened because: %s." % reason)
        if hardening.get("tripwires_added"):
            lines.append("  - New tripwire(s): %s."
                         % ", ".join(hardening["tripwires_added"]))
        lines.append("  - Indicators added to the blocklist: %d."
                     % hardening.get("indicators_blocked", 0))
    else:
        lines.append("- Security level: not recorded today.")
    lines.append("")
    lines.append("## Defence updates (blocklist + verify)")
    lines.append("")
    added = briefing.get("blocklist_added") or []
    lines.append("- Blocklist: %d new indicator(s) added today%s."
                 % (len(added),
                    (" - " + ", ".join(added)) if added else ""))
    reappeared = briefing.get("reappeared") or []
    if reappeared:
        for url, indicator, item in reappeared:
            lines.append("- REAPPEARED: %s was seen again in '%s' "
                         "(indicator: %s) - the threat is back inside "
                         "its 7-day verify window, so AEGIS targets it "
                         "again." % (url, item.get("title", "")[:80],
                                     indicator))
    else:
        lines.append("- Verify: no targeted threat from the last 7 days "
                     "reappeared today.")
    lines.append("")
    lines.append("## Tripwires added automatically (%d)"
                 % len(briefing["tripwires_added"]))
    lines.append("")
    for name in briefing["tripwires_added"]:
        lines.append("- %s" % name)
    if not briefing["tripwires_added"]:
        lines.append("None - no HIGH or CRITICAL new item today.")
    lines.append("")
    lines.append("## What AEGIS did on its own")
    lines.append("")
    lines.append("- Fetched %d public sources, scored every item, "
                 "deduped by URL." % len(briefing["sources"]))
    lines.append("- Found %d new items it had not seen before."
                 % len(briefing["new_items"]))
    lines.append("- Added %d tripwire(s) to the watcher, with no human "
                 "approval; every addition is in threats.json for review."
                 % len(briefing["tripwires_added"]))
    lines.append("- Targeted %d CRITICAL/HIGH threat(s) through the "
                 "full 6-phase cycle in simulation: %d ELIMINATED "
                 "(simulated), %d OUT OF REACH - ALERTED WITH EVIDENCE."
                 % (len(targeted),
                    sum(1 for r in targeted
                        if r["status"] == "ELIMINATED"),
                    sum(1 for r in targeted
                        if r["status"] != "ELIMINATED")))
    lines.append("- Updated the blocklist with %d new indicator(s); "
                 "checked every new item against it first."
                 % len(added))
    lines.append("- Collected hard evidence for %d targeted threat(s): "
                 "%d READY TO REPORT (anonymous draft report written, "
                 "never sent), %d INSUFFICIENT EVIDENCE (watching, "
                 "re-checked tomorrow)."
                 % (len(briefing.get("evidence") or []),
                    sum(1 for e in (briefing.get("evidence") or [])
                        if e["status"] == "READY TO REPORT"),
                    sum(1 for e in (briefing.get("evidence") or [])
                        if e["status"] != "READY TO REPORT")))
    # v1.7: the vault was sealed and verified, and the guardian
    # hardened itself against attacks on its own defences.
    integrity = briefing.get("integrity") or {}
    hardening = briefing.get("self_hardening") or {}
    if integrity:
        lines.append("- Sealed %d evidence/report file(s) in the vault "
                     "and verified every seal: %s."
                     % (len(briefing.get("sealed") or []),
                        ("OK - all seals match, hash chain intact"
                         if integrity.get("ok")
                         else "TAMPERED - %s"
                         % ", ".join(integrity.get("tampered") or []))))
    else:
        lines.append("- Sealed %d evidence/report file(s) in the vault "
                     "(integrity check not recorded for this run)."
                     % len(briefing.get("sealed") or []))
    lines.append("- Self-hardening: security level %d%s."
                 % (hardening.get("level", 1),
                    (" (rose from %d today)"
                     % hardening["level_before"]
                     if hardening.get("rose") else " (unchanged)")))
    lines.append("- Saved all findings to threats.json and the "
                 "blocklist to blocklist.json.")
    lines.append("")
    lines.append("## Honest note")
    lines.append("")
    lines.append("Sources marked OFFLINE were not reached - nothing from "
                 "them is in this briefing. Scores come from keyword "
                 "matching on public titles and descriptions, not from a "
                 "human analyst. A HIGH score means 'look at this', not "
                 "'this will hurt you'.")
    lines.append("ELIMINATED means simulated: AEGIS isolated and stopped "
                 "a SIMULATED instance of the threat in its own sandbox - "
                 "it did not touch any real machine. OUT OF REACH means "
                 "the attack happened on someone else's system; AEGIS "
                 "only warned the owner with evidence.")
    lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path


def run_daily_watch(project_root, fetcher=None):
    """Run one daily watch. Returns a summary dict.

    Steps: load what was seen before (and re-register saved
    tripwires), fetch all sources, check every item against the
    blocklist (a hit raises the score), find NEW items (URLs never
    seen), auto-register a tripwire for each HIGH/CRITICAL new
    item, TARGET every CRITICAL/HIGH threat through the full
    6-phase cycle in simulation (v1.5 - including HIGH/CRITICAL
    items seen before but never targeted), update the blocklist
    with the day's indicators, check whether any targeted threat
    reappeared inside its 7-day verify window, save threats.json
    and blocklist.json, write the daily briefing.

    Targeting is idempotent per URL: a threat already targeted is
    never targeted twice (unless it reappeared, which the briefing
    says plainly).
    """
    # v1.5: the targeting engine lives in aegis/daily_target.py.
    # Lazy import - daily_target imports this module, so a top-level
    # import would be circular.
    from aegis.daily_target import (
        add_indicators, blocklist_hit,
        candidates_from_store, check_reappearances,
        load_blocklist, save_blocklist, target_intel_items,
    )

    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    store = load_threats(project_root)
    load_persisted_tripwires(store)
    blocklist = load_blocklist(project_root)

    result = fetch_all_sources(fetcher=fetcher)
    # PREVENT (v1.5): check every fetched item against the
    # blocklist FIRST - a hit means this threat was seen before,
    # so it scores higher. The bonus is applied before the
    # new/seen split, so reappearing threats are treated as more
    # dangerous the second time.
    for item in result["items"]:
        hits = blocklist_hit(item, blocklist.get("entries") or {})
        if hits:
            item["blocklist_hit"] = hits
            item["score"] = min(100, item["score"] + BLOCKLIST_HIT_BONUS)
            item["severity"] = severity_for_score(item["score"])

    seen = store.get("seen", {})
    new_items = []
    for item in result["items"]:
        if item["url"] not in seen:
            new_items.append(item)
            seen[item["url"]] = {
                "title": item["title"],
                "url": item["url"],
                "summary": item["summary"],
                "matched_keywords": item["matched_keywords"],
                "score": item["score"],
                "severity": item["severity"],
                "source": item["source"],
                "first_seen": today,
            }

    tripwires_added = []
    for item in new_items:
        name = register_auto_tripwire(item)
        if name is not None:
            tripwires_added.append(name)
            store.setdefault("tripwires", {})[name] = {
                "event": config.TRIPWIRES[name]["event"],
                "weight": config.TRIPWIRES[name]["weight"],
                "description": config.TRIPWIRES[name]["description"],
                "keyword": item["matched_keywords"][0]
                if item["matched_keywords"] else "",
                "first_seen": today,
            }

    # VERIFY (v1.5): did a targeted threat come back inside its
    # 7-day window? A new item hitting one of its blocklist
    # indicators says so - the old record is marked reappeared.
    reappeared = check_reappearances(store, blocklist, new_items,
                                     today=today)

    # TARGET (v1.5): every CRITICAL/HIGH threat - new ones, plus
    # the backlog: HIGH/CRITICAL items seen before but never
    # targeted (for example everything v1.4 read before v1.5
    # existed). Each targeted threat gets its own incident file.
    candidates = ([i for i in new_items
                   if i["severity"] in ("HIGH", "CRITICAL")]
                  + candidates_from_store(store))
    targeted = target_intel_items(candidates, project_root, store,
                                  today)
    targeted_urls = {r["url"] for r in targeted}

    # DEFENCE UPDATE (v1.5): the day's indicators go on the
    # blocklist. Indicators from a targeted threat are linked to
    # it, so a later hit can say "this threat is back".
    blocklist_added = []
    for item in new_items:
        added = add_indicators(
            project_root, blocklist, item,
            targeted_url=item["url"] if item["url"] in targeted_urls
            else None, today=today)
        blocklist_added.extend(added)
        if item["url"] in targeted_urls:
            record = store["targeted"][item["url"]]
            record.setdefault("blocklist_indicators", []).extend(added)
    for record in targeted:
        if record["url"] not in {i["url"] for i in new_items}:
            # Backlog item (seen before today): its indicators were
            # not in today's new items, so add them now.
            added = add_indicators(
                project_root, blocklist,
                {"title": record["title"], "summary": "",
                 "url": record["url"], "source": record["source"]},
                targeted_url=record["url"], today=today)
            record.setdefault("blocklist_indicators", []).extend(added)
            blocklist_added.extend(added)
    save_blocklist(project_root, blocklist)

    # EVIDENCE FIRST (v1.6): for every targeted threat, collect
    # hard evidence and, when the score reaches the threshold,
    # DRAFT an anonymous report for the right authority. AEGIS never
    # sends anything - the report is a draft for a human to check
    # and send (anonymously) themselves. A threat already READY
    # with a drafted report is never re-drafted; an INSUFFICIENT
    # threat is re-checked every day inside its 7-day window,
    # because a second source tomorrow can raise its score.
    from aegis.evidence import STATUS_READY, collect_evidence
    from aegis.report import authority_for, draft_report

    # Corroboration candidates: today's fetched items, plus every
    # item AEGIS has ever seen (a second source may have reported
    # the same threat on an earlier day).
    candidates = list(result["items"])
    for url, seen_entry in seen.items():
        candidates.append({
            "source": seen_entry.get("source", ""),
            "title": seen_entry.get("title", ""),
            "url": url,
            "summary": seen_entry.get("summary", ""),
            "published": seen_entry.get("first_seen", ""),
        })
    evidence_done = store.setdefault("evidence", {})
    evidence_records = []
    for url, record in list(store.get("targeted", {}).items()):
        old_entry = evidence_done.get(url)
        if (old_entry and old_entry.get("status") == STATUS_READY
                and old_entry.get("report_path")
                and os.path.exists(old_entry["report_path"])):
            evidence_records.append(old_entry)
            continue
        item = {
            "title": record.get("title", ""),
            "url": url,
            "summary": (seen.get(url, {}) or {}).get("summary", ""),
            "source": record.get("source", ""),
            "severity": record.get("severity", ""),
            "score": record.get("score", 0),
            "recommended_action": record.get("recommended_action", ""),
        }
        pack = collect_evidence(item, candidates, project_root,
                                today=today)
        entry = {
            "url": url,
            "title": record.get("title", ""),
            "evidence_score": pack["evidence_score"],
            "status": pack["status"],
            "pack_path": pack["pack_path"],
            "report_path": None,
            "authority": None,
            "verify_until": pack["verify_until"],
            "collected_on": today,
        }
        if pack["status"] == STATUS_READY:
            report_path, _ = draft_report(pack, project_root,
                                          today=today)
            entry["report_path"] = report_path
            authority, _, _ = authority_for(pack)
            entry["authority"] = authority["name"]
        evidence_done[url] = entry
        evidence_records.append(entry)

    # EVIDENCE VAULT (v1.7): seal every evidence pack and draft
    # report (SHA-256 + hash chain, mode 0600), then VERIFY the
    # whole vault. A seal mismatch is a TAMPERED result - an attack
    # on AEGIS itself - so a RED incident is raised and the
    # guardian hardens (see below). AEGIS never silently re-seals
    # a tampered file: the seal stays broken until a human checks
    # what changed.
    from aegis.evidence_vault import (
        raise_tamper_incident, seal_vault, verify_vault,
    )
    sealed = seal_vault(project_root, today=today)
    integrity = verify_vault(project_root)
    tamper_incident_id = None
    if (integrity["tampered"] or integrity["missing"]
            or not integrity["chain_ok"]):
        bad = list(integrity["tampered"]) + list(integrity["missing"])
        incident = raise_tamper_incident(project_root, bad,
                                         today=today)
        tamper_incident_id = incident.id

    # SELF-HARDENING (v1.7): review attacks on AEGIS itself and
    # its operator in today's new intel. A new pattern, a new
    # variant, or a tampered vault raises the security level by
    # one and tightens the defences (new tripwire, blocklist).
    # The level never goes down on its own.
    from aegis.self_harden import harden
    hardening = harden(
        project_root, new_items,
        integrity["tampered"] + integrity["missing"], today=today)

    store["seen"] = seen
    store["updated_at"] = datetime.datetime.now(
        datetime.timezone.utc).isoformat()
    save_threats(project_root, store)

    briefing = {
        "date": today,
        "sources": result["sources"],
        "new_items": new_items,
        "tripwires_added": tripwires_added,
        "targeted": targeted,
        "blocklist_added": sorted(set(blocklist_added)),
        "reappeared": reappeared,
        "evidence": evidence_records,
        "sealed": sealed,
        "integrity": integrity,
        "tamper_incident_id": tamper_incident_id,
        "self_hardening": hardening,
    }
    briefing_path = write_briefing(project_root, briefing)
    return {
        "date": today,
        "sources": result["sources"],
        "new_items": new_items,
        "tripwires_added": tripwires_added,
        "targeted": targeted,
        "blocklist_added": sorted(set(blocklist_added)),
        "reappeared": reappeared,
        "evidence": evidence_records,
        "sealed": sealed,
        "integrity": integrity,
        "tamper_incident_id": tamper_incident_id,
        "self_hardening": hardening,
        "briefing_path": briefing_path,
        "threats_path": threats_path(project_root),
        "blocklist_path": blocklist_path(project_root),
    }
