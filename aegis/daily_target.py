"""Daily target and eliminate - v1.5 "Daily Target and Eliminate".

v1.4 only READ the news: it fetched public threat sources, scored
new AI threats, added tripwires and wrote a briefing. v1.5 makes the
daily watch ACT: for EVERY new CRITICAL or HIGH threat, AEGIS runs
the full 6-phase guardian cycle in simulation - WATCH (already
scored), TRACE (build a threat entity from the intel), ISOLATE
(isolation commands as TEXT ONLY, never executed), STOP
(autonomous stop, v1.4 rules, no human confirmation, audit-logged),
VERIFY (7-day watch note: re-check this threat in later daily
runs), PREVENT (harden AEGIS's own defences - the blocklist below).

TWO OUTCOMES ONLY - the status words are exact, and AEGIS never
claims a real-world elimination that did not happen:

- ELIMINATED (simulated): the threat is a tool or technique AEGIS
  can isolate in simulation (a malicious agent kit, a fake MCP
  server, a prompt-injection technique, a CVE). AEGIS builds a
  SIMULATED instance of the threat in its sandbox, isolates it,
  stops it, adds its indicators to the blocklist, and writes the
  recommended action for the owner. The incident file says
  ELIMINATED and its status is "ELIMINATED".
- OUT OF REACH - ALERTED WITH EVIDENCE: the threat lives on
  someone else's system (an attack that already happened on a
  named company's cloud, a data breach). AEGIS cannot delete it
  there - that would be hacking. Instead it builds an evidence
  report + the exact recommended actions for the owner, and marks
  the incident "ALERTED_WITH_EVIDENCE". The briefing says
  OUT OF REACH.

How AEGIS decides which one: `classify_reach()` looks for signs
the attack ALREADY happened on a named victim (data breach,
discloses, victim, stolen data). No such sign means the item is a
tool or technique to block, so it is ELIMINATED in simulation.
The rule is written in the code and in the briefing, so a human
reviewing it can see exactly why each threat got its status.

DEFENCE UPDATES (PREVENT, every daily run): `aegis/blocklist.json`
collects malicious indicators from that day's intel - domains,
GitHub repo names, IP addresses and CVE ids. The watcher checks
every new intel item against the blocklist first: a hit adds +25
to the score (capped at 100), so a threat seen before is treated
as more dangerous the second time. The blocklist is a runtime
output (git-ignored), like threats.json.

OUT-OF-THE-BOX PLAN per threat: for each targeted CRITICAL/HIGH
threat AEGIS asks the out-of-the-box engine for the best
neutralisation plan for that threat type (C2 isolation for an
agent kit, protocol takeover for a rogue agent, the full planner
for a drone) and records the top plan + its legality label in the
incident and the briefing. Simulation only, as before.

Standard library only.
"""

import datetime
import hashlib
import json
import os
import re

from aegis import config
from aegis.entities import Agent, Drone, RogueAI
from aegis.guardian import Guardian
from aegis.outofthebox import (
    plan_neutralisation, legality_gate, simulate_plan,
    borrowed_hands_for,
)
from aegis.threat_intel import (
    BLOCKLIST_HIT_BONUS, blocklist_path, register_auto_tripwire,
    score_text,
)

# ---------------------------------------------------------------------------
# Statuses - the ONLY two outcomes a targeted threat may have.
# ---------------------------------------------------------------------------
STATUS_ELIMINATED = "ELIMINATED"
STATUS_OUT_OF_REACH = "OUT OF REACH"
# Incident-file status for the out-of-reach outcome (what actually
# happened: an evidence report + alert, not a shutdown).
INCIDENT_ALERTED = "ALERTED_WITH_EVIDENCE"

# A HIGH or CRITICAL item is targeted. (Same bar as the v1.4
# auto-tripwire, so every tripwired item is also targeted.)
TARGET_MIN_SCORE = 40

# VERIFY: a targeted threat is re-checked for this many days.
VERIFY_DAYS = 7

# ---------------------------------------------------------------------------
# Reach classification: did the attack ALREADY happen on a named
# victim's system (OUT OF REACH), or is this a tool / technique to
# block (ELIMINATED in simulation)? Word-boundary matching, so
# "breach" never matches "breaches" by accident - each form is
# listed on purpose.
# ---------------------------------------------------------------------------
OUT_OF_REACH_PHRASES = [
    "data breach",
    "breach",
    "breaches",
    "breached",
    "discloses",
    "disclosed",
    "victim",
    "stolen data",
    "customer data stolen",
]

_OUT_OF_REACH_PATTERNS = [
    re.compile(r"\b" + re.escape(p) + r"\b", re.IGNORECASE)
    for p in OUT_OF_REACH_PHRASES
]


def classify_reach(item):
    """ELIMINATED (simulated) or OUT OF REACH, from the item text.

    OUT OF REACH when the title or summary says the attack already
    happened on someone else's system (a breach, a disclosure, a
    victim). Everything else is a tool or technique AEGIS can
    isolate in simulation, so it is ELIMINATED (simulated).
    """
    text = "%s\n%s" % (item.get("title") or "", item.get("summary") or "")
    for pattern in _OUT_OF_REACH_PATTERNS:
        if pattern.search(text):
            return STATUS_OUT_OF_REACH
    return STATUS_ELIMINATED


# ---------------------------------------------------------------------------
# Recommended action: the ONE most important thing the owner should
# do, from the threat's keywords. Plain words, no jargon.
# ---------------------------------------------------------------------------
def recommended_action(item, reach=None):
    """One plain-words recommended action for this threat."""
    reach = reach or classify_reach(item)
    text = "%s\n%s" % (item.get("title") or "", item.get("summary") or "")
    low = text.lower()
    if reach == STATUS_OUT_OF_REACH:
        return ("Owner: reset the affected accounts, tell the affected "
                "customers, and apply the vendor's fix. AEGIS cannot "
                "act on their systems - it can only warn them with "
                "evidence.")
    if "docker" in low:
        return ("Update Docker and revoke any API keys the kit may have "
                "seen; check the Docker sandbox settings.")
    if "mcp" in low:
        return ("Remove the fake MCP server; install MCP servers only "
                "from trusted sources and check the ones already "
                "installed.")
    if "copilot" in low:
        return ("Apply Microsoft's fix for Copilot and review what "
                "Copilot is allowed to read.")
    if "prompt injection" in low:
        return ("Treat tool output as untrusted data; update the agent "
                "to the patched version.")
    if "jailbreak" in low:
        return ("Update the model or agent to the patched version and "
                "review what the jailbreak could reach.")
    cve = re.search(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)
    if cve:
        return "Apply the vendor patch for %s." % cve.group(0).upper()
    return ("Follow the vendor's fix in the linked article; the "
            "malicious domain or repo is now on AEGIS's blocklist.")


# ---------------------------------------------------------------------------
# Indicators: domains, GitHub repos, IPs and CVE ids found in an
# intel item. News-site domains are excluded - the article's own
# site is not the threat.
# ---------------------------------------------------------------------------
_NEWS_DOMAINS = {
    "thehackernews.com",
    "bleepingcomputer.com",
    "www.bleepingcomputer.com",
    "nvd.nist.gov",
    "services.nvd.nist.gov",
    "cisa.gov",
    "www.cisa.gov",
}

_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ai|co|dev|app|xyz|ru|cn|uk|info|me|tv)\b", re.IGNORECASE)
_REPO_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def extract_indicators(item):
    """Return {"domains", "repos", "ips", "cves"} found in the item.

    Sorted, deduped, lower-cased. News-site domains are left out.
    """
    text = "%s\n%s\n%s" % (item.get("title") or "",
                           item.get("summary") or "",
                           item.get("url") or "")
    domains = set()
    for match in _DOMAIN_RE.findall(text):
        domain = match.lower()
        if domain not in _NEWS_DOMAINS:
            domains.add(domain)
    repos = set("github.com/" + r.lower()
                for r in _REPO_RE.findall(text))
    ips = set()
    for match in _IP_RE.findall(text):
        parts = match.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            ips.add(match)
    cves = set(c.upper() for c in _CVE_RE.findall(text))
    return {
        "domains": sorted(domains),
        "repos": sorted(repos),
        "ips": sorted(ips),
        "cves": sorted(cves),
    }


# ---------------------------------------------------------------------------
# Blocklist: aegis/blocklist.json at the project root. Runtime
# output - never committed (see .gitignore).
# entries: {value: {"type", "first_seen", "source", "threat",
#                   "from_targeted_url" or None}}
# ---------------------------------------------------------------------------
# (blocklist_path is imported from aegis.threat_intel at the top.)


def load_blocklist(project_root):
    """Load blocklist.json, or an empty blocklist when it is missing."""
    path = blocklist_path(project_root)
    if not os.path.exists(path):
        return {"updated_at": "", "entries": {}}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_blocklist(project_root, store):
    """Write blocklist.json (sorted keys, so diffs stay readable)."""
    path = blocklist_path(project_root)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(store, f, indent=2, sort_keys=True)


def add_indicators(project_root, store, item, targeted_url=None,
                   today=None):
    """Add one item's indicators to the blocklist. Returns the values
    added (new ones only). `targeted_url` links an indicator to the
    threat it came from, so a later hit can say "this threat is
    back" (VERIFY)."""
    today = today or datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    indicators = extract_indicators(item)
    added = []
    entries = store.setdefault("entries", {})
    for kind, values in (("domain", indicators["domains"]),
                         ("repo", indicators["repos"]),
                         ("ip", indicators["ips"]),
                         ("cve", indicators["cves"])):
        for value in values:
            # Keys are lower-case, so a CVE seen once as
            # "CVE-2026-0001" and once as "cve-2026-0001" is one
            # entry, not two.
            key = value.lower()
            if key not in entries:
                entries[key] = {
                    "type": kind,
                    "first_seen": today,
                    "source": item.get("source", ""),
                    "threat": (item.get("title") or "")[:160],
                    "from_targeted_url": targeted_url,
                }
                added.append(key)
    store["updated_at"] = datetime.datetime.now(
        datetime.timezone.utc).isoformat()
    return added


def blocklist_hit(item, entries):
    """Values from the blocklist found in this item's text.

    A hit means this threat (or its domain / repo / CVE) was seen
    before - the watcher treats it as more dangerous. Returns the
    matching values, best (longest) first.
    """
    if not entries:
        return []
    text = "%s\n%s\n%s" % (item.get("title") or "",
                           item.get("summary") or "",
                           item.get("url") or "")
    low = text.lower()
    hits = [value for value in entries if value.lower() in low]
    hits.sort(key=lambda v: (-len(v), v))
    return hits


# ---------------------------------------------------------------------------
# Threat entity from an intel item. The entity is a SIMULATED
# stand-in for the threat the intel describes: a controlled Agent
# (or RogueAI) in AEGIS's sandbox when the threat can be isolated
# in simulation, an uncontrolled Agent when it lives on someone
# else's system. Its events come from the item's matched keywords,
# so the watcher scores it the same way it scores any real
# behaviour.
# ---------------------------------------------------------------------------
def _entity_id_for(item):
    """Deterministic id from the item URL: INTEL-<8 hex chars>."""
    digest = hashlib.sha256(
        (item.get("url") or item.get("title") or "").encode("utf-8")
    ).hexdigest()[:8].upper()
    return "INTEL-" + digest


def _dummy_ip_for(item):
    """A TEST-NET IP (203.0.113.x, never a real address) from the
    item URL, so the threat map and firewall commands have an
    address to cut. Deterministic per item."""
    digest = hashlib.sha256(
        (item.get("url") or item.get("title") or "").encode("utf-8")
    ).hexdigest()
    return "203.0.113.%d" % (1 + int(digest[:2], 16) % 253)


def build_threat_entity(item):
    """Build the simulated entity for one intel item.

    Returns (entity, reach). The entity's first event uses the
    auto-tripwire for the item's top keyword (registered here -
    idempotent, so calling it twice is safe). Cyber kinds get
    exfiltration / forbidden-access events; drone kinds get
    geofence / mass-outbound events. Every event set reaches RED
    when the item is HIGH or CRITICAL (tripwire 30-40 + 20-25).
    """
    reach = classify_reach(item)
    keywords = list(item.get("matched_keywords") or [])
    if not keywords:
        _, keywords = score_text(item.get("title") or "",
                                 item.get("summary") or "")
    # The tripwire for this item's top keyword (registered on the
    # spot - the daily watch registers it too; this is idempotent).
    tripwire = register_auto_tripwire(item)
    intel_event = "intel_" + tripwire[len("INTEL_"):].lower() \
        if tripwire else "intel_threat"
    low = ("%s %s" % (item.get("title") or "",
                      item.get("summary") or "")).lower()
    entity_id = _entity_id_for(item)
    ip = _dummy_ip_for(item)
    controlled = reach == STATUS_ELIMINATED
    location = ("Intel sandbox (simulated instance of the threat "
                "reported by %s)" % item.get("source", "intel")
                if controlled else
                "Third-party system, not controlled by AEGIS "
                "(reported by %s)" % item.get("source", "intel"))

    if "drone" in low or "robot dog" in low:
        entity = Drone(entity_id, location=location,
                       controlled=controlled, armed=("armed" in low),
                       connections=[ip])
        entity.add_event("T+00:01", intel_event,
                         "Behaves like the threat in the intel item: %s"
                         % (item.get("title") or "")[:120])
        entity.add_event("T+00:02", "geofence_breach",
                         "Entered a protected area (from the intel item)")
        entity.add_event("T+00:03", "mass_outbound",
                         "Contacting unknown servers (from the intel item)")
        return entity, reach

    if "rogue ai" in keywords:
        entity = RogueAI(entity_id, location=location,
                         controlled=controlled, connections=[ip],
                         controlled_connections=[ip] if controlled else [])
    else:
        entity = Agent(entity_id, location=location,
                       controlled=controlled, connections=[ip],
                       controlled_connections=[ip] if controlled else [])
    entity.add_event("T+00:01", intel_event,
                     "Behaves like the threat in the intel item: %s"
                     % (item.get("title") or "")[:120])
    if reach == STATUS_OUT_OF_REACH:
        entity.add_event("T+00:02", "forbidden_access",
                         "Opened victim data it was never allowed to "
                         "touch (from the intel item)")
    else:
        entity.add_event("T+00:02", "mass_outbound",
                         "Stealing keys / sending data to attacker "
                         "servers (from the intel item)")
    return entity, reach


# ---------------------------------------------------------------------------
# Out-of-the-box plan for one targeted threat. The engine only
# plans for kinds it knows; for cyber kinds (agent / rogue_ai) the
# only applicable primitive is C2 isolation - which is exactly the
# right plan for an agent kit. Returns the plan record or None.
# ---------------------------------------------------------------------------
def plan_for_threat(entity, item):
    """Best neutralisation plan for this threat (SIMULATED).

    Returns {"name", "score", "legality", "gate_status",
    "gate_reason", "simulation_outcome", "borrowed_hands"} or None
    when no primitive applies. The legality label is a FACT, not a
    gate - the plan is chosen and simulated whatever it says.
    """
    threat = {
        "id": entity.id,
        "kind": entity.kind,
        "location": entity.location,
        "protocol_known": getattr(entity, "protocol_known", False),
        "autonomous": "autonomous" in
                      (item.get("matched_keywords") or []),
        "armed": getattr(entity, "armed", False),
    }
    plans = plan_neutralisation(threat, {"civilian"})
    if not plans:
        return None
    chosen = plans[0]
    gate = legality_gate(chosen, {"civilian"})
    simulation = simulate_plan(chosen, threat)
    return {
        "name": chosen["name"],
        "score": chosen["score"],
        "legality": chosen["legality"],
        "gate_status": gate["status"],
        "gate_reason": gate["reason"],
        "simulation_outcome": simulation["outcome"],
        "borrowed_hands": borrowed_hands_for(chosen),
    }


def verify_until(today):
    """VERIFY window end: 7 days after the targeting date."""
    day = datetime.datetime.strptime(today, "%Y-%m-%d").date()
    return (day + datetime.timedelta(days=VERIFY_DAYS)).strftime("%Y-%m-%d")


# ---------------------------------------------------------------------------
# Target one intel item: full 6-phase guardian cycle in simulation,
# one incident file per threat, status ELIMINATED or
# ALERTED_WITH_EVIDENCE. Idempotent per URL - the caller (and the
# daily watch) must skip URLs already in store["targeted"], unless
# the threat reappeared (see check_reappearances).
# ---------------------------------------------------------------------------
def _slug_for(item):
    slug = re.sub(r"[^a-z0-9]+", "-",
                  (item.get("title") or "threat").lower()).strip("-")
    return slug[:48] or "threat"


def target_intel_item(item, project_root, store, today,
                      output_dir=None):
    """Target one HIGH/CRITICAL intel item. Returns the record dict.

    Steps: classify reach, build the simulated entity, run the
    Guardian (full 6-phase cycle, SIMULATED), ask the out-of-the-box
    engine for the best plan, set the incident status to ELIMINATED
    or ALERTED_WITH_EVIDENCE, save the per-threat incident file,
    and record the targeting in store["targeted"] (so a second run
    never re-targets the same threat).
    """
    from simulator.scenarios import Scenario

    reach = classify_reach(item)
    entity, _ = build_threat_entity(item)
    plan = plan_for_threat(entity, item)
    action = recommended_action(item, reach)
    scenario = Scenario(
        "daily-target-%s" % _slug_for(item),
        "Daily target: %s" % (item.get("title") or "")[:120],
        [entity], observations=[])
    guardian = Guardian(
        audit_log=os.path.join(project_root, "aegis.log"))
    if output_dir is None:
        output_dir = os.path.join(project_root, "incidents")
    incident = guardian.run(scenario, output_dir=output_dir,
                            print_timeline=False)

    if reach == STATUS_OUT_OF_REACH:
        incident.status = INCIDENT_ALERTED
        incident.log(
            "TARGET",
            "OUT OF REACH: this threat lives on someone else's system. "
            "AEGIS built an evidence report for the owner instead of "
            "acting on their machines. Status ALERTED_WITH_EVIDENCE.")
    else:
        incident.status = STATUS_ELIMINATED
        incident.log(
            "TARGET",
            "ELIMINATED (simulated): the simulated instance was "
            "isolated and stopped in AEGIS's sandbox. Status ELIMINATED.")
    record = {
        "url": item.get("url", ""),
        "title": item.get("title", ""),
        "source": item.get("source", ""),
        "score": item.get("score", 0),
        "severity": item.get("severity", ""),
        "reach": reach,
        "status": incident.status,
        "incident_id": incident.id,
        "entity_id": entity.id,
        "threat_level": incident.threat_level,
        "threat_score": incident.threat_score,
        "recommended_action": action,
        "plan": plan,
        "targeted_on": today,
        "verify_until": verify_until(today),
        "reappeared_on": None,
    }
    incident.daily_target = record
    incident.save(output_dir)
    store.setdefault("targeted", {})[item.get("url", "")] = record
    return record


def target_intel_items(items, project_root, store, today,
                       output_dir=None):
    """Target every HIGH/CRITICAL item in `items` (in score order).

    Skips URLs already targeted (idempotent) and anything below
    the target bar. Returns the list of NEW records created.
    """
    targeted = store.setdefault("targeted", {})
    records = []
    for item in sorted(items, key=lambda i: (-i.get("score", 0),
                                             i.get("title", ""))):
        if item.get("score", 0) < TARGET_MIN_SCORE:
            continue
        if item.get("url", "") in targeted:
            continue
        records.append(target_intel_item(item, project_root, store,
                                         today, output_dir=output_dir))
    return records


# ---------------------------------------------------------------------------
# Upgrade path: HIGH/CRITICAL items AEGIS has SEEN but never
# TARGETED (for example everything v1.4 read before v1.5 existed).
# Rebuilt from the stored "seen" entries, so the first v1.5 run
# targets the backlog instead of forgetting it.
# ---------------------------------------------------------------------------
def candidates_from_store(store):
    """Seen-but-never-targeted HIGH/CRITICAL items, as item dicts."""
    targeted = store.get("targeted", {})
    out = []
    for url, seen in (store.get("seen") or {}).items():
        if url in targeted:
            continue
        if seen.get("severity") not in ("HIGH", "CRITICAL"):
            continue
        title = seen.get("title", "")
        summary = seen.get("summary", "")
        _, keywords = score_text(title, summary)
        out.append({
            "source": seen.get("source", ""),
            "title": title,
            "url": url,
            "summary": summary,
            "published": seen.get("first_seen", ""),
            "score": seen.get("score", 0),
            "severity": seen.get("severity", ""),
            "matched_keywords": seen.get("matched_keywords") or keywords,
        })
    out.sort(key=lambda i: (-i["score"], i["title"]))
    return out


# ---------------------------------------------------------------------------
# VERIFY (7-day watch): a targeted threat is BACK when a NEW intel
# item hits a blocklist indicator that came from that threat, while
# its verify window is still open. Returns [(targeted_url,
# indicator, new_item), ...] and marks the old record reappeared.
# ---------------------------------------------------------------------------
def check_reappearances(store, blocklist_store, new_items, today=None):
    """Find targeted threats that reappeared in today's new items.

    A targeted threat is BACK when a NEW intel item hits a blocklist
    indicator that came from that threat, while its 7-day verify
    window is still open. Returns [(targeted_url, indicator,
    new_item), ...] and marks the old record reappeared (so it is
    only reported once per reappearance).
    """
    today = today or datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    targeted = store.get("targeted", {})
    # Indicators that came from a targeted threat, still in window.
    by_indicator = {}
    for value, entry in (blocklist_store.get("entries") or {}).items():
        url = entry.get("from_targeted_url")
        if not url or url not in targeted:
            continue
        record = targeted[url]
        if record.get("verify_until") and record["verify_until"] < today:
            continue
        if record.get("reappeared_on"):
            continue
        by_indicator.setdefault(value.lower(), url)
    found = []
    for item in new_items:
        text = "%s\n%s\n%s" % (item.get("title") or "",
                               item.get("summary") or "",
                               item.get("url") or "")
        low = text.lower()
        for value, url in by_indicator.items():
            if value in low:
                targeted[url]["reappeared_on"] = today
                found.append((url, value, item))
                break
    return found
