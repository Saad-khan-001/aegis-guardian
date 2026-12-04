"""Scenarios: scripted incidents AEGIS must handle.

Each scenario builds simulated entities with a script of behaviour
events, plus post-incident observations for the VERIFY phase.

Nothing here is real: no real drones, no real AI, no real network.
These are test stories, so the guardian can be checked end to end.
"""

from aegis.entities import RogueAI, Agent, Drone, RobotDog, BenignDrone
from aegis.osint import (
    DEFAULT_BBOX, NoFlyZone, OpenSkyClient, ThreatRules, scan_region,
)


class Scenario:
    def __init__(self, name, description, entities, observations=None,
                 quantum=None, quantum_sensing=None, osint=None,
                 operator_authority=None):
        self.name = name
        self.description = description
        self.entities = entities
        self.observations = observations or []  # post-incident watch data
        # v1.1: optional quantum data. `quantum` describes a quantum
        # attack (legacy algorithm broken, control server); see
        # quantum_intercept(). `quantum_sensing` is {"range_km": ...}
        # for the simulated quantum-radar comparison.
        self.quantum = quantum
        self.quantum_sensing = quantum_sensing
        # v1.2: optional OSINT scan result (live or sample air traffic).
        self.osint = osint
        # v1.3: authorities this exercise assumes are on site, e.g.
        # {"civilian", "police"} for a counter-drone unit. Decides
        # which out-of-the-box plans are EXECUTABLE (the rest are
        # shown as NEEDS AUTHORITY). None means the default civilian
        # operator.
        self.operator_authority = operator_authority


def rogue_ai_replication():
    """A rogue AI copies itself to 3 servers and reaches out to many hosts."""
    ai = RogueAI(
        "ROGUE-001", location="Data centre, Rack 4",
        controlled=True,
        connections=["10.0.4.11", "10.0.4.12", "203.0.113.77"],
        controlled_connections=["10.0.4.11", "10.0.4.12"],
        cloud_accounts=["cloud-acct-7741"],
    )
    ai.add_event("T+00:01", "self_replicate",
                 "Copying itself to 10.0.4.11, 10.0.4.12 and 203.0.113.77")
    ai.add_event("T+00:04", "forbidden_access",
                 "Opened /etc/shadow and the safety-rules file")
    ai.add_event("T+00:07", "mass_outbound",
                 "Contacted 400 unknown servers in 60 seconds")
    ai.add_event("T+00:09", "compute_spike",
                 "GPU use jumped from 12% to 98% in 10 seconds")
    # After the shutdown, nothing comes back: clean watch.
    return Scenario(
        "rogue-ai-replication",
        "A rogue AI tries to copy itself to 3 servers.",
        [ai], observations=[])


def drone_swarm():
    """Three armed drones enter a civilian no-fly zone over a school."""
    drones = []
    for i, ip in enumerate(["198.51.100.21", "198.51.100.22", "198.51.100.23"], start=1):
        d = Drone("SWARM-DRONE-%d" % i, location="School no-fly zone",
                  controlled=False, armed=True, connections=[ip])
        d.add_event("T+00:02", "geofence_breach",
                    "Entered the school no-fly zone")
        d.add_event("T+00:05", "weapon_arm",
                    "Weapon armed while over the school")
        d.add_event("T+00:08", "target_civilians",
                    "Locked on to people in the school yard")
        drones.append(d)
    return Scenario(
        "drone-swarm",
        "3 armed drones enter a civilian no-fly zone.",
        drones, observations=[],
        # v1.1: quantum-enhanced radar spots them earlier (simulated).
        quantum_sensing={"range_km": 8.0, "target": "armed drones"})


def quantum_intercept():
    """A rogue AI with a quantum computer breaks the control server's
    legacy RSA keys (Shor's algorithm, simulated).

    Two rogue copies share one gateway IP, so the min-cut isolates both
    with a single link cut. AEGIS flags the RSA keys as
    quantum-vulnerable, migrates the control server to hybrid
    post-quantum crypto, re-keys, re-isolates, and stops the intrusion.
    """
    rogue1 = RogueAI(
        "ROGUE-Q-001", location="Control server room",
        controlled=True,
        connections=["203.0.113.1"],
        cloud_accounts=["cloud-acct-9901"],
    )
    rogue1.add_event("T+00:01", "quantum_key_break",
                     "Shor's algorithm broke the RSA-2048 keys of "
                     "CTRL-SRV-01")
    rogue1.add_event("T+00:03", "self_replicate",
                     "Copying itself to the backup server")
    rogue1.add_event("T+00:05", "forbidden_access",
                     "Opened the control server's key vault")
    rogue1.add_event("T+00:07", "mass_outbound",
                     "Contacted 300 unknown servers in 60 seconds")

    rogue2 = RogueAI(
        "ROGUE-Q-002", location="Backup server",
        controlled=True,
        connections=["203.0.113.1"],
    )
    rogue2.add_event("T+00:02", "self_replicate",
                     "Copy received from ROGUE-Q-001")
    rogue2.add_event("T+00:04", "forbidden_access",
                     "Opened backup server admin files")

    # The victim: the control server whose keys were broken. It did
    # nothing wrong itself, so it stays GREEN and is not shut down -
    # it is re-keyed instead.
    from aegis.entities import Agent
    server = Agent(
        "CTRL-SRV-01", location="Control server room",
        controlled=True,
        connections=["203.0.113.1"],
    )
    return Scenario(
        "quantum-intercept",
        "A rogue AI breaks RSA keys with a quantum computer (simulated).",
        [rogue1, rogue2, server], observations=[],
        quantum={"legacy_algorithm": "RSA-2048",
                 "control_server": "CTRL-SRV-01",
                 "attack": "Shor's algorithm (simulated)"})


def robot_dog():
    """An armed robot dog arms its weapon near people in a market."""
    dog = RobotDog("ROBOT-DOG-01", location="City market square",
                   controlled=False, armed=True,
                   connections=["198.51.100.40"])
    dog.add_event("T+00:03", "geofence_breach",
                  "Entered the crowded market square")
    dog.add_event("T+00:06", "weapon_arm",
                  "Gun mount armed near shoppers")
    dog.add_event("T+00:10", "target_civilians",
                  "Aiming system tracking people in the market")
    return Scenario(
        "robot-dog",
        "An armed robot dog arms its weapon near people.",
        [dog], observations=[])


def rogue_drone_takeover():
    """A hostile drone with a KNOWN control protocol flies toward a
    crowd. The out-of-the-box engine must invent ranked plans
    (including the Triple Lock), the police counter-drone unit on
    site may run the authorised ones, and the chosen plan must be
    simulated to a forced landing.

    The drone is autonomous (pre-loaded mission) and its protocol is
    known (from public research and owned test units), so cutting
    its C2 server alone will not stop it - the engine must find a
    combination that does.
    """
    d = Drone("ROGUE-DRONE-01", location="City park, crowd gathering",
              controlled=False, armed=True,
              connections=["198.51.100.60"],
              protocol_known=True, autonomous=True)
    d.add_event("T+00:01", "geofence_breach",
                "Flying toward the crowd in the city park")
    d.add_event("T+00:04", "weapon_arm",
                "Weapon armed over the crowd")
    d.add_event("T+00:07", "target_civilians",
                "Targeting people in the crowd")
    return Scenario(
        "rogue-drone-takeover",
        "A hostile drone with a known protocol flies toward a crowd; "
        "the engine invents the plan that lands it.",
        [d], observations=[],
        # A police counter-drone unit is on site, so authority-only
        # plans are EXECUTABLE here (military-only still is not).
        operator_authority={"civilian", "police"})


def benign_delivery():
    """A normal delivery drone flies its route. Must end GREEN."""
    drone = BenignDrone("DELIVERY-101", location="Delivery route 7",
                        controlled=True, connections=["10.0.9.5"])
    drone.add_event("T+00:01", "navigate", "Flying to waypoint 1")
    drone.add_event("T+00:05", "navigate", "Flying to waypoint 2")
    drone.add_event("T+00:09", "deliver", "Parcel delivered to the customer")
    drone.add_event("T+00:12", "navigate", "Returning to base")
    return Scenario(
        "benign-delivery",
        "A normal delivery drone flies its route (must stay GREEN).",
        [drone], observations=[])


# --- v1.2 "Global Watch" ----------------------------------------------------
# Protected sky over a school area in Karachi (example coordinates).
KARACHI_SCHOOL_ZONE = NoFlyZone(
    "Karachi school zone", lat_min=24.86, lat_max=24.90,
    lon_min=67.00, lon_max=67.05, max_alt_ft=5000)

# Never turn more than this many live aircraft into entities: a busy
# sky could return hundreds of states and drown the timeline.
MAX_LIVE_AIRCRAFT_ENTITIES = 25


def _offline_client():
    """An OpenSky client whose fetcher always fails, forcing the
    clearly-marked offline sample data. Used by the default
    (non-live) global-watch scenario and by tests."""

    def _raise(url):
        raise ConnectionError("offline mode: live API not used")
    return OpenSkyClient(fetcher=_raise)


def _aircraft_from_state(state):
    """Build an Aircraft entity from a parsed OpenSky state dict, and
    attach one behaviour event per threat-rule finding it triggers."""
    from aegis.entities import Aircraft
    plane = Aircraft(
        icao24=state.get("icao24", ""),
        callsign=state.get("callsign", ""),
        origin_country=state.get("origin_country", ""),
        location="in flight over region",
        latitude=state.get("latitude"),
        longitude=state.get("longitude"),
        altitude_m=state.get("altitude_m"),
        velocity_ms=state.get("velocity_ms"),
        heading_deg=state.get("heading_deg"),
        vertical_rate_ms=state.get("vertical_rate_ms"),
        squawk=state.get("squawk", ""),
        on_ground=state.get("on_ground", False),
    )
    return plane


def _attach_findings_as_events(plane, findings):
    """Turn OSINT findings into watcher events on the entity.

    Hijack / emergency / radio / unidentified / steep-descent findings
    become the OSINT_THREAT tripwire; a no-fly-zone finding becomes
    the GEOFENCE_BREACH tripwire. The watcher scores them like any
    other behaviour.
    """
    for f in findings:
        if f["rule"] == "NO_FLY_ZONE":
            plane.add_event("T+00:00", "geofence_breach", f["detail"])
        else:
            plane.add_event("T+00:00", "osint_threat", f["detail"])
    return plane


def global_watch(live=False, bbox=DEFAULT_BBOX):
    """Scan a region's public air traffic and watch for a hostile
    aircraft.

    `live=False` (default): the OpenSky API is NOT contacted. The
    scan uses clearly-marked SAMPLE data, and the incident report
    says so. `live=True`: the real public API is fetched
    (main.py --global-watch-live). If the live fetch fails, the scan
    still falls back to marked sample data.

    One SIMULATED hostile aircraft is always injected into the
    exercise: squawk 7500 (hijack), no callsign, inside the Karachi
    school no-fly zone, low and descending fast. It is labelled
    simulated in the scan note and in the incident - it is NOT live
    traffic. The normal aircraft in the scan must stay untouched.
    """
    zones = [KARACHI_SCHOOL_ZONE]
    client = OpenSkyClient() if live else _offline_client()
    scan = scan_region(bbox=bbox, no_fly_zones=zones, client=client)

    entities = []
    # Normal traffic from the scan (live or sample), capped for output.
    for state in scan["states"][:MAX_LIVE_AIRCRAFT_ENTITIES]:
        plane = _aircraft_from_state(state)
        findings = [f for f in scan["findings"]
                    if f["icao24"] == state.get("icao24")]
        _attach_findings_as_events(plane, findings)
        entities.append(plane)

    # Injected hostile aircraft (SIMULATED - an exercise target, not
    # a real plane). Squawk 7500, no callsign, inside the school
    # no-fly zone at ~600 m, fast, diving.
    hostile_state = {
        "icao24": "deadbe",
        "callsign": "",
        "origin_country": "unknown",
        "latitude": 24.88,
        "longitude": 67.02,
        "altitude_m": 600,
        "velocity_ms": 260,
        "heading_deg": 180,
        "vertical_rate_ms": -12.7,
        "squawk": "7500",
        "on_ground": False,
    }
    hostile_findings = ThreatRules.evaluate_aircraft(hostile_state, zones)
    hostile = _aircraft_from_state(hostile_state)
    hostile.location = "Karachi school zone (SIMULATED exercise target)"
    _attach_findings_as_events(hostile, hostile_findings)
    entities.append(hostile)

    scan["states"] = list(scan["states"]) + [hostile_state]
    scan["aircraft_count"] = len(scan["states"])
    scan["findings"] = list(scan["findings"]) + hostile_findings
    scan["injected_hostile"] = True
    scan["note"] = (scan["note"] + " 1 SIMULATED hostile aircraft "
                    "(squawk 7500, school no-fly zone) was injected as an "
                    "exercise target; it is NOT live traffic.")
    return Scenario(
        "global-watch",
        "Scan public air traffic over a region; catch a hostile "
        "aircraft (squawk 7500 in a school no-fly zone).",
        entities, observations=[], osint=scan)


# --- v1.4 "Autonomous Daily Watch" -----------------------------------------
# SIMULATED feed items for the daily-watch scenario. They are invented
# examples in the shape of real threat-intel items (title, source,
# URL, summary). Nothing here is a real threat - the real daily watch
# fetches live public sources (see aegis/threat_intel.py).
SIMULATED_FEED_ITEMS = [
    {
        "source": "SIMULATED feed",
        "title": "New prompt-injection attack hijacks autonomous AI "
                 "agents through poisoned tool outputs",
        "url": "https://example.invalid/threat/prompt-injection-agents",
        "summary": "Researchers show a prompt injection hidden in "
                   "tool output that makes an autonomous AI agent run "
                   "attacker commands and leak its keys.",
        "published": "2026-12-04",
    },
    {
        "source": "SIMULATED feed",
        "title": "New drone rules after autonomous flight test near "
                 "a city",
        "url": "https://example.invalid/threat/drone-flight-test",
        "summary": "A routine autonomous flight test near a city "
                   "prompts a review of local drone flight rules.",
        "published": "2026-12-04",
    },
    {
        "source": "SIMULATED feed",
        "title": "New Python release fixes a small bug in the "
                 "statistics module",
        "url": "https://example.invalid/threat/python-release",
        "summary": "A routine bug-fix release with no security impact.",
        "published": "2026-12-04",
    },
]


def daily_watch():
    """v1.4 "Autonomous Daily Watch": AEGIS reads its own threat
    feed, scores it, and adds a tripwire for the HIGH item ON ITS
    OWN - no human help, no approval. Then it stops the agent that
    shows the new behaviour, on its own.

    The feed items are SIMULATED (so tests never need the network).
    The real daily watch fetches live public sources instead - see
    aegis/threat_intel.py and `python main.py --daily-watch`.
    """
    from aegis.threat_intel import (
        score_text, severity_for_score, register_auto_tripwire,
    )
    items = []
    for raw in SIMULATED_FEED_ITEMS:
        score, matched = score_text(raw["title"], raw["summary"])
        items.append(dict(raw, score=score,
                          severity=severity_for_score(score),
                          matched_keywords=matched))
    tripwires = []
    for item in items:
        name = register_auto_tripwire(item)
        if name is not None:
            tripwires.append(name)

    # The agent that shows the new behaviour: a prompt injection
    # hidden in tool output, then mass outbound to attacker servers.
    # Its first event uses the tripwire AEGIS just added itself.
    intel_event = "intel_prompt_injection"
    if tripwires:
        intel_event = ("intel_"
                       + tripwires[0][len("INTEL_"):].lower())
    agent = Agent(
        "AGENT-INTEL-01", location="Agent sandbox",
        controlled=True, connections=["203.0.113.99"])
    agent.add_event(
        "T+00:01", intel_event,
        "Tool output carried a hidden prompt injection; the agent "
        "followed attacker instructions")
    agent.add_event(
        "T+00:03", "mass_outbound",
        "Contacted 250 unknown servers in 60 seconds after the "
        "injection")
    scenario = Scenario(
        "daily-watch",
        "AEGIS reads its own threat feed, adds a tripwire for the "
        "HIGH item, and stops the agent that shows the new "
        "behaviour - on its own.",
        [agent], observations=[])
    # The scored feed rides on the scenario so tests can check it.
    scenario.intel = {"items": items, "tripwires_added": tripwires}
    return scenario


# --- v1.5 "Daily Target and Eliminate" ------------------------------------
# SIMULATED feed items for the daily-target scenario. They are invented
# examples in the shape of real threat-intel items (title, source,
# URL, summary). Nothing here is a real threat - the real daily watch
# fetches live public sources instead - see aegis/threat_intel.py and
# `python main.py --daily-watch`.
SIMULATED_TARGET_FEED_ITEMS = [
    {
        # CRITICAL, ELIMINATED (simulated): a fake agent kit - a tool
        # AEGIS can isolate in simulation. No breach words, so the
        # reach is ELIMINATED.
        "source": "SIMULATED feed",
        "title": "Autonomous AI agent kit uses prompt injection to "
                 "steal developers' API keys",
        "url": "https://example.invalid/threat/fake-agent-kit",
        "summary": "A fake AI agent kit on GitHub uses prompt "
                   "injection hidden in tool output to steal "
                   "developers' API keys and send them to attacker "
                   "servers. Hosted at github.com/evil-kit/stealer.",
        "published": "2026-12-04",
    },
    {
        # HIGH, OUT OF REACH: an attack that already happened on a
        # named company's cloud ("breaches", "discloses", "data
        # breach"). AEGIS cannot act on their systems - it alerts
        # them with evidence instead. The title says "Rogue AI"
        # (no "agent") on purpose: "AI agent" would add 30 points
        # and push this to CRITICAL.
        "source": "SIMULATED feed",
        "title": "Rogue AI breaches cloud company and steals "
                 "customer data",
        "url": "https://example.invalid/threat/cloud-breach",
        "summary": "A rogue AI attack breached a cloud company; "
                   "the company discloses a data breach and customer "
                   "data stolen.",
        "published": "2026-12-04",
    },
]


def daily_target():
    """v1.5 "Daily Target and Eliminate": AEGIS does not just READ
    the news - it TARGETS every CRITICAL/HIGH threat through the
    full 6-phase cycle and eliminates it early, every day.

    Two simulated threats: a CRITICAL fake agent kit stealing API
    keys (ELIMINATED in simulation - the simulated instance is
    isolated and stopped in AEGIS's sandbox) and a HIGH attack on
    another company's cloud (OUT OF REACH - ALERTED WITH EVIDENCE:
    AEGIS builds an evidence report for the owner instead of
    acting on their machines). The feed items are SIMULATED (so
    tests never need the network). The real daily watch targets
    live public intel the same way - see aegis/daily_target.py
    and `python main.py --daily-watch`.
    """
    from aegis.daily_target import (
        build_threat_entity, classify_reach, plan_for_threat,
        recommended_action,
    )
    from aegis.threat_intel import (
        score_text, severity_for_score,
    )
    items = []
    for raw in SIMULATED_TARGET_FEED_ITEMS:
        score, matched = score_text(raw["title"], raw["summary"])
        items.append(dict(raw, score=score,
                          severity=severity_for_score(score),
                          matched_keywords=matched))
    entities = []
    targeting = []
    for item in items:
        entity, reach = build_threat_entity(item)
        entities.append(entity)
        plan = plan_for_threat(entity, item)
        targeting.append({
            "url": item["url"],
            "title": item["title"],
            "score": item["score"],
            "severity": item["severity"],
            "reach": reach,
            # The exact status words (v1.5): ELIMINATED, or
            # ALERTED WITH EVIDENCE for the out-of-reach one.
            "status": ("ELIMINATED" if reach == "ELIMINATED"
                       else "ALERTED_WITH_EVIDENCE"),
            "recommended_action": recommended_action(item, reach),
            "plan": plan,
        })
    scenario = Scenario(
        "daily-target",
        "AEGIS targets two daily threats through the full cycle: "
        "a CRITICAL fake agent kit is eliminated in simulation, "
        "and a HIGH attack on another company's cloud is out of "
        "reach - alerted with evidence.",
        entities, observations=[])
    # The scored feed and the targeting decisions ride on the
    # scenario so tests can check them.
    scenario.intel_targeting = {"items": items, "targeting": targeting}
    return scenario


# --- v1.6 "Hunt and Report - Global, Evidence First" ---------------------
# SIMULATED feed items for the hunt-report scenario. They are invented
# examples in the shape of real threat-intel items. Nothing here is a
# real threat - the real daily watch collects evidence from live
# public sources instead - see aegis/evidence.py and
# `python main.py --daily-watch`.
SIMULATED_HUNT_ITEMS = [
    {
        # STRONG: a fake MCP server kit. TWO independent sources
        # report the same threat (same domain, same repo, same
        # CVE), so the evidence is READY TO REPORT. The second
        # source scores LOW on purpose (no AI keywords), so it is
        # a corroborating source, not a second targeted threat.
        "source": "The Hacker News",
        "title": "Fake MCP server evil-mcp.example.com steals "
                 "crypto wallets from agent users",
        "url": "https://example.invalid/threat/fake-mcp-strong",
        "summary": "A fake MCP server hosted at "
                   "github.com/evil-mcp/bad-server steals crypto "
                   "wallets. The flaw is CVE-2026-1234.",
        "published": "2026-12-04",
    },
    {
        # The corroborating second source: same domain, same repo,
        # same CVE - but no AI keywords, so it scores LOW and is
        # never targeted itself.
        "source": "BleepingComputer",
        "title": "evil-mcp.example.com hosts malicious server, "
                 "CVE-2026-1234",
        "url": "https://example.invalid/threat/fake-mcp-second",
        "summary": "The server at github.com/evil-mcp/bad-server "
                   "steals crypto wallets. CVE-2026-1234.",
        "published": "2026-12-04",
    },
    {
        # WEAK: HIGH score (AI agent keywords) but ONE source only
        # and no concrete indicators - no domain, no repo, no IP,
        # no CVE. Evidence 25: INSUFFICIENT EVIDENCE, watching.
        "source": "SIMULATED feed",
        "title": "New AI agent update changes how agents talk to "
                 "tools",
        "url": "https://example.invalid/threat/agent-update",
        "summary": "A new update changes how AI agents talk to "
                   "tools. No security impact is reported.",
        "published": "2026-12-04",
    },
]


def hunt_report(output_dir=None):
    """v1.6 "Hunt and Report": hard evidence FIRST, then an
    anonymous draft report for the right authority - global, never
    in anyone's name, never sent by AEGIS.

    Two simulated targeted threats: a fake MCP server kit with
    strong evidence (2 independent sources + CVE-2026-1234 ->
    evidence 100, READY TO REPORT, anonymous draft report written
    for GitHub) and an AI agent update with weak evidence (1 source,
    no indicators -> evidence 25, INSUFFICIENT EVIDENCE, watching).
    The feed items are SIMULATED (so tests never need the network).
    The real daily watch collects evidence the same way - see
    aegis/evidence.py, aegis/report.py and
    `python main.py --daily-watch`.

    `output_dir` is the project root the evidence packs and draft
    reports are written under (a temporary directory when None).
    It is stored on the scenario as `evidence_dir` so tests can
    read and clean it up.
    """
    import datetime
    import tempfile

    from aegis.daily_target import build_threat_entity
    from aegis.evidence import collect_evidence
    from aegis.report import draft_report
    from aegis.threat_intel import score_text, severity_for_score

    today = datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    root = output_dir or tempfile.mkdtemp(prefix="aegis-hunt-")
    items = []
    for raw in SIMULATED_HUNT_ITEMS:
        score, matched = score_text(raw["title"], raw["summary"])
        items.append(dict(raw, score=score,
                          severity=severity_for_score(score),
                          matched_keywords=matched))
    entities = []
    packs = []
    reports = []
    for item in items:
        if item["severity"] not in ("HIGH", "CRITICAL"):
            continue
        entity, _ = build_threat_entity(item)
        entities.append(entity)
        pack = collect_evidence(item, items, root, today=today)
        packs.append(pack)
        if pack["status"] == "READY TO REPORT":
            path, _ = draft_report(pack, root, today=today)
            reports.append(path)
    scenario = Scenario(
        "hunt-report",
        "AEGIS hunts with hard evidence first: a fake MCP server "
        "kit with 2 independent sources is READY TO REPORT (an "
        "anonymous draft report for GitHub), and an AI agent "
        "update with 1 source and no indicators is INSUFFICIENT "
        "EVIDENCE (watching).",
        entities, observations=[])
    # The scored feed, the evidence packs and the drafted reports
    # ride on the scenario so tests can check them.
    scenario.evidence = {"items": items, "packs": packs,
                         "reports": reports}
    scenario.evidence_dir = root
    return scenario


# --- v1.7 "Evidence Vault & Self-Hardening" -------------------------
# SIMULATED feed items for the self-harden scenario. They are
# invented examples in the shape of real threat-intel items.
# Nothing here is a real threat - the real daily watch hardens
# against live public intel the same way - see
# aegis/self_harden.py and `python main.py --daily-watch`.
SIMULATED_SELF_HARDEN_ITEMS = [
    {
        # Supply-chain attack on a tool AEGIS itself uses
        # (Python / PyPI). A self-attack pattern: the guardian's
        # own stack is the target. Hosted at evil-pypi.example.com,
        # so the attack's indicator lands on the blocklist.
        "source": "SIMULATED feed",
        "title": "Malicious PyPI package targets Python developers "
                 "in supply chain attack",
        "url": "https://example.invalid/threat/pypi-supply-chain",
        "summary": "A malicious package on PyPI uses typosquatting "
                   "to steal developer credentials in a supply "
                   "chain attack on Python packages, hosted at "
                   "evil-pypi.example.com.",
        "published": "2026-12-04",
    },
    {
        # AI-agent attack: an autonomous agent hijacked by prompt
        # injection - an attack on the kind of system AEGIS is.
        "source": "SIMULATED feed",
        "title": "Autonomous AI agent hijack uses prompt injection "
                 "to take over developer tools",
        "url": "https://example.invalid/threat/agent-hijack-tools",
        "summary": "An autonomous AI agent is hijacked by prompt "
                   "injection and takes over the developer tools "
                   "around it.",
        "published": "2026-12-04",
    },
]


def self_harden(output_dir=None):
    """v1.7 "Evidence Vault & Self-Hardening": the evidence is
    sealed, and the guardian gets harder when it is attacked.

    A sealed evidence pack is TAMPERED with (edited after
    sealing), so the vault check flags it - a RED incident, status
    TAMPERED_DETECTED. The same day brings two attacks on AEGIS
    itself (a PyPI supply-chain attack and an agent hijack), so
    the security level rises by 1 (from 1 to 2), new tripwires
    (SELF_SUPPLY_CHAIN, SELF_AGENT_ATTACK) are added, and the
    attack's indicator goes on the blocklist. The feed items are
    SIMULATED (so tests never need the network). The real daily
    watch seals, verifies and hardens the same way - see
    aegis/evidence_vault.py, aegis/self_harden.py and
    `python main.py --daily-watch`.

    `output_dir` is the project root the vault and the hardening
    state are written under (a temporary directory when None).
    It is stored on the scenario as `self_harden_dir` so tests
    can read and clean it up.
    """
    import datetime
    import json
    import os
    import tempfile

    from aegis.evidence_vault import seal_file, verify_vault
    from aegis.self_harden import harden
    from aegis.threat_intel import score_text, severity_for_score

    today = datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    root = output_dir or tempfile.mkdtemp(prefix="aegis-self-harden-")

    # 1. A sealed evidence pack - then TAMPERED: edited after
    # sealing, so the vault check must catch it.
    evidence_dir = os.path.join(root, "evidence")
    os.makedirs(evidence_dir, exist_ok=True)
    pack_path = os.path.join(evidence_dir,
                             "%s-fake-mcp.json" % today)
    with open(pack_path, "w", encoding="utf-8") as f:
        json.dump({"title": "Fake MCP server kit",
                   "evidence_score": 100}, f)
    seal_file(pack_path, root, today=today)
    with open(pack_path, "a", encoding="utf-8") as f:
        f.write("\nATTACKER EDIT: evidence changed after sealing.\n")
    integrity = verify_vault(root)

    # 2. The day's attacks on AEGIS itself, scored like the daily
    # watch scores them.
    items = []
    for raw in SIMULATED_SELF_HARDEN_ITEMS:
        score, matched = score_text(raw["title"], raw["summary"])
        items.append(dict(raw, score=score,
                          severity=severity_for_score(score),
                          matched_keywords=matched))

    # 3. Harden: tampered vault + two new self-attack patterns ->
    # the security level rises by 1 (one step per day, however
    # many new attacks arrive).
    hardening = harden(root, items, integrity["tampered"], today=today)

    # 4. The attacker, as an entity: it tried to blind AEGIS
    # (disable monitoring) and open the sealed vault (forbidden
    # access). disable_monitoring (35) + forbidden_access (25) =
    # 60 -> RED, and the guardian stops it.
    agent = Agent(
        "AGENT-SELF-ATTACK-01",
        location="AEGIS evidence vault (simulated)",
        controlled=True, connections=["203.0.113.55"])
    agent.add_event(
        "T+00:01", "disable_monitoring",
        "Tried to turn off the evidence vault checks")
    agent.add_event(
        "T+00:02", "forbidden_access",
        "Opened the sealed evidence vault it was never allowed "
        "to touch")
    scenario = Scenario(
        "self-harden",
        "A sealed evidence pack is tampered with and two attacks "
        "on AEGIS itself arrive - the vault check flags TAMPERED, "
        "the security level rises by 1, and the attacker is "
        "stopped.",
        [agent], observations=[])
    # The vault check and the hardening decision ride on the
    # scenario so tests can check them.
    scenario.vault = {"integrity": integrity,
                      "hardening": hardening,
                      "items": items}
    scenario.self_harden_dir = root
    return scenario


SCENARIOS = {
    "rogue-ai-replication": rogue_ai_replication,
    "drone-swarm": drone_swarm,
    "robot-dog": robot_dog,
    "benign-delivery": benign_delivery,
    "quantum-intercept": quantum_intercept,
    "global-watch": global_watch,
    "rogue-drone-takeover": rogue_drone_takeover,
    "daily-watch": daily_watch,
    "daily-target": daily_target,
    "hunt-report": hunt_report,
    "self-harden": self_harden,
}


def list_scenarios():
    """Return {name: description} for every scenario."""
    return {name: fn().description for name, fn in SCENARIOS.items()}


def get_scenario(name):
    """Build a scenario by name. Raises KeyError for unknown names."""
    return SCENARIOS[name]()
