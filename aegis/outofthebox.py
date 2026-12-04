"""The Out-of-the-Box Engine (v1.3): invents neutralisation plans.

The user's question: what is the point if AEGIS cannot shoot things
down? The answer is built into this module:

- For CYBER threats (rogue AI, agents) isolation IS elimination.
  Cut them off and they cannot spread, copy, or act. The STOP phase
  already does that.
- For PHYSICAL threats (drones, robot dogs) AEGIS is the BRAIN, not
  the hands. The brain finds HOW to stop the machine - which radio
  technique, which failsafe, which authority to call - and the HANDS
  are the authorised operators and licensed systems that carry the
  plan out. This module is the brain.

Everything here is SIMULATION ONLY. AEGIS never transmits a radio
signal, never sends code to a real machine, and never touches a real
drone or robot. Real RF action (jamming, spoofing, protocol
commands) needs licensed transmitters (for example a software-defined
radio) AND legal authority. Doing it as a civilian is illegal in
most countries, including Pakistan - that is a FACT, and legality
stays written on every primitive and every plan as a label.

v1.4: the legality gate no longer BLOCKS anything. Plans are chosen
and simulated on their own, without waiting for a human or for
authority. The gate survives only as a factual label
(`legality_gate()` still answers what a plan's legality is and who
may run it in the real world), so the report still shows which
steps would need legal authority in real life. The label is a fact,
not a gate.

No real exploit code lives here: the protocol-takeover primitive
describes sending a documented land/return-home command on a known
protocol (learned from public research and owned test units). It
contains no protocol frames, no keys, and no code that talks to a
real drone.

Self-Reliance Principle: every primitive carries an "actor" - SELF
(AEGIS can do it alone: cyber isolation, key revocation, alerts,
warnings, triggering automated defences it controls) or BORROWED
(needs authorities, a human operator, or outside hardware). The
planner prefers SELF plans when they can solve the threat (a small
score bonus), because a person without hands does not ask others
for help with every task - he finds ways to do the work himself.
AEGIS does everything it can by itself first, and only borrows
hands for what it truly cannot do.
"""

import itertools

# ---------------------------------------------------------------------------
# Legality
# ---------------------------------------------------------------------------
LEGALITY_CIVILIAN = "CIVILIAN_LEGAL"
LEGALITY_AUTHORITY = "AUTHORITY_ONLY"
LEGALITY_MILITARY = "MILITARY_ONLY"

# Score penalty for each legality class (higher = harder to justify).
LEGALITY_PENALTY = {
    LEGALITY_CIVILIAN: 0,
    LEGALITY_AUTHORITY: 25,
    LEGALITY_MILITARY: 50,
}

# Which operator authority each class needs. An empty set means anyone.
AUTHORITY_REQUIRED = {
    LEGALITY_CIVILIAN: set(),
    LEGALITY_AUTHORITY: {"police", "military", "aviation_authority",
                         "licensed_counter_drone_operator"},
    LEGALITY_MILITARY: {"military"},
}

LEGAlITY_LABEL = {
    LEGALITY_CIVILIAN: "civilian-legal",
    LEGALITY_AUTHORITY: "authority-only",
    LEGALITY_MILITARY: "military-only",
}

# Kinds the engine plans for. Cyber kinds (rogue_ai, agent) are not
# planned here: for them isolation IS the elimination (STOP phase).
PHYSICAL_KINDS = ("drone", "robot_dog", "aircraft")

# Kinds that must never get a plan (harmless by definition).
BENIGN_KINDS = ("benign_drone",)

# ---------------------------------------------------------------------------
# Neutralisation primitives - real, documented defensive techniques.
# effectiveness / collateral_risk / feasibility are 0-100 starting
# values for the planner (from public counter-drone knowledge, not
# from a live test). sim_seconds: how long the technique takes to
# bite in simulation. weak_vs_autonomous: the technique is much
# weaker when the machine flies a pre-loaded mission without a link.
# ---------------------------------------------------------------------------
PRIMITIVES = [
    {
        "id": "control_link_jamming",
        "actor": "BORROWED",
        "name": "Control-link jamming (RF)",
        "description": "Flood the radio frequency the drone uses to "
                       "hear its operator. The drone loses its link "
                       "and its own failsafe makes it land or fly "
                       "home. This is radio interference: a civilian "
                       "doing it is illegal in most countries, "
                       "including Pakistan.",
        "targets": ["drone", "robot_dog"],
        "requirements": ["licensed RF transmitter (software-defined radio)",
                         "police / licensed counter-drone authority",
                         "knowledge of the drone's command frequency"],
        "legality": LEGALITY_AUTHORITY,
        "effectiveness": 75,
        "collateral_risk": 20,
        "feasibility": 70,
        "sim_seconds": 2,
        "simulated_effect": "command link jammed; drone lost its operator",
        "risks": ["may block other nearby radios (Wi-Fi, emergency radios)",
                  "drone may fly home instead of landing, crossing other areas"],
    },
    {
        "id": "gnss_spoofing",
        "actor": "BORROWED",
        "name": "GNSS spoofing",
        "description": "Broadcast fake GPS signals so the drone "
                       "believes it is somewhere else. Its own "
                       "geofence or return-home then sends it away or "
                       "forces it to land. Civilian spoofing is illegal "
                       "in most countries, including Pakistan.",
        "targets": ["drone"],
        "requirements": ["licensed GNSS spoofer",
                         "police / licensed counter-drone authority"],
        "legality": LEGALITY_AUTHORITY,
        "effectiveness": 70,
        "collateral_risk": 30,
        "feasibility": 55,
        "sim_seconds": 15,
        "simulated_effect": "fake GPS accepted; drone believes it is "
                            "outside its allowed area",
        "risks": ["fake GPS can confuse other aircraft and phones nearby",
                  "a confused drone may fly unpredictably"],
    },
    {
        "id": "protocol_takeover",
        "actor": "BORROWED",
        "name": "Protocol takeover",
        "description": "Speak the drone's own control language and "
                       "send it a command it understands: land now, "
                       "or return home. Needs the protocol to be "
                       "known - learned from public research and from "
                       "test units we own, never by attacking a real "
                       "drone. No protocol frames or keys are stored "
                       "here.",
        "targets": ["drone", "robot_dog"],
        "requirements": ["knowledge of the drone's control protocol "
                         "(public research and owned test units)",
                         "police / licensed counter-drone authority",
                         "a radio that speaks that protocol"],
        "legality": LEGALITY_AUTHORITY,
        "effectiveness": 85,
        "collateral_risk": 15,
        "feasibility": 40,
        "sim_seconds": 8,
        "simulated_effect": "land command accepted on the drone's own protocol",
        "risks": ["wrong protocol version can be ignored by the drone",
                  "sending commands to a machine you do not own needs authority"],
        "needs_protocol": True,
    },
    {
        "id": "c2_isolation",
        "actor": "SELF",
        "name": "C2 server isolation",
        "description": "Cut the operator's command-and-control server "
                       "off at the network: block its address on "
                       "networks we control and ask the hosting "
                       "provider to take it down. No attack, no "
                       "hacking - just our own firewall and a legal "
                       "request.",
        "targets": ["drone", "robot_dog", "rogue_ai", "agent"],
        "requirements": ["access to our own firewall",
                         "or a takedown request to the hosting provider"],
        "legality": LEGALITY_CIVILIAN,
        "effectiveness": 55,
        "collateral_risk": 5,
        "feasibility": 80,
        "sim_seconds": 5,
        "simulated_effect": "C2 server blocked on our firewall; takedown "
                            "requested from the host",
        "risks": ["drone may keep flying its loaded mission without a link",
                  "takedown request can take hours"],
        "weak_vs_autonomous": True,
    },
    {
        "id": "failsafe_triggering",
        "actor": "BORROWED",
        "name": "Failsafe triggering",
        "description": "Use the machine's own documented safety rules "
                       "against it: create the exact condition its "
                       "manual says means 'land now' (for example a "
                       "clean lost-link state ordered by the "
                       "authorities). The machine lands itself.",
        "targets": ["drone", "robot_dog"],
        "requirements": ["knowledge of the machine's documented failsafe behaviour",
                         "police / licensed counter-drone authority"],
        "legality": LEGALITY_AUTHORITY,
        "effectiveness": 65,
        "collateral_risk": 10,
        "feasibility": 60,
        "sim_seconds": 10,
        "simulated_effect": "failsafe condition met; machine started its "
                            "emergency landing",
        "risks": ["failsafe may be return-home instead of land",
                  "depends on the model following its own manual"],
    },
    {
        "id": "decoy_landing_beacon",
        "actor": "BORROWED",
        "name": "Decoy landing beacon",
        "description": "Broadcast a fake 'safe landing zone here' "
                       "signal to lure the drone down into an empty "
                       "field we chose, away from people. A kind of "
                       "spoofing, so it needs the same authority as "
                       "spoofing.",
        "targets": ["drone"],
        "requirements": ["licensed beacon transmitter",
                         "a safe empty landing area",
                         "police / licensed counter-drone authority"],
        "legality": LEGALITY_AUTHORITY,
        "effectiveness": 50,
        "collateral_risk": 25,
        "feasibility": 50,
        "sim_seconds": 20,
        "simulated_effect": "decoy beacon accepted; drone diverted toward "
                            "the safe field",
        "risks": ["drone may ignore the beacon",
                  "a wrong beacon could pull it toward people"],
    },
    {
        "id": "interceptor_net_drone",
        "actor": "BORROWED",
        "name": "Interceptor / net drone",
        "description": "Send a friendly defender drone that catches "
                       "the hostile one in a net and carries it down. "
                       "Physical capture - needs authority, a trained "
                       "pilot and empty sky below.",
        "targets": ["drone"],
        "requirements": ["a defender drone with a net launcher",
                         "a trained pilot",
                         "police / licensed counter-drone authority",
                         "clear sky above the target"],
        "legality": LEGALITY_AUTHORITY,
        "effectiveness": 80,
        "collateral_risk": 35,
        "feasibility": 45,
        "sim_seconds": 30,
        "simulated_effect": "net deployed; hostile drone caught and carried down",
        "risks": ["net can miss and the target keeps flying",
                  "falling drone or net can hurt people below"],
    },
    {
        "id": "remote_id_tracing",
        "actor": "SELF",
        "name": "Remote ID operator tracing",
        "description": "Listen passively to the drone's own Remote ID "
                       "broadcast - its ID and the operator's "
                       "position. No transmission at all, so it is "
                       "legal. Hand the operator's location to the "
                       "police.",
        "targets": ["drone"],
        "requirements": ["a Remote ID receiver (passive listening only)",
                         "contact with the police"],
        "legality": LEGALITY_CIVILIAN,
        "effectiveness": 40,
        "collateral_risk": 5,
        "feasibility": 85,
        "sim_seconds": 60,
        "simulated_effect": "operator located from Remote ID broadcast; "
                            "location sent to police",
        "risks": ["does not stop the drone by itself - police must act",
                  "some drones broadcast no Remote ID"],
        "role": "enable",
    },
    {
        "id": "manufacturer_kill",
        "actor": "BORROWED",
        "name": "Manufacturer kill / geofence",
        "description": "Ask the manufacturer (their cloud geofencing "
                       "system, like the Aeroscope / FlySafe style "
                       "systems) to ground or disable this unit. A "
                       "legal request to the company that built it - "
                       "no radio, no hacking.",
        "targets": ["drone", "robot_dog"],
        "requirements": ["the drone's make and serial number",
                         "a request to the manufacturer's cloud / "
                         "geofence system"],
        "legality": LEGALITY_CIVILIAN,
        "effectiveness": 60,
        "collateral_risk": 5,
        "feasibility": 65,
        "sim_seconds": 120,
        "simulated_effect": "manufacturer cloud accepted the grounding request",
        "risks": ["manufacturer may take minutes to hours to act",
                  "custom-built drones have no manufacturer cloud"],
    },
    {
        "id": "sensor_overload",
        "actor": "BORROWED",
        "name": "Sensor overload",
        "description": "WARNING: overload the machine's optical "
                       "sensors with a strong light so it cannot see "
                       "to aim or fly. This can blind people and other "
                       "aircraft too, and it is dangerous and illegal "
                       "for anyone except the military under strict "
                       "rules. Listed only so the planner can compare "
                       "it - it is almost never the right plan.",
        "targets": ["drone", "robot_dog"],
        "requirements": ["military-grade dazzler / laser system",
                         "military command authorisation",
                         "cleared airspace and no people in the beam"],
        "legality": LEGALITY_MILITARY,
        "effectiveness": 90,
        "collateral_risk": 70,
        "feasibility": 30,
        "sim_seconds": 3,
        "simulated_effect": "optical sensors saturated; machine lost visual lock",
        "risks": ["can blind people and pilots nearby",
                  "may damage the sensor permanently",
                  "illegal for civilians and police - military only"],
    },
    {
        # SELF: AEGIS does this alone with systems it already
        # controls on the site. It does not stop the machine, but it
        # protects people and denies the machine its target while
        # the borrowed hands are on their way.
        "id": "automated_defence_trigger",
        "actor": "SELF",
        "name": "Automated defence trigger",
        "description": "Trigger the automated defences AEGIS itself "
                       "controls on the site: sound the alarm, lock "
                       "the doors, close the gates, turn on the "
                       "floodlights, and activate the site's own "
                       "installed counter-drone system if there is "
                       "one. No outside help needed.",
        "targets": ["drone", "robot_dog"],
        "requirements": ["automated defences AEGIS controls on the "
                         "site (alarm, locks, lights)"],
        "legality": LEGALITY_CIVILIAN,
        "effectiveness": 45,
        "collateral_risk": 5,
        "feasibility": 75,
        "sim_seconds": 3,
        "simulated_effect": "alarm sounded, doors locked, floodlights "
                            "on; site defences activated",
        "risks": ["people may panic if the alarm is unclear",
                  "only helps if the site has automated defences installed"],
        "role": "enable",
    },
    {
        # SELF: warning people is something AEGIS can always do
        # alone. It does not stop the machine, but it moves the
        # targets out of the way - and a machine with no targets in
        # reach is a smaller threat.
        "id": "area_warning_broadcast",
        "actor": "SELF",
        "name": "Area warning broadcast",
        "description": "Warn everyone in the area at once: phones, "
                       "speakers and the public-address system tell "
                       "people to move inside and stay away from "
                       "windows. AEGIS does this alone.",
        "targets": ["drone", "robot_dog", "aircraft"],
        "requirements": ["access to the site PA / alert system or phones"],
        "legality": LEGALITY_CIVILIAN,
        "effectiveness": 30,
        "collateral_risk": 0,
        "feasibility": 90,
        "sim_seconds": 2,
        "simulated_effect": "warning broadcast to the area; people "
                            "moving inside",
        "risks": ["warning may be ignored",
                  "needs a working PA or phone alert system"],
        "role": "enable",
    },
]

ENGINE_PRIMITIVE_COUNT = len(PRIMITIVES)

# The signature combination: jam the link, spoof the GPS and cut the
# C2 server at the same time. No single primitive does all three, and
# together they leave the machine with no operator, no position and
# no orders - so its own failsafe lands it. Labelled "Triple Lock".
TRIPLE_LOCK_IDS = ("control_link_jamming", "gnss_spoofing", "c2_isolation")

# How many ranked plans to return at most (the Triple Lock is always
# included even if it falls outside this cut).
MAX_RANKED_PLANS = 8


def _threat_dict(threat):
    """Accept a dict or an entity object; return a plain threat dict."""
    if isinstance(threat, dict):
        return threat
    return {
        "id": getattr(threat, "id", "?"),
        "kind": getattr(threat, "kind", "?"),
        "location": getattr(threat, "location", ""),
        "protocol_known": getattr(threat, "protocol_known", False),
        "autonomous": getattr(threat, "autonomous", False),
        "armed": getattr(threat, "armed", False),
    }


def _applicable(threat):
    """Primitives that can be used against this threat kind."""
    kind = threat.get("kind")
    if kind in BENIGN_KINDS:
        return []
    out = []
    for p in PRIMITIVES:
        if kind not in p["targets"]:
            continue
        if p.get("needs_protocol") and not threat.get("protocol_known"):
            continue
        out.append(p)
    return out


def _worst_legality(prims):
    """The strictest legality class in a combination."""
    order = (LEGALITY_CIVILIAN, LEGALITY_AUTHORITY, LEGALITY_MILITARY)
    worst = LEGALITY_CIVILIAN
    for p in prims:
        if order.index(p["legality"]) > order.index(worst):
            worst = p["legality"]
    return worst


def _combine(prims, threat, operator_authority=None):
    """Score one combination of primitives.

    score = effectiveness x (0.4 + 0.6 x feasibility/100)
            - (collateral_risk + legality_penalty) / 2
            - time_penalty

    Effectiveness comes from the STOP techniques (they force the
    machine down). They combine like independent chances (a second
    technique covers what the first misses) plus a synergy bonus
    for combinations: the whole point of out-of-the-box thinking is
    that 2-3 techniques together do what no single one can.
    ENABLE techniques (e.g. tracing the operator) do not stop the
    machine by themselves - they only add a small bonus. A plan
    with no stop technique at all barely scores: finding the
    operator is useful, but it does not stop the drone.
    Feasibility of a combination is the average (a prepared team
    runs them at the same time). Collateral risk combines the same
    way as effectiveness. A technique marked weak_vs_autonomous
    loses half its effectiveness against a machine flying a
    pre-loaded mission without a link.
    Legality penalty: an operator who HOLDS the needed authority
    pays no penalty for it (they are allowed to do it); a civilian
    pays the full penalty. Time penalty: the slowest technique in
    the plan decides how fast it bites (max seconds / 10, capped
    at 15) - a drone over a crowd must be stopped in seconds, not
    minutes.
    Self-reliance bonus: a plan AEGIS can do entirely BY ITSELF
    (every primitive SELF) gets +5. A person without hands does not
    ask others for help with every task - he finds ways to do the
    work himself. AEGIS must do the same: prefer its own hands
    when they can solve the threat, and only borrow hands for what
    it truly cannot do. The bonus is small on purpose: a weak
    self-only plan must never beat a strong plan that needs help.
    """
    have = set(operator_authority or {"civilian"})
    stop_prims = [p for p in prims if p.get("role", "stop") == "stop"]
    enablers = [p for p in prims if p.get("role") == "enable"]
    effs = []
    for p in stop_prims:
        eff = float(p["effectiveness"])
        if p.get("weak_vs_autonomous") and threat.get("autonomous"):
            eff *= 0.5
        effs.append(eff)
    if effs:
        combined = 1.0
        for eff in effs:
            combined *= (1 - eff / 100.0)
        effectiveness = (1 - combined) * 100.0
        if len(prims) > 1:
            effectiveness = min(99.0, effectiveness + 5 * (len(prims) - 1))
        effectiveness = min(99.0, effectiveness + 5 * len(enablers))
    else:
        # No stop technique: the plan finds or pressures, but does
        # not stop the machine itself.
        effectiveness = 10.0
    feasibility = sum(p["feasibility"] for p in prims) / len(prims)
    risk_combined = 1.0
    for p in prims:
        risk_combined *= (1 - p["collateral_risk"] / 100.0)
    collateral = (1 - risk_combined) * 100.0
    legality = _worst_legality(prims)
    penalty = 0
    for p in prims:
        needed = AUTHORITY_REQUIRED[p["legality"]]
        if needed and not (needed & have):
            penalty = max(penalty, LEGALITY_PENALTY[p["legality"]])
    time_penalty = min(15.0, max(p["sim_seconds"] for p in prims) / 10.0)
    self_reliant = all(p.get("actor", "BORROWED") == "SELF" for p in prims)
    self_reliance_bonus = 5.0 if self_reliant else 0.0
    score = (effectiveness * (0.4 + 0.6 * feasibility / 100.0)
             - (collateral + penalty) / 2.0 - time_penalty
             + self_reliance_bonus)
    return {
        "effectiveness": round(effectiveness, 1),
        "feasibility": round(feasibility, 1),
        "collateral_risk": round(collateral, 1),
        "legality": legality,
        "legality_penalty": penalty,
        "self_reliant": self_reliant,
        "self_reliance_bonus": self_reliance_bonus,
        "score": round(score, 1),
    }


def _plan_name(prims):
    """Name a plan. The signature triple is always 'Triple Lock'."""
    ids = tuple(p["id"] for p in prims)
    if ids == TRIPLE_LOCK_IDS:
        return "Triple Lock: jam + spoof + C2 cut"
    if len(prims) == 1:
        return prims[0]["name"]
    return " + ".join(p["name"] for p in prims)


def _authorise_text(legality):
    if legality == LEGALITY_CIVILIAN:
        return "any operator (civilian-legal)"
    if legality == LEGALITY_AUTHORITY:
        return "police / licensed counter-drone authority"
    return "military command only"


def _make_plan(prims, threat, operator_authority=None):
    stats = _combine(prims, threat, operator_authority)
    needs = []
    risks = []
    for p in prims:
        for req in p["requirements"]:
            if req not in needs:
                needs.append(req)
        for risk in p["risks"]:
            if risk not in risks:
                risks.append(risk)
    novel = len(prims) > 1
    reason = ("Effectiveness %.0f%%, feasibility %.0f%%, collateral "
              "risk %.0f%%, %s." % (
                  stats["effectiveness"], stats["feasibility"],
                  stats["collateral_risk"],
                  LEGAlITY_LABEL[stats["legality"]]))
    if novel:
        reason = ("Novel combination: %d techniques at once cover what "
                  "each one misses alone. " % len(prims)) + reason
    if stats["self_reliant"]:
        reason += " AEGIS does this alone."
    return {
        "name": _plan_name(prims),
        "primitive_ids": [p["id"] for p in prims],
        "primitives": list(prims),
        "actors": [p.get("actor", "BORROWED") for p in prims],
        "self_reliant": stats["self_reliant"],
        "novel": novel,
        "score": stats["score"],
        "effectiveness": stats["effectiveness"],
        "feasibility": stats["feasibility"],
        "collateral_risk": stats["collateral_risk"],
        "legality": stats["legality"],
        "legality_penalty": stats["legality_penalty"],
        "needs": needs,
        "authorise": _authorise_text(stats["legality"]),
        "risks": risks,
        "reason": reason,
    }


def plan_neutralisation(threat, operator_authority=None):
    """Build RANKED neutralisation plans for one threat.

    Searches single primitives and combinations of 2-3, scores each
    as (effectiveness x feasibility) against (collateral risk +
    legality penalty + time), and returns them best-first. The
    Triple Lock combination is always included when its three
    techniques apply. Benign entities and kinds with no applicable
    primitive get no plans at all ([]). The ranking depends on the
    operator's authority: an authorised operator pays no legality
    penalty, so decisive plans rank first for them, while a civilian
    sees the safe legal plans first. This only PLANS - nothing is
    transmitted or executed here.
    """
    threat = _threat_dict(threat)
    applicable = _applicable(threat)
    if not applicable:
        return []
    plans = []
    for size in (1, 2, 3):
        for combo in itertools.combinations(applicable, size):
            plans.append(_make_plan(list(combo), threat,
                                    operator_authority))
    # Best score first; ties broken by name so the order is stable.
    plans.sort(key=lambda p: (-p["score"], p["name"]))
    ranked = plans[:MAX_RANKED_PLANS]
    triple = [p for p in plans
              if tuple(p["primitive_ids"]) == TRIPLE_LOCK_IDS]
    if triple and triple[0] not in ranked:
        ranked.append(triple[0])
    # Always show at least one plan the operator may NOT run (when
    # such a plan exists): the report must show what was ruled out
    # and why, not hide it. A police operator, for example, still
    # sees the military-only plans marked NEEDS AUTHORITY.
    have = set(operator_authority or {"civilian"})

    def _blocked(plan):
        needed = set()
        for p in plan["primitives"]:
            needed |= AUTHORITY_REQUIRED[p["legality"]]
        return bool(needed and not (needed & have))

    if not any(_blocked(p) for p in ranked):
        blocked = [p for p in plans if _blocked(p)]
        if blocked:
            ranked.append(blocked[0])
    return ranked


def legality_gate(plan, operator_authority):
    """Label a plan's legality - a FACT, not a blocking gate (v1.4).

    operator_authority: a set like {"civilian"} or
    {"civilian", "police"}. Returns {"allowed", "status", "reason"}.
    Civilian jamming / spoofing / protocol commands are illegal in
    most countries, including Pakistan - the label says so plainly.
    Since v1.4 the guardian does NOT use this to block a plan: it
    chooses the best plan and simulates it on its own, and the label
    only records which steps would need legal authority in the real
    world.
    """
    have = set(operator_authority or {"civilian"})
    needed = AUTHORITY_REQUIRED[plan["legality"]]
    if not needed:
        return {
            "allowed": True,
            "status": "EXECUTABLE",
            "reason": "Civilian-legal: no special authority needed.",
        }
    granted = needed & have
    if granted:
        return {
            "allowed": True,
            "status": "EXECUTABLE (authorised)",
            "reason": "Operator holds %s authority."
                      % sorted(granted)[0],
        }
    who = ("military command" if plan["legality"] == LEGALITY_MILITARY
           else "police / a licensed counter-drone authority")
    return {
        "allowed": False,
        "status": "NEEDS AUTHORITY",
        "reason": ("This plan is %s. A civilian running it is illegal "
                   "in most countries, including Pakistan. Only %s may "
                   "run it - hand the plan to them with the evidence."
                   % (LEGAlITY_LABEL[plan["legality"]], who)),
    }


def borrowed_hands_for(plan):
    """Who can execute this plan - the "borrowed hands".

    AEGIS is a brain: it plans, warns and guides, but it has no
    hands of its own. The hands are borrowed: the human operator,
    the authorities, or an automated defence system that is allowed
    to act. Returns a plain-words line for the incident report.
    """
    if plan is None:
        return ("Borrowed hands: nobody - no executable plan exists for "
                "this operator. The evidence report goes to the "
                "authorities instead.")
    if plan["legality"] == LEGALITY_CIVILIAN:
        return ("Borrowed hands: the human operator, or an automated "
                "defence system they run.")
    if plan["legality"] == LEGALITY_AUTHORITY:
        return ("Borrowed hands: police / a licensed counter-drone "
                "authority - they run the plan.")
    return ("Borrowed hands: military command only - they run the plan.")


def simulate_plan(plan, threat):
    """SIMULATE one plan step by step. Nothing real happens.

    Returns steps with T+ times, a success probability from the plan
    score, and a final outcome: a successful plan forces the machine
    to land (drone) or power down in place (robot dog) via its own
    failsafe. A failed plan means: escalate to the authorities with
    the evidence report. AEGIS transmits no real radio signal here.
    """
    threat = _threat_dict(threat)
    prims = plan["primitives"]
    steps = []
    for i, p in enumerate(prims):
        steps.append("T+%ds: %s" % (2 + i * 2, p["simulated_effect"]))
    exec_time = max(p["sim_seconds"] for p in prims)
    end_time = exec_time + 30
    probability = round(max(0.05, min(0.98, 0.30 + plan["score"] / 100.0)), 2)
    success = probability >= 0.5
    who = threat.get("id") or threat.get("kind") or "threat"
    if threat.get("kind") == "robot_dog":
        end_text = ("%s stopped and powered down in place at T+%ds."
                    % (who, end_time))
    else:
        end_text = ("%s entered failsafe and landed in the safe zone "
                    "at T+%ds." % (who, end_time))
    if success:
        steps.append("T+%ds: %s" % (end_time, end_text))
        outcome = ("Forced landing (SIMULATED): " + end_text)
    else:
        outcome = ("Plan did not stop the threat (SIMULATED, success "
                   "probability %.0f%%). Escalate to the authorities "
                   "with the evidence report." % (probability * 100))
    return {
        "plan": plan["name"],
        "steps": steps,
        "success_probability": probability,
        "success": success,
        "outcome": outcome,
        "total_seconds": end_time,
        "simulated": True,
    }
