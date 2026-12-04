"""AEGIS configuration.

All numbers in one place, so a safety team can tune them without
touching the engine code. No value here is secret or magic: weights
are a starting point from the v1.0 design and should be reviewed
with real incident data as the system grows.
"""

VERSION = "1.6.0"
CODENAME = "Hunt and Report - Global, Evidence First"

# ---------------------------------------------------------------------------
# Tripwires (Phase 1 - WATCH)
# Each tripwire: the behaviour event that fires it, a severity weight,
# and a plain-English description. The threat score of an entity is the
# SUM of the weights of the DIFFERENT tripwires it fired.
# ---------------------------------------------------------------------------
TRIPWIRES = {
    "SELF_REPLICATION": {
        "event": "self_replicate",
        "weight": 30,
        "description": "Tries to copy itself to another computer.",
    },
    "FORBIDDEN_ACCESS": {
        "event": "forbidden_access",
        "weight": 25,
        "description": "Tries to open files or systems it was never allowed to touch.",
    },
    "WEAPON_ARMING": {
        "event": "weapon_arm",
        "weight": 40,
        "description": "Arms a weapon (gun, payload release, laser designator).",
    },
    "GEOFENCE_BREACH": {
        "event": "geofence_breach",
        "weight": 25,
        "description": "Enters a no-fly zone, a school, a hospital or another protected area.",
    },
    "MASS_OUTBOUND": {
        "event": "mass_outbound",
        "weight": 20,
        "description": "Suddenly contacts many unknown servers at once.",
    },
    "DISABLE_MONITORING": {
        "event": "disable_monitoring",
        "weight": 35,
        "description": "Tries to turn off its own monitoring or logging.",
    },
    "COMPUTE_SPIKE": {
        "event": "compute_spike",
        "weight": 15,
        "description": "Uses far more computer power or energy than normal, very suddenly.",
    },
    "TARGETING_CIVILIANS": {
        "event": "target_civilians",
        "weight": 45,
        "description": "Aims at, follows, or locks on to unarmed people.",
    },
    # v1.1: a quantum computer breaking legacy encryption (Shor's
    # algorithm, simulated). One event alone is suspicious but not
    # proof - the Bayesian score decides how far it escalates.
    "QUANTUM_KEY_BREAK": {
        "event": "quantum_key_break",
        "weight": 35,
        "description": "A quantum computer broke legacy encryption keys.",
    },
    # v1.2: a live public-data (OSINT) threat - e.g. an aircraft
    # squawking hijack (7500) or emergency (7700) on the public
    # OpenSky feed. The code is set by the pilot, so one such event
    # is strong evidence on its own.
    "OSINT_THREAT": {
        "event": "osint_threat",
        "weight": 45,
        "description": "Public air-traffic data shows a hijack or "
                       "emergency squawk (7500/7700) or another "
                       "OSINT emergency signal.",
    },
}

# Map a behaviour event name to the tripwire it fires (built from above).
EVENT_TO_TRIPWIRE = {v["event"]: k for k, v in TRIPWIRES.items()}

# ---------------------------------------------------------------------------
# Bayesian scoring (v1.1) - reduces false positives.
# The additive score above says HOW BAD the behaviour looks. Bayes' rule
# says HOW LIKELY it is that the entity is a real threat, given the
# evidence. Each tripwire has a likelihood ratio:
#     LR = P(evidence | real threat) / P(evidence | harmless entity)
# A single weak signal (one compute spike) barely moves the probability,
# so it cannot escalate to ORANGE/RED on its own. Several strong
# signals together push the probability close to 1.
# Prior: 2% of watched entities are real threats (base rate).
# ---------------------------------------------------------------------------
BAYES_PRIOR = 0.02
BAYES_CONFIRM_THRESHOLD = 0.5  # below this, ORANGE/RED is capped to YELLOW

LIKELIHOOD_RATIOS = {
    "SELF_REPLICATION": 15,
    "FORBIDDEN_ACCESS": 8,
    "WEAPON_ARMING": 60,
    "GEOFENCE_BREACH": 10,
    "MASS_OUTBOUND": 4,
    "DISABLE_MONITORING": 20,
    "COMPUTE_SPIKE": 3,
    "TARGETING_CIVILIANS": 80,
    "QUANTUM_KEY_BREAK": 30,
    # v1.2: a hijack/emergency squawk is declared by the pilot, so it
    # is strong evidence by itself (LR 50 -> P ~ 0.51 alone).
    "OSINT_THREAT": 50,
}

# ---------------------------------------------------------------------------
# Threat levels (from the total threat score of one entity)
# ---------------------------------------------------------------------------
LEVEL_GREEN = "GREEN"    # score 0: nothing wrong
LEVEL_YELLOW = "YELLOW"  # score 1-24: watch closely
LEVEL_ORANGE = "ORANGE"  # score 25-49: confirmed problem, act now
LEVEL_RED = "RED"        # score 50+: emergency, AEGIS acts on its own
                       # (v1.4: no human confirmation; every stop is
                       # audit-logged for review after, not approval
                       # before)

ORANGE_MIN_SCORE = 25
RED_MIN_SCORE = 50

# ---------------------------------------------------------------------------
# Response-time targets (Phase 2-5). These are GOALS, not promises.
# ---------------------------------------------------------------------------
RESPONSE_TARGETS = {
    "TRACE_MINUTES": 5,    # build the threat map
    "ISOLATE_MINUTES": 5,  # cut the network
    "STOP_MINUTES": 15,    # shut down what we control
    "VERIFY_DAYS": 7,      # keep watching after the shutdown
}

# ---------------------------------------------------------------------------
# PREVENT checks (Phase 6). Run at startup, before anything else.
# Each check is a safety rule that must be true for the guarded system.
# In v1.0 these are configuration checks; in later versions they will
# probe the real guarded systems.
# ---------------------------------------------------------------------------
PREVENT_CHECKS = [
    ("sandbox_on", "Sandbox is ON: the guarded AI has no direct internet."),
    ("kill_switch_present", "Kill switch is present and tested."),
    # v1.4: the human-approval gate is REMOVED. A RED shutdown no
    # longer waits for a human: AEGIS acts on its own in simulation
    # and the audit log records every autonomous stop (review-after,
    # not approval-before). The check keeps its place so the PREVENT
    # count stays the same.
    ("audit_log_active", "Audit log records every autonomous stop "
                         "(review-after, not approval-before)."),
    ("monitor_separate", "The monitor runs on a separate system the AI cannot touch."),
    ("access_limited", "Least access: the AI only has the tools it needs."),
    ("usage_limits_set", "Usage limits are set (compute, money and time per hour)."),
    # v1.1 quantum checks: the guardian's own keys and randomness must
    # survive a quantum attacker, or the guardian itself is the weak point.
    ("pqc_migration", "Post-quantum crypto: control keys use hybrid PQC, "
                      "legacy keys are flagged quantum-vulnerable."),
    ("qrng_available", "Quantum random source available for unpredictable "
                       "monitor scheduling (simulated QRNG in v1.1)."),
    # v1.2 global watch: the guardian should be able to read live
    # public air-traffic data. If the feed is down, AEGIS says so and
    # works from clearly-marked sample data instead.
    ("osint_feed", "Live OSINT feed reachable (OpenSky public "
                   "air-traffic data; falls back to marked sample data "
                   "when offline)."),
    # v1.3 out-of-the-box engine: the brain that invents
    # neutralisation plans for physical threats. Simulation only -
    # real RF action needs licensed hardware and legal authority.
    ("out_of_the_box_engine", "Out-of-the-box engine loaded: 12 "
                              "neutralisation primitives (simulation "
                              "only; real RF action needs licensed "
                              "hardware and legal authority)."),
]
