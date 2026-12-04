"""Self-hardening - v1.7 "Evidence Vault & Self-Hardening".

A guardian is a target. If some agent tries to hack AEGIS (or the
operator it protects), AEGIS must get HARDER every day - not stay
the same. Every daily run it reviews attacks against ITSELF and
its operator:

- supply-chain attacks on the tools AEGIS uses (Python, PyPI,
  GitHub, dependencies);
- AI-agent attacks (prompt injection, agent hijack, rogue AI) -
  an attack on an agent is an attack on the kind of system AEGIS
  is;
- account-takeover patterns (stolen credentials, tokens, API
  keys, session hijack);
- attacks on the tools themselves (a GitHub breach, a backdoored
  library);
- ANY tampered evidence vault (a changed seal is an attack on
  AEGIS's own memory).

When a NEW pattern appears, or a NEW variant of a known pattern
(a keyword AEGIS has not seen for that pattern before), or the
vault is tampered, the security level RISES BY ONE and the
defences tighten: a new tripwire for the attack keywords, the
attack's indicators onto the blocklist, and a log entry saying
what hardened and why. The level never goes down on its own -
the guardian only ever gets harder. A day with no new attack on
AEGIS itself leaves the level unchanged (a repeat of yesterday's
attack is not a new lesson).

The state lives in self_harden_state.json (runtime output,
git-ignored): the current level, the keywords seen per pattern,
the days the vault was tampered, and the full hardening history.

Standard library only.
"""

import datetime
import json
import os
import re

from aegis import config

STATE_NAME = "self_harden_state.json"

# Self-attack patterns: (name, phrases). Word-boundary matching,
# so "pypi" never matches inside another word.
SELF_ATTACK_PATTERNS = [
    {"name": "supply-chain",
     "phrases": ["supply chain", "pypi", "malicious package",
                 "compromised package", "typosquat",
                 "dependency confusion", "github action",
                 "malicious dependency", "compromised dependency",
                 "poisoned package", "backdoored package"]},
    {"name": "agent-attack",
     "phrases": ["prompt injection", "agent hijack",
                 "autonomous agent", "rogue ai", "jailbreak"]},
    {"name": "account-takeover",
     "phrases": ["account takeover", "credential theft",
                 "session hijack", "token theft",
                 "stolen credentials", "stolen token",
                 "stolen api key", "api key theft"]},
    {"name": "tool-attack",
     "phrases": ["github breach", "github compromised",
                 "github hacked", "python vulnerability",
                 "python package", "compromised library",
                 "backdoored", "malicious library"]},
]

_PATTERN_REGEX = [
    (entry["name"],
     [re.compile(r"\b" + re.escape(p) + r"\b", re.IGNORECASE)
      for p in entry["phrases"]],
     entry["phrases"])
    for entry in SELF_ATTACK_PATTERNS
]


def _today():
    return datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")


def state_path(project_root):
    """self_harden_state.json at the project root (runtime output,
    git-ignored)."""
    return os.path.join(project_root, STATE_NAME)


def load_state(project_root, today=None):
    """Load the hardening state, or a fresh level-1 state."""
    path = state_path(project_root)
    if not os.path.exists(path):
        return {"level": 1,
                "started_on": today or _today(),
                "patterns": {},
                "tampered_days": [],
                "history": []}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_state(project_root, state):
    """Write the state atomically (temp file + replace)."""
    path = state_path(project_root)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def match_self_attack(item):
    """Self-attack patterns an intel item matches.

    Returns {pattern_name: [matched phrases]}. An item about a
    PyPI supply-chain attack matches "supply-chain"; an item
    about a prompt injection matches "agent-attack". An ordinary
    threat (a drone story, a new model release) matches nothing.
    """
    text = "%s\n%s\n%s" % (item.get("title") or "",
                           item.get("summary") or "",
                           item.get("url") or "")
    matched = {}
    for name, patterns, phrases in _PATTERN_REGEX:
        found = [phrase for phrase, pattern in zip(phrases, patterns)
                 if pattern.search(text)]
        if found:
            matched[name] = found
    return matched


def register_self_tripwire(pattern_name):
    """Add a tripwire for a self-attack pattern (weight 40, like
    the v1.4 auto-tripwires). Returns (name, was_new).

    The watcher reads config.TRIPWIRES by reference, so mutating
    the dict makes the new tripwire live immediately in this
    process. Registration is idempotent: re-registering the same
    name updates it instead of duplicating it.
    """
    name = "SELF_" + pattern_name.upper().replace("-", "_")
    existed = name in config.TRIPWIRES
    event = "self_" + pattern_name.replace("-", "_")
    config.TRIPWIRES[name] = {
        "event": event,
        "weight": 40,
        "description": (
            "Self-hardening (v1.7): attack pattern '%s' seen in "
            "threat intel - an attack on AEGIS itself or its "
            "operator." % pattern_name),
    }
    config.EVENT_TO_TRIPWIRE[event] = name
    config.LIKELIHOOD_RATIOS[name] = 15
    return name, not existed


def harden(project_root, items, tampered_files, today=None):
    """One daily self-hardening step. Returns a summary dict.

    `items` are today's new intel items; `tampered_files` are the
    vault files whose seals did not match (empty when the vault
    is intact). The level rises BY ONE when something NEW appears:
    a pattern AEGIS has never seen, a new variant (a keyword not
    seen before for a known pattern), or a tampered vault. A day
    with nothing new leaves the level unchanged - a repeat is not
    a new lesson. The level never goes down on its own.

    On a rise: a tripwire is added for each newly hardened
    pattern, and the matched items' indicators go on the
    blocklist. Every step is logged in the state history, with
    the reasons, so the briefing can say exactly what hardened
    and why.
    """
    today = today or _today()
    state = load_state(project_root, today=today)
    level_before = state.get("level", 1)

    matched = {}
    for item in items or []:
        for pattern, phrases in match_self_attack(item).items():
            matched.setdefault(pattern, set()).update(phrases)
    # NOTE: setdefault, not `state.get("patterns") or {}` - an
    # empty dict is falsy, so `or {}` would hand back a throwaway
    # dict and the recorded keywords would never be saved.
    known_patterns = state.setdefault("patterns", {})
    new_patterns = [p for p in matched if p not in known_patterns]
    new_variants = [
        p for p in matched
        if p in known_patterns
        and not set(matched[p]) <= set(known_patterns[p])]
    tampered = list(tampered_files or [])
    rose = bool(new_patterns or new_variants or tampered)

    tripwires_added = []
    indicators_blocked = []
    if rose:
        state["level"] = level_before + 1
        for pattern in new_patterns + new_variants:
            name, was_new = register_self_tripwire(pattern)
            if was_new:
                tripwires_added.append(name)
        # The matched items' indicators go on the blocklist, so
        # the next day's watch treats a return of this attack as
        # more dangerous (v1.5 blocklist bonus).
        from aegis.daily_target import (
            add_indicators, load_blocklist, save_blocklist,
        )
        blocklist = load_blocklist(project_root)
        for item in items or []:
            item_patterns = match_self_attack(item)
            if any(p in new_patterns or p in new_variants
                   for p in item_patterns):
                indicators_blocked.extend(add_indicators(
                    project_root, blocklist, item, today=today))
        save_blocklist(project_root, blocklist)
        for pattern, phrases in matched.items():
            seen = known_patterns.setdefault(pattern, [])
            for phrase in phrases:
                if phrase not in seen:
                    seen.append(phrase)
        if tampered:
            state.setdefault("tampered_days", []).append(today)

    reasons = []
    for pattern in new_patterns:
        reasons.append("new %s attack pattern" % pattern)
    for pattern in new_variants:
        reasons.append("new variant of the %s attack pattern" % pattern)
    if tampered:
        reasons.append("TAMPERED evidence vault (%s)"
                       % ", ".join(tampered))
    entry = {
        "date": today,
        "level": state["level"],
        "rose": rose,
        "reasons": reasons,
        "tripwires_added": sorted(set(tripwires_added)),
        "indicators_blocked": len(set(indicators_blocked)),
        "tampered": tampered,
    }
    state.setdefault("history", []).append(entry)
    save_state(project_root, state)
    return {
        "level": state["level"],
        "level_before": level_before,
        "rose": rose,
        "reasons": reasons,
        "tripwires_added": sorted(set(tripwires_added)),
        "indicators_blocked": len(set(indicators_blocked)),
        "tampered": tampered,
    }
