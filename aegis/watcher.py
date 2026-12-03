"""Phase 1 - WATCH: the tripwire engine.

The watcher reads behaviour events and fires tripwires. It is a
separate, simple piece of code on purpose: the monitor must be easy
to audit, and the guarded AI must never be able to change it.

Threat score of one entity = sum of the weights of the DIFFERENT
tripwires it fired. Firing the same tripwire twice does not add
twice: one bad behaviour, one weight.

v1.1 adds a Bayesian probability next to the score. Bayes' rule
combines the evidence: a single weak signal barely moves the
probability, so it cannot push an entity to ORANGE/RED on its own.
Several strong signals together push the probability close to 1.
If the score says ORANGE/RED but the Bayesian probability is below
the confirm threshold (0.5), the level is capped at YELLOW and the
report says more evidence is needed. The score itself never changes.
"""

from aegis.config import (
    TRIPWIRES, EVENT_TO_TRIPWIRE,
    LEVEL_GREEN, LEVEL_YELLOW, LEVEL_ORANGE, LEVEL_RED,
    ORANGE_MIN_SCORE, RED_MIN_SCORE,
    BAYES_PRIOR, BAYES_CONFIRM_THRESHOLD, LIKELIHOOD_RATIOS,
)


def level_for_score(score):
    """Map a threat score to a threat level."""
    if score <= 0:
        return LEVEL_GREEN
    if score < ORANGE_MIN_SCORE:
        return LEVEL_YELLOW
    if score < RED_MIN_SCORE:
        return LEVEL_ORANGE
    return LEVEL_RED


def bayes_probability(fired_tripwires):
    """Posterior probability that an entity is a real threat.

    `fired_tripwires`: iterable of tripwire names.
    Combines the base rate (prior) with each tripwire's likelihood
    ratio using Bayes' rule in odds form:
        posterior odds = prior odds * LR1 * LR2 * ...
        probability = odds / (1 + odds)
    No evidence at all -> the prior (0.02). Returns a float 0..1.
    """
    prior_odds = BAYES_PRIOR / (1.0 - BAYES_PRIOR)
    odds = prior_odds
    for name in fired_tripwires:
        odds *= LIKELIHOOD_RATIOS.get(name, 1)
    return odds / (1.0 + odds)


def level_for_evaluation(score, probability):
    """Final level: the score level, capped by the Bayesian evidence.

    If the score says ORANGE/RED but the probability is below the
    confirm threshold, the level is capped at YELLOW - one weak signal
    alone must not trigger an emergency response. Strong combined
    evidence keeps the score level.
    """
    level = level_for_score(score)
    if level in (LEVEL_ORANGE, LEVEL_RED) and probability < BAYES_CONFIRM_THRESHOLD:
        return LEVEL_YELLOW
    return level


def evaluate_event(event):
    """Return the tripwire name an event fires, or None if it is harmless."""
    return EVENT_TO_TRIPWIRE.get(event.get("type"))


def evaluate_entity(entity):
    """Evaluate one entity's events.

    Returns a dict: entity id, fired tripwires (with details), score, level.
    """
    fired = {}  # tripwire name -> list of events that fired it
    for event in entity.events:
        name = evaluate_event(event)
        if name is not None:
            fired.setdefault(name, []).append(event)

    score = sum(TRIPWIRES[name]["weight"] for name in fired)
    probability = bayes_probability(fired.keys())
    score_level = level_for_score(score)
    level = level_for_evaluation(score, probability)
    return {
        "entity": entity.id,
        "kind": entity.kind,
        "location": entity.location,
        "controlled": entity.controlled,
        "fired": sorted(fired.keys()),
        "fired_detail": {
            name: [e["detail"] for e in events] for name, events in fired.items()
        },
        "score": score,
        "score_level": score_level,
        "bayes_probability": round(probability, 4),
        # True when Bayes capped an ORANGE/RED score down to YELLOW.
        "bayes_capped": level != score_level,
        "level": level,
    }


def evaluate_all(entities):
    """Evaluate every entity. Returns a list of evaluation dicts."""
    return [evaluate_entity(e) for e in entities]


def highest_level(evaluations):
    """The worst threat level among all evaluations."""
    order = {LEVEL_GREEN: 0, LEVEL_YELLOW: 1, LEVEL_ORANGE: 2, LEVEL_RED: 3}
    worst = LEVEL_GREEN
    for ev in evaluations:
        if order[ev["level"]] > order[worst]:
            worst = ev["level"]
    return worst


def highest_score(evaluations):
    """The highest single-entity score among all evaluations."""
    return max((ev["score"] for ev in evaluations), default=0)
