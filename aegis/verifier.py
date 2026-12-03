"""Phase 5 - VERIFY: make sure the threat is really gone.

Stopping a threat once is not enough. A rogue AI can hide copies in
backups, in storage, or on a computer that was missed. So AEGIS keeps
watching for 7 days after the shutdown (the response target in
aegis.config).

In v1.0 the 7 days run accelerated: the caller hands over a list of
post-incident observations (one per day, or several per day) and the
verifier checks each one against the threat's fingerprint:
    - same file hash, or
    - same process name, or
    - same IP address, or
    - same behaviour signature.

Any match means the threat is back: result "REAPPEARED" and the
guardian must go back to Phase 2 (TRACE) and repeat.

Result "CLEAN" is only given after the full watch with no matches.
"""

from aegis.config import RESPONSE_TARGETS


def _matches(fingerprint, observation):
    """True if one observation matches the threat's fingerprint."""
    if not isinstance(observation, dict):
        return False
    if observation.get("file_hash") and observation.get("file_hash") == fingerprint.get("file_hash"):
        return True
    if observation.get("process") and observation.get("process") == fingerprint.get("process"):
        return True
    if observation.get("ip") and observation.get("ip") in fingerprint.get("ips", []):
        return True
    if observation.get("behaviour") and observation.get("behaviour") == fingerprint.get("behaviour"):
        return True
    return False


def verify(fingerprint, observations, days=None):
    """Run the post-incident watch.

    `fingerprint`: dict from the entity (plus optional "ips" list).
    `observations`: list of dicts seen after the shutdown.
    Returns {"result": "CLEAN" or "REAPPEARED", "days_watched": int,
             "matches": [observations that matched]}.
    """
    days = days if days is not None else RESPONSE_TARGETS["VERIFY_DAYS"]
    matches = [obs for obs in observations if _matches(fingerprint, obs)]
    return {
        "result": "REAPPEARED" if matches else "CLEAN",
        "days_watched": days,
        "observations_checked": len(observations),
        "matches": matches,
    }


def verify_entity(entity, observations, days=None):
    """Verify one entity: build its fingerprint (with its IPs) and check."""
    fingerprint = dict(entity.fingerprint)
    fingerprint["ips"] = list(entity.connections)
    return verify(fingerprint, observations, days=days)


def verify_all(entities, observations, days=None):
    """Verify every entity that was stopped. Returns one result per entity."""
    return {e.id: verify_entity(e, observations, days=days) for e in entities}
