"""Phase 4 - STOP: shut the threat down.

Two cases, and they are very different:

1. The entity is CONTROLLED by us (we own or operate it).
   -> Simulate the shutdown: stop the process, clear it from memory,
      power the machine down if it will not stop.

2. The entity is NOT controlled by us (someone else's drone, robot,
   or server).
   -> AEGIS does NOT touch it. Instead it builds an EVIDENCE REPORT
      (who, where, what it did, proof) for the owner, the operator,
      or the authorities, so THEY can stop it under their own rules.
      Hacking into a machine that is not yours is illegal and wrong.

A RED-level stop needs a human to confirm first. The guardian asks
for that confirmation; this module only records whether it was given.
"""

import datetime


def _action(action, target, detail=""):
    return {
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "phase": "STOP",
        "action": action,
        "target": target,
        "mode": "SIMULATED",
        "status": "done",
        "detail": detail,
    }


def build_evidence_report(entity, evaluation, threat_map):
    """Build an evidence report for an entity we do NOT control.

    This is a plain data report. It is meant to be handed to the
    owner, the operator, or the police - they decide what to do.

    For an AIRCRAFT the report goes to the AVIATION AUTHORITIES
    (air-traffic control): AEGIS cannot touch an aircraft, cannot
    force it down, and cannot shoot it down. Only the authorities
    have that power, and only under their own rules.
    """
    nodes = [n for n in threat_map["nodes"]
             if n["id"] == entity.id or n.get("parent") == entity.id]
    if entity.kind == "aircraft":
        authority = "aviation authorities (air-traffic control)"
        recommended = (
            "Aviation authorities / air-traffic control: this aircraft "
            "declared an emergency squawk or entered a protected zone "
            "(see tripwires). Contact the pilot, alert nearby traffic, "
            "and follow your own interception / emergency procedures. "
            "AEGIS did not touch the aircraft and cannot force it down "
            "or shoot it down - only you have that power.")
    else:
        authority = "owner / operator / authorities"
        recommended = (
            "Owner / operator / authorities: isolate this entity's network, "
            "then shut it down under your own legal authority. "
            "AEGIS did not touch it because it is not under our control.")
    return {
        "report_type": "AEGIS evidence report - uncontrolled entity",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "entity_id": entity.id,
        "entity_kind": entity.kind,
        "location": entity.location,
        "threat_level": evaluation["level"],
        "threat_score": evaluation["score"],
        "tripwires_fired": evaluation["fired"],
        "tripwire_details": evaluation["fired_detail"],
        "network_connections": list(entity.connections),
        "cloud_accounts": list(entity.cloud_accounts),
        "fingerprint": entity.fingerprint,
        "nodes_on_threat_map": nodes,
        "authority": authority,
        "recommended_action": recommended,
    }


def stop_entity(entity, evaluation, threat_map):
    """Stop one entity (simulated) or report it if we do not control it.

    Returns a dict: {"actions": [...], "evidence_report": dict or None}.
    """
    if not entity.controlled:
        report = build_evidence_report(entity, evaluation, threat_map)
        if entity.kind == "aircraft":
            # An aircraft is never touched. The response is an ALERT
            # to the aviation authorities, with the evidence attached.
            return {
                "actions": [_action(
                    "authorities_alert_sent", entity.id,
                    "ALERT sent to the aviation authorities (air-traffic "
                    "control) with the evidence report. AEGIS did not "
                    "touch the aircraft and cannot force it down.")],
                "evidence_report": report,
            }
        return {
            "actions": [_action(
                "evidence_report_sent", entity.id,
                "Entity is not controlled by us. Evidence report built for "
                "the owner / authorities instead of acting directly.")],
            "evidence_report": report,
        }

    actions = [
        _action("kill_process", entity.id,
                "Stopped the process %s." % entity.fingerprint["process"]),
        _action("clear_memory", entity.id,
                "Cleared the entity from memory."),
        _action("block_model_files", entity.id,
                "Blocked its model and program files so it cannot restart."),
    ]
    entity.status = "STOPPED"
    return {"actions": actions, "evidence_report": None}


def stop_all(entities, evaluations, threat_map, human_confirmed):
    """Stop every CONFIRMED entity. `human_confirmed` must be True.

    Raises ValueError if a human has not confirmed - the caller
    (guardian) is responsible for asking the human first.
    """
    if not human_confirmed:
        raise ValueError(
            "STOP refused: no human confirmation recorded. "
            "A machine must never decide a shutdown alone.")
    by_id = {ev["entity"]: ev for ev in evaluations}
    results = []
    for entity in entities:
        ev = by_id.get(entity.id)
        if ev is None or ev["level"] not in ("ORANGE", "RED"):
            continue
        results.append(stop_entity(entity, ev, threat_map))
    return results
