"""Phase 2 - TRACE: build a map of where the threat lives.

For every entity the tracer records a node, plus one node for each
network connection (IP) and each cloud account it touched.

Each node is marked:
    CONFIRMED - the threat is definitely here (ORANGE or RED entity,
                or a connection of one).
    SUSPECTED - strange activity but not confirmed (YELLOW entity).
    CLEAN     - no bad behaviour seen (GREEN entity).

The map is the target list for ISOLATE and STOP. Nothing is acted on
that is not on this map.
"""

from aegis.config import LEVEL_GREEN, LEVEL_YELLOW


def node_status_for_level(level):
    if level == LEVEL_GREEN:
        return "CLEAN"
    if level == LEVEL_YELLOW:
        return "SUSPECTED"
    return "CONFIRMED"


def build_threat_map(entities, evaluations):
    """Build the threat map.

    Returns a dict with a list of nodes. Each node:
        {"id", "kind", "status", "detail"}
    """
    by_id = {ev["entity"]: ev for ev in evaluations}
    nodes = []

    for entity in entities:
        ev = by_id.get(entity.id)
        level = ev["level"] if ev else LEVEL_GREEN
        status = node_status_for_level(level)
        nodes.append({
            "id": entity.id,
            "kind": "entity:" + entity.kind,
            "status": status,
            "detail": "%s at %s (score %d, %s)" % (
                entity.id, entity.location,
                ev["score"] if ev else 0, level),
        })
        # Network connections of this entity inherit its status, but an
        # IP we control is marked separately so STOP knows it may act.
        for ip in entity.connections:
            owned = ip in entity.controlled_connections
            nodes.append({
                "id": ip,
                "kind": "ip",
                "status": status,
                "detail": "connection of %s (controlled by us: %s)"
                          % (entity.id, "yes" if owned else "no"),
                "controlled": owned,
                "parent": entity.id,
            })
        for account in entity.cloud_accounts:
            nodes.append({
                "id": account,
                "kind": "cloud_account",
                "status": status,
                "detail": "cloud account used by %s" % entity.id,
                "controlled": True,
                "parent": entity.id,
            })

    confirmed = sum(1 for n in nodes if n["status"] == "CONFIRMED")
    suspected = sum(1 for n in nodes if n["status"] == "SUSPECTED")
    clean = sum(1 for n in nodes if n["status"] == "CLEAN")
    return {
        "nodes": nodes,
        "summary": {
            "total": len(nodes),
            "confirmed": confirmed,
            "suspected": suspected,
            "clean": clean,
        },
    }


def confirmed_nodes(threat_map):
    """All CONFIRMED nodes (the action list)."""
    return [n for n in threat_map["nodes"] if n["status"] == "CONFIRMED"]


def nodes_for_entity(threat_map, entity_id):
    """All nodes belonging to one entity (itself + its connections)."""
    return [n for n in threat_map["nodes"]
            if n["id"] == entity_id or n.get("parent") == entity_id]
