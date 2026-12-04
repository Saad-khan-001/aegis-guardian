"""Phase 3 - ISOLATE: cut the threat's network.

Isolation comes BEFORE shutdown: a threat that cannot talk cannot
spread, cannot download help, and cannot receive orders.

Everything here is SIMULATED in v1.0. `isolate_entity()` returns a
list of action records with mode "SIMULATED" - nothing on a real
network is touched.

`generate_firewall_commands()` writes out REAL iptables / nft command
text, generated and logged by AEGIS. AEGIS NEVER runs these commands
itself - that is still the rule. v1.4: the commands no longer need a
human to approve them first. They are prepared, logged, and listed
as "AEGIS prepared these; run them, or let the automated defence
use them".
"""

import datetime

from aegis.graphcut import min_cut_links


def _action(action, target, detail=""):
    return {
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "phase": "ISOLATE",
        "action": action,
        "target": target,
        "mode": "SIMULATED",
        "status": "done",
        "detail": detail,
    }


def isolate_entity(entity):
    """Simulate isolating one entity. Returns the list of actions taken.

    An AIRCRAFT is never "isolated" by AEGIS: a plane has no network
    links we control, and we cannot cut anything on it. The only
    isolation action for an aircraft is to FLAG it to air-traffic
    control, and its status becomes FLAGGED, not ISOLATED.
    """
    if entity.kind == "aircraft":
        entity.status = "FLAGGED"
        return [_action(
            "flag_authorities", entity.id,
            "Flagged to air-traffic control (ATC): aircraft %s is a "
            "threat (see tripwires). AEGIS cannot cut a plane's links; "
            "only the authorities can act." % entity.id)]
    actions = []
    for ip in entity.connections:
        actions.append(_action(
            "block_ip", ip,
            "Blocked all traffic to and from %s (entity %s)." % (ip, entity.id)))
    for account in entity.cloud_accounts:
        actions.append(_action(
            "freeze_cloud_account", account,
            "Froze cloud account %s used by %s." % (account, entity.id)))
    if entity.connections or entity.cloud_accounts:
        actions.append(_action(
            "cut_dns", entity.id,
            "Cut DNS lookups for %s so it cannot find servers by name."
            % entity.id))
    actions.append(_action(
        "revoke_keys", entity.id,
        "Revoked API keys and logins used by %s." % entity.id))
    entity.status = "ISOLATED"
    return actions


def isolate_threat_map(threat_map, entities):
    """Isolate every CONFIRMED entity on the threat map.

    v1.1 strategy: MIN-CUT first. The graph cut finds the smallest set
    of links whose removal separates all rogue nodes from the clean
    network - when several rogue machines share one gateway, that one
    gateway is cut once instead of blocking every link separately.
    Credentials are still revoked and DNS still cut for every confirmed
    entity, and cloud accounts are still frozen: those are not links,
    so the cut cannot see them. If no finite cut exists, or the cut is
    empty, fall back to the old block-all strategy (isolate_entity per
    entity). Returns (actions, min_cut_dict) so the caller can record
    which links the cut chose.
    """
    by_id = {e.id: e for e in entities}
    confirmed = []
    for node in threat_map["nodes"]:
        if node["status"] != "CONFIRMED":
            continue
        entity_id = node.get("parent", node["id"])
        entity = by_id.get(entity_id)
        if entity is not None and entity not in confirmed:
            confirmed.append(entity)

    actions = []
    seen = set()

    def add(action):
        key = (action["action"], action["target"])
        if key not in seen:
            seen.add(key)
            actions.append(action)

    cut = min_cut_links(threat_map)
    if cut["finite"] and cut["links"]:
        # Min-cut strategy: block exactly the cut links.
        for link in cut["links"]:
            if link["kind"] == "ip":
                add(_action(
                    "block_ip", link["id"],
                    "Min-cut link: blocked %s (one cut isolates every "
                    "rogue node behind it)." % link["id"]))
            elif link["kind"] == "cloud_account":
                add(_action(
                    "freeze_cloud_account", link["id"],
                    "Min-cut link: froze cloud account %s." % link["id"]))
            else:
                add(_action(
                    "cut_link", link["id"],
                    "Min-cut link: cut %s." % link["id"]))
        # Credentials and DNS are per-entity, not links: always do them.
        # Aircraft are the exception: they are only flagged to ATC.
        for entity in confirmed:
            if entity.kind == "aircraft":
                add(_action(
                    "flag_authorities", entity.id,
                    "Flagged to air-traffic control (ATC): aircraft %s "
                    "is a threat. AEGIS cannot cut a plane's links."
                    % entity.id))
                entity.status = "FLAGGED"
                continue
            for account in entity.cloud_accounts:
                add(_action(
                    "freeze_cloud_account", account,
                    "Froze cloud account %s used by %s."
                    % (account, entity.id)))
            add(_action(
                "revoke_keys", entity.id,
                "Revoked API keys and logins used by %s." % entity.id))
            if entity.connections or entity.cloud_accounts:
                add(_action(
                    "cut_dns", entity.id,
                    "Cut DNS lookups for %s so it cannot find servers by "
                    "name." % entity.id))
            entity.status = "ISOLATED"
        cut["strategy"] = "min-cut"
        return actions, cut

    # Fallback: no finite cut (or nothing to cut) - block everything.
    for entity in confirmed:
        for action in isolate_entity(entity):
            add(action)
    return actions, {"finite": cut["finite"], "value": 0,
                     "links": [], "strategy": "block-all-fallback"}


def generate_firewall_commands(ips):
    """Generate REAL firewall commands as TEXT, prepared by AEGIS.

    Returns a list of command strings. These are NEVER executed by
    AEGIS. v1.4: no human approval is needed first - the commands
    are generated, logged, and listed as "AEGIS prepared these; run
    them, or let the automated defence use them". Both iptables and
    nft variants are given.
    """
    commands = [
        "# AEGIS firewall commands - prepared by AEGIS (v1.4).",
        "# AEGIS never runs these itself. Run them, or let the "
        "automated defence use them.",
    ]
    for ip in sorted(set(ips)):
        commands.append("iptables -A OUTPUT -d %s -j DROP  # block traffic TO %s" % (ip, ip))
        commands.append("iptables -A INPUT -s %s -j DROP   # block traffic FROM %s" % (ip, ip))
        commands.append("nft add rule inet filter output ip daddr %s drop  # nft variant" % ip)
        commands.append("nft add rule inet filter input ip saddr %s drop   # nft variant" % ip)
    return commands
