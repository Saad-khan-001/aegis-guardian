"""Min-cut isolation (v1.1): cut the SMALLEST set of links that
isolates the threat.

The old strategy blocked every link of every rogue entity. That works,
but it cuts more than needed. Min-cut finds the smallest set of links
whose removal separates all CONFIRMED (rogue) nodes from the clean
network and the outside world. When several rogue machines share one
gateway, cutting that one gateway isolates all of them at once.

How it works (max-flow / min-cut theorem):
- The threat map becomes a flow network. Flow runs from a super-source
  (connected to every CONFIRMED node) to a super-sink (connected from
  every CLEAN node and the outside world).
- Each link node (an IP address or a cloud account) is SPLIT into an
  in-half and an out-half joined by an edge of capacity 1: blocking
  that link costs 1. Entity nodes have infinite capacity: you cannot
  "block" an entity, you shut it down (Phase 4 does that).
- The Edmonds-Karp algorithm finds the maximum flow. The min-cut
  theorem says the max flow equals the value of the smallest cut, and
  the cut edges are exactly the links to block.

If no finite cut exists (for example a rogue entity is wired directly
to a clean entity with no link in between), the function reports
finite=False and the isolator falls back to the old block-all strategy.

Pure Python, standard library only.
"""

from collections import deque

INF = 10 ** 9


# ---------------------------------------------------------------------------
# Generic max-flow / min-cut (Edmonds-Karp)
# ---------------------------------------------------------------------------
def edmonds_karp(n_nodes, edges, source, sink):
    """Max flow and min cut on a directed graph.

    `edges`: list of (u, v, capacity). Parallel edges are allowed.
    Returns (flow_value, cut_edges) where cut_edges is a list of
    (u, v, capacity) from the original edge list: the edges that go
    from the source side to the sink side in the minimum cut.
    """
    # Residual capacities, stored as dicts so parallel edges add up.
    residual = [dict() for _ in range(n_nodes)]
    for u, v, cap in edges:
        if cap <= 0:
            continue
        residual[u][v] = residual[u].get(v, 0) + cap
        residual[v].setdefault(u, 0)  # reverse edge, capacity 0

    flow = 0
    while True:
        # BFS for a shortest augmenting path.
        parent = [-1] * n_nodes
        parent[source] = source
        queue = deque([source])
        while queue and parent[sink] == -1:
            u = queue.popleft()
            for v, cap in residual[u].items():
                if cap > 0 and parent[v] == -1:
                    parent[v] = u
                    queue.append(v)
        if parent[sink] == -1:
            break  # no more augmenting path: flow is maximum

        # Bottleneck capacity along the path.
        bottleneck = INF
        v = sink
        while v != source:
            u = parent[v]
            bottleneck = min(bottleneck, residual[u][v])
            v = u
        # Augment the flow along the path.
        v = sink
        while v != source:
            u = parent[v]
            residual[u][v] -= bottleneck
            residual[v][u] = residual[v].get(u, 0) + bottleneck
            v = u
        flow += bottleneck

    # Reachable set from the source in the residual graph.
    reachable = [False] * n_nodes
    reachable[source] = True
    queue = deque([source])
    while queue:
        u = queue.popleft()
        for v, cap in residual[u].items():
            if cap > 0 and not reachable[v]:
                reachable[v] = True
                queue.append(v)

    cut_edges = [(u, v, cap) for (u, v, cap) in edges
                 if reachable[u] and not reachable[v]]
    return flow, cut_edges


# ---------------------------------------------------------------------------
# Threat map -> flow network
# ---------------------------------------------------------------------------
def _worst_status(statuses):
    """Worst of several statuses: CONFIRMED > SUSPECTED > CLEAN."""
    order = {"CLEAN": 0, "SUSPECTED": 1, "CONFIRMED": 2}
    return max(statuses, key=lambda s: order.get(s, 0))


def build_threat_graph(threat_map):
    """Build the flow network for a threat map.

    Returns (n_nodes, edges, source, sink, labels) where labels maps
    a node index to a dict describing it:
        {"kind": "source"/"sink"/"outside"/"entity"/"link",
         "id": threat-map node id (for entity/link nodes),
         "node_kind": threat-map node kind,
         "internal": (in_index, out_index) for split nodes}
    Entity nodes have infinite internal capacity; link nodes (IP
    addresses, cloud accounts) have capacity 1; the outside world has
    infinite capacity.
    """
    # Deduplicate nodes by id; a shared gateway keeps its worst status.
    unique = {}
    for node in threat_map["nodes"]:
        node_id = node["id"]
        if node_id in unique:
            old = unique[node_id]
            old["status"] = _worst_status([old["status"], node["status"]])
        else:
            unique[node_id] = dict(node)

    nodes = list(unique.values())
    index = {}   # threat-map id -> (in_index, out_index)
    labels = {}  # node index -> label dict
    next_index = 0

    def new_node(label):
        nonlocal next_index
        idx = next_index
        next_index += 1
        labels[idx] = label
        return idx

    source = new_node({"kind": "source", "id": "SOURCE"})
    sink = new_node({"kind": "sink", "id": "SINK"})
    outside_in = new_node({"kind": "outside", "id": "OUTSIDE"})
    outside_out = new_node({"kind": "outside", "id": "OUTSIDE"})

    edges = []
    # Split every threat-map node into in/out halves.
    for node in nodes:
        in_idx = new_node({"kind": "entity" if node["kind"].startswith("entity:")
                           else "link",
                           "id": node["id"], "node_kind": node["kind"]})
        out_idx = new_node({"kind": "entity" if node["kind"].startswith("entity:")
                            else "link",
                            "id": node["id"], "node_kind": node["kind"]})
        index[node["id"]] = (in_idx, out_idx)
        internal_cap = INF if node["kind"].startswith("entity:") else 1
        edges.append((in_idx, out_idx, internal_cap))

    # Parent-child relations are links with infinite capacity.
    for node in nodes:
        parent = node.get("parent")
        if parent and parent in index:
            p_in, p_out = index[parent]
            c_in, c_out = index[node["id"]]
            edges.append((p_out, c_in, INF))
            edges.append((c_out, p_in, INF))

    # Every IP address can reach the outside world.
    for node in nodes:
        if node["kind"] == "ip":
            _, out_idx = index[node["id"]]
            edges.append((out_idx, outside_in, INF))
    edges.append((outside_in, outside_out, INF))

    # Source feeds every CONFIRMED node; CLEAN nodes and the outside
    # world drain into the sink.
    for node in nodes:
        in_idx, out_idx = index[node["id"]]
        if node["status"] == "CONFIRMED":
            edges.append((source, in_idx, INF))
        elif node["status"] == "CLEAN":
            edges.append((out_idx, sink, INF))
    edges.append((outside_out, sink, INF))

    return next_index, edges, source, sink, labels


def min_cut_links(threat_map):
    """Smallest set of links to cut to isolate all CONFIRMED nodes.

    Returns {"finite": bool, "value": int, "links": [...]} where each
    link is {"id": ..., "kind": "ip"/"cloud_account", "capacity": 1}.
    finite=False means no finite cut exists (a rogue node is wired
    directly to a clean node with no link in between) - the caller
    must fall back to the block-all strategy.
    """
    confirmed = [n for n in threat_map["nodes"] if n["status"] == "CONFIRMED"]
    if not confirmed:
        return {"finite": True, "value": 0, "links": []}

    n_nodes, edges, source, sink, labels = build_threat_graph(threat_map)
    flow, cut_edges = edmonds_karp(n_nodes, edges, source, sink)

    if flow >= INF // 2:
        # The only cuts use an infinite-capacity edge: no finite cut.
        return {"finite": False, "value": flow, "links": []}

    links = []
    seen = set()
    for u, v, cap in cut_edges:
        lu, lv = labels.get(u, {}), labels.get(v, {})
        # A cut through a link node's internal edge (in -> out) means
        # "block this link". Both halves carry the same threat-map id.
        if (lu.get("kind") == "link" and lv.get("kind") == "link"
                and lu.get("id") == lv.get("id")):
            node_id = lu["id"]
            if node_id not in seen:
                seen.add(node_id)
                links.append({
                    "id": node_id,
                    "kind": lu.get("node_kind", "link"),
                    "capacity": cap,
                })
    return {"finite": True, "value": len(links), "links": links}
