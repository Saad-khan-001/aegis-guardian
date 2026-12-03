"""Tests for the v1.1 min-cut isolation (aegis/graphcut.py)."""

import unittest

from aegis.graphcut import edmonds_karp, min_cut_links
from aegis.tracer import build_threat_map
from aegis.watcher import evaluate_all
from simulator.scenarios import get_scenario


class TestEdmondsKarp(unittest.TestCase):
    def test_diamond_graph_known_answer(self):
        # Classic test graph: source 0, sink 3.
        #   0 -> 1 (3), 0 -> 2 (2), 1 -> 3 (2), 2 -> 3 (3), 1 -> 2 (1)
        # Max flow = 5: 0->1->3 (2), 0->1->2->3 (1), 0->2->3 (2).
        edges = [(0, 1, 3), (0, 2, 2), (1, 3, 2), (2, 3, 3), (1, 2, 1)]
        flow, cut = edmonds_karp(4, edges, 0, 3)
        self.assertEqual(flow, 5)
        self.assertEqual(sum(c for _, _, c in cut), 5)

    def test_single_edge(self):
        flow, cut = edmonds_karp(2, [(0, 1, 7)], 0, 1)
        self.assertEqual(flow, 7)
        self.assertEqual(cut, [(0, 1, 7)])

    def test_disconnected_graph(self):
        flow, cut = edmonds_karp(3, [(0, 1, 5)], 0, 2)
        self.assertEqual(flow, 0)
        self.assertEqual(cut, [])


class TestMinCutLinks(unittest.TestCase):
    def test_rogue_ai_needs_three_link_cuts(self):
        scenario = get_scenario("rogue-ai-replication")
        threat_map = build_threat_map(scenario.entities,
                                      evaluate_all(scenario.entities))
        cut = min_cut_links(threat_map)
        self.assertTrue(cut["finite"])
        self.assertEqual(cut["value"], 3)
        self.assertEqual(
            sorted(l["id"] for l in cut["links"]),
            ["10.0.4.11", "10.0.4.12", "203.0.113.77"])

    def test_shared_gateway_needs_one_link_cut(self):
        # Both rogue copies in quantum-intercept share gateway
        # 203.0.113.1: one cut isolates both at once.
        scenario = get_scenario("quantum-intercept")
        threat_map = build_threat_map(scenario.entities,
                                      evaluate_all(scenario.entities))
        cut = min_cut_links(threat_map)
        self.assertTrue(cut["finite"])
        self.assertEqual(cut["value"], 1)
        self.assertEqual(cut["links"][0]["id"], "203.0.113.1")

    def test_drone_swarm_needs_three_link_cuts(self):
        scenario = get_scenario("drone-swarm")
        threat_map = build_threat_map(scenario.entities,
                                      evaluate_all(scenario.entities))
        cut = min_cut_links(threat_map)
        self.assertTrue(cut["finite"])
        self.assertEqual(cut["value"], 3)

    def test_no_confirmed_nodes_needs_no_cut(self):
        scenario = get_scenario("benign-delivery")
        threat_map = build_threat_map(scenario.entities,
                                      evaluate_all(scenario.entities))
        cut = min_cut_links(threat_map)
        self.assertTrue(cut["finite"])
        self.assertEqual(cut["value"], 0)
        self.assertEqual(cut["links"], [])

    def test_min_cut_never_exceeds_block_all(self):
        # Min-cut must never cut MORE links than blocking every link.
        for name in ("rogue-ai-replication", "drone-swarm", "robot-dog",
                     "quantum-intercept"):
            scenario = get_scenario(name)
            threat_map = build_threat_map(
                scenario.entities, evaluate_all(scenario.entities))
            cut = min_cut_links(threat_map)
            all_links = {n["id"] for n in threat_map["nodes"]
                         if n["kind"] in ("ip", "cloud_account")}
            self.assertLessEqual(len(cut["links"]), len(all_links))


if __name__ == "__main__":
    unittest.main()
