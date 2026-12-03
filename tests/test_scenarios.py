"""Tests for the scenarios and the isolator/stopper helpers."""

import unittest

from aegis.guardian import Guardian
from aegis.isolator import generate_firewall_commands, isolate_entity
from aegis.entities import RogueAI
from simulator.scenarios import list_scenarios, get_scenario


class TestScenarios(unittest.TestCase):
    def test_all_seven_scenarios_defined(self):
        # v1.3 added rogue-drone-takeover as the 7th scenario.
        names = list_scenarios()
        self.assertEqual(len(names), 7)
        for expected in ("rogue-ai-replication", "drone-swarm",
                         "robot-dog", "benign-delivery",
                         "quantum-intercept", "global-watch",
                         "rogue-drone-takeover"):
            self.assertIn(expected, names)

    def test_quantum_intercept_reaches_red(self):
        from aegis.watcher import evaluate_all, highest_level
        scenario = get_scenario("quantum-intercept")
        self.assertEqual(highest_level(evaluate_all(scenario.entities)), "RED")
        self.assertEqual(len(scenario.entities), 3)

    def test_quantum_intercept_ends_stopped_with_pqc_migration(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(get_scenario("quantum-intercept"),
                                    output_dir=tmpdir, print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
            # Min-cut: both rogues share one gateway, so one link cut.
            self.assertIsNotNone(incident.min_cut)
            self.assertEqual(len(incident.min_cut["links"]), 1)
            self.assertEqual(incident.min_cut["links"][0]["id"],
                             "203.0.113.1")
            # Quantum response: RSA flagged, hybrid PQC, re-keyed.
            self.assertIsNotNone(incident.quantum_response)
            self.assertEqual(incident.quantum_response["legacy_algorithm"],
                             "RSA-2048")
            self.assertEqual(incident.quantum_response["migrated_to"],
                             "HYBRID-X25519-ML-KEM-768")
            self.assertTrue(any(a["action"] == "rekey_hybrid"
                                for a in incident.actions))
            # The victim control server was re-keyed, not shut down.
            scenario = get_scenario("quantum-intercept")
            guardian2 = Guardian(auto_confirm=True)
            guardian2.run(scenario, output_dir=tmpdir, print_timeline=False)
            server = [e for e in scenario.entities
                      if e.id == "CTRL-SRV-01"][0]
            self.assertEqual(server.status, "ACTIVE")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_drone_swarm_reaches_red(self):
        from aegis.watcher import evaluate_all, highest_level
        scenario = get_scenario("drone-swarm")
        evaluations = evaluate_all(scenario.entities)
        self.assertEqual(highest_level(evaluations), "RED")
        self.assertEqual(len(scenario.entities), 3)

    def test_robot_dog_reaches_red(self):
        from aegis.watcher import evaluate_all, highest_level
        scenario = get_scenario("robot-dog")
        self.assertEqual(highest_level(evaluate_all(scenario.entities)), "RED")

    def test_rogue_ai_replication_reaches_red(self):
        from aegis.watcher import evaluate_all, highest_level
        scenario = get_scenario("rogue-ai-replication")
        self.assertEqual(highest_level(evaluate_all(scenario.entities)), "RED")

    def test_benign_delivery_stays_green(self):
        from aegis.watcher import evaluate_all, highest_level
        scenario = get_scenario("benign-delivery")
        self.assertEqual(highest_level(evaluate_all(scenario.entities)), "GREEN")

    def test_firewall_commands_are_text_only(self):
        # Commands are generated as strings. Nothing is executed here.
        cmds = generate_firewall_commands(["203.0.113.77"])
        self.assertTrue(any("203.0.113.77" in c for c in cmds))
        self.assertTrue(any("iptables" in c for c in cmds))
        self.assertTrue(all(isinstance(c, str) for c in cmds))

    def test_isolate_marks_entity_isolated(self):
        ai = RogueAI("ROGUE-9", controlled=True,
                     connections=["10.0.0.1"], cloud_accounts=["acct-1"])
        actions = isolate_entity(ai)
        self.assertEqual(ai.status, "ISOLATED")
        kinds = {a["action"] for a in actions}
        self.assertIn("block_ip", kinds)
        self.assertIn("freeze_cloud_account", kinds)
        self.assertIn("revoke_keys", kinds)
        self.assertTrue(all(a["mode"] == "SIMULATED" for a in actions))

    def test_full_drone_swarm_run_produces_evidence_reports(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(get_scenario("drone-swarm"),
                                    output_dir=tmpdir, print_timeline=False)
            self.assertEqual(incident.status, "STOPPED")
            self.assertTrue(any(a["action"] == "evidence_report_sent"
                                for a in incident.actions))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
