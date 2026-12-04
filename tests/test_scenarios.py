"""Tests for the scenarios and the isolator/stopper helpers."""

import unittest

from aegis.guardian import Guardian
from aegis.isolator import generate_firewall_commands, isolate_entity
from aegis.entities import RogueAI
from simulator.scenarios import list_scenarios, get_scenario


class TestScenarios(unittest.TestCase):
    def test_all_eleven_scenarios_defined(self):
        # v1.4 added daily-watch as the 8th scenario; v1.5 added
        # daily-target as the 9th; v1.6 added hunt-report as the 10th;
        # v1.7 added self-harden as the 11th.
        names = list_scenarios()
        self.assertEqual(len(names), 11)
        for expected in ("rogue-ai-replication", "drone-swarm",
                         "robot-dog", "benign-delivery",
                         "quantum-intercept", "global-watch",
                         "rogue-drone-takeover", "daily-watch",
                         "daily-target", "hunt-report", "self-harden"):
            self.assertIn(expected, names)

    def test_self_harden_tamper_raises_level(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        scenario = None
        try:
            scenario = get_scenario("self-harden")
            # The sealed evidence pack was edited after sealing:
            # the vault check flags it TAMPERED.
            integrity = scenario.vault["integrity"]
            self.assertFalse(integrity["ok"])
            self.assertEqual(len(integrity["tampered"]), 1)
            self.assertIn("fake-mcp", integrity["tampered"][0])
            # Two new attacks on AEGIS itself (PyPI supply chain +
            # agent hijack): the security level rises by 1. The
            # tripwires are checked in config.TRIPWIRES (not in
            # tripwires_added): building the scenario list already
            # runs self-harden once, so the names may already be
            # registered when this test runs.
            hardening = scenario.vault["hardening"]
            self.assertTrue(hardening["rose"])
            self.assertEqual(hardening["level_before"], 1)
            self.assertEqual(hardening["level"], 2)
            from aegis import config
            self.assertIn("SELF_SUPPLY_CHAIN", config.TRIPWIRES)
            self.assertIn("SELF_AGENT_ATTACK", config.TRIPWIRES)
            self.assertTrue(any("supply-chain" in r
                                for r in hardening["reasons"]))
            self.assertTrue(any("agent-attack" in r
                                for r in hardening["reasons"]))
            self.assertGreaterEqual(hardening["indicators_blocked"], 1)
            # The attacker that tried to blind AEGIS is stopped.
            guardian = Guardian(auto_confirm=False)
            incident = guardian.run(scenario, output_dir=tmpdir,
                                    print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
            shutil.rmtree(getattr(scenario, "self_harden_dir", ""),
                          ignore_errors=True)

    def test_daily_target_eliminates_kit_and_alerts_cloud(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            scenario = get_scenario("daily-target")
            targeting = scenario.intel_targeting["targeting"]
            self.assertEqual(len(targeting), 2)
            # CRITICAL fake agent kit: ELIMINATED (simulated).
            self.assertEqual(targeting[0]["severity"], "CRITICAL")
            self.assertEqual(targeting[0]["reach"], "ELIMINATED")
            self.assertEqual(targeting[0]["status"], "ELIMINATED")
            self.assertIsNotNone(targeting[0]["plan"])
            # HIGH attack on another company's cloud: OUT OF REACH.
            self.assertEqual(targeting[1]["severity"], "HIGH")
            self.assertEqual(targeting[1]["reach"], "OUT OF REACH")
            self.assertEqual(targeting[1]["status"],
                             "ALERTED_WITH_EVIDENCE")
            self.assertIn("Owner", targeting[1]["recommended_action"])
            guardian = Guardian(auto_confirm=False)
            incident = guardian.run(scenario, output_dir=tmpdir,
                                    print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
            # The controlled entity was stopped; the uncontrolled one
            # had its links isolated in simulation but was NOT shut
            # down - it got an evidence report for its owner instead.
            self.assertEqual(scenario.entities[0].status, "STOPPED")
            self.assertEqual(scenario.entities[1].status, "ISOLATED")
            self.assertTrue(any(a["action"] == "evidence_report_sent"
                                for a in incident.actions))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_hunt_report_ready_and_insufficient(self):
        import tempfile, shutil
        from aegis.report import (ANONYMOUS_LINE, allowed_contacts,
                                  authority_for, check_anonymity)
        tmpdir = tempfile.mkdtemp()
        scenario = None
        try:
            scenario = get_scenario("hunt-report")
            # The scenario writes its evidence packs and draft
            # reports under its own temp dir (not this tmpdir) -
            # clean that one up too.
            evidence = scenario.evidence
            self.assertEqual(len(evidence["items"]), 3)
            packs = evidence["packs"]
            self.assertEqual(len(packs), 2)
            # Fake MCP server kit: 2 independent sources + CVE ->
            # evidence 100, READY TO REPORT, one anonymous draft.
            strong = packs[0]
            self.assertEqual(strong["evidence_score"], 100)
            self.assertEqual(strong["status"], "READY TO REPORT")
            self.assertEqual(len(evidence["reports"]), 1)
            with open(evidence["reports"][0], encoding="utf-8") as f:
                report_text = f.read()
            self.assertIn("DRAFT (NOT SENT)", report_text)
            self.assertIn(ANONYMOUS_LINE, report_text)
            self.assertIn("How to send this anonymously", report_text)
            self.assertIn("GitHub", report_text)
            # No reporter identity: the authority's own published
            # contacts are allowed, everything else is refused.
            authority, secondaries, _ = authority_for(strong)
            self.assertTrue(check_anonymity(
                report_text, tmpdir,
                allow=allowed_contacts(authority, secondaries)))
            # AI agent update: 1 source, no indicators -> evidence
            # 25, INSUFFICIENT EVIDENCE, no report drafted.
            weak = packs[1]
            self.assertEqual(weak["evidence_score"], 25)
            self.assertEqual(weak["status"], "INSUFFICIENT EVIDENCE")
            guardian = Guardian(auto_confirm=False)
            incident = guardian.run(scenario, output_dir=tmpdir,
                                    print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
            shutil.rmtree(getattr(scenario, "evidence_dir", ""),
                          ignore_errors=True)

    def test_daily_watch_adds_tripwire_and_stops_agent(self):
        import tempfile, shutil
        from aegis import config
        tmpdir = tempfile.mkdtemp()
        try:
            scenario = get_scenario("daily-watch")
            # The simulated feed: 1 CRITICAL, 1 MEDIUM, 1 LOW.
            intel = scenario.intel
            self.assertEqual(len(intel["items"]), 3)
            self.assertEqual(intel["items"][0]["severity"], "CRITICAL")
            self.assertEqual(intel["items"][1]["severity"], "MEDIUM")
            self.assertEqual(intel["items"][2]["severity"], "LOW")
            # Only the CRITICAL item became a tripwire, on its own.
            self.assertEqual(intel["tripwires_added"],
                             ["INTEL_PROMPT_INJECTION"])
            self.assertIn("INTEL_PROMPT_INJECTION", config.TRIPWIRES)
            guardian = Guardian(auto_confirm=False)
            incident = guardian.run(scenario, output_dir=tmpdir,
                                    print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
            self.assertIn("INTEL_PROMPT_INJECTION",
                          incident.evaluations[0]["fired"])
            # No human was asked: the stop was autonomous.
            self.assertTrue(any(a["auto_confirmed_in_simulation"]
                                for a in incident.approvals))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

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
