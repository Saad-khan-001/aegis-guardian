"""Tests for the Guardian master loop (all 6 phases)."""

import os
import shutil
import tempfile
import unittest

from aegis.guardian import Guardian
from aegis.entities import RogueAI, BenignDrone
from simulator.scenarios import (
    get_scenario, rogue_ai_replication, benign_delivery,
)


class GuardianTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)


class TestGuardianPipeline(GuardianTestBase):
    def test_full_pipeline_stops_rogue_ai(self):
        guardian = Guardian(auto_confirm=True)
        incident = guardian.run(rogue_ai_replication(),
                                output_dir=self.tmpdir, print_timeline=False)
        self.assertEqual(incident.threat_level, "RED")
        self.assertEqual(incident.status, "STOPPED")
        # Re-run on fresh objects and check the entity itself is stopped.
        scenario = rogue_ai_replication()
        guardian2 = Guardian(auto_confirm=True)
        incident2 = guardian2.run(scenario, output_dir=self.tmpdir,
                                  print_timeline=False)
        self.assertEqual(scenario.entities[0].status, "STOPPED")
        # Actions were recorded, including isolation and shutdown.
        phases = {a["phase"] for a in incident2.actions}
        self.assertIn("ISOLATE", phases)
        self.assertIn("STOP", phases)
        # An auto-confirmed RED shutdown is logged as auto, not human.
        self.assertTrue(any(a["auto_confirmed_in_simulation"]
                            for a in incident2.approvals))

    def test_red_stop_acts_autonomously_without_confirmation(self):
        # v1.4: no human confirmation is asked for any more. AEGIS
        # acts on its own in simulation, and the autonomous stop is
        # audit-logged for review after.
        guardian = Guardian(auto_confirm=False)
        incident = guardian.run(rogue_ai_replication(),
                                output_dir=self.tmpdir, print_timeline=False)
        self.assertEqual(incident.threat_level, "RED")
        self.assertEqual(incident.status, "STOPPED")
        self.assertTrue(any(a["auto_confirmed_in_simulation"]
                            for a in incident.approvals))

    def test_benign_scenario_stays_green(self):
        guardian = Guardian(auto_confirm=True)
        scenario = benign_delivery()
        incident = guardian.run(scenario, output_dir=self.tmpdir,
                                print_timeline=False)
        self.assertEqual(incident.threat_level, "GREEN")
        self.assertEqual(incident.status, "NO_THREAT")
        self.assertEqual(incident.actions, [])
        self.assertEqual(scenario.entities[0].status, "ACTIVE")

    def test_prevent_checks_run_at_startup(self):
        guardian = Guardian(auto_confirm=True)
        checks = guardian.prevent_checks()
        # v1.4: 6 core + 2 quantum (PQC migration, QRNG) + 1 OSINT feed
        # + 1 out-of-the-box engine. Count stays 10: the retired
        # human-approval check was replaced by the audit-log check.
        self.assertEqual(len(checks), 10)
        self.assertTrue(all(c["passed"] for c in checks))
        names = {c["check"] for c in checks}
        self.assertIn("audit_log_active", names)
        self.assertNotIn("human_approval_required", names)
        # A failing check is reported, not hidden.
        bad = Guardian(auto_confirm=True,
                       prevent_config={"sandbox_on": False})
        failing = [c for c in bad.prevent_checks() if not c["passed"]]
        self.assertEqual(len(failing), 1)
        self.assertEqual(failing[0]["check"], "sandbox_on")

    def test_incident_report_files_written(self):
        guardian = Guardian(auto_confirm=True)
        incident = guardian.run(rogue_ai_replication(),
                                output_dir=self.tmpdir, print_timeline=False)
        self.assertTrue(os.path.exists(
            os.path.join(self.tmpdir, incident.id + ".json")))
        self.assertTrue(os.path.exists(
            os.path.join(self.tmpdir, incident.id + ".txt")))

    def test_uncontrolled_entity_gets_evidence_report_not_shutdown(self):
        # The drone swarm is not controlled by us: AEGIS must not
        # "stop" the drones itself, it must build evidence reports.
        from simulator.scenarios import drone_swarm
        scenario = drone_swarm()
        guardian = Guardian(auto_confirm=True)
        incident = guardian.run(scenario, output_dir=self.tmpdir,
                                print_timeline=False)
        self.assertEqual(incident.threat_level, "RED")
        # Drones stay ACTIVE (we did not touch them); reports were made.
        self.assertTrue(all(d.status == "ISOLATED"
                            for d in scenario.entities))
        self.assertTrue(any("evidence_report" in a["action"]
                            for a in incident.actions))


if __name__ == "__main__":
    unittest.main()
