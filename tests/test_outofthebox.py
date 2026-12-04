"""Tests for the v1.3 out-of-the-box engine.

The engine invents neutralisation plans for physical threats. It
only PLANS and SIMULATES - nothing here transmits a radio signal or
touches a real machine. The tests check the ranking, the novel
combinations, the legality gate, and the full rogue-drone-takeover
scenario end to end.
"""

import unittest

from aegis.outofthebox import (
    PRIMITIVES, TRIPLE_LOCK_IDS, ENGINE_PRIMITIVE_COUNT,
    plan_neutralisation, legality_gate, simulate_plan,
    borrowed_hands_for, _make_plan,
)
from aegis.guardian import Guardian
from simulator.scenarios import get_scenario, list_scenarios

DRONE_THREAT = {
    "id": "ROGUE-DRONE-01",
    "kind": "drone",
    "location": "City park, crowd gathering",
    "protocol_known": True,
    "autonomous": True,
    "armed": True,
}
POLICE = {"civilian", "police"}
CIVILIAN = {"civilian"}
MILITARY = {"civilian", "military"}


def _primitive(pid):
    return [p for p in PRIMITIVES if p["id"] == pid][0]


class TestPrimitives(unittest.TestCase):
    def test_library_has_twelve_primitives(self):
        self.assertEqual(len(PRIMITIVES), 12)
        self.assertEqual(ENGINE_PRIMITIVE_COUNT, 12)

    def test_every_primitive_has_an_actor(self):
        # Self-Reliance Principle: SELF = AEGIS does it alone,
        # BORROWED = needs authorities / a human / outside hardware.
        for p in PRIMITIVES:
            self.assertIn(p.get("actor"), ("SELF", "BORROWED"), p["id"])
        actors = {p["id"]: p["actor"] for p in PRIMITIVES}
        self.assertEqual(actors["c2_isolation"], "SELF")
        self.assertEqual(actors["remote_id_tracing"], "SELF")
        self.assertEqual(actors["area_warning_broadcast"], "SELF")
        self.assertEqual(actors["automated_defence_trigger"], "SELF")
        self.assertEqual(actors["control_link_jamming"], "BORROWED")
        self.assertEqual(actors["sensor_overload"], "BORROWED")

    def test_every_primitive_is_fully_described(self):
        required = ("id", "name", "description", "targets",
                    "requirements", "legality", "effectiveness",
                    "collateral_risk", "feasibility", "sim_seconds",
                    "simulated_effect", "risks")
        for p in PRIMITIVES:
            for field in required:
                self.assertIn(field, p, p["id"])
            self.assertTrue(0 <= p["effectiveness"] <= 100, p["id"])
            self.assertTrue(0 <= p["collateral_risk"] <= 100, p["id"])
            self.assertTrue(0 <= p["feasibility"] <= 100, p["id"])
            self.assertIn(p["legality"],
                          ("CIVILIAN_LEGAL", "AUTHORITY_ONLY",
                           "MILITARY_ONLY"), p["id"])

    def test_sensor_overload_is_military_only_with_warning(self):
        p = _primitive("sensor_overload")
        self.assertEqual(p["legality"], "MILITARY_ONLY")
        self.assertIn("WARNING", p["description"])
        self.assertTrue(p["collateral_risk"] >= 70)


class TestPlanner(unittest.TestCase):
    def test_ranked_plans_for_drone_threat(self):
        plans = plan_neutralisation(DRONE_THREAT, POLICE)
        self.assertGreaterEqual(len(plans), 3)
        scores = [p["score"] for p in plans]
        self.assertEqual(scores, sorted(scores, reverse=True))
        for p in plans:
            self.assertIn("reason", p)
            self.assertTrue(p["reason"])
            self.assertIn("needs", p)
            self.assertTrue(p["needs"])
            self.assertIn("authorise", p)
            self.assertTrue(p["risks"])

    def test_triple_lock_present_and_novel(self):
        plans = plan_neutralisation(DRONE_THREAT, POLICE)
        triple = [p for p in plans
                  if tuple(p["primitive_ids"]) == TRIPLE_LOCK_IDS]
        self.assertEqual(len(triple), 1)
        self.assertTrue(triple[0]["novel"])
        self.assertIn("Triple Lock", triple[0]["name"])
        self.assertEqual(len(triple[0]["primitive_ids"]), 3)

    def test_triple_lock_present_for_civilian_too(self):
        # The Triple Lock is shown to a civilian as well - just
        # gated NEEDS AUTHORITY, never hidden.
        plans = plan_neutralisation(DRONE_THREAT, CIVILIAN)
        triple = [p for p in plans
                  if tuple(p["primitive_ids"]) == TRIPLE_LOCK_IDS]
        self.assertEqual(len(triple), 1)
        gate = legality_gate(triple[0], CIVILIAN)
        self.assertFalse(gate["allowed"])
        self.assertEqual(gate["status"], "NEEDS AUTHORITY")

    def test_best_plan_outranks_high_risk_plan(self):
        plans = plan_neutralisation(DRONE_THREAT, POLICE)
        best = plans[0]
        overload = _make_plan([_primitive("sensor_overload")],
                              DRONE_THREAT, POLICE)
        self.assertGreater(best["score"], overload["score"])
        # The military-only sensor overload is also heavily penalised
        # for a civilian operator.
        overload_civ = _make_plan([_primitive("sensor_overload")],
                                  DRONE_THREAT, CIVILIAN)
        self.assertLess(overload_civ["score"], 0)

    def test_self_reliant_plan_gets_bonus(self):
        # The same combination scores exactly 5 points higher when
        # AEGIS does it all itself than when it needs borrowed hands.
        prims = [_primitive("c2_isolation"),
                 _primitive("remote_id_tracing")]
        self_plan = _make_plan(prims, DRONE_THREAT, CIVILIAN)
        borrowed = [dict(p, actor="BORROWED") for p in prims]
        borrowed_plan = _make_plan(borrowed, DRONE_THREAT, CIVILIAN)
        self.assertTrue(self_plan["self_reliant"])
        self.assertFalse(borrowed_plan["self_reliant"])
        self.assertEqual(self_plan["score"],
                         borrowed_plan["score"] + 5)

    def test_civilian_best_executable_plan_is_mostly_self(self):
        # For a civilian facing the takeover drone, the best plan
        # they may actually run is mostly done by AEGIS itself.
        plans = plan_neutralisation(DRONE_THREAT, CIVILIAN)
        chosen = [p for p in plans
                  if legality_gate(p, CIVILIAN)["allowed"]][0]
        self_actors = [a for a in chosen["actors"] if a == "SELF"]
        self.assertGreaterEqual(len(self_actors), 2)
        self.assertIn("C2 server isolation", chosen["name"])
        self.assertEqual(
            plan_neutralisation({"kind": "benign_drone"}), [])
        self.assertEqual(
            plan_neutralisation({"kind": "benign_drone"}, POLICE), [])

    def test_aircraft_gets_only_self_warning_plans(self):
        # An aircraft gets no stop plan (AEGIS never touches one),
        # but it does get the SELF warning broadcast: AEGIS can warn
        # people in the area by itself.
        plans = plan_neutralisation({"kind": "aircraft"})
        self.assertEqual(len(plans), 1)
        self.assertTrue(plans[0]["self_reliant"])
        self.assertEqual(plans[0]["primitive_ids"],
                         ["area_warning_broadcast"])

    def test_protocol_takeover_needs_known_protocol(self):
        unknown = dict(DRONE_THREAT, protocol_known=False)
        plans = plan_neutralisation(unknown, POLICE)
        self.assertFalse(any("protocol_takeover" in p["primitive_ids"]
                             for p in plans))


class TestLegalityGate(unittest.TestCase):
    def _authority_plan(self):
        plans = plan_neutralisation(DRONE_THREAT, POLICE)
        return [p for p in plans
                if p["legality"] == "AUTHORITY_ONLY"][0]

    def test_gate_blocks_authority_plan_for_civilian(self):
        plan = self._authority_plan()
        gate = legality_gate(plan, CIVILIAN)
        self.assertFalse(gate["allowed"])
        self.assertEqual(gate["status"], "NEEDS AUTHORITY")
        self.assertIn("Pakistan", gate["reason"])

    def test_gate_allows_authority_plan_for_police(self):
        plan = self._authority_plan()
        gate = legality_gate(plan, POLICE)
        self.assertTrue(gate["allowed"])
        self.assertIn("EXECUTABLE", gate["status"])

    def test_gate_military_only_needs_military(self):
        overload = _make_plan([_primitive("sensor_overload")],
                              DRONE_THREAT, POLICE)
        self.assertFalse(legality_gate(overload, POLICE)["allowed"])
        self.assertFalse(legality_gate(overload, CIVILIAN)["allowed"])
        self.assertTrue(legality_gate(overload, MILITARY)["allowed"])

    def test_gate_allows_civilian_legal_plan_for_anyone(self):
        civil = _make_plan([_primitive("c2_isolation")],
                           DRONE_THREAT, CIVILIAN)
        self.assertEqual(civil["legality"], "CIVILIAN_LEGAL")
        self.assertTrue(legality_gate(civil, CIVILIAN)["allowed"])
        self.assertTrue(legality_gate(civil, POLICE)["allowed"])


class TestBorrowedHands(unittest.TestCase):
    def test_borrowed_hands_lines(self):
        civil = _make_plan([_primitive("c2_isolation")],
                           DRONE_THREAT, CIVILIAN)
        self.assertIn("human operator",
                      borrowed_hands_for(civil))
        authority = _make_plan([_primitive("control_link_jamming")],
                               DRONE_THREAT, POLICE)
        self.assertIn("police", borrowed_hands_for(authority))
        military = _make_plan([_primitive("sensor_overload")],
                              DRONE_THREAT, MILITARY)
        self.assertIn("military", borrowed_hands_for(military))
        self.assertIn("nobody", borrowed_hands_for(None).lower())

    def test_simulate_plan_forced_landing(self):
        plans = plan_neutralisation(DRONE_THREAT, POLICE)
        chosen = [p for p in plans
                  if legality_gate(p, POLICE)["allowed"]][0]
        sim = simulate_plan(chosen, DRONE_THREAT)
        self.assertTrue(sim["simulated"])
        self.assertTrue(sim["success"])
        self.assertIn("landed", sim["outcome"])
        self.assertTrue(sim["steps"])
        self.assertGreater(sim["total_seconds"], 0)


class TestTakeoverScenario(unittest.TestCase):
    def test_rogue_drone_takeover_ends_stopped_with_forced_landing(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            scenario = get_scenario("rogue-drone-takeover")
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(scenario, output_dir=tmpdir,
                                    print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
            ootb = incident.out_of_the_box
            self.assertIsNotNone(ootb)
            self.assertEqual(len(ootb["threats"]), 1)
            threat = ootb["threats"][0]
            self.assertGreaterEqual(len(threat["ranked_plans"]), 3)
            # A novel combination (the Triple Lock) is in the list.
            self.assertTrue(any("Triple Lock" in p["name"]
                                for p in threat["ranked_plans"]))
            # At least one plan is shown as NEEDS AUTHORITY
            # (military-only sensor overload for a police operator).
            self.assertTrue(any(not p["gate"]["allowed"]
                                for p in threat["ranked_plans"]))
            # The chosen plan was simulated to a forced landing.
            self.assertIsNotNone(threat["chosen_plan"])
            self.assertTrue(threat["simulation"]["success"])
            self.assertIn("landed", threat["simulation"]["outcome"])
            # Borrowed hands: who runs the chosen plan.
            self.assertIn("police", threat["borrowed_hands"])
            # Self-Reliance Principle: the report separates what
            # AEGIS does itself from what needs others. The chosen
            # plan (jam + C2 cut + warning) is done partly by AEGIS
            # itself (C2 cut, warning) and partly by the police (jam).
            sr = threat["self_reliance"]
            self.assertIn("C2 server isolation", sr["done_by_aegis"])
            self.assertIn("Area warning broadcast", sr["done_by_aegis"])
            self.assertIn("Control-link jamming (RF)",
                          sr["needs_others"])
            # The incident text report carries the plans + hands.
            text = incident.to_text()
            self.assertIn("Triple Lock", text)
            self.assertIn("Borrowed hands", text)
            self.assertIn("Done by AEGIS itself", text)
            self.assertIn("Needs others", text)
            self.assertIn("landed", text)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_drone_swarm_report_lists_ranked_plans(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(get_scenario("drone-swarm"),
                                    output_dir=tmpdir, print_timeline=False)
            self.assertEqual(incident.status, "STOPPED")
            self.assertIsNotNone(incident.out_of_the_box)
            # All three drones got plans; a civilian operator sees
            # authority-only plans marked NEEDS AUTHORITY.
            self.assertEqual(len(incident.out_of_the_box["threats"]), 3)
            for t in incident.out_of_the_box["threats"]:
                self.assertTrue(t["ranked_plans"])
                self.assertTrue(any(not p["gate"]["allowed"]
                                    for p in t["ranked_plans"]))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_benign_scenario_gets_no_plans(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(get_scenario("benign-delivery"),
                                    output_dir=tmpdir, print_timeline=False)
            self.assertEqual(incident.status, "NO_THREAT")
            self.assertIsNone(incident.out_of_the_box)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_min_cut_still_works(self):
        import tempfile, shutil
        tmpdir = tempfile.mkdtemp()
        try:
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(
                get_scenario("rogue-ai-replication"),
                output_dir=tmpdir, print_timeline=False)
            self.assertIsNotNone(incident.min_cut)
            self.assertEqual(len(incident.min_cut["links"]), 3)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_eleven_scenarios_listed(self):
        # v1.6 added hunt-report as the 10th scenario; v1.7 added
        # self-harden as the 11th.
        self.assertEqual(len(list_scenarios()), 11)
        self.assertIn("rogue-drone-takeover", list_scenarios())
        self.assertIn("daily-watch", list_scenarios())
        self.assertIn("daily-target", list_scenarios())
        self.assertIn("hunt-report", list_scenarios())
        self.assertIn("self-harden", list_scenarios())


if __name__ == "__main__":
    unittest.main()
