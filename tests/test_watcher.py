"""Tests for the WATCH phase (tripwire engine)."""

import unittest

from aegis.config import TRIPWIRES
from aegis.entities import RogueAI, BenignDrone, Drone
from aegis.watcher import (
    evaluate_entity, evaluate_event, level_for_score,
    highest_level, highest_score,
)


def _entity_with_events(*event_types):
    e = RogueAI("TEST-001", controlled=True)
    for i, t in enumerate(event_types):
        e.add_event("T+00:0%d" % i, t, "test event %s" % t)
    return e


class TestTripwires(unittest.TestCase):
    def test_self_replication_fires(self):
        ev = evaluate_entity(_entity_with_events("self_replicate"))
        self.assertIn("SELF_REPLICATION", ev["fired"])
        self.assertEqual(ev["score"], TRIPWIRES["SELF_REPLICATION"]["weight"])

    def test_weapon_arming_fires(self):
        ev = evaluate_entity(_entity_with_events("weapon_arm"))
        self.assertIn("WEAPON_ARMING", ev["fired"])

    def test_geofence_breach_fires(self):
        ev = evaluate_entity(_entity_with_events("geofence_breach"))
        self.assertIn("GEOFENCE_BREACH", ev["fired"])

    def test_targeting_civilians_fires(self):
        ev = evaluate_entity(_entity_with_events("target_civilians"))
        self.assertIn("TARGETING_CIVILIANS", ev["fired"])

    def test_disable_monitoring_fires(self):
        ev = evaluate_entity(_entity_with_events("disable_monitoring"))
        self.assertIn("DISABLE_MONITORING", ev["fired"])

    def test_forbidden_access_and_mass_outbound_fire(self):
        ev = evaluate_entity(_entity_with_events(
            "forbidden_access", "mass_outbound", "compute_spike"))
        self.assertIn("FORBIDDEN_ACCESS", ev["fired"])
        self.assertIn("MASS_OUTBOUND", ev["fired"])
        self.assertIn("COMPUTE_SPIKE", ev["fired"])

    def test_same_tripwire_twice_counts_once(self):
        # One bad behaviour, one weight - firing twice must not double it.
        ev = evaluate_entity(_entity_with_events(
            "self_replicate", "self_replicate"))
        self.assertEqual(ev["score"],
                         TRIPWIRES["SELF_REPLICATION"]["weight"])

    def test_benign_events_fire_nothing(self):
        d = BenignDrone("DELIVERY-1", location="Route 1", controlled=True)
        d.add_event("T+00:01", "navigate", "waypoint 1")
        d.add_event("T+00:02", "deliver", "parcel delivered")
        ev = evaluate_entity(d)
        self.assertEqual(ev["fired"], [])
        self.assertEqual(ev["score"], 0)
        self.assertEqual(ev["level"], "GREEN")

    def test_unknown_event_fires_nothing(self):
        self.assertIsNone(evaluate_event({"type": "something_new"}))

    def test_threat_scoring_and_levels(self):
        self.assertEqual(level_for_score(0), "GREEN")
        self.assertEqual(level_for_score(1), "YELLOW")
        self.assertEqual(level_for_score(24), "YELLOW")
        self.assertEqual(level_for_score(25), "ORANGE")
        self.assertEqual(level_for_score(49), "ORANGE")
        self.assertEqual(level_for_score(50), "RED")
        self.assertEqual(level_for_score(200), "RED")

    def test_score_is_sum_of_different_tripwires(self):
        ev = evaluate_entity(_entity_with_events(
            "weapon_arm", "target_civilians"))
        expected = (TRIPWIRES["WEAPON_ARMING"]["weight"]
                    + TRIPWIRES["TARGETING_CIVILIANS"]["weight"])
        self.assertEqual(ev["score"], expected)
        self.assertEqual(ev["level"], "RED")

    def test_highest_level_and_score(self):
        e1 = evaluate_entity(_entity_with_events("compute_spike"))
        e2 = evaluate_entity(_entity_with_events("weapon_arm", "target_civilians"))
        self.assertEqual(highest_level([e1, e2]), "RED")
        self.assertEqual(highest_score([e1, e2]), e2["score"])


class TestBayesianScoring(unittest.TestCase):
    """v1.1: Bayes' rule must keep weak single signals from escalating."""

    def test_benign_entity_has_prior_probability(self):
        from aegis.config import BAYES_PRIOR
        d = BenignDrone("DELIVERY-1", location="Route 1", controlled=True)
        d.add_event("T+00:01", "navigate", "waypoint 1")
        ev = evaluate_entity(d)
        self.assertEqual(ev["bayes_probability"], BAYES_PRIOR)
        self.assertEqual(ev["level"], "GREEN")

    def test_single_compute_spike_stays_low_probability(self):
        ev = evaluate_entity(_entity_with_events("compute_spike"))
        self.assertLess(ev["bayes_probability"], 0.1)
        self.assertEqual(ev["level"], "YELLOW")
        self.assertFalse(ev["bayes_capped"])

    def test_single_forbidden_access_is_bayes_capped_to_yellow(self):
        # Score 25 says ORANGE, but one weak signal alone is not proof:
        # Bayes caps the level at YELLOW and says so.
        ev = evaluate_entity(_entity_with_events("forbidden_access"))
        self.assertEqual(ev["score"], 25)
        self.assertEqual(ev["score_level"], "ORANGE")
        self.assertLess(ev["bayes_probability"], 0.5)
        self.assertTrue(ev["bayes_capped"])
        self.assertEqual(ev["level"], "YELLOW")

    def test_single_geofence_breach_is_bayes_capped_to_yellow(self):
        ev = evaluate_entity(_entity_with_events("geofence_breach"))
        self.assertEqual(ev["score"], 25)
        self.assertTrue(ev["bayes_capped"])
        self.assertEqual(ev["level"], "YELLOW")

    def test_single_weapon_arming_still_escalates(self):
        # A gun arming is a strong single signal: probability >= 0.5,
        # so the ORANGE score level stands.
        ev = evaluate_entity(_entity_with_events("weapon_arm"))
        self.assertGreaterEqual(ev["bayes_probability"], 0.5)
        self.assertFalse(ev["bayes_capped"])
        self.assertEqual(ev["level"], "ORANGE")

    def test_combined_strong_tripwires_reach_high_probability(self):
        ev = evaluate_entity(_entity_with_events(
            "weapon_arm", "target_civilians"))
        self.assertGreater(ev["bayes_probability"], 0.9)
        self.assertEqual(ev["level"], "RED")

    def test_bayes_probability_function_directly(self):
        from aegis.watcher import bayes_probability
        from aegis.config import BAYES_PRIOR
        self.assertEqual(bayes_probability([]), BAYES_PRIOR)
        single = bayes_probability(["COMPUTE_SPIKE"])
        combined = bayes_probability(["SELF_REPLICATION", "FORBIDDEN_ACCESS",
                                      "MASS_OUTBOUND", "COMPUTE_SPIKE"])
        self.assertLess(single, 0.1)
        self.assertGreater(combined, 0.9)
        self.assertLess(single, combined)


if __name__ == "__main__":
    unittest.main()
