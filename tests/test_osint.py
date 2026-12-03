"""Tests for the v1.2 OSINT module (live public data).

No test here touches the live network: every fetch goes through an
injected fake fetcher returning fixed JSON, or one that raises to
simulate the API being down. The global-watch scenario test runs
offline (sample data) for the same reason.
"""

import json
import unittest

from aegis.osint import (
    DEFAULT_BBOX, NoFlyZone, OpenSkyClient, PublicSourceRegistry,
    ThreatRules, parse_state_vector, scan_region,
)

# Fixed OpenSky-style payload: one normal airliner, one aircraft
# squawking hijack (7500) low over the zone, one with no baro
# altitude (geo fallback).
SAMPLE_PAYLOAD = {
    "time": 1796305478,
    "states": [
        ["06a3b7", "QTR8414 ", "Qatar", 1796305477, 1796305477,
         67.3877, 24.1373, 11887.2, False, 276.79, 90.64, 0, None,
         12504.42, "2146", False, 0],
        ["deadbe", "", "unknown", 1796305478, 1796305478,
         67.02, 24.88, 600.0, False, 260.0, 180.0, -12.7, None,
         610.0, "7500", False, 0],
        ["7c6b21", "PIA203  ", "Pakistan", 1796305400, 1796305400,
         67.1608, 24.9065, None, True, 0.0, 0.0, 0, None,
         30.0, "1200", False, 0],
    ],
}

KARACHI_ZONE = NoFlyZone("Karachi school zone", 24.86, 24.90,
                         67.00, 67.05, 5000)


def fake_fetcher_ok(url):
    return json.dumps(SAMPLE_PAYLOAD)


def fake_fetcher_down(url):
    raise ConnectionError("simulated network failure")


class TestParseStateVector(unittest.TestCase):
    def test_parse_normal_airliner(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][0])
        self.assertEqual(state["icao24"], "06a3b7")
        # Callsign is stripped of OpenSky's padding spaces.
        self.assertEqual(state["callsign"], "QTR8414")
        self.assertEqual(state["origin_country"], "Qatar")
        self.assertAlmostEqual(state["latitude"], 24.1373)
        self.assertAlmostEqual(state["longitude"], 67.3877)
        self.assertAlmostEqual(state["altitude_m"], 11887.2)
        self.assertAlmostEqual(state["velocity_ms"], 276.79)
        self.assertAlmostEqual(state["heading_deg"], 90.64)
        self.assertEqual(state["squawk"], "2146")
        self.assertFalse(state["on_ground"])

    def test_parse_missing_baro_altitude_uses_geo(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][2])
        self.assertIsNone(state["baro_altitude_m"])
        # Geometric altitude is the fallback.
        self.assertAlmostEqual(state["altitude_m"], 30.0)
        self.assertTrue(state["on_ground"])

    def test_parse_empty_callsign_and_squawk(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        self.assertEqual(state["callsign"], "")
        self.assertEqual(state["squawk"], "7500")


class TestThreatRules(unittest.TestCase):
    def test_squawk_7500_hijack_is_critical(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"]: f for f in findings}
        self.assertIn("SQUAWK_HIJACK", rules)
        self.assertEqual(rules["SQUAWK_HIJACK"]["severity"], "CRITICAL")

    def test_squawk_7700_emergency(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][0])
        state["squawk"] = "7700"
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"]: f for f in findings}
        self.assertIn("SQUAWK_EMERGENCY", rules)
        self.assertEqual(rules["SQUAWK_EMERGENCY"]["severity"], "CRITICAL")

    def test_squawk_7600_radio_failure(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][0])
        state["squawk"] = "7600"
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"]: f for f in findings}
        self.assertIn("SQUAWK_RADIO_FAILURE", rules)
        self.assertEqual(rules["SQUAWK_RADIO_FAILURE"]["severity"], "HIGH")

    def test_no_fly_zone_breach_below_ceiling(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertIn("NO_FLY_ZONE", rules)

    def test_no_fly_zone_no_finding_above_ceiling(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        state["altitude_m"] = 3000.0  # above the 5000 ft (1524 m) ceiling
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertNotIn("NO_FLY_ZONE", rules)

    def test_no_fly_zone_no_finding_outside_box(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        state["latitude"] = 25.5  # outside the zone
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertNotIn("NO_FLY_ZONE", rules)

    def test_no_callsign_low_fast(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertIn("NO_CALLSIGN_LOW_FAST", rules)

    def test_no_callsign_low_fast_needs_all_three(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        state["callsign"] = "ABC123"  # identified now
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertNotIn("NO_CALLSIGN_LOW_FAST", rules)

    def test_steep_descent(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertIn("STEEP_DESCENT", rules)

    def test_gentle_descent_is_not_flagged(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][1])
        state["vertical_rate_ms"] = -3.0
        findings = ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE])
        rules = {f["rule"] for f in findings}
        self.assertNotIn("STEEP_DESCENT", rules)

    def test_benign_airliner_has_no_findings(self):
        state = parse_state_vector(SAMPLE_PAYLOAD["states"][0])
        self.assertEqual(
            ThreatRules.evaluate_aircraft(state, [KARACHI_ZONE]), [])
        # The parked plane is benign too.
        parked = parse_state_vector(SAMPLE_PAYLOAD["states"][2])
        self.assertEqual(
            ThreatRules.evaluate_aircraft(parked, [KARACHI_ZONE]), [])


class TestOpenSkyClient(unittest.TestCase):
    def test_live_fetch_parses_states(self):
        client = OpenSkyClient(fetcher=fake_fetcher_ok)
        states, meta = client.fetch_states(DEFAULT_BBOX)
        self.assertTrue(meta["live"])
        self.assertEqual(meta["source"], "opensky-live")
        self.assertEqual(len(states), 3)
        self.assertEqual(meta["count"], 3)

    def test_offline_fallback_uses_sample_data_and_says_so(self):
        client = OpenSkyClient(fetcher=fake_fetcher_down)
        states, meta = client.fetch_states(DEFAULT_BBOX)
        self.assertFalse(meta["live"])
        self.assertEqual(meta["source"], "opensky-offline-sample")
        self.assertIn("SAMPLE", meta["note"])
        self.assertTrue(len(states) >= 1)
        self.assertIsNotNone(meta["error"])

    def test_cache_prevents_duplicate_fetches(self):
        calls = {"n": 0}

        def counting(url):
            calls["n"] += 1
            return json.dumps(SAMPLE_PAYLOAD)

        client = OpenSkyClient(fetcher=counting, cache_ttl=60)
        client.fetch_states(DEFAULT_BBOX)
        client.fetch_states(DEFAULT_BBOX)
        self.assertEqual(calls["n"], 1)


class TestScanRegion(unittest.TestCase):
    def test_scan_finds_hijack_in_sample_payload(self):
        client = OpenSkyClient(fetcher=fake_fetcher_ok)
        result = scan_region(bbox=DEFAULT_BBOX,
                             no_fly_zones=[KARACHI_ZONE], client=client)
        self.assertTrue(result["live"])
        self.assertEqual(result["aircraft_count"], 3)
        rules = {f["rule"] for f in result["findings"]}
        self.assertIn("SQUAWK_HIJACK", rules)
        self.assertIn("NO_FLY_ZONE", rules)
        # Only the hostile aircraft is flagged; the two normal ones
        # produce no findings.
        flagged = {f["icao24"] for f in result["findings"]}
        self.assertEqual(flagged, {"deadbe"})

    def test_scan_offline_reports_sample_flag(self):
        client = OpenSkyClient(fetcher=fake_fetcher_down)
        result = scan_region(bbox=DEFAULT_BBOX,
                             no_fly_zones=[KARACHI_ZONE], client=client)
        self.assertFalse(result["live"])
        self.assertIn("SAMPLE", result["note"])


class TestPublicSourceRegistry(unittest.TestCase):
    def test_check_all_live_with_fake_fetcher(self):
        def fake(url):
            if "opensky" in url:
                return json.dumps(SAMPLE_PAYLOAD)
            return json.dumps({"features": [{"a": 1}, {"b": 2}]})
        registry = PublicSourceRegistry(fetcher=fake)
        results = registry.check_all()
        self.assertEqual(results["OpenSky Network"], "live")
        self.assertEqual(results["USGS Earthquake Feed"], "live")
        self.assertFalse(any(s.needs_key for s in registry.sources))

    def test_check_all_unreachable_with_failing_fetcher(self):
        registry = PublicSourceRegistry(fetcher=fake_fetcher_down)
        results = registry.check_all()
        self.assertEqual(results["OpenSky Network"], "unreachable")
        self.assertEqual(results["USGS Earthquake Feed"], "unreachable")


class TestGlobalWatchScenario(unittest.TestCase):
    def test_offline_scenario_ends_stopped_hostile_red(self):
        import tempfile, shutil
        from aegis.guardian import Guardian
        from aegis.watcher import evaluate_all, highest_level
        from simulator.scenarios import get_scenario
        scenario = get_scenario("global-watch")
        # The scan ran offline: sample data, clearly flagged.
        self.assertFalse(scenario.osint["live"])
        self.assertIn("SAMPLE", scenario.osint["note"])
        self.assertTrue(scenario.osint["injected_hostile"])
        # The injected hostile aircraft is RED; normal traffic is GREEN.
        evaluations = {ev["entity"]: ev
                       for ev in evaluate_all(scenario.entities)}
        hostile = evaluations["AC-deadbe"]
        self.assertEqual(hostile["level"], "RED")
        self.assertIn("OSINT_THREAT", hostile["fired"])
        self.assertIn("GEOFENCE_BREACH", hostile["fired"])
        for entity_id, ev in evaluations.items():
            if entity_id != "AC-deadbe":
                self.assertEqual(ev["level"], "GREEN",
                                 "%s should stay GREEN" % entity_id)
        self.assertEqual(highest_level(evaluate_all(scenario.entities)),
                         "RED")

    def test_global_watch_run_alerts_authorities_leaves_traffic_alone(self):
        import tempfile, shutil
        from aegis.guardian import Guardian
        from simulator.scenarios import get_scenario
        tmpdir = tempfile.mkdtemp()
        try:
            scenario = get_scenario("global-watch")
            guardian = Guardian(auto_confirm=True)
            incident = guardian.run(scenario, output_dir=tmpdir,
                                    print_timeline=False)
            self.assertEqual(incident.threat_level, "RED")
            self.assertEqual(incident.status, "STOPPED")
            # The hostile aircraft got an authorities alert, NOT a
            # shutdown: AEGIS never touches an aircraft.
            self.assertTrue(any(a["action"] == "authorities_alert_sent"
                                for a in incident.actions))
            self.assertFalse(any(a["action"] == "kill_process"
                                 for a in incident.actions))
            # Normal aircraft were never touched.
            normal = [e for e in scenario.entities
                      if e.id != "AC-deadbe"]
            self.assertTrue(all(e.status == "ACTIVE" for e in normal))
            # The incident records the OSINT scan honestly.
            self.assertIsNotNone(incident.osint)
            self.assertFalse(incident.osint["live"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
