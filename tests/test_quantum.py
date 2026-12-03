"""Tests for the v1.1 quantum upgrades (aegis/quantum.py).

Everything here is simulated on classical hardware: the QRNG uses
operating-system entropy, the PQC exchange shows the hybrid shape
with hashes (never production crypto), and Grover runs on a 4-qubit
state vector. The tests check that the simulations are CORRECT, not
that real quantum hardware exists.
"""

import unittest

from aegis.quantum import (
    SimulatedQRNG, CryptoRegistry, CRYPTO_ALGORITHMS,
    hybrid_key_exchange, grover_search, search_incident_log,
    classical_detection_probability, quantum_detection_probability,
    detection_range_for_probability, quantum_advantage_db,
)


class TestQRNG(unittest.TestCase):
    def test_random_bytes_length_and_uniqueness(self):
        q = SimulatedQRNG()
        a = q.random_bytes(32)
        b = q.random_bytes(32)
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, b)

    def test_not_hardware_backed(self):
        # Honesty flag: v1.1 has no real QRNG chip.
        self.assertFalse(SimulatedQRNG.HARDWARE_BACKED)

    def test_random_interval_within_bounds(self):
        q = SimulatedQRNG()
        for _ in range(20):
            delay = q.random_interval(30.0, 90.0)
            self.assertGreaterEqual(delay, 30.0)
            self.assertLessEqual(delay, 90.0)

    def test_next_check_delay_is_unpredictable(self):
        q = SimulatedQRNG()
        delays = {q.next_check_delay(60.0, jitter=0.5) for _ in range(20)}
        self.assertGreater(len(delays), 5)  # not a fixed schedule
        for d in delays:
            self.assertGreaterEqual(d, 30.0)
            self.assertLessEqual(d, 90.0)

    def test_random_interval_rejects_bad_bounds(self):
        with self.assertRaises(ValueError):
            SimulatedQRNG().random_interval(90.0, 30.0)


class TestCryptoRegistry(unittest.TestCase):
    def test_legacy_algorithms_flagged_quantum_vulnerable(self):
        reg = CryptoRegistry()
        for name in ("RSA-2048", "ECC-P256"):
            flag = reg.flag_quantum_vulnerable(name)
            self.assertTrue(flag["quantum_vulnerable"])
            self.assertIn("MIGRATE", flag["action"])

    def test_pqc_algorithms_not_vulnerable(self):
        reg = CryptoRegistry()
        for name in ("ML-KEM-768", "ML-DSA-65",
                     "HYBRID-X25519-ML-KEM-768"):
            self.assertFalse(reg.flag_quantum_vulnerable(name)
                             ["quantum_vulnerable"])

    def test_registry_swaps_algorithms(self):
        reg = CryptoRegistry()
        self.assertEqual(reg.current, "RSA-2048")
        reg.set_algorithm("HYBRID-X25519-ML-KEM-768")
        self.assertEqual(reg.current, "HYBRID-X25519-ML-KEM-768")
        with self.assertRaises(ValueError):
            reg.set_algorithm("NOT-A-REAL-ALGORITHM")

    def test_migrate_to_pqc_plan(self):
        reg = CryptoRegistry()
        plan = reg.migrate_to_pqc("RSA-2048")
        self.assertEqual(plan["from"], "RSA-2048")
        self.assertEqual(plan["to"], "HYBRID-X25519-ML-KEM-768")
        self.assertGreaterEqual(len(plan["steps"]), 4)
        self.assertTrue(any("RSA-2048" in s for s in plan["steps"]))
        # Already-safe algorithms need no migration.
        done = reg.migrate_to_pqc("ML-KEM-768")
        self.assertEqual(done["steps"], [])

    def test_audit_flags_everything(self):
        reg = CryptoRegistry()
        audit = reg.audit()
        self.assertEqual(len(audit), len(CRYPTO_ALGORITHMS))
        vulnerable = {a["algorithm"] for a in audit if a["quantum_vulnerable"]}
        self.assertEqual(vulnerable, {"RSA-2048", "ECC-P256"})

    def test_hybrid_key_exchange_is_simulated_and_unique(self):
        first = hybrid_key_exchange("CTRL-SRV-01")
        second = hybrid_key_exchange("CTRL-SRV-01")
        self.assertTrue(first["simulated"])
        self.assertIn("never hand-roll crypto", first["warning"].lower())
        self.assertEqual(first["algorithm"], "HYBRID-X25519-ML-KEM-768")
        self.assertNotEqual(first["session_key_fingerprint"],
                            second["session_key_fingerprint"])


class TestGrover(unittest.TestCase):
    def test_grover_finds_marked_item(self):
        for marked in (0, 5, 15):
            result = grover_search(marked, n_qubits=4)
            self.assertEqual(result["found"], marked)
            self.assertGreater(result["probability"], 0.9)
            self.assertEqual(result["iterations"], 3)
            self.assertEqual(result["n_items"], 16)
            # Probabilities sum to 1.
            self.assertAlmostEqual(sum(result["distribution"]), 1.0, places=6)

    def test_grover_rejects_bad_index(self):
        with self.assertRaises(ValueError):
            grover_search(16, n_qubits=4)
        with self.assertRaises(ValueError):
            grover_search(-1, n_qubits=4)

    def test_search_incident_log_finds_target(self):
        log = [{"id": "INC-%02d" % i, "fingerprint": "fp-%02d" % i}
               for i in range(10)]
        result = search_incident_log(log, "fp-07")
        self.assertIsNotNone(result["found"])
        self.assertEqual(result["found"]["id"], "INC-07")
        self.assertGreater(result["grover"]["probability"], 0.9)

    def test_search_incident_log_misses_absent_fingerprint(self):
        log = [{"id": "INC-%02d" % i, "fingerprint": "fp-%02d" % i}
               for i in range(5)]
        result = search_incident_log(log, "fp-99")
        self.assertIsNone(result["found"])
        self.assertIsNone(result["grover"])


class TestQuantumSensing(unittest.TestCase):
    def test_quantum_beats_classical_at_same_range(self):
        for distance in (5.0, 8.0, 12.0):
            self.assertGreater(
                quantum_detection_probability(distance),
                classical_detection_probability(distance))

    def test_quantum_reaches_further_at_90_percent(self):
        self.assertGreater(
            detection_range_for_probability(0.9, quantum=True),
            detection_range_for_probability(0.9, quantum=False))

    def test_advantage_is_6_db(self):
        self.assertEqual(quantum_advantage_db(), 6.0)

    def test_detection_at_zero_range_is_certain(self):
        self.assertEqual(classical_detection_probability(0), 1.0)
        self.assertEqual(quantum_detection_probability(0), 1.0)


if __name__ == "__main__":
    unittest.main()
