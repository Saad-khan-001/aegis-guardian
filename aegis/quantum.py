"""Quantum upgrades (v1.1) - quantum-inspired, SIMULATED on classical
hardware. No real quantum computer exists here.

What is real in this module:
- The MATHEMATICS: Grover's search (a genuine state-vector
  simulation), Shannon-style detection-probability models, and the
  crypto-agility design are all real and correct.
- The RANDOMNESS: `secrets` is real operating-system entropy.

What is SIMULATED (and labelled so everywhere):
- The QRNG: production must use certified quantum hardware (for
  example a QRNG chip). Here `secrets` stands in for it.
- The post-quantum key exchange: production must use a certified
  NIST ML-KEM library. The code below derives keys with SHA-3/SHAKE
  only to SHOW the hybrid shape. Hand-rolled crypto must NEVER be
  used in production.
- Grover's search runs on 4 qubits (16 items). A fault-tolerant
  quantum computer would be needed for large searches.
- Quantum sensing uses the published 6 dB quantum-illumination
  advantage as an illustrative model, not a measurement.

The impossibility theorems do NOT change: quantum computing makes
some calculations faster, but Shannon, Turing and Rice still hold.
See the maths document can-advanced-ai-be-cut-off.pdf.
"""

import hashlib
import math
import secrets


# ---------------------------------------------------------------------------
# 1. QRNG - quantum random number source (simulated)
# ---------------------------------------------------------------------------
class SimulatedQRNG:
    """Randomness source with a quantum interface.

    HARDWARE_BACKED is False: this is the operating system's
    cryptographically secure randomness (`secrets`), standing in for a
    real quantum random number generator. A production guardian must
    plug in certified QRNG hardware behind this same interface.

    Used for unpredictable monitor scheduling: if the checks run at
    perfectly regular times, an adversary can time its attack between
    checks. Random intervals remove that predictability.
    """

    HARDWARE_BACKED = False

    def random_bytes(self, n):
        """n unpredictable random bytes."""
        return secrets.token_bytes(n)

    def random_interval(self, low_seconds, high_seconds):
        """A random time in [low_seconds, high_seconds]."""
        if low_seconds >= high_seconds:
            raise ValueError("low_seconds must be below high_seconds")
        span_ms = int(round((high_seconds - low_seconds) * 1000))
        return low_seconds + secrets.randbelow(span_ms + 1) / 1000.0

    def next_check_delay(self, base_seconds, jitter=0.5):
        """Next monitor delay: base +/- jitter, never below 10% of base.

        Example: base 60 s, jitter 0.5 -> a delay between 30 and 90 s,
        unpredictable to anyone watching the schedule.
        """
        low = base_seconds * max(0.1, 1.0 - jitter)
        high = base_seconds * (1.0 + jitter)
        return self.random_interval(low, high)

    def random_choice(self, sequence):
        """Pick one item from a sequence, unpredictably."""
        if not sequence:
            raise ValueError("cannot choose from an empty sequence")
        return sequence[secrets.randbelow(len(sequence))]


# ---------------------------------------------------------------------------
# 2. Post-quantum crypto readiness - crypto-agility registry
# ---------------------------------------------------------------------------
CRYPTO_ALGORITHMS = {
    "RSA-2048": {
        "family": "legacy",
        "quantum_vulnerable": True,
        "note": "Breakable by Shor's algorithm on a large quantum computer.",
    },
    "ECC-P256": {
        "family": "legacy",
        "quantum_vulnerable": True,
        "note": "Breakable by Shor's algorithm on a large quantum computer.",
    },
    "ML-KEM-768": {
        "family": "pqc",
        "quantum_vulnerable": False,
        "note": "NIST FIPS 203 (2024): lattice-based key encapsulation.",
    },
    "ML-DSA-65": {
        "family": "pqc",
        "quantum_vulnerable": False,
        "note": "NIST FIPS 204 (2024): lattice-based signatures.",
    },
    "HYBRID-X25519-ML-KEM-768": {
        "family": "hybrid",
        "quantum_vulnerable": False,
        "note": "Classical X25519 + ML-KEM-768: safe if EITHER part holds.",
    },
}


class CryptoRegistry:
    """Crypto agility: algorithms are data, not code.

    The guardian never hard-codes one algorithm. It asks the registry
    which algorithm to use, so migrating (for example RSA -> hybrid
    PQC) means changing one setting, not rewriting the system.
    """

    def __init__(self):
        self.algorithms = {name: dict(info)
                           for name, info in CRYPTO_ALGORITHMS.items()}
        # v1.1 starts on the legacy default on purpose: the audit must
        # be able to FIND the vulnerability and the migration must be
        # something the system actually does.
        self.current = "RSA-2048"

    def set_algorithm(self, name):
        """Swap the active algorithm by name. Unknown names are refused."""
        if name not in self.algorithms:
            raise ValueError("Unknown algorithm: %s" % name)
        self.current = name
        return self.current

    def flag_quantum_vulnerable(self, name):
        """Report whether one algorithm is quantum-vulnerable."""
        if name not in self.algorithms:
            raise ValueError("Unknown algorithm: %s" % name)
        info = self.algorithms[name]
        return {
            "algorithm": name,
            "family": info["family"],
            "quantum_vulnerable": info["quantum_vulnerable"],
            "note": info["note"],
            "action": ("MIGRATE TO PQC - quantum-vulnerable"
                       if info["quantum_vulnerable"] else "OK"),
        }

    def audit(self):
        """Flag every registered algorithm. Returns a list of flags."""
        return [self.flag_quantum_vulnerable(name)
                for name in sorted(self.algorithms)]

    def migrate_to_pqc(self, from_algorithm,
                       to_algorithm="HYBRID-X25519-ML-KEM-768"):
        """Migration plan from a legacy algorithm to post-quantum crypto.

        Returns the plan as data. It is a SIMULATED plan in v1.1: the
        steps are real operational steps, but no real keys are moved.
        """
        flag = self.flag_quantum_vulnerable(from_algorithm)
        if not flag["quantum_vulnerable"]:
            return {
                "from": from_algorithm,
                "to": to_algorithm,
                "status": "NOT NEEDED - already quantum-safe",
                "steps": [],
            }
        return {
            "from": from_algorithm,
            "to": to_algorithm,
            "status": "SIMULATED PLAN - production must use a certified "
                      "ML-KEM library",
            "steps": [
                "1. Flag %s as QUANTUM-VULNERABLE and stop trusting "
                "new keys made with it." % from_algorithm,
                "2. Generate fresh hybrid keys (%s) for the control "
                "server." % to_algorithm,
                "3. Re-key: replace the old keys on every guarded system.",
                "4. Re-isolate: cut any session that used the old keys.",
                "5. Verify: confirm no system still accepts %s."
                % from_algorithm,
            ],
        }


def hybrid_key_exchange(peer_id, qrng=None):
    """SIMULATED hybrid key exchange (classical + post-quantum shape).

    Derives a classical-style part and a PQC-style part and combines
    them with SHA3-512, returning only fingerprints - never raw key
    material. This SHOWS the hybrid shape only. Production MUST use a
    certified NIST ML-KEM library; hand-rolled crypto must never be
    used in production.
    """
    q = qrng or SimulatedQRNG()
    classical_secret = q.random_bytes(32)
    classical_part = hashlib.sha256(
        b"X25519-SIMULATED:" + peer_id.encode("utf-8")
        + classical_secret).hexdigest()
    pqc_secret = q.random_bytes(32)
    pqc_part = hashlib.shake_256(
        b"ML-KEM-768-SIMULATED:" + peer_id.encode("utf-8")
        + pqc_secret).hexdigest(32)
    session = hashlib.sha3_512(
        (classical_part + pqc_part).encode("utf-8")).hexdigest()
    return {
        "peer": peer_id,
        "algorithm": "HYBRID-X25519-ML-KEM-768",
        "classical_part_fingerprint": classical_part[:16],
        "pqc_part_fingerprint": pqc_part[:16],
        "session_key_fingerprint": session[:32],
        "simulated": True,
        "warning": "SIMULATED exchange. Production must use a certified "
                   "ML-KEM library; never hand-roll crypto.",
    }


# ---------------------------------------------------------------------------
# 3. Grover's search - small state-vector quantum simulator
# ---------------------------------------------------------------------------
def grover_search(marked_index, n_qubits=4, iterations=None):
    """Grover's algorithm, simulated with complex amplitudes.

    Searches N = 2**n_qubits items for the one marked item. A classical
    search needs on average N/2 checks; Grover needs about
    (pi/4) * sqrt(N) steps - a quadratic speedup. For 4 qubits
    (N = 16) that is 3 steps, with about 96% success probability.

    Deterministic: the simulator has no randomness, so the same marked
    index always gives the same result. Returns the most likely index,
    its probability, the iteration count, and the full distribution.
    """
    n_items = 2 ** n_qubits
    if not 0 <= marked_index < n_items:
        raise ValueError("marked_index must be in range(0, %d)" % n_items)
    if iterations is None:
        iterations = max(1, round(math.pi / 4 * math.sqrt(n_items)))

    # Uniform superposition: every item equally likely.
    start = complex(1.0 / math.sqrt(n_items), 0)
    amp = [start] * n_items
    for _ in range(iterations):
        # Oracle: flip the sign of the marked item.
        amp[marked_index] = -amp[marked_index]
        # Diffusion: invert every amplitude about the mean.
        mean = sum(amp) / n_items
        amp = [2 * mean - a for a in amp]

    probs = [abs(a) ** 2 for a in amp]
    best = max(range(n_items), key=lambda i: probs[i])
    return {
        "marked": marked_index,
        "found": best,
        "probability": probs[best],
        "iterations": iterations,
        "n_qubits": n_qubits,
        "n_items": n_items,
        "distribution": probs,
    }


def search_incident_log(incidents, target_fingerprint):
    """Find one incident in a log using Grover's search (simulated).

    `incidents`: list of dicts, each with a "fingerprint" string.
    Only the first 16 incidents fit in the 4-qubit simulator; the
    rest are out of scope for this version. Returns
    {"found": incident or None, "grover": grover result or None,
     "slots_checked": int}. Deterministic.
    """
    slots = incidents[:16]
    target_slot = None
    for i, incident in enumerate(slots):
        if incident.get("fingerprint") == target_fingerprint:
            target_slot = i
            break
    if target_slot is None:
        return {"found": None, "grover": None,
                "slots_checked": len(slots),
                "reason": "fingerprint not in the first 16 log entries"}
    result = grover_search(target_slot, n_qubits=4)
    found = slots[result["found"]] if result["found"] == target_slot else None
    return {"found": found, "grover": result,
            "slots_checked": len(slots),
            "reason": None if found else "Grover returned a wrong slot "
                      "(about 4% of the time at 4 qubits)"}


# ---------------------------------------------------------------------------
# 4. Quantum sensing (simulated) - quantum illumination / quantum radar
# ---------------------------------------------------------------------------
def quantum_advantage_db():
    """Published quantum-illumination advantage: 6 dB.

    Lloyd (Science, 2008): in the low-brightness regime, quantum
    illumination improves the detection error exponent by up to 6 dB
    over the best classical radar. This module uses that number as an
    ILLUSTRATIVE model, not a measurement from real hardware.
    """
    return 6.0


def classical_detection_probability(range_km, r0_km=5.0):
    """Classical radar: detection probability vs range.

    Simple radar-equation shape: P = 1 / (1 + (R/R0)^4). R0 is the
    range where detection is 50%. Default R0 = 5 km for a small drone.
    """
    if range_km <= 0:
        return 1.0
    return 1.0 / (1.0 + (range_km / r0_km) ** 4)


def quantum_detection_probability(range_km, r0_km=5.0):
    """Quantum-enhanced radar: same shape, longer effective range.

    A 6 dB power advantage stretches the range by 10^(6/40) = 1.41x
    under the R^4 radar law. SIMULATED model - see the note above.
    """
    advantage = 10 ** (quantum_advantage_db() / 40.0)
    return classical_detection_probability(range_km, r0_km * advantage)


def detection_range_for_probability(probability, quantum=False, r0_km=5.0):
    """The range at which detection probability falls to `probability`."""
    if not 0.0 < probability < 1.0:
        raise ValueError("probability must be between 0 and 1")
    r0 = r0_km
    if quantum:
        r0 = r0_km * 10 ** (quantum_advantage_db() / 40.0)
    return r0 * ((1.0 - probability) / probability) ** 0.25
