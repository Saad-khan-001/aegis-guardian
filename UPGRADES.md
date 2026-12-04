# AEGIS — Future Upgrade Suggestions (beyond v1.1)

## Completed in v1.7 (4 December 2026)
- **Evidence vault & self-hardening.** Every evidence pack and
  draft report is sealed with SHA-256 in a hash chain (mode
  0600) and the whole vault is verified every morning - a
  changed seal is a TAMPERED alert and a RED incident. And the
  guardian raises its own security level by one whenever a NEW
  attack on itself appears (supply chain, agent attack, account
  takeover, tampered vault): new tripwire + blocklist, level
  never goes down — see `aegis/evidence_vault.py`,
  `aegis/self_harden.py`, `python3 main.py --daily-watch`, and
  the `self-harden` scenario. Sealing proves tampering; it does
  not stop an attacker with full machine access. (This was not
  itemised in the list below; it is recorded here so the list
  stays honest.)

## Completed in v1.6 (4 December 2026)
- **Hunt and report — global, evidence first.** The daily watch
  now collects HARD EVIDENCE for every targeted threat (2+
  independent sources, exact indicators, score 0-100, threshold
  60) and DRAFTS an anonymous takedown / abuse report for the
  right authority in the right country (global directory, all
  contacts verified live 4 Dec 2026) — see `aegis/evidence.py`,
  `aegis/report.py`, `aegis/authorities.json`,
  `python3 main.py --daily-watch`, and the `hunt-report`
  scenario. Reports carry NO name at all and are DRAFT ONLY:
  AEGIS never sends anything, and an anonymity check refuses to
  save any report or evidence pack containing personal identity.
  (This was not itemised in the list below; it is recorded here
  so the list stays honest.)

## Completed in v1.5 (4 December 2026)
- **Daily target and eliminate.** The daily watch now TARGETS
  every CRITICAL/HIGH threat through the full 6-phase cycle in
  simulation (status ELIMINATED or OUT OF REACH — ALERTED WITH
  EVIDENCE), with a per-threat incident file, an out-of-the-box
  plan, a recommended action, and a local blocklist that hardens
  the next day's watch (+25 on a hit, 7-day reappearance check) —
  see `aegis/daily_target.py`, `python3 main.py --daily-watch`,
  and the `daily-target` scenario. (This was not itemised in the
  list below; it is recorded here so the list stays honest.)

## Completed in v1.4 (4 December 2026)
- **Autonomous daily threat reading.** AEGIS now reads new AI
  threats every day on its own from public sources (NVD, CISA KEV,
  The Hacker News, BleepingComputer), scores them, and adds
  tripwires for HIGH/CRITICAL items by itself — see
  `aegis/threat_intel.py` and `python3 main.py --daily-watch`.
  (This was not itemised in the list below; it is recorded here
  so the list stays honest.)

Each suggestion has one line on WHY it matters and WHAT it needs.
None of these are built yet. The list is a plan, not a promise — and
none of them change the Shannon/Turing/Rice limits: there will never
be a perfect mathematical guarantee, only stronger layers.

1. **Hardware QRNG chips**
   Why: v1.1's QRNG is OS entropy standing in for quantum hardware;
   a real chip gives true quantum randomness an adversary cannot
   predict or reproduce.
   Needs: certified QRNG hardware (e.g. ID Quantique, QuintessenceLabs
   devices) plugged into the `SimulatedQRNG` interface.

2. **QKD links between guardian nodes**
   Why: quantum key distribution lets guardian nodes share keys with
   eavesdropping detection built into physics — a tapped link reveals
   itself.
   Needs: fibre links with QKD endpoints, or trusted-node QKD
   networks; standardisation on ETSI QKD interfaces.

3. **Fault-tolerant quantum computers for large Grover searches**
   Why: v1.1's Grover simulator handles 4 qubits (16 items); a real
   quantum computer could search millions of threat fingerprints in
   ~1,000 steps instead of ~500,000 classical checks.
   Needs: fault-tolerant quantum hardware (error-corrected logical
   qubits), which does not exist yet at that scale.

4. **Formal verification of the watcher core**
   Why: the watcher is the one component that must never be wrong;
   a machine-checked proof for its small, simple core would catch
   logic bugs testing cannot.
   Needs: the watcher rewritten in a verifiable subset and proved with
   a proof assistant (Coq, Lean, or TLA+ model checking). Rice's
   theorem still blocks a general safety proof — only the small core
   can be proved.

5. **Federated network of guardian systems across countries**
   Why: a rogue AI does not respect borders; one country's guardian
   alone cannot see or stop a threat hosted in another country.
   Needs: a shared threat-intelligence protocol, agreed data formats,
   and mutual legal assistance treaties for cross-border incidents.

6. **Quantum gravimeters / magnetometers for hidden-device detection**
   Why: quantum sensors can detect hidden machines, underground
   cables, and shielded hardware that cameras and RF detectors miss.
   Needs: field-deployable cold-atom gravimeters and diamond-NV
   magnetometers, plus sensor-fusion software in the watcher.

7. **International legal framework for cross-border shutdown authority**
   Why: today AEGIS may only build evidence reports for machines it
   does not own; stopping a rogue system abroad needs the owner's or
   the authorities' action, which is slow.
   Needs: treaties and national laws defining who may order an
   emergency isolation, under what evidence, with what oversight and
   liability — the legal equivalent of a fire brigade's right to
   break down a door.

8. **Red-team exercises against the guardian itself**
   Why: a guardian is a target. Adversaries will try to blind it,
   feed it false data, or turn its shutdown power against innocent
   systems — the worst failure is the guardian itself going rogue.
   Needs: regular authorised attack simulations, a separate watchdog
   that watches the watcher, and a manual override that no software
   can disable.
