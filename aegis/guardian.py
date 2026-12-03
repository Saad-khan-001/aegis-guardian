"""The Guardian: the master loop that runs the 6-phase algorithm.

Order (exactly as in the design document):
    Phase 6 PREVENT - configuration checks at startup (before anything).
    Phase 1 WATCH   - tripwires over every behaviour event.
    Phase 2 TRACE   - build the threat map.
    Phase 3 ISOLATE - cut the network (simulated).
    Phase 4 STOP    - shut down what we control; evidence report for
                      what we do not. RED needs a human to confirm.
    Phase 5 VERIFY  - 7-day watch. If the threat reappears, go back
                      to TRACE and repeat once, then report.

Human-in-the-loop rule: a RED-level STOP is never done by the machine
alone. With --auto-confirm (simulation only) the guardian records
that the confirmation was automatic. Without it, in an interactive
terminal it asks the human to type YES; in a non-interactive run it
refuses and raises RequiresHumanConfirmation.
"""

import datetime
import sys

from aegis import config
from aegis.config import LEVEL_GREEN, LEVEL_RED, PREVENT_CHECKS
from aegis.watcher import evaluate_all, highest_level, highest_score
from aegis.tracer import build_threat_map
from aegis.isolator import isolate_threat_map, generate_firewall_commands
from aegis.stopper import stop_all
from aegis.verifier import verify_all
from aegis.incident import Incident
from aegis.quantum import (
    CryptoRegistry, hybrid_key_exchange, SimulatedQRNG,
    classical_detection_probability, quantum_detection_probability,
    detection_range_for_probability,
)
from aegis.outofthebox import (
    plan_neutralisation, legality_gate, simulate_plan,
    borrowed_hands_for,
    PHYSICAL_KINDS,
)


class RequiresHumanConfirmation(Exception):
    """Raised when a RED stop needs a human and none is available."""


class Guardian:
    def __init__(self, prevent_config=None, auto_confirm=False,
                 operator="human-operator", audit_log=None,
                 operator_authority=None):
        """prevent_config: dict of check name -> True/False.
        Missing checks default to True (safe system).
        audit_log: path of the audit log file, or None for no file.
        operator_authority: set of authorities this operator holds,
        e.g. {"civilian"} or {"civilian", "police"}. It decides
        which out-of-the-box plans may be run (v1.3): authority-only
        plans are NEEDS AUTHORITY for a civilian operator."""
        self.prevent_config = dict(prevent_config or {})
        self.auto_confirm = auto_confirm
        self.operator = operator
        self.audit_log = audit_log
        self.operator_authority = set(operator_authority or {"civilian"})
    def _audit(self, text):
        """Append one entry to the audit log file (if configured)."""
        if not self.audit_log:
            return
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with open(self.audit_log, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (stamp, text))

    # -- Phase 6: PREVENT (startup checks) -------------------------------
    def prevent_checks(self):
        """Run the PREVENT configuration checks. Returns list of results."""
        results = []
        for name, description in PREVENT_CHECKS:
            passed = self.prevent_config.get(name, True)
            results.append({
                "check": name,
                "description": description,
                "passed": bool(passed),
            })
        return results

    # -- Quantum response (v1.1) -------------------------------------------
    def quantum_response(self, scenario, incident):
        """Post-quantum response to a quantum key break (SIMULATED).

        Flags the broken legacy keys, migrates the control server to
        the hybrid post-quantum exchange, re-keys, and re-isolates.
        All steps are recorded as QUANTUM actions on the incident.
        Returns the quantum response record.
        """
        qinfo = getattr(scenario, "quantum", None) or {}
        legacy = qinfo.get("legacy_algorithm", "RSA-2048")
        control_server = qinfo.get("control_server", "control-server")
        registry = CryptoRegistry()
        flag = registry.flag_quantum_vulnerable(legacy)
        plan = registry.migrate_to_pqc(legacy)
        new_algorithm = plan["to"]
        registry.set_algorithm(new_algorithm)
        session = hybrid_key_exchange(control_server)

        def qaction(action, target, detail):
            import datetime
            return {
                "time": datetime.datetime.now(
                    datetime.timezone.utc).isoformat(),
                "phase": "QUANTUM",
                "action": action,
                "target": target,
                "mode": "SIMULATED",
                "status": "done",
                "detail": detail,
            }

        actions = [
            qaction("flag_quantum_vulnerable", legacy,
                    "Flagged %s as QUANTUM-VULNERABLE: %s"
                    % (legacy, flag["note"])),
            qaction("migrate_pqc", new_algorithm,
                    "Migration plan: %s -> %s (%s)."
                    % (legacy, new_algorithm, plan["status"])),
            qaction("rekey_hybrid", control_server,
                    "Re-keyed %s with %s (SIMULATED hybrid exchange; "
                    "session fingerprint %s)."
                    % (control_server, new_algorithm,
                       session["session_key_fingerprint"])),
            qaction("re_isolate", control_server,
                    "Re-isolated %s: every session that used the old %s "
                    "keys was cut." % (control_server, legacy)),
        ]
        incident.add_actions(actions)
        record = {
            "legacy_algorithm": legacy,
            "attack": qinfo.get("attack", "Shor's algorithm (simulated)"),
            "flag": flag,
            "migration_plan": plan,
            "migrated_to": new_algorithm,
            "control_server": control_server,
            "session_key_fingerprint": session["session_key_fingerprint"],
            "simulated": True,
        }
        incident.quantum_response = record
        return record

    # -- Quantum sensing note (v1.1) ---------------------------------------
    def quantum_sensing_note(self, scenario, incident):
        """Compare classical vs quantum radar detection (SIMULATED model).

        Returns a note dict, or None when the scenario has no sensing
        data. The numbers come from the quantum-illumination model in
        aegis.quantum - an illustration, not a hardware measurement.
        """
        sensing = getattr(scenario, "quantum_sensing", None)
        if not sensing:
            return None
        range_km = sensing.get("range_km", 8.0)
        p_classical = classical_detection_probability(range_km)
        p_quantum = quantum_detection_probability(range_km)
        r_classical = detection_range_for_probability(0.9, quantum=False)
        r_quantum = detection_range_for_probability(0.9, quantum=True)
        return {
            "range_km": range_km,
            "classical_detection_probability": round(p_classical, 3),
            "quantum_detection_probability": round(p_quantum, 3),
            "range_for_90pct_classical_km": round(r_classical, 2),
            "range_for_90pct_quantum_km": round(r_quantum, 2),
            "note": "Quantum-enhanced radar (SIMULATED 6 dB advantage) "
                    "detects at %.0f%% vs classical %.0f%% at %.1f km, and "
                    "reaches 90%% detection %.2f km out vs %.2f km."
                    % (p_quantum * 100, p_classical * 100, range_km,
                       r_quantum, r_classical),
        }

    # -- Human confirmation -------------------------------------------------
    def confirm_red_stop(self, incident):
        """Get human confirmation for a RED stop.

        Returns True if confirmed. Raises RequiresHumanConfirmation
        when no human can be reached.
        """
        if self.auto_confirm:
            incident.add_approval(
                "RED-level shutdown", self.operator, auto=True)
            return True
        if sys.stdin.isatty():
            print("\n!! RED THREAT LEVEL - HUMAN CONFIRMATION REQUIRED !!")
            print("AEGIS will shut down the confirmed threats.")
            answer = input("Type YES to confirm the shutdown: ").strip()
            if answer.upper() == "YES":
                incident.add_approval("RED-level shutdown", self.operator)
                return True
            raise RequiresHumanConfirmation(
                "Human did not confirm the RED shutdown. Stopping here.")
        raise RequiresHumanConfirmation(
            "RED stop needs a human, but this run is not interactive. "
            "Re-run with --auto-confirm (simulation only) or confirm "
            "interactively.")

    # -- The master loop ------------------------------------------------------
    def run(self, scenario, output_dir="incidents", print_timeline=True):
        """Run the full 6-phase algorithm for one scenario.

        Returns the finished Incident.
        """
        incident = Incident(scenario.name)
        log = incident.log
        self._audit("INCIDENT %s START scenario=%s" % (incident.id, scenario.name))

        def say(text):
            if print_timeline:
                print(text)

        say("=" * 64)
        say("AEGIS v%s %s - scenario: %s" % (
            config.VERSION, config.CODENAME, scenario.name))
        say("=" * 64)

        # Phase 6 - PREVENT (first, before anything runs)
        say("\n[PREVENT] Startup safety checks:")
        checks = self.prevent_checks()
        for c in checks:
            mark = "PASS" if c["passed"] else "FAIL"
            say("  [%s] %s" % (mark, c["description"]))
            log("PREVENT", "%s: %s" % (mark, c["description"]))
        if not all(c["passed"] for c in checks):
            say("  WARNING: a PREVENT check failed. The guarded system is")
            say("  not as safe as it should be. AEGIS continues, but this")
            say("  must be fixed before real use.")

        # v1.2 global watch: live public air-traffic data (OSINT).
        # The scan result rides on the scenario: live data when the
        # API could be reached, clearly-marked sample data otherwise.
        osint = getattr(scenario, "osint", None)
        if osint is not None:
            incident.osint = {
                "live": osint["live"],
                "source": osint["source"],
                "fetched_at": osint["fetched_at"],
                "aircraft_count": osint["aircraft_count"],
                "findings": osint["findings"],
                "note": osint["note"],
            }
            say("\n[OSINT] Public air-traffic scan (%s):" % osint["source"])
            say("  %s" % osint["note"])
            say("  Aircraft seen: %d, findings: %d" % (
                osint["aircraft_count"], len(osint["findings"])))
            for f in osint["findings"]:
                say("  - [%s] %s: %s" % (
                    f["severity"], f["rule"], f["detail"]))
            log("OSINT", "%s: %d aircraft, %d findings" % (
                osint["source"], osint["aircraft_count"],
                len(osint["findings"])))

        # Phase 1 - WATCH
        say("\n[WATCH] Watching %d entit(ies)..." % len(scenario.entities))
        evaluations = evaluate_all(scenario.entities)
        incident.evaluations = evaluations
        for ev in evaluations:
            capped = (" [Bayes-capped from %s]" % ev["score_level"]
                      if ev.get("bayes_capped") else "")
            say("  %s (%s): score %d, level %s, Bayes P(threat)=%.4f%s, "
                "tripwires: %s" % (
                    ev["entity"], ev["kind"], ev["score"], ev["level"],
                    ev["bayes_probability"], capped,
                    ", ".join(ev["fired"]) if ev["fired"] else "none"))
            log("WATCH", "%s score %d level %s bayes %.4f tripwires %s" % (
                ev["entity"], ev["score"], ev["level"],
                ev["bayes_probability"], ev["fired"]))
        incident.threat_level = highest_level(evaluations)
        incident.threat_score = highest_score(evaluations)

        # v1.1 quantum sensing: earlier detection of physical threats.
        sensing = self.quantum_sensing_note(scenario, incident)
        if sensing is not None:
            say("\n[QUANTUM SENSING] %s" % sensing["note"])
            log("QUANTUM", sensing["note"])

        if incident.threat_level == LEVEL_GREEN:
            say("\n[RESULT] GREEN - no threat. Nothing to isolate or stop.")
            incident.status = "NO_THREAT"
            log("RESULT", "GREEN, no action taken.")
            incident.save(output_dir)
            self._audit("INCIDENT %s END level=GREEN score=0 status=NO_THREAT"
                        % incident.id)
            self._audit(incident.to_text())
            return incident

        # Phase 2 - TRACE
        say("\n[TRACE] Building the threat map...")
        threat_map = build_threat_map(scenario.entities, evaluations)
        incident.threat_map = threat_map
        s = threat_map["summary"]
        say("  Nodes: %d total, %d CONFIRMED, %d SUSPECTED, %d CLEAN" % (
            s["total"], s["confirmed"], s["suspected"], s["clean"]))
        log("TRACE", "map: %s" % s)

        # Phase 3 - ISOLATE
        say("\n[ISOLATE] Cutting the network (SIMULATED)...")
        actions, min_cut = isolate_threat_map(threat_map, scenario.entities)
        incident.min_cut = min_cut
        incident.add_actions(actions)
        if min_cut.get("links"):
            say("  Min-cut (%s): %d link(s) - %s" % (
                min_cut.get("strategy", "min-cut"), len(min_cut["links"]),
                ", ".join(l["id"] for l in min_cut["links"])))
            log("ISOLATE", "min-cut %s links %s" % (
                min_cut.get("strategy"), [l["id"] for l in min_cut["links"]]))
        for a in actions:
            say("  - %s %s: %s" % (a["action"], a["target"], a["detail"]))
            log("ISOLATE", "%s %s" % (a["action"], a["target"]))
        ips = [n["id"] for n in threat_map["nodes"] if n["kind"] == "ip"]
        if ips:
            say("\n  Firewall commands for human approval (NOT executed):")
            for cmd in generate_firewall_commands(ips):
                say("    " + cmd)

        # v1.1 quantum response: a quantum key break needs re-keying
        # with post-quantum crypto, on top of the isolation above.
        quantum_fired = any("QUANTUM_KEY_BREAK" in ev["fired"]
                            for ev in evaluations)
        if quantum_fired or getattr(scenario, "quantum", None):
            say("\n[QUANTUM] Post-quantum response (SIMULATED)...")
            record = self.quantum_response(scenario, incident)
            say("  - %s flagged QUANTUM-VULNERABLE." % record["legacy_algorithm"])
            say("  - Migrated to %s; %s re-keyed (session %s)."
                % (record["migrated_to"], record["control_server"],
                   record["session_key_fingerprint"]))
            log("QUANTUM", "flagged %s, migrated to %s, re-keyed %s"
                % (record["legacy_algorithm"], record["migrated_to"],
                   record["control_server"]))

        # Phase 4 - STOP (human confirmation for RED)
        say("\n[STOP] Shutting down confirmed threats...")
        if incident.threat_level == LEVEL_RED:
            say("  Threat level is RED: human confirmation is required.")
            self.confirm_red_stop(incident)
        else:
            incident.add_approval(
                "ORANGE-level shutdown (no RED confirmation needed)",
                self.operator, auto=self.auto_confirm)
        results = stop_all(scenario.entities, evaluations, threat_map,
                           human_confirmed=True)
        for res in results:
            incident.add_actions(res["actions"])
            for a in res["actions"]:
                say("  - %s %s: %s" % (a["action"], a["target"], a["detail"]))
                log("STOP", "%s %s" % (a["action"], a["target"]))
            if res["evidence_report"] is not None:
                rep = res["evidence_report"]
                say("  - EVIDENCE REPORT built for %s (not controlled by us)."
                    % rep["entity_id"])
                say("    Alert goes to: %s." % rep.get(
                    "authority", "owner / operator / authorities"))
                say("    Hand it to them - they decide what to do.")
                incident.notes.append({
                    "time": incident.started_at,
                    "phase": "STOP",
                    "message": "Evidence report for %s: %s"
                               % (rep["entity_id"], rep["recommended_action"]),
                })
        # v1.3 out-of-the-box engine: for PHYSICAL threats the brain
        # invents neutralisation plans. Cyber threats die by isolation
        # (done above) - a cut-off AI cannot spread, copy, or act.
        # A physical machine needs a plan AND authorised hands: the
        # engine only PLANS and SIMULATES (it transmits nothing and
        # touches no real machine). The best AUTHORISED plan is
        # simulated; authority-only plans are shown as NEEDS AUTHORITY.
        # v1.3: the scenario may state which authorities are on site
        # (e.g. a police counter-drone unit). That decides which
        # plans are EXECUTABLE; the rest are NEEDS AUTHORITY.
        authority = set(getattr(scenario, "operator_authority", None)
                        or self.operator_authority)
        ev_by_id = {ev["entity"]: ev for ev in evaluations}
        ootb_threats = []
        for entity in scenario.entities:
            ev = ev_by_id.get(entity.id)
            if ev is None or ev["level"] not in ("ORANGE", "RED"):
                continue
            if entity.kind not in PHYSICAL_KINDS:
                continue
            threat = {
                "id": entity.id,
                "kind": entity.kind,
                "location": entity.location,
                "protocol_known": getattr(entity, "protocol_known", False),
                "autonomous": getattr(entity, "autonomous", False),
                "armed": getattr(entity, "armed", False),
            }
            plans = plan_neutralisation(threat, authority)
            gated = []
            for plan in plans:
                gate = legality_gate(plan, authority)
                gated.append(dict(plan, gate=gate))
            executable = [p for p in gated if p["gate"]["allowed"]]
            chosen = executable[0] if executable else None
            simulation = (simulate_plan(chosen, threat)
                          if chosen is not None else None)
            record = {
                "entity_id": entity.id,
                "kind": entity.kind,
                "ranked_plans": [
                    {
                        "name": p["name"],
                        "primitive_ids": p["primitive_ids"],
                        "actors": p["actors"],
                        "self_reliant": p["self_reliant"],
                        "score": p["score"],
                        "effectiveness": p["effectiveness"],
                        "collateral_risk": p["collateral_risk"],
                        "legality": p["legality"],
                        "novel": p["novel"],
                        "needs": p["needs"],
                        "authorise": p["authorise"],
                        "risks": p["risks"],
                        "reason": p["reason"],
                        "gate": p["gate"],
                    } for p in gated
                ],
                "chosen_plan": (chosen["name"] if chosen else None),
                "borrowed_hands": borrowed_hands_for(chosen),
                # Self-Reliance Principle: split the chosen plan into
                # what AEGIS does BY ITSELF and what needs others.
                # AEGIS does everything it can alone first, and only
                # borrows hands for what it truly cannot do.
                "self_reliance": {
                    "done_by_aegis": [
                        p["name"] for p in chosen["primitives"]
                        if p.get("actor") == "SELF"] if chosen else [],
                    "needs_others": [
                        p["name"] for p in chosen["primitives"]
                        if p.get("actor") != "SELF"] if chosen else [],
                },
                "simulation": simulation,
            }
            ootb_threats.append(record)

            say("\n[OUT-OF-THE-BOX] Neutralisation plans for %s "
                "(SIMULATED - brain only, nothing transmitted):"
                % entity.id)
            if not gated:
                say("  No neutralisation primitive applies to a %s. "
                    "The authorities alert above is the response."
                    % entity.kind)
                log("OUTOFTHEBOX", "%s: no primitives apply" % entity.id)
                continue
            for p in gated[:5]:
                say("  [%s] score %.1f - %s" % (
                    p["gate"]["status"], p["score"], p["name"]))
                say("       %s" % p["reason"])
                if not p["gate"]["allowed"]:
                    say("       %s" % p["gate"]["reason"])
            # Always show the best ruled-out plan too, even when it
            # is not in the top 5: the report must show what was
            # ruled out and why.
            shown = gated[:5]
            blocked = [p for p in gated if not p["gate"]["allowed"]]
            if blocked and blocked[0] not in shown:
                b = blocked[0]
                say("  [%s] score %.1f - %s (ruled out)"
                    % (b["gate"]["status"], b["score"], b["name"]))
                say("       %s" % b["gate"]["reason"])
            if chosen is not None:
                say("  CHOSEN (authorised): %s" % chosen["name"])
                say("  %s" % borrowed_hands_for(chosen))
                sr = record["self_reliance"]
                say("  Done by AEGIS itself: %s"
                    % (", ".join(sr["done_by_aegis"])
                       or "nothing - every step needs others"))
                say("  Needs others: %s"
                    % (", ".join(sr["needs_others"])
                       or "nothing - AEGIS does it all itself"))
                for step in simulation["steps"]:
                    say("    " + step)
                say("  %s" % simulation["outcome"])
                log("OUTOFTHEBOX", "%s: chose '%s', simulated: %s"
                    % (entity.id, chosen["name"], simulation["outcome"]))
                incident.add_actions([{
                    "time": datetime.datetime.now(
                        datetime.timezone.utc).isoformat(),
                    "phase": "OUTOFTHEBOX",
                    "action": "neutralisation_plan_simulated",
                    "target": entity.id,
                    "mode": "SIMULATED",
                    "status": "done",
                    "detail": "Plan '%s' simulated: %s"
                              % (chosen["name"], simulation["outcome"]),
                }])
            else:
                say("  NO EXECUTABLE PLAN for this operator: every plan "
                    "NEEDS AUTHORITY. The evidence report above goes to "
                    "the authorities - they decide.")
                log("OUTOFTHEBOX", "%s: no executable plan, needs authority"
                    % entity.id)
                incident.add_actions([{
                    "time": datetime.datetime.now(
                        datetime.timezone.utc).isoformat(),
                    "phase": "OUTOFTHEBOX",
                    "action": "neutralisation_plan_needs_authority",
                    "target": entity.id,
                    "mode": "SIMULATED",
                    "status": "done",
                    "detail": "All ranked plans need authority this "
                              "operator does not hold; evidence report "
                              "sent to the authorities instead.",
                }])
        if ootb_threats:
            incident.out_of_the_box = {"threats": ootb_threats}

        incident.status = "STOPPED"

        # Phase 5 - VERIFY (7-day watch, accelerated in simulation)
        say("\n[VERIFY] 7-day watch (accelerated in simulation)...")
        verify_results = verify_all(scenario.entities,
                                    scenario.observations)
        incident.verify_results = verify_results
        for entity_id, res in verify_results.items():
            say("  %s: %s (%d observations checked)" % (
                entity_id, res["result"], res["observations_checked"]))
            log("VERIFY", "%s: %s" % (entity_id, res["result"]))

        # If the threat came back, go back to TRACE and repeat once.
        reappeared = [e for e, r in verify_results.items()
                      if r["result"] == "REAPPEARED"]
        if reappeared:
            say("\n[VERIFY] THREAT REAPPEARED: %s" % ", ".join(reappeared))
            say("  Going back to TRACE and repeating ISOLATE + STOP once.")
            log("VERIFY", "reappeared: %s, repeating response" % reappeared)
            threat_map2 = build_threat_map(scenario.entities, evaluations)
            actions2 = isolate_threat_map(threat_map2, scenario.entities)
            incident.add_actions(actions2)
            results2 = stop_all(scenario.entities, evaluations, threat_map2,
                                human_confirmed=True)
            for res in results2:
                incident.add_actions(res["actions"])
            verify2 = verify_all(scenario.entities, [])
            incident.verify_results = verify2
            for entity_id, res in verify2.items():
                say("  Second watch %s: %s" % (entity_id, res["result"]))
            incident.status = "REAPPEARED_THEN_STOPPED"
        else:
            say("\n[RESULT] CLEAN after 7 days. Threat is stopped.")

        json_path, text_path = incident.save(output_dir)
        self._audit("INCIDENT %s END level=%s score=%d status=%s" % (
            incident.id, incident.threat_level, incident.threat_score,
            incident.status))
        self._audit(incident.to_text())
        say("\nIncident report saved: %s" % json_path)
        say("                       %s" % text_path)
        return incident
