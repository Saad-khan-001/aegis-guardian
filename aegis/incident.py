"""Incident record: everything about one incident, in one place.

Every action AEGIS takes is written here with a timestamp, so a
human can later check exactly what happened and why. The record is
saved as JSON (for machines) and as plain text (for humans).
Nothing is ever deleted from an incident record.

v1.4: AEGIS acts on its own - the "approvals" list is now the
autonomous-decision log (review-after, not approval-before). Old
records keep their human approvals; new ones record autonomous
actions by AEGIS.
"""

import datetime
import json
import os


def new_incident_id():
    now = datetime.datetime.now(datetime.timezone.utc)
    # Microseconds make the id unique even when several incidents
    # start in the same second.
    return "INC-" + now.strftime("%Y%m%d-%H%M%S-%f")


class Incident:
    def __init__(self, scenario_name):
        self.id = new_incident_id()
        self.started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.scenario = scenario_name
        self.threat_level = "GREEN"
        self.threat_score = 0
        self.evaluations = []
        self.threat_map = None
        self.min_cut = None       # v1.1: min-cut links used by ISOLATE
        self.quantum_response = None  # v1.1: post-quantum response record
        self.osint = None         # v1.2: public air-traffic scan summary
        self.out_of_the_box = None  # v1.3: neutralisation plans record
        self.daily_target = None  # v1.5: daily-target record (status,
                                  # plan, recommended action) for a
                                  # threat targeted by the daily watch
        self.actions = []          # every ISOLATE / STOP action, in order
        self.approvals = []        # human approvals, in order
        self.verify_results = {}   # entity id -> VERIFY result
        self.status = "OPEN"       # OPEN -> STOPPED / NO_THREAT / REAPPEARED
        self.notes = []

    def log(self, phase, message):
        self.notes.append({
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "phase": phase,
            "message": message,
        })

    def add_actions(self, actions):
        self.actions.extend(actions)

    def add_approval(self, what, by, auto=False):
        self.approvals.append({
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "what": what,
            "by": by,
            "auto_confirmed_in_simulation": auto,
        })

    def to_dict(self):
        return {
            "incident_id": self.id,
            "started_at": self.started_at,
            "scenario": self.scenario,
            "threat_level": self.threat_level,
            "threat_score": self.threat_score,
            "status": self.status,
            "evaluations": self.evaluations,
            "threat_map_summary": (self.threat_map or {}).get("summary"),
            "min_cut": self.min_cut,
            "quantum_response": self.quantum_response,
            "osint": self.osint,
            "out_of_the_box": self.out_of_the_box,
            "daily_target": self.daily_target,
            "actions": self.actions,
            "approvals": self.approvals,
            "verify_results": self.verify_results,
            "notes": self.notes,
        }

    def save(self, directory):
        """Save the incident as JSON and as plain text. Returns both paths."""
        os.makedirs(directory, exist_ok=True)
        json_path = os.path.join(directory, self.id + ".json")
        text_path = os.path.join(directory, self.id + ".txt")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)
        with open(text_path, "w", encoding="utf-8") as f:
            f.write(self.to_text())
        return json_path, text_path

    def to_text(self):
        lines = [
            "AEGIS INCIDENT REPORT",
            "=====================",
            "Incident:   %s" % self.id,
            "Started:    %s" % self.started_at,
            "Scenario:   %s" % self.scenario,
            "Threat:     %s (score %d)" % (self.threat_level, self.threat_score),
            "Status:     %s" % self.status,
            "",
            "Evaluations:",
        ]
        for ev in self.evaluations:
            lines.append("  - %s (%s): score %d, level %s, Bayes P(threat)=%.4f%s, tripwires: %s" % (
                ev["entity"], ev["kind"], ev["score"], ev["level"],
                ev.get("bayes_probability", 0.0),
                " [Bayes-capped from %s]" % ev.get("score_level")
                if ev.get("bayes_capped") else "",
                ", ".join(ev["fired"]) if ev["fired"] else "none"))
        if self.min_cut:
            lines.append("")
            lines.append("Min-cut isolation (%s): %d link(s) - %s" % (
                self.min_cut.get("strategy", "min-cut"),
                len(self.min_cut.get("links", [])),
                ", ".join(l["id"] for l in self.min_cut.get("links", []))
                or "none"))
        if self.quantum_response:
            q = self.quantum_response
            lines.append("")
            lines.append("Quantum response:")
            lines.append("  - Legacy algorithm flagged: %s" % q.get("legacy_algorithm"))
            lines.append("  - Migrated to: %s" % q.get("migrated_to"))
            lines.append("  - New session key fingerprint: %s" %
                         q.get("session_key_fingerprint"))
        if self.osint:
            o = self.osint
            lines.append("")
            lines.append("OSINT air-traffic scan (%s):" % o.get("source"))
            lines.append("  - %s" % o.get("note"))
            lines.append("  - Aircraft seen: %d, findings: %d" % (
                o.get("aircraft_count", 0), len(o.get("findings", []))))
            for f in o.get("findings", []):
                lines.append("    [%s] %s: %s" % (
                    f["severity"], f["rule"], f["detail"]))
        if self.out_of_the_box:
            lines.append("")
            lines.append("Out-of-the-box neutralisation plans (SIMULATED - "
                         "brain only, nothing transmitted):")
            for t in self.out_of_the_box.get("threats", []):
                lines.append("  - %s (%s):" % (t["entity_id"], t["kind"]))
                for p in t["ranked_plans"]:
                    lines.append("    [%s] score %.1f - %s"
                                 % (p["gate"]["status"], p["score"],
                                    p["name"]))
                    lines.append("         %s" % p["reason"])
                    if not p["gate"]["allowed"]:
                        lines.append("         %s" % p["gate"]["reason"])
                if t["chosen_plan"]:
                    lines.append("    CHOSEN (autonomous, SIMULATED): %s"
                                 % t["chosen_plan"])
                    lines.append("    %s" % t.get(
                        "borrowed_hands",
                        "Borrowed hands: not recorded."))
                    sr = t.get("self_reliance") or {}
                    lines.append("    Done by AEGIS itself: %s"
                                 % (", ".join(sr.get("done_by_aegis", []))
                                    or "nothing - every step needs others"))
                    lines.append("    Needs others: %s"
                                 % (", ".join(sr.get("needs_others", []))
                                    or "nothing - AEGIS does it all itself"))
                    for step in t["simulation"]["steps"]:
                        lines.append("      " + step)
                    lines.append("    %s" % t["simulation"]["outcome"])
                else:
                    lines.append("    No plan chosen - no neutralisation "
                                 "primitive applies to this kind.")
        if self.daily_target:
            dt = self.daily_target
            lines.append("")
            lines.append("Daily target (v1.5) - AEGIS targeted this threat "
                         "from the daily intel watch:")
            lines.append("  - Status: %s" % dt.get("status"))
            lines.append("  - Reach: %s" % dt.get("reach"))
            lines.append("  - Targeted on: %s (verify until %s)"
                         % (dt.get("targeted_on"), dt.get("verify_until")))
            if dt.get("reappeared_on"):
                lines.append("  - REAPPEARED on: %s" % dt["reappeared_on"])
            lines.append("  - Recommended action: %s"
                         % dt.get("recommended_action"))
            plan = dt.get("plan") or {}
            if plan:
                lines.append("  - Out-of-the-box plan (SIMULATED): %s "
                             "(score %.1f, legality %s - %s)"
                             % (plan.get("name"), plan.get("score", 0),
                                plan.get("legality"),
                                plan.get("gate_status")))
                lines.append("    %s" % plan.get("simulation_outcome"))
                lines.append("    %s" % plan.get("borrowed_hands"))
            if dt.get("blocklist_indicators"):
                lines.append("  - Added to blocklist: %s"
                             % ", ".join(dt["blocklist_indicators"]))
        lines.append("")
        lines.append("Actions taken (%d):" % len(self.actions))
        for a in self.actions:
            lines.append("  [%s] %s %s (%s) - %s" % (
                a["phase"], a["action"], a["target"], a["mode"], a["detail"]))
        lines.append("")
        lines.append("Autonomous decisions (%d) - review-after audit trail:"
                     % len(self.approvals))
        for ap in self.approvals:
            auto = (" (autonomous action by AEGIS, review after)"
                    if ap["auto_confirmed_in_simulation"] else
                    " (human approval, pre-v1.4)")
            lines.append("  - %s by %s%s" % (ap["what"], ap["by"], auto))
        lines.append("")
        lines.append("Verify results:")
        for entity_id, res in self.verify_results.items():
            lines.append("  - %s: %s (%d days, %d observations checked)" % (
                entity_id, res["result"], res["days_watched"],
                res["observations_checked"]))
        lines.append("")
        lines.append("Timeline notes:")
        for n in self.notes:
            lines.append("  [%s] %s: %s" % (n["time"], n["phase"], n["message"]))
        return "\n".join(lines) + "\n"
