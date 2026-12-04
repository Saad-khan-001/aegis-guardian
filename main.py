#!/usr/bin/env python3
"""AEGIS command line.

Usage:
    python3 main.py --list-scenarios
    python3 main.py --scenario rogue-ai-replication
    python3 main.py --scenario drone-swarm
    python3 main.py --scenario robot-dog
    python3 main.py --scenario benign-delivery
    python3 main.py --scenario quantum-intercept
    python3 main.py --scenario global-watch
    python3 main.py --scenario rogue-drone-takeover
    python3 main.py --scenario daily-watch
    python3 main.py --scenario daily-target
    python3 main.py --scenario hunt-report
    python3 main.py --scenario self-harden
    python3 main.py --global-watch-live
    python3 main.py --daily-watch
    python3 main.py --all

v1.4: AEGIS acts ON ITS OWN in simulation. No human confirmation is
asked for any more -- every stop is written to the audit log for
review after. --auto-confirm is RETIRED (kept only so old commands
do not break); it changes nothing now.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aegis import __version__, __codename__  # noqa: E402
from aegis.threat_intel import run_daily_watch  # noqa: E402
from simulator.scenarios import list_scenarios, global_watch  # noqa: E402
from simulator.run_scenario import (  # noqa: E402
    run_scenario, run_scenario_object, run_all)


def main():
    parser = argparse.ArgumentParser(
        description="AEGIS %s %s - defensive guardian (simulation)" % (
            __version__, __codename__))
    parser.add_argument("--scenario", help="scenario name to run")
    parser.add_argument("--all", action="store_true",
                        help="run every scenario")
    parser.add_argument("--list-scenarios", action="store_true",
                        help="list all scenarios")
    parser.add_argument("--auto-confirm", action="store_true",
                        help="RETIRED in v1.4 (kept for compatibility): "
                        "AEGIS acts on its own now; nothing waits for a "
                        "confirmation any more")
    parser.add_argument("--global-watch-live", action="store_true",
                        help="run the global-watch scenario against the "
                        "REAL live OpenSky API (needs internet; falls "
                        "back to marked sample data if unreachable)")
    parser.add_argument("--daily-watch", action="store_true",
                        help="run the autonomous daily threat watch: "
                        "fetch public threat sources (NVD, CISA KEV, "
                        "The Hacker News, BleepingComputer), score new "
                        "AI threats, add tripwires for HIGH/CRITICAL "
                        "items, TARGET every CRITICAL/HIGH threat "
                        "through the full 6-phase cycle in simulation "
                        "(v1.5), collect hard evidence and DRAFT "
                        "anonymous reports for READY threats (v1.6), "
                        "SEAL the evidence vault and verify every seal "
                        "and HARDEN against attacks on AEGIS itself "
                        "(v1.7), update the blocklist, and write "
                        "briefings/YYYY-MM-DD.md")
    args = parser.parse_args()

    if args.list_scenarios:
        print("AEGIS scenarios:")
        for name, desc in list_scenarios().items():
            print("  %-22s %s" % (name, desc))
        return 0

    if args.global_watch_live:
        print("Fetching live air traffic from OpenSky "
              "(public ADS-B data)...")
        run_scenario_object(global_watch(live=True),
                            auto_confirm=args.auto_confirm)
        return 0

    if args.daily_watch:
        project_root = os.path.dirname(os.path.abspath(__file__))
        print("AEGIS daily watch: reading new AI threats on its own...")
        summary = run_daily_watch(project_root)
        print("Sources:")
        for name, st in summary["sources"].items():
            if st["status"] == "live":
                print("  %-18s LIVE - %d items fetched"
                      % (name, st["fetched"]))
            else:
                print("  %-18s OFFLINE - %s"
                      % (name, st["error"] or "unreachable"))
        print("New threats: %d" % len(summary["new_items"]))
        for item in summary["new_items"]:
            print("  [%s] score %d - %s (%s)"
                  % (item["severity"], item["score"], item["title"],
                     item["source"]))
        print("Tripwires added automatically: %s"
              % (", ".join(summary["tripwires_added"]) or "none"))
        targeted = summary.get("targeted") or []
        eliminated = sum(1 for r in targeted
                         if r["status"] == "ELIMINATED")
        alerted = len(targeted) - eliminated
        print("Targeted (v1.5, full cycle in simulation): %d "
              "(%d ELIMINATED, %d OUT OF REACH - ALERTED WITH "
              "EVIDENCE)" % (len(targeted), eliminated, alerted))
        for record in targeted:
            plan = record.get("plan") or {}
            print("  [%s] %s - %s"
                  % (record["status"], record["severity"],
                     record["title"]))
            print("      Recommended action: %s"
                  % record["recommended_action"])
            if plan:
                print("      Plan (SIMULATED): %s (%s)"
                      % (plan.get("name"), plan.get("gate_status")))
        print("Blocklist indicators added: %d"
              % len(summary.get("blocklist_added") or []))
        evidence = summary.get("evidence") or []
        ready = [e for e in evidence
                 if e["status"] == "READY TO REPORT"]
        waiting = [e for e in evidence
                   if e["status"] != "READY TO REPORT"]
        print("Evidence (v1.6, hard evidence first): %d targeted "
              "threat(s) scored (%d READY TO REPORT, %d INSUFFICIENT "
              "EVIDENCE - watching)" % (len(evidence), len(ready),
                                        len(waiting)))
        for entry in evidence:
            print("  [%s] evidence %d - %s"
                  % (entry["status"], entry["evidence_score"],
                     entry["title"]))
            if entry["status"] == "READY TO REPORT":
                print("      Anonymous draft report: %s (DRAFT ONLY - "
                      "AEGIS never sends it). Report to: %s"
                      % (entry["report_path"], entry["authority"]))
            else:
                print("      Watching until %s - a second source "
                      "tomorrow may raise the score."
                      % entry.get("verify_until", "unknown"))
        if summary.get("reappeared"):
            for url, indicator, item in summary["reappeared"]:
                print("  REAPPEARED: %s (indicator %s) in '%s'"
                      % (url, indicator, item.get("title", "")[:80]))
        integrity = summary.get("integrity") or {}
        print("Evidence vault (v1.7): sealed %d new file(s); "
              "verified %d sealed file(s) - %s"
              % (len(summary.get("sealed") or []),
                 integrity.get("checked", 0),
                 ("OK - all seals match, hash chain intact"
                  if integrity.get("ok")
                  else "TAMPERED - %s"
                  % ", ".join(integrity.get("tampered") or []))))
        if integrity.get("tampered"):
            for rel in integrity["tampered"]:
                print("  TAMPERED ALERT: the seal on %s does NOT match "
                      "the vault ledger - the file was changed after "
                      "it was sealed. Treat as an attack on AEGIS "
                      "itself." % rel)
            print("  Tamper incident: %s (status TAMPERED_DETECTED)"
                  % summary.get("tamper_incident_id"))
        hardening = summary.get("self_hardening") or {}
        print("Self-hardening (v1.7): security level %d%s"
              % (hardening.get("level", 1),
                 (" (rose from %d today)"
                  % hardening["level_before"]
                  if hardening.get("rose") else " (unchanged)")))
        for reason in hardening.get("reasons") or []:
            print("  Hardened because: %s." % reason)
        if hardening.get("tripwires_added"):
            print("  New tripwire(s): %s"
                  % ", ".join(hardening["tripwires_added"]))
        print("  Indicators added to the blocklist: %d"
              % hardening.get("indicators_blocked", 0))
        print("Briefing: %s" % summary["briefing_path"])
        print("Findings: %s" % summary["threats_path"])
        print("Blocklist: %s" % summary["blocklist_path"])
        return 0

    if args.all:
        results = run_all(auto_confirm=args.auto_confirm)
        print("\n" + "=" * 64)
        print("SUMMARY")
        for name, incident in results.items():
            print("  %-22s %s (score %d, status %s)" % (
                name, incident.threat_level, incident.threat_score,
                incident.status))
        return 0

    if args.scenario:
        run_scenario(args.scenario, auto_confirm=args.auto_confirm)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
