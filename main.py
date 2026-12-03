#!/usr/bin/env python3
"""AEGIS command line.

Usage:
    python3 main.py --list-scenarios
    python3 main.py --scenario rogue-ai-replication --auto-confirm
    python3 main.py --scenario drone-swarm --auto-confirm
    python3 main.py --scenario robot-dog --auto-confirm
    python3 main.py --scenario benign-delivery
    python3 main.py --scenario quantum-intercept --auto-confirm
    python3 main.py --scenario global-watch --auto-confirm
    python3 main.py --scenario rogue-drone-takeover --auto-confirm
    python3 main.py --global-watch-live --auto-confirm
    python3 main.py --all --auto-confirm

--auto-confirm is for SIMULATION ONLY. It records in the incident
that the RED shutdown was auto-confirmed, not confirmed by a human.
In real use a human must type YES.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aegis import __version__, __codename__  # noqa: E402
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
                        help="SIMULATION ONLY: auto-confirm RED shutdowns")
    parser.add_argument("--global-watch-live", action="store_true",
                        help="run the global-watch scenario against the "
                        "REAL live OpenSky API (needs internet; falls "
                        "back to marked sample data if unreachable)")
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
