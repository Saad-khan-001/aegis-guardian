"""Scenario runner: builds a scenario and runs the Guardian on it."""

import os

from aegis.guardian import Guardian
from simulator.scenarios import get_scenario, list_scenarios


def run_scenario_object(scenario, auto_confirm=False, output_dir=None,
                        prevent_config=None):
    """Run a BUILT scenario end to end. Returns the finished Incident.

    When the scenario carries an OSINT scan (global-watch), the
    PREVENT "live OSINT feed reachable" check is set from the scan
    itself: True when the scan used live data, False when it fell
    back to sample data. The guardian then warns honestly instead of
    pretending the feed is live.
    """
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if getattr(scenario, "osint", None) is not None:
        cfg = dict(prevent_config or {})
        cfg.setdefault("osint_feed", scenario.osint["live"])
        prevent_config = cfg
    guardian = Guardian(prevent_config=prevent_config,
                        auto_confirm=auto_confirm,
                        operator_authority=getattr(
                            scenario, "operator_authority", None),
                        audit_log=os.path.join(project_root, "aegis.log"))
    if output_dir is None:
        output_dir = os.path.join(project_root, "incidents")
    return guardian.run(scenario, output_dir=output_dir)


def run_scenario(name, auto_confirm=False, output_dir=None, prevent_config=None):
    """Run one scenario by name end to end. Returns the finished Incident."""
    return run_scenario_object(get_scenario(name), auto_confirm=auto_confirm,
                               output_dir=output_dir,
                               prevent_config=prevent_config)


def run_all(auto_confirm=False, output_dir=None):
    """Run every scenario. Returns {name: Incident}."""
    results = {}
    for name in list_scenarios():
        results[name] = run_scenario(name, auto_confirm=auto_confirm,
                                     output_dir=output_dir)
    return results
