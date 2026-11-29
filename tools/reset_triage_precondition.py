#!/usr/bin/env python3
"""Resolve the Active incidents that earlier live runs left, so the triage branch sees a clean tenant.

The Triage playbook lists Active incidents and only finishes on "Nothing To Triage" when there are none. The
endpoint branches of live.yaml create new Active incidents on each run, so a full run would otherwise start with
the previous run's incidents. This script moves those incidents to Resolved. It touches nothing else: it does
not delete, and it changes only incidents whose status is Active.

Run by `make live` before the harness. Usage: python tools/reset_triage_precondition.py --instance <alias>
"""
from __future__ import annotations

import argparse
import sys

CONNECTOR = "microsoft-365-defender-v2"
CONFIG = "M365 Lab"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--instance", required=True)
    args = ap.parse_args(argv)

    from pyfsr.instances import InstanceRegistry

    client = InstanceRegistry.load().client(args.instance)
    version = client.connectors.resolve_version(CONNECTOR)
    out = client.connectors.execute(CONNECTOR, "list_incidents", version=version, config=CONFIG, params={"top": 50})
    if str(getattr(out, "status", None) or "Success").lower() != "success":
        print("reset: list_incidents failed on the box", file=sys.stderr)
        return 1
    active = [i for i in (out.data or {}).get("value", []) if i.get("status") == "Active"]
    for inc in active:
        res = client.connectors.execute(CONNECTOR, "update_incident", version=version, config=CONFIG,
                                        params={"id": str(inc["incidentId"]), "status": "Resolved"})
        if str(getattr(res, "status", None) or "Success").lower() != "success":
            print("reset: update_incident refused for one incident", file=sys.stderr)
            return 1
    print("reset: resolved %d Active incident(s) left by earlier runs" % len(active))
    return 0


if __name__ == "__main__":
    sys.exit(main())
