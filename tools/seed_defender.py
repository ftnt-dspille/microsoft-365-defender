#!/usr/bin/env python3
"""Seed the Defender live test: resolve the lab objects live.yaml needs into scratch/seed.json.

Read-only on the tenant: this seed creates and deletes nothing. It rebuilds scratch/seed.json from
the tenant on every run, so re-running changes nothing that already exists. The file holds object IDs
and names, so it never goes into tracked files.

Usage (through make, which loads the app credentials with envrun):
    make seed INSTANCE=<pyfsr-alias> LIVE_ENV=<envrun file>

Environment:
    PYFSR_INSTANCE    box alias (set by make; no default box)
    LIVE_PARAMS       local params file with the lab device name and the test file hash

Keys written (a key is left out when the tenant does not have the object, and the operations that
need it then report needs-provisioning):
    device_name, device_id        the lab device (computerDnsName in the params file)
    incident_id                   an incident whose first device evidence is the lab device
    no_device_incident_id         an incident with no device evidence (Close No Device branch)
    resolved_incident_id          a Resolved incident (update_incident sets it and reverts it)
    alert_id, resolved_alert_id   an alert, and a Resolved alert (update_alert)
    file_sha1                     the test file hash from the params file

The lab device is the only device a seeded incident may point at. An incident whose first device is
another machine is skipped, so no branch can isolate or scan anything but the lab device.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_common as lc  # noqa: E402

SEED = REPO / "scratch" / "seed.json"
SPEC = REPO / "live.yaml"


def _data(client, connector: str, version: str, config: str, op: str, **params):
    out = client.connectors.execute(connector, op, version=version, config=config, params=params)
    status = getattr(out, "status", None)
    if str(status or "Success").lower() != "success":
        raise SystemExit("seed refused: %s returned %s" % (op, getattr(out, "message", None) or status))
    return getattr(out, "data", out)


def _first_devices(incident: dict) -> list[str]:
    """Device names in alert order, as the endpoint playbook's Pick Device step reads them."""
    names: list[str] = []
    for alert in incident.get("alerts") or []:
        for dev in alert.get("devices") or []:
            name = dev.get("deviceDnsName")
            if name:
                names.append(name)
    return names


def main() -> int:
    if not os.environ.get("PYFSR_INSTANCE"):
        print("seed: set PYFSR_INSTANCE (make seed INSTANCE=<alias>)", file=sys.stderr)
        return 2
    params = lc.load_params()
    lab_device = params.get("device_name", "")
    if not lab_device:
        print("seed: the params file has no device_name", file=sys.stderr)
        return 2
    config = (yaml.safe_load(SPEC.read_text(encoding="utf-8")) or {}).get("config") or "M365 Lab"

    client = lc.client()
    version = client.connectors.resolve_version(lc.CONNECTOR)
    run = lambda op, **p: _data(client, lc.CONNECTOR, version, config, op, **p)  # noqa: E731

    seed: dict[str, str] = {}

    machines = run("list_machines", top=50).get("value", [])
    match = [m for m in machines if m.get("computerDnsName") == lab_device]
    if match:
        seed["device_id"] = match[0]["id"]
        seed["device_name"] = lab_device

    incidents = run("list_incidents", top=20).get("value", [])
    active = sum(1 for i in incidents if i.get("status") == "Active")
    for inc in incidents:
        inc_id = str(inc["incidentId"])
        detail = run("get_incident", id=inc_id)
        devices = _first_devices(detail)
        if not devices and "no_device_incident_id" not in seed:
            seed["no_device_incident_id"] = inc_id
        elif devices and devices[0] == lab_device and "incident_id" not in seed and "device_id" in seed:
            seed["incident_id"] = inc_id
        if inc.get("status") == "Resolved" and "resolved_incident_id" not in seed:
            seed["resolved_incident_id"] = inc_id

    alerts = run("list_alerts", top=20).get("value", [])
    if alerts:
        seed["alert_id"] = alerts[0]["id"]
    resolved = [a for a in alerts if a.get("status") == "Resolved"]
    if resolved:
        seed["resolved_alert_id"] = resolved[0]["id"]

    sha1 = params.get("file_sha1", "")
    if sha1:
        seed["file_sha1"] = sha1

    SEED.parent.mkdir(parents=True, exist_ok=True)
    SEED.write_text(json.dumps(seed, indent=2) + "\n", encoding="utf-8")
    keys = ["device_id", "device_name", "incident_id", "no_device_incident_id", "resolved_incident_id",
            "alert_id", "resolved_alert_id", "file_sha1"]
    print("seed: wrote %s" % SEED.relative_to(REPO))
    found = [k for k in keys if k in seed]
    missing = [k for k in keys if k not in seed]
    print("seed: keys found: %s" % (", ".join(found) or "none"))
    print("seed: keys missing: %s" % (", ".join(missing) or "none"))
    print("seed: incidents listed %d, Active %d (the triage branch needs Active 0)" % (len(incidents), active))
    return 0


if __name__ == "__main__":
    sys.exit(main())
