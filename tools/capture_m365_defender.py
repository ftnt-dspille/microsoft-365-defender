"""Live-capture Microsoft 365 Defender fixtures for microsoft-365-defender-v2 (2.0.0).

Runs the connector's real operation code (loaded by path through
``tools/sdk_stubs.py``) against the tenant and writes:

- raw captures to ``scratch/captures/`` (gitignored, never committed), and
- sanitised fixtures to ``mocks/microsoft_365_defender/<op>.json`` and
  ``mocks/errors/<name>.json``. Sanitising replaces tenant and client ids, user
  principal names, IPv4 addresses, host names, device ids, action ids, the
  investigation package SAS link, and analyst comments. A timestamp date is
  replaced by one fixed sample day.

Destructive machine actions run only against the single onboarded lab device,
which is resolved at run time and must be the only onboarded machine in the
tenant. Every reversible action is reversed in a ``finally`` block:

- isolate (Selective) -> release from isolation
- restrict app execution -> remove the restriction

``--only synthetic`` captures the ops that had no live success fixture: indicator
submit/list/delete (a documentation-range IP, deleted in the same run), one
alert's status change (restored afterwards), file related machines, a cancelled
full scan, and stop-and-quarantine of the EICAR test file on the lab device.

Usage (repo root; credentials injected by envrun, never printed)::

    envrun <path>/.env.m365 -- .venv/bin/python tools/capture_m365_defender.py
    envrun <path>/.env.m365 -- .venv/bin/python tools/capture_m365_defender.py --only synthetic
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))

import sdk_stubs  # noqa: E402

SCRATCH = REPO / "scratch" / "captures"
MOCKS = REPO / "mocks"
OP_MOCKS = MOCKS / "microsoft_365_defender"
ERR_MOCKS = MOCKS / "errors"

AUTH_APP = "Without a User - Application Permission"
EICAR_SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"  # the public EICAR test-file hash
PLACEHOLDER_MACHINE = "0123456789abcdef0123456789abcdef01234567"
PLACEHOLDER_GUID = "00000000-0000-0000-0000-000000000001"
PLACEHOLDER_HOST = "host01.contoso.example"
PLACEHOLDER_USER = "user@contoso.example"
PLACEHOLDER_IP = "192.0.2.10"
PLACEHOLDER_SAS = "https://storage.example.invalid/package.zip?sv=sample"
ZERO_MACHINE = "0" * 40
ZERO_GUID = "00000000-0000-0000-0000-000000000000"
ALERT_STATUS_BACK = {"New": "New", "InProgress": "InProgress", "Resolved": "Resolved"}
INCIDENT_STATUS_BACK = {"Active": "Active", "InProgress": "In Progress", "Resolved": "Resolved",
                        "Redirected": "Redirected"}

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UPN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_TIMESTAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}T")
_SAS = re.compile(r"https://[^\s\"']+\.blob\.core\.windows\.net/[^\s\"']*")
_FREE_TEXT_KEYS = {"comments", "comment", "comment_text", "requestorComment", "cancellationComment"}
_HOST_KEYS = {"computerDnsName", "deviceName"}
_APP_LABEL = "fortisoar-lab"


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit("missing env var " + name)
    return value


def config(secret: str | None = None) -> dict[str, Any]:
    return {
        "auth_type": AUTH_APP,
        "resource": "https://api.security.microsoft.com",
        "tenant_id": _env("M365_TENANT_ID"),
        "client_id": _env("M365_CLIENT_ID"),
        "client_secret": secret if secret is not None else _env("M365_CLIENT_SECRET"),
        "verify_ssl": True,
        "config_id": "capture",
    }


def sensitive_literals() -> list[str]:
    out = [os.environ.get("M365_TENANT_ID", ""), os.environ.get("M365_CLIENT_ID", "")]
    upn = os.environ.get("M365_TEST_USER_UPN", "")
    if "@" in upn:
        out.append(upn.split("@", 1)[1])
    out.append(upn)
    return [s for s in out if s and len(s) > 3]


def sanitize(value: Any, machine_ids: set[str], action_ids: set[str], host_names: set[str]) -> Any:
    """Recursively replace identity-bearing values with placeholders."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in _HOST_KEYS and isinstance(item, str):
                out[key] = PLACEHOLDER_HOST
            elif key in _FREE_TEXT_KEYS and item not in (None, "", [], {}):
                out[key] = "Analyst comment (sanitised)" if isinstance(item, str) else sanitize(
                    item, machine_ids, action_ids, host_names)
            else:
                out[key] = sanitize(item, machine_ids, action_ids, host_names)
        return out
    if isinstance(value, list):
        return [sanitize(v, machine_ids, action_ids, host_names) for v in value]
    if isinstance(value, str):
        text = value
        for literal in sensitive_literals():
            if literal in text:
                text = text.replace(literal, PLACEHOLDER_GUID if literal.count("-") == 4 else "contoso.example")
        for machine in machine_ids:
            text = text.replace(machine, PLACEHOLDER_MACHINE)
        for action in action_ids:
            text = text.replace(action, PLACEHOLDER_GUID)
        for host in host_names:
            text = text.replace(host, PLACEHOLDER_HOST)
        text = _SAS.sub(PLACEHOLDER_SAS, text)
        text = _UPN.sub(PLACEHOLDER_USER, text)
        text = _IPV4.sub(PLACEHOLDER_IP, text)
        text = text.replace(_APP_LABEL, "soc-analyst")
        text = _TIMESTAMP.sub("2026-01-15T", text)
        return text
    return value


def assert_clean(payload: str) -> None:
    for literal in sensitive_literals():
        if literal in payload:
            raise SystemExit("sanitiser left a sensitive literal behind; refusing to write")
    if "sig=" in payload or "blob.core.windows.net" in payload:
        raise SystemExit("a SAS link survived sanitising; refusing to write")


def write_json(path: Path, value: Any, tracked: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if tracked:
        assert_clean(text)
    path.write_text(text)


def error_envelope(message: str) -> dict[str, Any]:
    code = re.search(r"Code=([^|]+)", message)
    text = re.search(r"Message=(.*)$", message, re.S)
    if code and text:
        return {"error": {"code": code.group(1).strip(), "message": text.group(1).strip()}}
    return {"error": {"code": "AuthenticationFailed", "message": message}}


def wait_for_action(ops, connector_info, action_id: str, timeout: int = 900) -> dict[str, Any]:
    """Poll a machine action to a final state (a Python loop, bounded by ``timeout``)."""
    deadline = time.time() + timeout
    while True:
        try:
            action = ops.get_machine_action(config(), {"id": action_id}, connector_info)
        except sdk_stubs.ConnectorError as err:
            # Not visible yet, or a transient network failure: keep polling until the deadline.
            if time.time() < deadline:
                print("action {0} poll retry: {1}".format(action_id, str(err)[:80]), flush=True)
                time.sleep(15)
                continue
            raise
        print("action {0} {1} {2}".format(action.get("type"), action_id, action.get("status")), flush=True)
        if action.get("status") in ("Succeeded", "Failed", "Cancelled", "TimeOut"):
            return action
        if time.time() > deadline:
            # Keep the last record rather than discard the run: the action is still reversed by the caller.
            print("machine action {0} still {1} after {2}s".format(action_id, action.get("status"), timeout),
                  flush=True)
            return action
        time.sleep(15)


def lab_machine(ops, connector_info) -> dict[str, Any]:
    machines = ops.list_machines(config(), {}, connector_info)["value"]
    onboarded = [m for m in machines if m.get("healthStatus") == "Active"]
    if len(onboarded) != 1:
        raise SystemExit("expected exactly one active onboarded machine (the lab device); found {0}".format(
            len(onboarded)))
    return onboarded[0]


def attempt(results: dict[str, Any], key: str, call) -> None:
    """Run a read; a tenant refusal is kept as a live error (``_err_<key>``), not a failure of the run."""
    try:
        results[key] = call()
    except sdk_stubs.ConnectorError as err:
        results["_err_" + key] = str(err)
        print("live refusal on {0}: captured".format(key))


def run_reads(ops, connector_info, results: dict[str, Any]) -> dict[str, Any]:
    """Read-only operations, plus the echo updates that leave tenant state unchanged."""
    incidents = ops.list_incidents(config(), {"top": 3}, connector_info)
    incident = incidents["value"][0]
    results["list_incidents"] = incidents
    results["get_incident"] = ops.get_incident(config(), {"id": str(incident["incidentId"])}, connector_info)
    inc_params = {"id": str(incident["incidentId"])}
    back = INCIDENT_STATUS_BACK.get(incident.get("status"))
    if back:
        inc_params["status"] = back
    if incident.get("assignedTo"):
        inc_params["assignedTo"] = incident["assignedTo"]
    results["update_incident"] = ops.update_incident(config(), inc_params, connector_info)

    results["advanced_hunting"] = ops.advanced_hunting(config(), {"Query": "AlertInfo | take 3"}, connector_info)

    alerts = ops.list_alerts(config(), {"top": 3}, connector_info)
    results["list_alerts"] = alerts
    alert = alerts["value"][0]
    results["get_alert"] = ops.get_alert(config(), {"id": alert["id"]}, connector_info)
    alert_params = {"id": alert["id"]}
    if ALERT_STATUS_BACK.get(alert.get("status")):
        alert_params["status"] = ALERT_STATUS_BACK[alert["status"]]
    else:
        alert_params["comment"] = "Analyst review (sanitised capture)"
    try:
        results["update_alert"] = ops.update_alert(config(), alert_params, connector_info)
    except sdk_stubs.ConnectorError as err:
        # The app holds Alert.Read.All only; the PATCH needs Alert.ReadWrite.All. Keep the live 403.
        results["_update_alert_error"] = str(err)

    machine = lab_machine(ops, connector_info)
    results["list_machines"] = ops.list_machines(config(), {"top": 5}, connector_info)
    results["get_machine"] = ops.get_machine(config(), {"id": machine["id"]}, connector_info)

    attempt(results, "get_file_info", lambda: ops.get_file_info(config(), {"sha1": EICAR_SHA1}, connector_info))
    attempt(results, "get_file_related_machines",
            lambda: ops.get_file_related_machines(config(), {"sha1": EICAR_SHA1}, connector_info))
    attempt(results, "get_file_related_alerts",
            lambda: ops.get_file_related_alerts(config(), {"sha1": EICAR_SHA1}, connector_info))
    results["execute_api_request"] = ops.execute_api_request(
        config(), {"method": "GET", "endpoint": "/api/alerts", "params": {"$top": "1"}}, connector_info)
    return {"machine": machine}


def run_machine_actions(ops, connector_info, machine: dict[str, Any], results: dict[str, Any],
                        action_ids: set[str]) -> None:
    """Lab-device actions. Each reversible action is reversed in finally."""
    machine_id = machine["id"]
    results["run_av_scan"] = wait_for_action(
        ops, connector_info, ops.run_av_scan(config(), {"id": machine_id, "scan_type": "Quick"},
                                             connector_info)["id"])
    action_ids.add(results["run_av_scan"]["id"])

    package = ops.collect_investigation_package(config(), {"id": machine_id}, connector_info)
    action_ids.add(package["id"])
    results["collect_investigation_package"] = wait_for_action(ops, connector_info, package["id"])
    if results["collect_investigation_package"]["status"] == "Succeeded":
        results["get_investigation_package_sas_uri"] = ops.get_investigation_package_sas_uri(
            config(), {"id": package["id"]}, connector_info)
    results["get_machine_action"] = ops.get_machine_action(config(), {"id": package["id"]}, connector_info)

    pending = ops.collect_investigation_package(config(), {"id": machine_id}, connector_info)
    action_ids.add(pending["id"])
    try:
        results["cancel_machine_action"] = ops.cancel_machine_action(
            config(), {"id": pending["id"]}, connector_info)
    except Exception as err:  # a finished action cannot be cancelled: the 400 body is the capture
        results["_cancel_error"] = str(err)
    finally:
        wait_for_action(ops, connector_info, pending["id"])

    isolation = ops.isolate_machine(config(), {"id": machine_id, "isolation_type": "Selective"}, connector_info)
    action_ids.add(isolation["id"])
    try:
        results["isolate_machine"] = wait_for_action(ops, connector_info, isolation["id"])
    finally:
        release = ops.unisolate_machine(config(), {"id": machine_id}, connector_info)
        action_ids.add(release["id"])
        results["unisolate_machine"] = wait_for_action(ops, connector_info, release["id"])

    restrict = ops.restrict_app_execution(config(), {"id": machine_id}, connector_info)
    action_ids.add(restrict["id"])
    try:
        results["restrict_app_execution"] = wait_for_action(ops, connector_info, restrict["id"])
    finally:
        lift = ops.unrestrict_app_execution(config(), {"id": machine_id}, connector_info)
        action_ids.add(lift["id"])
        results["unrestrict_app_execution"] = wait_for_action(ops, connector_info, lift["id"])


INDICATOR_IP = "192.0.2.44"  # RFC 5737 documentation range; submitted, then deleted in the same run


def run_indicators(ops, connector_info, results: dict[str, Any]) -> None:
    """Submit a documentation-range IP indicator (Audit), list, then delete it in ``finally``."""
    submitted = ops.submit_indicator(config(), {
        "indicatorValue": INDICATOR_IP, "indicatorType": "IpAddress", "action": "Audit",
        "title": "Documentation-range test indicator",
        "description": "Sanitised capture. Deleted in the same run."}, connector_info)
    results["submit_indicator"] = submitted
    try:
        attempt(results, "list_indicators", lambda: ops.list_indicators(config(), {}, connector_info))
    finally:
        results["delete_indicator"] = ops.delete_indicator(config(), {"id": submitted["id"]}, connector_info)


def run_alert_status(ops, connector_info, results: dict[str, Any]) -> None:
    """Move one lab alert to a different status, keep that PATCH as the fixture, restore the prior status."""
    alerts = ops.list_alerts(config(), {"top": 5}, connector_info)
    alert = next(a for a in alerts["value"] if a.get("status") in ALERT_STATUS_BACK)
    prior = alert["status"]
    target = "New" if prior == "InProgress" else "InProgress"
    try:
        results["update_alert"] = ops.update_alert(config(), {"id": alert["id"], "status": target}, connector_info)
    finally:
        restored = ops.update_alert(config(), {"id": alert["id"], "status": prior}, connector_info)
        print("alert status restored to {0}: {1}".format(prior, restored.get("status")), flush=True)


def run_file_related_machines(ops, connector_info, results: dict[str, Any]) -> None:
    attempt(results, "get_file_related_machines",
            lambda: ops.get_file_related_machines(config(), {"sha1": EICAR_SHA1}, connector_info))


def run_device_synthetic(ops, connector_info, results: dict[str, Any], machine: dict[str, Any],
                         action_ids: set[str], errors: dict[str, str]) -> None:
    """Cancel a pending full scan, and stop-and-quarantine the EICAR test file on the lab device.

    The cancel is the reversal of the scan. Quarantine of the EICAR file is the only file action run.
    """
    machine_id = machine["id"]
    scan = ops.run_av_scan(config(), {"id": machine_id, "scan_type": "Full"}, connector_info)
    action_ids.add(scan["id"])
    try:
        results["cancel_machine_action"] = ops.cancel_machine_action(config(), {"id": scan["id"]}, connector_info)
    except sdk_stubs.ConnectorError as err:
        # Cancel refused (the scan finished first): the 400 body is kept as the error fixture.
        results["_cancel_error"] = str(err)
        print("cancel refused: captured", flush=True)
    finally:
        final = wait_for_action(ops, connector_info, scan["id"], timeout=600)
        print("scan {0} final {1}".format(scan["id"], final.get("status")), flush=True)

    try:
        quarantine = ops.stop_and_quarantine_file(config(), {"id": machine_id, "sha1": EICAR_SHA1}, connector_info)
    except sdk_stubs.ConnectorError as err:
        # Refused live (seen: 500 while the tenant is still on Defender for Business):
        # keep the refusal as an error fixture rather than losing the other captures.
        results["_err_stop_and_quarantine_file"] = str(err)
        print("live refusal on stop_and_quarantine_file: captured", flush=True)
        return
    action_ids.add(quarantine["id"])
    results["stop_and_quarantine_file"] = quarantine
    final = wait_for_action(ops, connector_info, quarantine["id"], timeout=900)
    print("quarantine {0} final {1} hresult {2}".format(quarantine["id"], final.get("status"),
                                                       final.get("errorHResult")), flush=True)


def run_synthetic(ops, connector_info, results: dict[str, Any], machine: dict[str, Any],
                  action_ids: set[str], errors: dict[str, str]) -> None:
    """The seven ops with no live success fixture yet (see mocks/__init__.py SYNTHETIC_OPS)."""
    run_indicators(ops, connector_info, results)
    run_alert_status(ops, connector_info, results)
    run_file_related_machines(ops, connector_info, results)
    run_device_synthetic(ops, connector_info, results, machine, action_ids, errors)


def run_errors(ops, connector_info, errors: dict[str, str]) -> None:
    cases = {
        "defender-404-machine-not-found": lambda: ops.get_machine(config(), {"id": ZERO_MACHINE}, connector_info),
        "defender-403-no-ti-roles": lambda: ops.list_indicators(config(), {}, connector_info),
        "defender-400-hunting-table": lambda: ops.advanced_hunting(
            config(), {"Query": "DeviceInfo | take 1"}, connector_info),
        "defender-403-indicator-submit": lambda: ops.submit_indicator(config(), {
            "indicatorValue": "192.0.2.1", "indicatorType": "IpAddress", "action": "Audit",
            "title": "Sample", "description": "Sample"}, connector_info),
        "aadsts-7000215-invalid-secret": lambda: ops.list_alerts(
            config(secret="not-the-secret"), {"top": 1}, connector_info),
    }
    for name, call in cases.items():
        if name.startswith("aadsts"):
            # A cached app token would skip the token request and hide the bad secret: drop the cache first.
            sdk_stubs.module("http_layer")._TOKENS.clear()
        try:
            call()
            print("WARNING: error case {0} succeeded; no fixture written".format(name), flush=True)
        except sdk_stubs.ConnectorError as err:
            errors[name] = str(err)
            print("error case {0}: captured".format(name), flush=True)


class _Ops:
    """Resolve operations the way the connector does: through its dispatch table."""

    def __init__(self, module):
        self._module = module

    def __getattr__(self, name):
        table = self._module.operations
        if name in table:
            return table[name]
        raise AttributeError(name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", choices=["all", "synthetic"], default="all",
                        help="synthetic: only the ops without a live success fixture, and no error cases")
    args = parser.parse_args(argv)
    sdk_stubs.install()
    ops = _Ops(sdk_stubs.module("operations"))
    connector_info = {"connector_name": "microsoft-365-defender-v2", "connector_version": "3.0.0",
                      "config_id": "capture"}
    results: dict[str, Any] = {}
    action_ids: set[str] = set()
    errors: dict[str, str] = {}
    if args.only == "synthetic":
        machine = lab_machine(ops, connector_info)
        run_synthetic(ops, connector_info, results, machine, action_ids, errors)
    else:
        state = run_reads(ops, connector_info, results)
        machine = state["machine"]
        run_machine_actions(ops, connector_info, machine, results, action_ids)
    machine_ids = {machine["id"]}
    host_names = {machine.get("computerDnsName") or "\x00"} - {"\x00"}
    for op, raw in results.items():
        if op.startswith("_"):
            continue
        write_json(SCRATCH / (op + ".json"), raw, tracked=False)
        write_json(OP_MOCKS / (op + ".json"), sanitize(raw, machine_ids, action_ids, host_names))
        print("captured {0}".format(op), flush=True)
    if "_update_alert_error" in results:
        errors["defender-403-alert-write-role"] = results.pop("_update_alert_error")
    for key in [k for k in results if k.startswith("_err_")]:
        errors["defender-live-" + key[len("_err_"):].replace("_", "-")] = results.pop(key)
    if "_cancel_error" in results:
        errors["defender-400-cancel-finished"] = results.pop("_cancel_error")
    if args.only == "all":
        run_errors(ops, connector_info, errors)

    statuses_by_key = {}
    statuses = {
        "defender-404-machine-not-found": 404, "defender-403-no-ti-roles": 403,
        "defender-400-hunting-table": 400, "defender-403-indicator-submit": 403,
        "aadsts-7000215-invalid-secret": 401, "defender-400-cancel-finished": 400,
        "defender-403-alert-write-role": 403,
    }
    for name, message in errors.items():
        match = re.search(r"Status=(\d+)", message)
        if name in statuses:
            status = statuses[name]
        else:
            status = int(match.group(1)) if match else 401
        body = sanitize(error_envelope(message), machine_ids, action_ids, host_names)
        write_json(SCRATCH / ("error-" + name + ".json"), {"message": message}, tracked=False)
        write_json(ERR_MOCKS / (name + ".json"), {
            "_provenance": "live-captured (sanitised) on the 2.0.0 tenant",
            "_status": status, **body})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
