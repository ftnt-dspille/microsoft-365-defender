"""Regenerate info.json's ``operations`` block from the typed input models.

The parameter list of every operation is derived from its pydantic input model
in ``typed/microsoft_365_defender.py``, so the FortiSOAR form cannot drift
from what the code validates. The ``configuration`` block, the connector
metadata and the icon fields are kept from the existing info.json.

Usage (repo root)::

    .venv/bin/python scripts/gen_info.py          # rewrite info.json
    .venv/bin/python scripts/gen_info.py --check  # exit 1 if info.json is stale
"""
from __future__ import annotations

import argparse
import json
import sys
import types
import typing
from pathlib import Path
from typing import Any, Literal, Union, get_args, get_origin

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from typed.microsoft_365_defender import OPERATION_MODELS  # noqa: E402

INFO = REPO / "info.json"

#: Sanitised live-capture responses, one per operation (mocks/<name>.json). Their
#: structure becomes each operation's output_schema, so the FortiSOAR field picker
#: can map a step's result and the schema never drifts from the recorded response.
MOCKS = REPO / "mocks" / "microsoft_365_defender"


def _schema_skeleton(value: Any) -> Any:
    """A response sample reduced to its shape: scalars blanked by type, one sample
    element kept per array. The output_schema format the field picker reads."""
    if isinstance(value, dict):
        return {k: _schema_skeleton(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_schema_skeleton(value[0])] if value else []
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return 0
    return ""


def _output_schema(op: str) -> Any | None:
    mock = MOCKS / (op + ".json")
    if not mock.exists():
        return None
    return _schema_skeleton(json.loads(mock.read_text()))
VERSION = "3.0.9"
NAME = "microsoft-365-defender-v2"
LABEL = "Microsoft 365 Defender v2"

#: op -> (title, description, category)
OPS: dict[str, tuple[str, str, str]] = {
    "list_incidents": ("List Incidents", "Lists Microsoft 365 Defender incidents, with status, assignee and time filters, all pages on request.", "investigation"),
    "get_incident": ("Get Incident", "Fetches one Defender incident with its alerts, devices and comments.", "investigation"),
    "update_incident": ("Update Incident", "Updates the status, owner, classification, tags or comment of a Defender incident.", "investigation"),
    "advanced_hunting": ("Run Advanced Hunting Query", "Runs a KQL advanced hunting query through Microsoft Graph v1.0 runHuntingQuery (ThreatHunting.Read.All, app-only).", "investigation"),
    "list_machines": ("List Machines", "Lists onboarded devices (machines) in Defender, with an optional OData filter.", "investigation"),
    "get_machine": ("Get Machine", "Fetches one device by its 40-character machine ID.", "investigation"),
    "isolate_machine": ("Isolate Machine", "Network-isolates a device (Full or Selective).", "containment"),
    "unisolate_machine": ("Release Machine From Isolation", "Releases a device from network isolation.", "containment"),
    "run_av_scan": ("Run Antivirus Scan", "Starts a Quick or Full antivirus scan on a device.", "containment"),
    "collect_investigation_package": ("Collect Investigation Package", "Starts collection of an investigation package on a device.", "investigation"),
    "restrict_app_execution": ("Restrict App Execution", "Restricts code execution on a device to Microsoft-signed code.", "containment"),
    "unrestrict_app_execution": ("Remove App Execution Restriction", "Removes the code-execution restriction from a device.", "containment"),
    "get_machine_action": ("Get Machine Action", "Fetches a machine action by ID, to poll it to completion.", "investigation"),
    "cancel_machine_action": ("Cancel Machine Action", "Cancels a machine action that has not reached a final state.", "containment"),
    "stop_and_quarantine_file": ("Stop And Quarantine File", "Stops a file (by SHA-1) on a device and quarantines it.", "containment"),
    "get_investigation_package_sas_uri": ("Get Investigation Package SAS URI", "Returns the short-lived download link for a completed investigation package.", "investigation"),
    "list_alerts": ("List Alerts", "Lists Defender for Endpoint alerts, with an OData filter and optional evidence.", "investigation"),
    "get_alert": ("Get Alert", "Fetches one Defender for Endpoint alert by ID.", "investigation"),
    "update_alert": ("Update Alert", "Updates the status, owner, classification, determination or comment of an alert.", "investigation"),
    "submit_indicator": ("Submit Indicator", "Creates a custom threat indicator (file hash, IP, domain or URL) with an allow, audit or block action. Requires Ti.ReadWrite.All.", "containment"),
    "list_indicators": ("List Indicators", "Lists custom threat indicators. Requires Ti.Read.All or Ti.ReadWrite.All.", "investigation"),
    "delete_indicator": ("Delete Indicator", "Deletes a custom threat indicator by ID.", "containment"),
    "get_file_info": ("Get File Info", "Returns Defender's file profile for a SHA-1 hash.", "investigation"),
    "get_file_related_machines": ("Get File Related Machines", "Lists the devices that have seen a file (SHA-1).", "investigation"),
    "get_file_related_alerts": ("Get File Related Alerts", "Lists the alerts that reference a file (SHA-1).", "investigation"),
    "execute_api_request": ("Execute Defender API Request", "Calls any Defender XDR API path under /api/ with the connector's authentication. Use for endpoints that have no dedicated operation.", "investigation"),
}

_SCALAR = {str: "text", int: "number", bool: "checkbox"}

#: hidden picker op -> (title, description). Each returns "Name [id]" strings for a dropdown.
PICKER_OPS: dict[str, tuple[str, str]] = {
    "get_machine_options": ("Get Machine Options", "Lists up to 200 onboarded devices as \"name [machine ID]\" choices for the Machine dropdowns."),
    "get_alert_options": ("Get Alert Options", "Lists up to 200 Defender for Endpoint alerts, newest first, as \"title [alert ID]\" choices."),
    "get_incident_options": ("Get Incident Options", "Lists up to 200 Defender incidents as \"name [incident ID]\" choices."),
}

#: (operation, parameter) -> the picker op that fills its dropdown.
PICKERS: dict[tuple[str, str], str] = {
    **{(op, "id"): "get_machine_options" for op in (
        "get_machine", "isolate_machine", "unisolate_machine", "run_av_scan",
        "collect_investigation_package", "restrict_app_execution", "unrestrict_app_execution",
        "stop_and_quarantine_file")},
    ("get_alert", "id"): "get_alert_options",
    ("update_alert", "id"): "get_alert_options",
    ("get_incident", "id"): "get_incident_options",
    ("update_incident", "id"): "get_incident_options",
}

#: field descriptions shown as the tooltip (the field name otherwise).
DESCRIPTIONS: dict[str, str] = {
    "id": "Pick from the list or enter the ID.",
    "comment": "Free text recorded with the action in Defender.",
    "tags": "Comma-separated tags to add to the incident.",
    "assignedTo": "The owner as a user principal name or email. Leave empty to keep the current owner.",
    "filter": "OData $filter expression, for example healthStatus eq 'Active'.",
    "top": "Maximum number of results to return.",
    "query": "Extra OData filter clause, combined with the other filters.",
    "lastUpdateTime": "Only incidents updated at or after this time (UTC, ISO 8601, for example 2026-01-15T08:00:00Z).",
    "createdTime": "Only incidents created at or after this time (UTC, ISO 8601, for example 2026-01-15T08:00:00Z).",
    "get_all_records": "Follow every page of results (ignores Skip and Top).",
    "expirationTime": "When the indicator expires (UTC, ISO 8601). Leave empty for no expiry.",
    "generateAlert": "Raise an alert when the indicator matches. Required for the Audit action.",
    "indicatorValue": "The hash, IP address, domain or URL to match.",
    "endpoint": "Defender API path under /api/, for example /api/machines.",
    "params": "Query parameters as a JSON object, for example {\"$top\": \"5\"}.",
    "body": "Request body as JSON.",
    "sha1": "SHA-1 hash of the file (40 hex characters).",
    "Query": "KQL advanced hunting query. Runs through Microsoft Graph runHuntingQuery.",
    "expand_evidence": "Include the evidence list for each alert (slower).",
    "isolation_type": "Full cuts all network access except Defender. Selective keeps Outlook and Teams.",
    "scan_type": "Quick scans the usual malware locations. Full scans every file.",
}


def _unwrap_optional(annotation: Any) -> tuple[Any, bool]:
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        args = [a for a in get_args(annotation) if a is not type(None)]
        if len(args) == 1:
            return args[0], True
    return annotation, False


def _parameter(op: str, name: str, field: Any) -> dict[str, Any]:
    annotation, optional = _unwrap_optional(field.annotation)
    required = field.is_required() and not optional
    default = None if field.is_required() else field.default
    base = {
        "title": name,
        "name": name,
        "required": required,
        "visible": True,
        "editable": True,
        "value": default,
        "tooltip": (field.description or DESCRIPTIONS.get(name) or name),
    }
    if (op, name) in PICKERS:
        base["apiOperation"] = PICKERS[(op, name)]
        base["placeholder"] = "Pick from the list or enter the ID"
    if get_origin(annotation) in (Union, types.UnionType):
        literals = [a for a in get_args(annotation) if get_origin(a) is Literal]
        if literals:
            annotation = literals[0]
    if get_origin(annotation) is Literal:
        base["type"] = "select"
        base["options"] = list(get_args(annotation))
    elif annotation in _SCALAR:
        base["type"] = _SCALAR[annotation]
    elif get_origin(annotation) is typing.Annotated:
        base["type"] = "text"
    else:
        base["type"] = "textarea"
    if (op, name) in PICKERS:
        base["type"] = "select"
    base["title"] = _TITLES.get(name, name)
    return base


_TITLES = {
    "id": "ID", "Query": "Query", "sha1": "SHA-1", "indicatorValue": "Indicator Value",
    "indicatorType": "Indicator Type", "isolation_type": "Isolation Type", "scan_type": "Scan Type",
    "expirationTime": "Expiration Time", "recommendedActions": "Recommended Actions", "generateAlert": "Generate Alert",
    "expand_evidence": "Expand Evidence", "get_all_records": "Get All Records", "lastUpdateTime": "Last Update Time",
    "createdTime": "Created Time", "assignedTo": "Assigned To", "comment": "Comment", "tags": "Tags",
    "incidentID": "Incident ID", "alertID": "Alert ID", "assignedTo": "Assigned To",
    "customTags": "Custom Tags", "resolvingComment": "Resolving Comment", "expandAlerts": "Expand Alerts",
    "includeCount": "Include Count", "getAllRecords": "Get All Records", "orderBy": "Order By",
    "top": "Top", "skip": "Skip", "filter": "Filter", "query": "Query", "timespan": "Timespan",
    "method": "Method", "endpoint": "Endpoint", "params": "Query Parameters", "body": "Body",
    "status": "Status", "classification": "Classification", "determination": "Determination",
}


def build_operations() -> list[dict[str, Any]]:
    ops = []
    for op, (inp, _out) in OPERATION_MODELS.items():
        if op in PICKER_OPS:
            title, description = PICKER_OPS[op]
            entry: dict[str, Any] = {
                "title": title,
                "description": description,
                "operation": op,
                "category": "investigation",
                "annotation": op,
                "visible": False,
                "parameters": [],
                "open": False,
            }
            schema = _output_schema(op)
            if schema is not None:
                entry["output_schema"] = schema
            ops.append(entry)
            continue
        if op not in OPS:
            raise SystemExit("no title for operation " + op)
        title, description, category = OPS[op]
        entry = {
            "title": title,
            "description": description,
            "operation": op,
            "category": category,
            "annotation": op,
            "parameters": [_parameter(op, n, f) for n, f in inp.model_fields.items()],
            "open": False,
        }
        schema = _output_schema(op)
        if schema is not None:
            entry["output_schema"] = schema
        ops.append(entry)
    return ops


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if info.json is stale")
    args = parser.parse_args(argv)
    info = json.loads(INFO.read_text())
    info["name"] = NAME
    info["label"] = LABEL
    info["version"] = VERSION
    info["operations"] = build_operations()
    rendered = json.dumps(info, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if INFO.read_text() != rendered:
            print("info.json is stale: run scripts/gen_info.py", file=sys.stderr)
            return 1
        return 0
    INFO.write_text(rendered)
    print("wrote {0} operations to info.json".format(len(info["operations"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
