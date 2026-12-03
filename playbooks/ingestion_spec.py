#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Defender incidents.

Built from fsr_playbooks.ingestion_template (the framework's three-playbook chain: Init Macros,
Fetch, Ingest). The template's Fetch step is a Utilities REST stand-in; this script swaps that one
step for the connector's own ``list_incidents`` operation and keeps the step name, so the template's
wiring (watermark, lagged window, cap, Save Result, Create Record upsert) stays exactly as shipped.

Incidents land in the FortiSOAR ``alerts`` module, keyed on ``incidentId`` (the sourceId).

Regenerate with the framework's interpreter (it owns the template):

    ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python playbooks/ingestion_spec.py

Then run ``python3 playbooks/build.py`` to compile both YAML sources into playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, _Literal, ingestion_template
import yaml

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "ingestion.yaml"
CONNECTOR = "microsoft-365-defender-v2"

# Synthetic record: the Data Mapping preview and the offline mock both read it. No nulls or
# booleans (Jinja would render them wrong inside the preview's literal).
SAMPLE_INCIDENT = {
    "incidentId": 1001,
    "incidentName": "Sample incident (preview)",
    "severity": "Medium",
    "status": "Active",
    "classification": "Unknown",
    "determination": "Unknown",
    "createdTime": "2026-01-01T00:00:00.0000000Z",
    "lastUpdateTime": "2026-01-01T00:00:00.0000000Z",
    "tags": [],
    "alerts": [],
}

FETCH_COMMENT = (
    "Defender incidents updated since the watermark. list_incidents follows @odata.nextLink "
    "(get_all_records) and filters on lastUpdateTime, so a re-read window returns changed incidents "
    "too; Create Record upserts on incidentId. Status and state are create-only, so an analyst's "
    "triage in FortiSOAR is never reset by a later pull. The window has no upper bound: the "
    "watermark is the lagged clock read before the fetch, so nothing updated after it is skipped."
)


def build_spec() -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label="Microsoft 365 Defender v2",
        # Stand-in URL: replaced by the connector step below. Kept so the template validates.
        url="https://unused.invalid/",
        module="alerts",
        source_id_field="incidentId",
        records_path="value",
        name_template="{{ vars.item.incidentName | default('Untitled incident') | truncate(250) }}",
        description_template=(
            "Microsoft 365 Defender incident {{ vars.item.incidentId }} with "
            "{{ vars.item.alerts | default([]) | length }} alert(s), vendor status "
            "{{ vars.item.status | default('unknown') | e }}."
        ),
        severity_field="severity",
        severity_map={"informational": "Low", "low": "Low", "medium": "Medium", "high": "High"},
        default_severity="Medium",
        # Incidents carry no top-level category; it lives on the nested alerts[] items. The
        # first alert's category routes the type: Malware onto its own AlertType item, any
        # MITRE stage name onto the generic MITRE ATT&CK item, and an incident with no
        # alerts onto the platform default (Other / Unknown).
        type_expr="(vars.item.alerts or [{}])[0].get('category') or 'none'",
        type_map={"malware": "Malware", "none": "Other / Unknown"},
        default_type="MITRE ATT&CK",
        # The vendor incident lifecycle moves (New, InProgress, Resolved); status follows it
        # on update and the analyst state stays create-only, so triage is never reset.
        status_field="status",
        status_map={"new": "Open", "inprogress": "Investigating", "resolved": "Closed"},
        # Incident ids are small integers another source could emit too; the m365d- prefix
        # keeps these sourceIds distinct (FortiSOAR alerts.sourceId is unique across sources).
        source_id_prefix="m365d-",
        sample_record=SAMPLE_INCIDENT,
        backfill_days=7,
        max_items=500,
        lag_seconds=60,
        version="3.0.6",
        # Distinct from the shipped sample collection: both are installed from one playbooks.json.
        collection="Sample - Microsoft 365 Defender v2 Ingestion - 3.0.6",
    )


def connector_fetch(doc: dict) -> dict:
    """Replace the template's REST stand-in in the Fetch playbook with list_incidents."""
    fetch_pb = next(p for p in doc["playbooks"] if p["name"].startswith("> ") and p["name"].endswith(" > Fetch"))
    # The template's Set Time Configuration step computes window_from from last_pull_time in the same
    # set_variable step. A set_variable step does not see its own vars, so every run fell back to the
    # backfill. Split the window out into its own step that reads last_pull_time from the step before.
    steps = fetch_pb["steps"]
    tc = next(i for i, st in enumerate(steps) if st["name"] == "Set Time Configuration")
    tc_step = steps[tc]
    window_expr = tc_step["vars"].pop("window_from")
    tc_step["next"] = "Set Window"
    steps.insert(tc + 1, {
        "name": "Set Window",
        "type": "set_variable",
        "comment": "window_from: the watermark when one exists, else now minus the backfill. A separate step "
                   "so it can read last_pull_time set by Set Time Configuration.",
        "vars": {"window_from": window_expr},
        "next": "Fetch",
    })
    idx = next(i for i, s in enumerate(fetch_pb["steps"]) if s["name"] == "Fetch")
    mock = {"data": {"@odata.context": "https://api.security.microsoft.com/$metadata#Incidents",
                     "value": [SAMPLE_INCIDENT]}}
    fetch_pb["steps"][idx] = {
        "name": "Fetch",
        "type": "connector",
        "connector": CONNECTOR,
        "operation": "list_incidents",
        "config": "",
        "comment": FETCH_COMMENT,
        "params": {
            "lastUpdateTime": "{{ vars.window_from }}",
            "get_all_records": True,
        },
        "mock_result": _Literal(json.dumps(mock, indent=2) + "\n"),
        "next": "Within Cap",
    }
    return doc


def render() -> str:
    """The ingestion collection as YAML text (what ingestion.yaml holds)."""
    doc = connector_fetch(ingestion_template(build_spec()))
    header = (
        "# Data ingestion playbooks for Microsoft 365 Defender v2 (microsoft-365-defender-v2).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template.\n"
        "# Fetch is the connector's list_incidents operation; Create Record upserts alerts on incidentId.\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
