#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Defender incidents.

Built from fsr_playbooks.ingestion_template (the framework's wizard chain: Init Macros, Fetch,
Enrich, Ingest). The spec is fully declarative:

* fetch_connector / fetch_operation / fetch_params make the template emit the real
  ``list_incidents`` Fetch step (no REST stand-in, no post-build swaps), fetch_comment carries
  the connector's prose, and the template owns the Set Window split natively.
* enrichment_steps emit the fourth playbook, ``> Microsoft 365 Defender v2 > Enrich``: the
  pre-create pass that decorates each incident draft with machine context before Ingest creates
  the alert (see ENRICHMENT_STEPS).

The use case: Defender incidents become FortiSOAR alerts, one per incident, and every incident
carrying a device in its alerts gains that device's Defender risk, health, exposure and last
seen time both in the record's sourcedata (machineContext) and in the description's
affected-devices line.

Incidents land in the FortiSOAR ``alerts`` module, keyed on ``incidentId`` (the sourceId,
prefixed ``m365d-``).

Regenerate with the framework's interpreter (it owns the template and the yaml dumper):

    ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python playbooks/ingestion_spec.py

Then run ``playbooks/build.py`` to compile both YAML sources into playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, _Literal, ingestion_template
import yaml

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = HERE / "ingestion.yaml"
CONNECTOR = "microsoft-365-defender-v2"
VERSION = "3.0.7"

# One source of truth for the machines lookup the enrichment joins against: the connector's own
# sanitised live capture (test_fixtures validates it against the typed output model). The Enrich
# playbook's List Machines step replays a SLIM PROJECTION of it as its mock -- the fields the
# join and machineContext actually carry -- so the generated YAML stays reviewable; a fixture that
# drops one of these keys fails generation loudly instead of silently shrinking the enrichment.
MACHINES_MOCK = json.loads(
    (ROOT / "mocks" / "microsoft_365_defender" / "list_machines.json").read_text(encoding="utf-8")
)
_M = MACHINES_MOCK["value"][0]
MACHINES_MOCK_SLIM = {
    "@odata.context": MACHINES_MOCK.get("@odata.context"),
    "value": [{k: _M[k] for k in ("id", "computerDnsName", "riskScore", "healthStatus",
                                   "exposureLevel", "firstSeen", "lastSeen", "machineTags",
                                   "onboardingStatus")}],
}

# Synthetic record: the Data Mapping preview and the offline mock both read it. No nulls or
# booleans (Jinja would render them wrong inside the preview's literal). It carries no devices:
# the preview renders the UNenriched description, and enrichment tests feed crafted drafts.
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

# The join: one machines lookup per run, then a Jinja pass that walks each draft's
# alerts[].devices[] and looks the machine up by mdatpDeviceId first, then by the lower-cased
# deviceDnsName. A match decorates the draft with machineContext (risk, health, exposure,
# last seen, tags); a draft with no matching device passes through unchanged. The list_machines
# step carries ignore_errors (a failed lookup passes every draft through unenriched rather than
# failing the whole ingest), so the machine read tolerates a missing step result at every hop:
# each | default() materialises a real object before the next attribute access, the one chain
# shape that is safe under both lenient and strict undefined semantics.
MACHINE_CONTEXT_JINJA = (
    "{%- set lm = vars.steps.List_Machines | default({}) -%}\n"
    "{%- set machines = (lm.data | default({}, true)).value | default([], true) -%}\n"
    "{%- set by_id = {} -%}\n"
    "{%- set by_dns = {} -%}\n"
    "{%- for m in machines -%}\n"
    "  {%- do by_id.update({(m.id | string): m}) -%}\n"
    "  {%- if m.computerDnsName -%}{%- do by_dns.update({(m.computerDnsName | string | trim | lower): m}) -%}{%- endif -%}\n"
    "{%- endfor -%}\n"
    "{%- set out = [] -%}\n"
    "{%- for inc in vars.input.params.drafts -%}\n"
    "  {%- set context = [] -%}\n"
    "  {%- set seen = [] -%}\n"
    "  {%- for alert in (inc.alerts or []) -%}\n"
    "    {%- for device in (alert.devices or []) -%}\n"
    "      {%- set m = by_id.get((device.mdatpDeviceId or '') | string) or by_dns.get((device.deviceDnsName or '') | string | trim | lower) -%}\n"
    "      {%- if m and (m.id | string) not in seen -%}\n"
    "        {%- do seen.append(m.id | string) -%}\n"
    "        {%- do context.append({'deviceDnsName': m.computerDnsName, 'riskScore': m.riskScore, 'healthStatus': m.healthStatus, 'exposureLevel': m.exposureLevel, 'lastSeen': m.lastSeen, 'machineTags': (m.machineTags or [])}) -%}\n"
    "      {%- endif -%}\n"
    "    {%- endfor -%}\n"
    "  {%- endfor -%}\n"
    "  {%- if context -%}{%- do out.append(inc | combine({'machineContext': context})) -%}\n"
    "  {%- else -%}{%- do out.append(inc) -%}{%- endif -%}\n"
    "{%- endfor -%}\n"
    "{{ out }}"
)

ENRICHMENT_DESCRIPTION = (
    "Pre-create enrichment for Microsoft 365 Defender v2: joins machine context from the Defender "
    "machines API onto each incident draft before Ingest creates the alert. Each draft's "
    "alerts[].devices[] entry looks its machine up by mdatpDeviceId, falling back to the "
    "lower-cased deviceDnsName; the match's riskScore, healthStatus, exposureLevel, lastSeen and "
    "machineTags travel onto the draft as machineContext, and Create Record renders them into the "
    "alert description's affected-devices line. A lookup that fails (per-step ignore_errors) or "
    "matches nothing passes drafts through unenriched, so enrichment never blocks the record "
    "write."
)

ENRICHMENT_STEPS = [
    {
        "name": "Skip When No Drafts",
        "type": "decision",
        "comment": "An empty window needs no machine context; skip the lookup instead of "
                   "spending an API call that cannot decorate anything.",
        "conditions": [
            {"display": "No Drafts",
             "when": "{{ (vars.input.params.drafts | default([], true)) | length == 0 }}",
             "next": "Return Enriched Records"},
            {"display": "Enrich", "default": True, "next": "List Machines"},
        ],
    },
    {
        "name": "List Machines",
        "type": "connector",
        "connector": CONNECTOR,
        "operation": "list_machines",
        "config": "",
        "comment": "Onboarded devices from the Defender machines API, one lookup per run. "
                   "ignore_errors: a failed lookup hands the Decorate step an empty machine "
                   "list (drafts pass through unenriched) instead of failing the whole ingest.",
        "params": {},
        "ignore_errors": True,
        "mock_result": _Literal(json.dumps({"data": MACHINES_MOCK_SLIM}, indent=2) + "\n"),
        "next": "Decorate With Machine Context",
    },
    {
        "name": "Decorate With Machine Context",
        "type": "set_variable",
        "comment": "machineContext per incident: deviceDnsName, riskScore, healthStatus, "
                   "exposureLevel, lastSeen, machineTags from the matched machine. A draft "
                   "with no matching device passes through unchanged.",
        "vars": {"enriched_records": _Literal(MACHINE_CONTEXT_JINJA)},
    },
]


def build_spec() -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label="Microsoft 365 Defender v2",
        module="alerts",
        source_id_field="incidentId",
        records_path="value",
        name_template="{{ vars.item.incidentName | default('Untitled incident') | truncate(250) }}",
        description_template=(
            "Microsoft 365 Defender incident {{ vars.item.incidentId }} with "
            "{{ vars.item.alerts | default([]) | length }} alert(s), vendor status "
            "{{ vars.item.status | default('unknown') | e }}."
            "{% set ctx = vars.item.machineContext or [] %}"
            "{% if ctx %} Affected devices ({{ ctx | length }}): "
            "{% for m in ctx %}"
            "{{ m.deviceDnsName | default('unknown device', true) | e }} "
            "(risk {{ m.riskScore | default('unknown', true) | e }}, "
            "health {{ m.healthStatus | default('unknown', true) | e }})"
            "{% if not loop.last %}; {% else %}.{% endif %}"
            "{% endfor %}"
            "{% endif %}"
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
        fetch_connector=CONNECTOR,
        fetch_operation="list_incidents",
        fetch_params={"lastUpdateTime": "{{ vars.window_from }}", "get_all_records": True},
        fetch_comment=FETCH_COMMENT,
        enrichment_steps=ENRICHMENT_STEPS,
        enrichment_description=ENRICHMENT_DESCRIPTION,
        backfill_days=7,
        max_items=500,
        lag_seconds=60,
        version=VERSION,
        # Distinct from the shipped sample collection: both are installed from one playbooks.json.
        collection=f"Sample - Microsoft 365 Defender v2 Ingestion - {VERSION}",
    )


def render() -> str:
    """The ingestion collection as YAML text (what ingestion.yaml holds)."""
    doc = ingestion_template(build_spec())
    header = (
        "# Data ingestion playbooks for Microsoft 365 Defender v2 (microsoft-365-defender-v2).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template.\n"
        "# Fetch is the connector's list_incidents operation; Enrich joins machine context from\n"
        "# list_machines onto each draft; Create Record upserts alerts on incidentId.\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
