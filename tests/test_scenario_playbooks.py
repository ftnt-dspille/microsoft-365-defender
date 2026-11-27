"""Offline gates for ``playbooks/`` (scenarios B and D).

Scenario B is "Triage Defender Incident to Response"; scenario D is "Respond
to Defender Endpoint Incident". Gates:

1. compile: ``playbooks.yaml`` compiles with no error-severity findings.
2. freshness: the committed ``playbooks.json`` matches a fresh compile of the
   YAML, modulo the fields the compiler derives from the environment.
3. run: each approval, no-op and degraded branch steps through to its
   terminal outcome in the framework's offline stepper (no live FSR).
4. mock fidelity: every connector step carries the production mock envelope,
   and every defender mock payload validates through this repo's models via
   the framework's models contract (``load_operation_models`` and
   ``check_mock_results``).

Needs ``FSRPB_DB`` (the fsrpb reference DB) for the compile and stepper tests.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

pytest.importorskip("mcp", reason="mcp package not installed (pip install mcp)")

import fsr_playbooks.mcp_server as mcp_server  # noqa: E402
import fsr_playbooks.mcp_server._shared  # noqa: E402,F401
from fsr_playbooks.compiler import compile_yaml  # noqa: E402
from fsr_playbooks.connectors.contract import (  # noqa: E402
    check_mock_results,
    load_operation_models,
)

REPO = Path(__file__).resolve().parents[1]
YAML_PATH = REPO / "playbooks" / "playbooks.yaml"
JSON_PATH = REPO / "playbooks" / "playbooks.json"
CONNECTOR = "microsoft-365-defender"

#: The reference DB has no Microsoft connectors, so these are the only warnings
#: a clean compile may carry.
LAX_CODES = {"unknown_connector", "unknown_operation", "unknown_param"}

PB_B = "Triage Defender Incident to Response"
PB_D = "Respond to Defender Endpoint Incident"


@pytest.fixture(autouse=True)
def _no_live_fsr(monkeypatch):
    """Force the stepper offline: mock_result is the only connector output."""
    monkeypatch.setattr(mcp_server._shared, "_live_client", lambda: None)


def _code_of(error) -> str:
    code = error.code
    value = getattr(code, "value", None)
    if isinstance(value, str):
        return value
    return str(getattr(code, "name", code)).lower()


def _trace_by_id(result: dict) -> dict[str, dict]:
    return {record["step_id"]: record for record in result["trace"]}


def _terminal_outputs(result: dict) -> list[dict]:
    """Every step output that carries an ``outcome`` (the terminal set_variable)."""
    return [r["output"] for r in result["trace"]
            if isinstance(r.get("output"), dict) and "outcome" in r["output"]]


def _doc() -> dict:
    return yaml.safe_load(YAML_PATH.read_text())


# ---- 1. compile ---------------------------------------------------------


def test_scenario_yaml_compiles_clean(db_path):
    """Zero error-severity findings; only unknown-connector-class warnings."""
    res = compile_yaml(YAML_PATH.read_text(), db_path, lax_codes=LAX_CODES)
    errors = [e for e in res.errors if getattr(e, "severity", "") == "error"]
    assert res.ok and not errors, [e.to_dict() for e in res.errors]
    unexpected = [(_code_of(e), e.message) for e in res.errors
                  if _code_of(e) not in LAX_CODES]
    assert not unexpected, unexpected


def test_compiled_json_matches_yaml(db_path):
    """The committed playbooks.json is not stale vs playbooks.yaml.

    Compared modulo the fields the compiler derives from the environment:
    ``lastModifyDate`` (pinned by build.py), the per-appliance ``config`` id,
    and the connector-step display envelope stamped from the catalog.
    """
    res = compile_yaml(YAML_PATH.read_text(), db_path, lax_codes=LAX_CODES)
    stamped = {"version", "name", "operationTitle", "step_variables", "pickFromTenant"}

    def _normalize(doc):
        doc = copy.deepcopy(doc)

        def _walk(n):
            if isinstance(n, dict):
                n.pop("lastModifyDate", None)
                if "connector" in n and "operation" in n:
                    for key in stamped:
                        n.pop(key, None)
                    if isinstance(n.get("config"), str):
                        n["config"] = "<config>"
                for v in n.values():
                    _walk(v)
            elif isinstance(n, list):
                for v in n:
                    _walk(v)

        _walk(doc)
        return json.dumps(doc, indent=2) + "\n"

    fresh = _normalize(res.fsr_json)
    committed = _normalize(json.loads(JSON_PATH.read_text()))
    assert fresh == committed, f"{JSON_PATH} is stale: rebuild it with playbooks/build.py"


# ---- 2. run -------------------------------------------------------------


_BRANCH_CASES = [
    # Scenario B - Defender incident triage to response.
    {
        "id": "B-approve-responds",
        "playbook": PB_B,
        "manual": {"Approval": "approve"},
        "present": ["Get Incident", "Device Hunt", "Create SOAR Alert",
                    "Update Incident", "Block IPs", "Revoke Sessions"],
        "absent": ["Reject Comment"],
        "outcome": "responded",
        "terminal_extra": {"incident_id": "9"},
    },
    {
        "id": "B-reject-holds",
        "playbook": PB_B,
        "manual": {"Approval": "reject"},
        "present": ["Reject Comment"],
        "absent": ["Update Incident", "Block IPs", "Revoke Sessions"],
        "outcome": "held",
    },
    {
        "id": "B-nothing-to-triage",
        "playbook": PB_B,
        "branches": {"Incidents Found": "Nothing to triage"},
        "present": [],
        "absent": ["Get Incident", "Update Incident"],
        "outcome": "nothing_to_triage",
    },
    # Scenario D - Defender endpoint response.
    {
        "id": "D-isolate-responds",
        "playbook": PB_D,
        "manual": {"Analyst Gate": "isolate"},
        "present": ["Get Incident", "Pick Device", "Get Machine", "Isolate Device",
                    "Note Isolation", "Settle Action", "Poll Action", "Action Result",
                    "Record Response", "Responded"],
        "absent": ["Run AV Scan", "Collect Package", "Record No Action",
                   "Close Not Onboarded", "Close No Device"],
        "outcome": "responded",
        "terminal_extra": {"action_name": "isolate", "final_status": "Succeeded"},
    },
    {
        "id": "D-av-scan-responds",
        "playbook": PB_D,
        "manual": {"Analyst Gate": "av scan"},
        "present": ["Run AV Scan", "Note AV Scan", "Settle Action", "Poll Action",
                    "Record Response", "Responded"],
        "absent": ["Isolate Device", "Collect Package", "Record No Action"],
        "outcome": "responded",
        "terminal_extra": {"action_name": "av_scan"},
    },
    {
        "id": "D-collect-responds",
        "playbook": PB_D,
        "manual": {"Analyst Gate": "collect package"},
        "present": ["Collect Package", "Note Package", "Settle Action", "Poll Action",
                    "Record Response", "Responded"],
        "absent": ["Isolate Device", "Run AV Scan", "Record No Action"],
        "outcome": "responded",
        "terminal_extra": {"action_name": "collect_package"},
    },
    {
        "id": "D-no-action-records",
        "playbook": PB_D,
        "manual": {"Analyst Gate": "no action"},
        "present": ["Record No Action", "Close No Action"],
        "absent": ["Isolate Device", "Run AV Scan", "Collect Package", "Poll Action",
                   "Record Response"],
        "outcome": "no_action",
    },
    {
        "id": "D-not-onboarded",
        "playbook": PB_D,
        "branches": {"Onboarded": "Not onboarded or record unreadable"},
        "present": ["Close Not Onboarded"],
        "absent": ["Analyst Gate", "Isolate Device", "Run AV Scan", "Collect Package"],
        "outcome": "not_onboarded",
    },
    {
        "id": "D-no-device",
        "playbook": PB_D,
        "branches": {"Device Found": "No device in the evidence"},
        "present": ["Close No Device"],
        "absent": ["Get Machine", "Analyst Gate"],
        "outcome": "no_device",
    },
]


@pytest.mark.parametrize("case", _BRANCH_CASES, ids=[c["id"] for c in _BRANCH_CASES])
def test_scenario_branches_run_end_to_end(case: dict):
    """Each approval / no-op / degraded branch routes to its terminal outcome."""
    result = mcp_server.step_through_playbook(
        yaml_text=YAML_PATH.read_text(),
        playbook=case["playbook"],
        input=case.get("input"),
        manual_choices=case.get("manual"),
        branch_choices=case.get("branches"),
        execute_safe_ops=False,
    )
    assert result["ok"], result.get("first_error")
    by_id = _trace_by_id(result)
    ran = list(by_id)
    for name in case["present"]:
        assert name in by_id, f"expected {name!r} to run; trace ran {ran}"
    for name in case["absent"]:
        assert name not in by_id, f"{name!r} must not run on this branch"

    terminals = _terminal_outputs(result)
    matching = [t for t in terminals if t["outcome"] == case["outcome"]]
    assert matching, (
        f"no terminal reached outcome {case['outcome']!r}; "
        f"terminals: {[t['outcome'] for t in terminals]}"
    )
    for key, want in case.get("terminal_extra", {}).items():
        assert matching[0].get(key) == want, (
            f"terminal {key} = {matching[0].get(key)!r}, want {want!r}"
        )


def test_scenario_d_failed_machine_action_reaches_action_failed():
    """A machine action Defender finishes as Failed must not report success.

    The offline run cannot choose a poll result, so the poll's mock status is
    rewritten to Failed in a copy of the YAML before stepping through.
    """
    doc = _doc()
    pb = next(p for p in doc["playbooks"] if p["name"] == PB_D)
    poll = next(st for st in pb["steps"] if st["name"] == "Poll Action")
    poll["mock_result"]["data"]["status"] = "Failed"
    result = mcp_server.step_through_playbook(
        yaml_text=yaml.safe_dump(doc, sort_keys=False),
        playbook=PB_D,
        manual_choices={"Analyst Gate": "av scan"},
        execute_safe_ops=False,
    )
    assert result["ok"], result.get("first_error")
    outcomes = [t["outcome"] for t in _terminal_outputs(result)]
    assert outcomes == ["action_failed"], outcomes


# ---- 3. mock fidelity ---------------------------------------------------


def test_every_connector_step_carries_mock_envelope():
    """Connector steps mock in the production envelope; snippet mocks carry
    ``code_output``; decision/manual/set_variable steps carry none."""
    doc = _doc()
    for pb in doc["playbooks"]:
        for step in pb["steps"]:
            mock = step.get("mock_result")
            if step["type"] in ("connector", "create_record"):
                assert mock is not None, (
                    f"{pb['name']} step {step['name']!r}: connector steps must "
                    f"carry a mock_result"
                )
                for key in ("data", "status", "message", "operation"):
                    assert key in mock, (
                        f"{pb['name']} step {step['name']!r}: mock_result lacks {key!r}"
                    )
            elif step["type"] == "code_snippet":
                assert mock is not None and "code_output" in mock.get("data", {}), (
                    f"{pb['name']} step {step['name']!r}: snippet mock must carry "
                    f"data.code_output"
                )
            else:
                assert mock is None, (
                    f"{pb['name']} step {step['name']!r}: {step['type']} steps "
                    f"take no mock_result"
                )


def test_defender_mock_payloads_validate_through_the_models_contract():
    """Every defender connector step's mock payload validates against the
    output model of its operation, loaded from this repo via the contract.
    The check counts every defender connector step, so a step that drops out
    of the check fails here."""
    models = {CONNECTOR: load_operation_models(REPO)}
    violations, checked = check_mock_results(_doc(), models)
    assert not violations, [str(v) for v in violations]
    expected = sum(
        1
        for pb in _doc()["playbooks"]
        for step in pb["steps"]
        if step["type"] == "connector" and step.get("connector") == CONNECTOR
    )
    assert checked == expected and checked > 0, (checked, expected)


def test_scenario_b_cross_connector_steps_are_named_graph_ops():
    """Scenario B's Graph-side steps (microsoft-graph_dev) are out of this
    repo's contract, so their payloads are not model-checked here; this pins
    the operation names they route to."""
    doc = _doc()
    b = next(p for p in doc["playbooks"] if p["name"] == PB_B)
    seen = {step["operation"] for step in b["steps"]
            if step["type"] == "connector" and step.get("connector") == "microsoft-graph_dev"}
    assert seen == {"block_new_ips", "revoke_user_sessions",
                    "add_comment_on_security_alert"}
