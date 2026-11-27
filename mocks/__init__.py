"""Mock fixtures for the Microsoft 365 Defender connector (2.0.0).

A connector step's ``mock_result`` is returned verbatim under ``--mock``, so
each success fixture is the op's raw return payload, never an envelope.

Success fixtures are sanitised live captures from the tenant produced by
``tools/capture_m365_defender.py``. ``SYNTHETIC_OPS`` lists the fixtures no live
call could produce in this tenant, with the reason; they are shaped from the
documented response and must be replaced when the tenant can produce them.
Error fixtures carry ``_provenance``: live where the tenant produced the error,
synthetic where it could not be triggered (429 throttling, a rejected token).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_MOCKS_DIR = Path(__file__).resolve().parent

#: op -> fixture path (relative to this directory).
MOCK_FIXTURES: dict[str, str] = {
    "list_incidents": "microsoft_365_defender/list_incidents.json",
    "get_incident": "microsoft_365_defender/get_incident.json",
    "update_incident": "microsoft_365_defender/update_incident.json",
    "advanced_hunting": "microsoft_365_defender/advanced_hunting.json",
    "list_machines": "microsoft_365_defender/list_machines.json",
    "get_machine": "microsoft_365_defender/get_machine.json",
    "isolate_machine": "microsoft_365_defender/isolate_machine.json",
    "unisolate_machine": "microsoft_365_defender/unisolate_machine.json",
    "run_av_scan": "microsoft_365_defender/run_av_scan.json",
    "collect_investigation_package": "microsoft_365_defender/collect_investigation_package.json",
    "restrict_app_execution": "microsoft_365_defender/restrict_app_execution.json",
    "unrestrict_app_execution": "microsoft_365_defender/unrestrict_app_execution.json",
    "get_machine_action": "microsoft_365_defender/get_machine_action.json",
    "cancel_machine_action": "microsoft_365_defender/cancel_machine_action.json",
    "stop_and_quarantine_file": "microsoft_365_defender/stop_and_quarantine_file.json",
    "get_investigation_package_sas_uri": "microsoft_365_defender/get_investigation_package_sas_uri.json",
    "list_alerts": "microsoft_365_defender/list_alerts.json",
    "get_alert": "microsoft_365_defender/get_alert.json",
    "update_alert": "microsoft_365_defender/update_alert.json",
    "submit_indicator": "microsoft_365_defender/submit_indicator.json",
    "list_indicators": "microsoft_365_defender/list_indicators.json",
    "delete_indicator": "microsoft_365_defender/delete_indicator.json",
    "get_file_info": "microsoft_365_defender/get_file_info.json",
    "get_file_related_machines": "microsoft_365_defender/get_file_related_machines.json",
    "get_file_related_alerts": "microsoft_365_defender/get_file_related_alerts.json",
    "execute_api_request": "microsoft_365_defender/execute_api_request.json",
}

#: Success fixtures that are not live captures, and why.
SYNTHETIC_OPS: dict[str, str] = {
    "cancel_machine_action": 'not captured live: the pending collect finished before the cancel landed (the 400 is in errors/)',
    "stop_and_quarantine_file": 'not captured live: quarantining a file on the lab device needs approval and its reversal is guest-side work',
    "update_alert": 'not captured live: the PATCH needs Alert.ReadWrite.All, which the app lacks (the live 403 is in errors/)',
    "submit_indicator": 'not captured live: the app has no Ti.ReadWrite.All role (the live 403 is in errors/)',
    "list_indicators": 'not captured live: the app has no Ti.Read.All role (the live 403 is in errors/)',
    "get_file_related_machines": 'not captured live: the tenant lacks a full MDE licence (the live 403 is in errors/)',
    "delete_indicator": 'not captured live: depends on an indicator, which needs the Ti roles',
}

#: Graph and Defender error envelopes, keyed by fixture name.
ERROR_FIXTURES: dict[str, str] = {
    "defender-400-hunting-table": "errors/defender-400-hunting-table.json",
    "defender-403-no-ti-roles": "errors/defender-403-no-ti-roles.json",
    "defender-403-indicator-submit": "errors/defender-403-indicator-submit.json",
    "defender-403-alert-write-role": "errors/defender-403-alert-write-role.json",
    "defender-404-machine-not-found": "errors/defender-404-machine-not-found.json",
    "defender-400-cancel-finished": "errors/defender-400-cancel-finished.json",
    "defender-live-get-file-related-machines": "errors/defender-live-get-file-related-machines.json",
    "aadsts-7000215-invalid-secret": "errors/aadsts-7000215-invalid-secret.json",
    "defender-401-unauthorized": "errors/defender-401-unauthorized.json",
    "defender-429-throttled": "errors/defender-429-throttled.json",
}


def load_mock(op: str) -> Any:
    """Load one op's success fixture."""
    try:
        rel = MOCK_FIXTURES[op]
    except KeyError:
        raise KeyError(f"no mock fixture for {op}; known ops: {sorted(MOCK_FIXTURES)}") from None
    return json.loads((_MOCKS_DIR / rel).read_text())


def mock_result_json(op: str) -> str:
    return json.dumps(load_mock(op))


def load_error_fixture(key: str) -> dict[str, Any]:
    """Load one error envelope (``_provenance`` and ``_status`` included)."""
    try:
        rel = ERROR_FIXTURES[key]
    except KeyError:
        raise KeyError(f"no error fixture {key}; known: {sorted(ERROR_FIXTURES)}") from None
    return json.loads((_MOCKS_DIR / rel).read_text())
