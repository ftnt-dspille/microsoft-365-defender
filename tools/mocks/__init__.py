"""Mock fixtures for the microsoft-365-defender connector.

Shaped for the playbook compiler's mock envelope rule: under ``--mock`` a
connector step's ``mock_result`` is returned VERBATIM with no
``{data, status, message, operation}`` envelope, so every op fixture here is
the op's raw return payload, never an envelope. A playbook that wants ``.data``
references to resolve in a mock run wraps the fixture itself.

Every fixture is a synthetic, sanitized shape: all-zero tenant and object ids,
``@contoso.example`` users, RFC 5737 TEST-NET addresses, placeholder host
names, and fixed synthetic timestamps. They are source-derived from the
connector's operations and output schema and have not been promoted from a
live capture yet.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_MOCKS_DIR = Path(__file__).resolve().parent

CONNECTOR = "microsoft-365-defender"

#: op -> fixture path (relative to this directory). ``@V2`` marks a variant
#: fixture for the op's alternate mode; the bare op name is the default mock.
MOCK_FIXTURES: dict[str, dict[str, str]] = {
    CONNECTOR: {
        "list_incidents": "microsoft-365-defender/list_incidents.json",
        "get_incident": "microsoft-365-defender/get_incident.json",
        "update_incident": "microsoft-365-defender/update_incident.json",
        "advanced_hunting": "microsoft-365-defender/advanced_hunting.json",
        "list_machines": "microsoft-365-defender/list_machines.json",
        "get_machine": "microsoft-365-defender/get_machine.json",
        "isolate_machine": "microsoft-365-defender/isolate_machine.json",
        "unisolate_machine": "microsoft-365-defender/unisolate_machine.json",
        "run_av_scan": "microsoft-365-defender/run_av_scan.json",
        "collect_investigation_package": "microsoft-365-defender/collect_investigation_package.json",
        "restrict_app_execution": "microsoft-365-defender/restrict_app_execution.json",
        "unrestrict_app_execution": "microsoft-365-defender/unrestrict_app_execution.json",
        "get_machine_action": "microsoft-365-defender/get_machine_action.json",
    },
}

#: Error bodies. The ``m365def-`` keys are this connector's own shapes
#: (``errors/`` under the connector's mock directory); the AADSTS body is the
#: token endpoint's shape shared with the Microsoft auth module.
ERROR_FIXTURES: dict[str, str] = {
    "aadsts-7000215-invalid-secret": "errors/aadsts-7000215-invalid-secret.json",
    "m365def-401-unauthorized": "microsoft-365-defender/errors/api_401_unauthorized.json",
    "m365def-403-forbidden": "microsoft-365-defender/errors/api_403_forbidden.json",
    "m365def-403-not-provisioned": "microsoft-365-defender/errors/api_403_not_provisioned.json",
    "m365def-404-incident-not-found": "microsoft-365-defender/errors/api_404_incident_not_found.json",
    "m365def-429-throttled": "microsoft-365-defender/errors/api_429_throttled.json",
    "m365def-400-bad-query": "microsoft-365-defender/errors/api_400_bad_query.json",
    "m365def-aadsts-7000215-invalid-secret": "microsoft-365-defender/errors/token_aadsts_invalid_client.json",
}


def load_mock(connector: str, op: str) -> dict[str, Any]:
    """Load one op's mock fixture as a dict."""
    try:
        rel = MOCK_FIXTURES[connector][op]
    except KeyError:
        raise KeyError(
            f"no mock fixture for {connector}.{op}; known ops: "
            f"{sorted(MOCK_FIXTURES.get(connector, {}))}"
        ) from None
    parsed: dict[str, Any] = json.loads((_MOCKS_DIR / rel).read_text())
    return parsed


def mock_result_json(connector: str, op: str) -> str:
    """The fixture as the exact JSON text to paste into a step's
    ``mock_result: |`` block."""
    return json.dumps(load_mock(connector, op))


def load_error_fixture(key: str) -> dict[str, Any]:
    """Load one error envelope as a dict."""
    try:
        rel = ERROR_FIXTURES[key]
    except KeyError:
        raise KeyError(
            f"no error fixture {key!r}; known: {sorted(ERROR_FIXTURES)}"
        ) from None
    parsed: dict[str, Any] = json.loads((_MOCKS_DIR / rel).read_text())
    return parsed


__all__ = [
    "CONNECTOR",
    "MOCK_FIXTURES",
    "ERROR_FIXTURES",
    "load_mock",
    "mock_result_json",
    "load_error_fixture",
]
