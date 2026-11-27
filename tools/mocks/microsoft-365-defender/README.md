# Mock fixtures for the Microsoft 365 Defender connector

Sanitized, source-derived fixtures for the `microsoft-365-defender` connector.
They keep playbook authoring, the compiler and the offline tests working
without a tenant.

## What lives here

| File | Op | Output model (`typed.microsoft_365_defender`) |
|---|---|---|
| `list_incidents.json` | `list_incidents` | `IncidentListResponse` |
| `get_incident.json` | `get_incident` | `Incident` (`GetIncidentResponse`) |
| `update_incident.json` | `update_incident` | `UpdateIncidentResponse` (dict or `True`) |
| `advanced_hunting.json` | `advanced_hunting` | `AdvancedHuntingResponse` |
| `list_machines.json` | `list_machines` | `MachineListResponse` |
| `get_machine.json` | `get_machine` | `Machine` |
| `isolate_machine.json`, `unisolate_machine.json`, `run_av_scan.json`, `collect_investigation_package.json`, `restrict_app_execution.json`, `unrestrict_app_execution.json`, `get_machine_action.json` | machine actions | `MachineAction` |
| `errors/token_aadsts_invalid_client.json` | token endpoint | `defender_common.AADSTSError` |
| `errors/api_401_unauthorized.json` | every op (expired or absent token) | `defender_common.DefenderAPIError` |
| `errors/api_403_forbidden.json` | every op (missing OAuth permission or consent) | `defender_common.DefenderAPIError` |
| `errors/api_403_not_provisioned.json` | every op (tenant not onboarded to Defender) | `defender_common.DefenderAPIError` |
| `errors/api_404_incident_not_found.json` | `get_incident`, `update_incident` | `defender_common.DefenderAPIError` (the connector returns a raw `requests.Response` on 404 instead of raising) |
| `errors/api_429_throttled.json` | every op | `defender_common.DefenderAPIError` |
| `errors/api_400_bad_query.json` | `advanced_hunting`, `list_incidents` | `defender_common.DefenderAPIError` |

Every fixture is registered in `tools/mocks/__init__.py`: op fixtures under
`MOCK_FIXTURES`, error bodies under `ERROR_FIXTURES` (the `m365def-` prefix).
The shared AADSTS body lives one level up, in `tools/mocks/errors/`.

## Sanitization contract

- Tenant and object ids are the all-zero GUID or zero-derived siblings.
- Users are `@contoso.example` addresses; hosts are placeholder names.
- Network addresses come from RFC 5737 TEST-NET ranges.
- Timestamps are fixed synthetic values.

## Shape contract

Fixtures are raw op payloads, exactly what a connector step's `mock_result`
carries. The compiler returns a connector `mock_result` verbatim under
`--mock`, with no `{data, status, message, operation}` envelope, so a
top-level `data` key in a fixture would change how `.data` references read.
`tests/test_typed_models.py` pins this.
