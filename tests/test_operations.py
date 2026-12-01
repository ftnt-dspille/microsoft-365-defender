"""Offline behaviour of every operation, over the in-process fake (strict per-surface token scope)."""
from __future__ import annotations

import pytest

from conftest import ConnectorError
from tools import sdk_stubs
from fake_mde import FakeResponse
from mocks import load_error_fixture, load_mock

MACHINE = "a" * 40
SHA1 = "b" * 40
ACTION = "11111111-2222-3333-4444-555555555555"


# --- validation happens before any network call --------------------------------

@pytest.mark.parametrize("op,params", [
    ("get_machine", {"id": "not-a-machine"}),
    ("isolate_machine", {"id": MACHINE, "isolation_type": "Partial"}),
    ("stop_and_quarantine_file", {"id": MACHINE, "sha1": "short"}),
    ("get_machine_action", {"id": "nope"}),
    ("submit_indicator", {"indicatorValue": "192.0.2.1", "indicatorType": "Email", "action": "Block",
                          "title": "t", "description": "d"}),
    ("list_incidents", {"lastUpdateTime": "yesterday"}),
    ("advanced_hunting", {"Query": ""}),
    ("execute_api_request", {"method": "GET", "endpoint": "https://evil.example/api/alerts"}),
    ("execute_api_request", {"method": "GET", "endpoint": "/v1.0/security/alerts_v2"}),
    ("update_alert", {"id": "x"}),
    ("update_incident", {"id": "1"}),
])
def test_invalid_input_is_refused_before_any_request(fake, config, connector_info, ops, op, params):
    with pytest.raises(ConnectorError):
        ops.operations[op](config, params, connector_info)
    assert fake.calls == [] and fake.token_calls == 0


def test_error_names_the_field_not_the_value(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError) as err:
        ops.operations["get_machine"](config, {"id": "../secret"}, connector_info)
    assert "id" in str(err.value) and "secret" not in str(err.value)


# --- which surface each operation calls ---------------------------------------------

def test_incidents_use_the_threat_protection_token(fake, config, connector_info, ops):
    out = ops.operations["list_incidents"](config, {"top": 3, "status": ["Active", "In Progress"]}, connector_info)
    call = fake.calls[-1]
    assert call["url"].startswith("https://api.security.microsoft.com/api/incidents")
    assert fake.tokens_by_scope.get("mtp") == 1 and "wdatp" not in fake.tokens_by_scope
    assert out["value"][0]["incidentId"]


def test_machines_and_alerts_use_the_windows_defender_atp_token(fake, config, connector_info, ops):
    ops.operations["list_machines"](config, {}, connector_info)
    ops.operations["list_alerts"](config, {"top": 2}, connector_info)
    assert fake.tokens_by_scope.get("wdatp") == 1


def test_hunting_uses_the_graph_token_on_v1_run_hunting_query(fake, config, connector_info, ops):
    out = ops.operations["advanced_hunting"](config, {"Query": "AlertInfo | take 3"}, connector_info)
    call = fake.calls[-1]
    assert call["url"] == "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
    assert call["json"] == {"Query": "AlertInfo | take 3"}
    assert fake.tokens_by_scope.get("graph") == 1
    assert out["results"]


def test_no_call_uses_the_retired_advanced_hunting_path(fake, config, connector_info, ops):
    ops.operations["advanced_hunting"](config, {"Query": "AlertInfo | take 3"}, connector_info)
    assert all("advancedhunting" not in c["url"].lower() for c in fake.calls)


def test_hunting_table_error_is_surfaced(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Status=400"):
        ops.operations["advanced_hunting"](config, {"Query": "DeviceInfo | take 1"}, connector_info)


def test_generic_request_routes_incidents_to_mtp_and_everything_else_to_wdatp(fake, config, connector_info, ops):
    ops.operations["execute_api_request"](config, {"method": "GET", "endpoint": "/api/incidents",
                                                  "params": {"$top": "1"}}, connector_info)
    ops.operations["execute_api_request"](config, {"method": "GET", "endpoint": "/api/alerts"}, connector_info)
    assert fake.tokens_by_scope == {"mtp": 1, "wdatp": 1}


# --- machine actions ---------------------------------------------------------------

def test_stop_and_quarantine_posts_the_sha1_and_comment(fake, config, connector_info, ops):
    ops.operations["stop_and_quarantine_file"](config, {"id": MACHINE, "sha1": SHA1,
                                                        "comment": "contain"}, connector_info)
    call = fake.calls[-1]
    assert call["method"] == "POST" and call["url"].endswith("/api/machines/{0}/StopAndQuarantineFile".format(MACHINE))
    assert call["json"] == {"Comment": "contain", "Sha1": SHA1}


def test_isolation_defaults_to_full_and_sends_the_type(fake, config, connector_info, ops):
    ops.operations["isolate_machine"](config, {"id": MACHINE}, connector_info)
    assert fake.calls[-1]["json"]["IsolationType"] == "Full"
    ops.operations["isolate_machine"](config, {"id": MACHINE, "isolation_type": "Selective"}, connector_info)
    assert fake.calls[-1]["json"]["IsolationType"] == "Selective"


def test_cancel_posts_to_the_cancel_path(fake, config, connector_info, ops):
    ops.operations["cancel_machine_action"](config, {"id": ACTION}, connector_info)
    call = fake.calls[-1]
    assert call["url"].endswith("/api/machineactions/{0}/cancel".format(ACTION))
    assert call["json"]["Comment"]


def test_package_sas_uri_reads_the_get_package_uri_path(fake, config, connector_info, ops):
    out = ops.operations["get_investigation_package_sas_uri"](config, {"id": ACTION}, connector_info)
    assert fake.calls[-1]["url"].endswith("/api/machineactions/{0}/getPackageUri".format(ACTION))
    assert out["value"]


def test_missing_machine_is_a_404_error(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Status=404"):
        ops.operations["get_machine"](config, {"id": "0" * 40}, connector_info)


# --- alerts, indicators and files ---------------------------------------------------

def test_update_alert_maps_status_and_classification(fake, config, connector_info, ops):
    ops.operations["update_alert"](config, {"id": "alert-1", "status": "InProgress",
                                            "classification": "FalsePositive", "comment": "reviewed"},
                                   connector_info)
    call = fake.calls[-1]
    assert call["method"] == "PATCH" and call["url"].endswith("/api/alerts/alert-1")
    assert call["json"] == {"status": "InProgress", "classification": "FalsePositive", "comment": "reviewed"}


def test_submit_indicator_posts_the_indicator_body(fake, config, connector_info, ops):
    ops.operations["submit_indicator"](config, {"indicatorValue": "192.0.2.1", "indicatorType": "IpAddress",
                                                "action": "Block", "title": "Lab", "description": "Lab block"},
                                       connector_info)
    call = fake.calls[-1]
    assert call["method"] == "POST" and call["url"].endswith("/api/indicators")
    assert call["json"]["indicatorType"] == "IpAddress" and call["json"]["severity"] == "Medium"


def test_delete_indicator_returns_true_on_204(fake, config, connector_info, ops):
    fake.queue(FakeResponse(204))
    assert ops.operations["delete_indicator"](config, {"id": "123"}, connector_info) is True


def test_file_lookups_use_the_sha1_paths(fake, config, connector_info, ops):
    ops.operations["get_file_info"](config, {"sha1": SHA1}, connector_info)
    assert fake.calls[-1]["url"].endswith("/api/files/" + SHA1)
    ops.operations["get_file_related_machines"](config, {"sha1": SHA1}, connector_info)
    assert fake.calls[-1]["url"].endswith("/api/files/{0}/machines".format(SHA1))
    ops.operations["get_file_related_alerts"](config, {"sha1": SHA1}, connector_info)
    assert fake.calls[-1]["url"].endswith("/api/files/{0}/alerts".format(SHA1))


def test_the_live_wrong_role_403_is_raised_with_the_graph_message(fake, config, connector_info, ops):
    # The lab-captured body says "Missing application roles": the marker set treats it as a
    # possibly-stale token, so the call refreshes once and retries. A genuinely missing role
    # (the app holds other roles, not Alert.ReadWrite.All) answers the retry with the same
    # 403 and only then raises - one wasted mint is the accepted cost of covering the
    # stale-token case.
    fixture = load_error_fixture("defender-403-alert-write-role")
    body = {k: v for k, v in fixture.items() if not k.startswith("_")}
    fake.queue(FakeResponse(403, body))
    fake.queue(FakeResponse(403, body))
    with pytest.raises(ConnectorError, match="Status=403"):
        ops.operations["update_alert"](config, {"id": "a", "status": "New"}, connector_info)
    assert fake.tokens_by_scope.get("wdatp") == 2


# --- incidents: paging, updates ----------------------------------------------------

def test_get_all_records_follows_the_nextlink_and_strips_it(fake, config, connector_info, ops):
    out = ops.operations["list_incidents"](config, {"get_all_records": True}, connector_info)
    assert len(out["value"]) == 2 and "@odata.nextLink" not in out


def test_paging_link_outside_defender_is_refused(fake, config, connector_info, http, monkeypatch):
    with pytest.raises(ConnectorError, match="outside"):
        http.call("GET", "defender", "https://attacker.example/steal", config, connector_info, absolute=True)
    assert all("attacker" not in c["url"] for c in fake.calls)


def test_update_incident_with_nothing_to_change_is_refused(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Nothing to update"):
        ops.operations["update_incident"](config, {"id": "1"}, connector_info)
    assert fake.calls == []


# --- auth and error mapping ----------------------------------------------------------

def test_app_token_is_cached_across_calls(fake, config, connector_info, ops):
    ops.operations["list_machines"](config, {}, connector_info)
    ops.operations["get_machine"](config, {"id": MACHINE}, connector_info)
    assert fake.tokens_by_scope.get("wdatp") == 1


def test_401_refreshes_the_token_once_and_retries(fake, config, connector_info, ops):
    ops.operations["list_machines"](config, {}, connector_info)
    fake.queue_error("defender-401-unauthorized", 401)
    out = ops.operations["list_machines"](config, {}, connector_info)
    assert out["value"]
    assert fake.tokens_by_scope.get("wdatp") == 2


def test_missing_scope_403_refreshes_the_token_once_and_retries(fake, config, connector_info, ops):
    # A token minted before a consent change: the app holds the permission but the cached
    # token lacks it, and the body names the missing permission.
    ops.operations["list_machines"](config, {}, connector_info)
    fake.queue(FakeResponse(403, {"error": {"code": "InvalidPermissions", "message":
              "Provided authorization token does not contain valid permissions for the API"}}))
    out = ops.operations["list_machines"](config, {}, connector_info)
    assert out["value"]
    assert fake.tokens_by_scope.get("wdatp") == 2


def test_plain_403_is_not_retried_with_a_refresh(fake, config, connector_info, ops):
    # A 403 without the permission marker is a real denial: the app role is absent, so
    # refreshing the token cannot help.
    ops.operations["list_machines"](config, {}, connector_info)
    fake.queue(FakeResponse(403, {"error": {"code": "Forbidden", "message": "Insufficient privileges"}}))
    with pytest.raises(ConnectorError, match="Status=403"):
        ops.operations["list_machines"](config, {}, connector_info)
    assert fake.tokens_by_scope.get("wdatp") == 1


def test_429_is_retried_after_retry_after(fake, config, connector_info, ops, no_sleep):
    fake.queue_error("defender-429-throttled", 429, headers={"Retry-After": "7"})
    assert ops.operations["list_machines"](config, {}, connector_info)["value"]
    assert no_sleep == [7]


def test_429_gives_up_after_the_retry_budget(fake, config, connector_info, ops, no_sleep):
    for _ in range(6):
        fake.queue_error("defender-429-throttled", 429)
    with pytest.raises(ConnectorError, match="Status=429"):
        ops.operations["list_machines"](config, {}, connector_info)
    assert len(no_sleep) == 5


def test_delegated_auth_is_refused_for_app_only_surfaces(fake, config, connector_info, ops):
    config["auth_type"] = "On behalf of User - Delegated Permission"
    with pytest.raises(ConnectorError, match="Without a User"):
        ops.operations["list_alerts"](config, {"top": 1}, connector_info)
    assert fake.calls == []


def test_rejected_secret_is_reported_without_the_secret(fake, config, connector_info, ops):
    config["client_secret"] = "wrong-secret-value"
    with pytest.raises(ConnectorError) as err:
        ops.operations["list_machines"](config, {}, connector_info)
    assert "AADSTS7000215" in str(err.value)
    assert "wrong-secret-value" not in str(err.value)


def test_wrong_secret_config_does_not_ride_on_the_cached_token(fake, config, connector_info, ops):
    # The token cache is keyed on the secret too: a configuration with a wrong secret must
    # attempt its own mint and fail, never silently reuse the token a valid configuration
    # with the same client id already cached.
    ops.operations["list_machines"](config, {}, connector_info)
    assert fake.tokens_by_scope.get("wdatp") == 1
    bad = dict(config, client_secret="wrong-secret-value")
    api_calls = len(fake.calls)
    with pytest.raises(ConnectorError, match="AADSTS7000215"):
        ops.operations["list_machines"](bad, {}, connector_info)
    assert fake.tokens_by_scope.get("wdatp") == 2  # the mint was attempted, not skipped
    assert len(fake.calls) == api_calls  # no API call went out with the good token


# --- every operation, once, with valid parameters ------------------------------------

VALID = {
    "list_incidents": {"top": 2}, "get_incident": {"id": "1"},
    "update_incident": {"id": "1", "comment": "note"}, "advanced_hunting": {"Query": "AlertInfo | take 3"},
    "list_machines": {"top": 5}, "get_machine": {"id": MACHINE},
    "isolate_machine": {"id": MACHINE, "isolation_type": "Selective"}, "unisolate_machine": {"id": MACHINE},
    "run_av_scan": {"id": MACHINE, "scan_type": "Quick"}, "collect_investigation_package": {"id": MACHINE},
    "restrict_app_execution": {"id": MACHINE}, "unrestrict_app_execution": {"id": MACHINE},
    "get_machine_action": {"id": ACTION}, "cancel_machine_action": {"id": ACTION},
    "stop_and_quarantine_file": {"id": MACHINE, "sha1": SHA1},
    "get_investigation_package_sas_uri": {"id": ACTION},
    "list_alerts": {"top": 2}, "get_alert": {"id": "alert-1"},
    "update_alert": {"id": "alert-1", "status": "InProgress"},
    "submit_indicator": {"indicatorValue": "192.0.2.1", "indicatorType": "IpAddress", "action": "Audit",
                         "title": "Lab", "description": "Lab indicator"},
    "list_indicators": {}, "delete_indicator": {"id": "1"},
    "get_file_info": {"sha1": SHA1}, "get_file_related_machines": {"sha1": SHA1},
    "get_file_related_alerts": {"sha1": SHA1},
    "execute_api_request": {"method": "GET", "endpoint": "/api/alerts", "params": {"$top": "1"}},
    "get_machine_options": {}, "get_alert_options": {}, "get_incident_options": {},
}


def test_every_operation_runs_once_with_valid_parameters(fake, config, connector_info, ops):
    from mocks import MOCK_FIXTURES
    assert set(VALID) == set(MOCK_FIXTURES) == set(ops.operations)
    for op, params in VALID.items():
        fake.reset()
        out = ops.operations[op](config, params, connector_info)
        assert fake.calls, op + " made no request"
        assert out is not None, op


# --- id dropdowns: option lists and the "Name [id]" choice -------------------------

def test_machine_options_are_plain_name_and_id_strings(fake, config, connector_info, ops):
    out = ops.operations["get_machine_options"](config, {"top": 5}, connector_info)
    assert all(isinstance(x, str) for x in out) and out
    assert out[0].endswith("[0123456789abcdef0123456789abcdef01234567]")
    assert "$top" in str(fake.calls[-1]) and "5" in str(fake.calls[-1])


def test_alert_and_incident_options_are_name_and_id_strings(fake, config, connector_info, ops):
    alerts = ops.operations["get_alert_options"](config, {}, connector_info)
    incidents = ops.operations["get_incident_options"](config, {"top": 2}, connector_info)
    assert alerts and all(x.endswith("]") for x in alerts)
    assert incidents and all(" [" in x for x in incidents)


def test_option_lists_are_capped_by_top(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError):
        ops.operations["get_machine_options"](config, {"top": 1000}, connector_info)


def test_a_picked_choice_is_accepted_as_the_bare_id(fake, config, connector_info, ops):
    picked = "host01.contoso.example [" + MACHINE + "]"
    ops.operations["get_machine"](config, {"id": picked}, connector_info)
    assert "/api/machines/" + MACHINE in str(fake.calls[-1])
    ops.operations["get_incident"](config, {"id": "Admin confirmed [2]"}, connector_info)
    assert "/api/incidents/2" in str(fake.calls[-1])


def test_a_choice_without_a_bracketed_id_is_refused(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError):
        ops.operations["get_machine"](config, {"id": "host01.contoso.example"}, connector_info)


# --- machine actions: the read-after-create 404 and the action POST URLs -------------

@pytest.fixture
def action_sleeps(monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(sdk_stubs.module("machine_ops"), "sleep", lambda s: slept.append(s))
    return slept


def test_unisolate_posts_to_the_machine_path_with_the_comment(fake, config, connector_info, ops):
    ops.operations["unisolate_machine"](config, {"id": MACHINE, "comment": "release"}, connector_info)
    call = fake.calls[-1]
    assert call["method"] == "POST" and call["url"].endswith("/api/machines/{0}/unisolate".format(MACHINE))
    assert call["json"] == {"Comment": "release"}


def test_av_scan_posts_to_the_machine_path_with_the_scan_type(fake, config, connector_info, ops):
    ops.operations["run_av_scan"](config, {"id": MACHINE, "scan_type": "Full"}, connector_info)
    call = fake.calls[-1]
    assert call["url"].endswith("/api/machines/{0}/runAntiVirusScan".format(MACHINE))
    assert call["json"]["ScanType"] == "Full"


def test_action_read_retries_the_404_that_follows_a_create(fake, config, connector_info, ops, action_sleeps):
    for _ in range(2):
        fake.queue_error("defender-404-machine-not-found", 404)
    out = ops.operations["get_machine_action"](config, {"id": ACTION}, connector_info)
    assert out["status"] and len(fake.calls) == 3
    assert action_sleeps == [3, 3]


def test_action_read_gives_up_on_a_404_that_lasts(fake, config, connector_info, ops, action_sleeps):
    for _ in range(5):
        fake.queue_error("defender-404-machine-not-found", 404)
    with pytest.raises(ConnectorError, match="Status=404"):
        ops.operations["get_machine_action"](config, {"id": ACTION}, connector_info)
    assert len(fake.calls) == 5 and len(action_sleeps) == 4


def test_action_read_does_not_retry_other_errors(fake, config, connector_info, ops, action_sleeps):
    # A markerless 403 is a real denial: no refresh retry and no action-polling sleeps.
    fake.queue(FakeResponse(403, {"error": {"code": "Forbidden", "message": "Insufficient privileges"}}))
    with pytest.raises(ConnectorError):
        ops.operations["get_machine_action"](config, {"id": ACTION}, connector_info)
    assert len(fake.calls) == 1 and action_sleeps == []


def test_audit_indicator_with_generate_alert_off_is_refused_before_any_request(fake, config, connector_info, ops):
    with pytest.raises(ConnectorError, match="Generate Alert"):
        ops.operations["submit_indicator"](config, {"indicatorValue": "192.0.2.1", "indicatorType": "IpAddress",
                                                    "action": "Audit", "title": "t", "description": "d",
                                                    "generateAlert": False}, connector_info)
    assert fake.calls == []


def test_audit_indicator_always_sends_generate_alert_true(fake, config, connector_info, ops):
    ops.operations["submit_indicator"](config, {"indicatorValue": "192.0.2.1", "indicatorType": "IpAddress",
                                                "action": "Audit", "title": "t", "description": "d",
                                                "generateAlert": None}, connector_info)
    assert fake.calls[-1]["json"]["generateAlert"] is True
