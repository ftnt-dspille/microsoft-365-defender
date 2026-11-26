"""Offline tests for the machine (endpoint) operations.

No network: the module's HTTP call and token mint are replaced, so each test
asserts the verb, path, body and token scope the operation would send.
"""
import importlib
import pathlib
import sys
import types

import pytest

CONNECTOR_DIR = pathlib.Path(__file__).resolve().parent.parent
PKG = "m365def"


class ConnectorError(Exception):
    pass


def _install_runtime_stubs():
    core = types.ModuleType("connectors.core.connector")
    core.ConnectorError = ConnectorError
    core.get_logger = lambda name: types.SimpleNamespace(
        info=lambda *a, **k: None, debug=lambda *a, **k: None,
        warn=lambda *a, **k: None, error=lambda *a, **k: None)
    core.Connector = object
    sys.modules.setdefault("connectors", types.ModuleType("connectors"))
    sys.modules.setdefault("connectors.core", types.ModuleType("connectors.core"))
    sys.modules["connectors.core.connector"] = core
    utils = types.ModuleType("connectors.core.utils")
    utils.update_connnector_config = lambda *a, **k: None
    sys.modules["connectors.core.utils"] = utils


@pytest.fixture()
def ops(monkeypatch):
    _install_runtime_stubs()
    pkg = types.ModuleType(PKG)
    pkg.__path__ = [str(CONNECTOR_DIR)]
    sys.modules[PKG] = pkg
    for mod in ("machine_ops", "microsoft_api_auth"):
        sys.modules.pop(f"{PKG}.{mod}", None)
    machine_ops = importlib.import_module(f"{PKG}.machine_ops")
    real_token = machine_ops.machine_token
    monkeypatch.setattr(machine_ops, "_MACHINE_TOKENS", {})
    monkeypatch.setattr(machine_ops, "machine_token", lambda config: "TOKEN")
    calls = []

    class Resp:
        def __init__(self, status=200, payload=None, reason="OK"):
            self.status_code = status
            self._payload = payload if payload is not None else {}
            self.text = "" if payload is None else "x"
            self.reason = reason

        def json(self):
            return self._payload

    state = {"resp": Resp(200, {"ok": True})}

    def fake_request(method, url, headers=None, params=None, json=None, verify=None):
        calls.append({"method": method, "url": url, "params": params, "body": json,
                      "auth": headers.get("Authorization")})
        return state["resp"]

    monkeypatch.setattr(machine_ops, "request", fake_request)
    return types.SimpleNamespace(mod=machine_ops, calls=calls, state=state, Resp=Resp,
                                 real_token=real_token)


CONFIG = {"resource": "https://api.security.microsoft.com", "tenant_id": "t",
          "client_id": "c", "client_secret": "s", "auth_type": "Without a User - Application Permission"}
MID = "0123456789abcdef0123456789abcdef01234567"
AID = "00000000-0000-0000-0000-000000000001"


def test_get_machine_uses_machines_path_and_bearer(ops):
    out = ops.mod.get_machine(CONFIG, {"id": MID}, {})
    assert out == {"ok": True}
    call = ops.calls[-1]
    assert call["method"] == "GET"
    assert call["url"] == f"https://api.security.microsoft.com/api/machines/{MID}"
    assert call["auth"] == "Bearer TOKEN"


@pytest.mark.parametrize("op, action, verb, extra", [
    ("isolate_machine", "isolate", "POST", {"IsolationType": "Full"}),
    ("unisolate_machine", "unisolate", "POST", {}),
    ("run_av_scan", "runAntiVirusScan", "POST", {"ScanType": "Quick"}),
    ("collect_investigation_package", "collectInvestigationPackage", "POST", {}),
    ("restrict_app_execution", "restrictCodeExecution", "POST", {}),
    ("unrestrict_app_execution", "unrestrictCodeExecution", "POST", {}),
])
def test_action_ops_post_to_action_path_with_comment(ops, op, action, verb, extra):
    getattr(ops.mod, op)(CONFIG, {"id": MID}, {})
    call = ops.calls[-1]
    assert call["method"] == verb
    assert call["url"].endswith(f"/api/machines/{MID}/{action}")
    assert call["body"]["Comment"]  # the API rejects an empty comment
    for key, value in extra.items():
        assert call["body"][key] == value


def test_comment_param_is_sent_verbatim(ops):
    ops.mod.isolate_machine(CONFIG, {"id": MID, "comment": "SOC-4411 contain"}, {})
    assert ops.calls[-1]["body"]["Comment"] == "SOC-4411 contain"


def test_isolation_type_selective_and_invalid(ops):
    ops.mod.isolate_machine(CONFIG, {"id": MID, "isolation_type": "Selective"}, {})
    assert ops.calls[-1]["body"]["IsolationType"] == "Selective"
    with pytest.raises(ConnectorError):
        ops.mod.isolate_machine(CONFIG, {"id": MID, "isolation_type": "Partial"}, {})


def test_scan_type_full_and_invalid(ops):
    ops.mod.run_av_scan(CONFIG, {"id": MID, "scan_type": "Full"}, {})
    assert ops.calls[-1]["body"]["ScanType"] == "Full"
    with pytest.raises(ConnectorError):
        ops.mod.run_av_scan(CONFIG, {"id": MID, "scan_type": "Deep"}, {})


def test_machine_id_must_be_40_hex(ops):
    for bad in ("", "EXAMPLE-HOST", "../../x", MID + "0"):
        with pytest.raises(ConnectorError):
            ops.mod.get_machine(CONFIG, {"id": bad}, {})
    assert ops.calls == []


def test_get_machine_action_polls_action_path(ops):
    ops.mod.get_machine_action(CONFIG, {"id": AID}, {})
    call = ops.calls[-1]
    assert call["method"] == "GET"
    assert call["url"] == f"https://api.security.microsoft.com/api/machineactions/{AID}"


def test_get_machine_action_rejects_non_guid(ops):
    with pytest.raises(ConnectorError):
        ops.mod.get_machine_action(CONFIG, {"id": "not-a-guid"}, {})


def test_list_machines_filter_and_top(ops):
    ops.mod.list_machines(CONFIG, {"filter": "computerDnsName eq 'HOST01'", "top": "5"}, {})
    call = ops.calls[-1]
    assert call["url"].endswith("/api/machines")
    assert call["params"] == {"$filter": "computerDnsName eq 'HOST01'", "$top": "5"}


def test_list_machines_without_params_sends_no_query(ops):
    ops.mod.list_machines(CONFIG, {"filter": "", "top": ""}, {})
    assert ops.calls[-1]["params"] is None


def test_empty_200_body_maps_to_true(ops):
    ops.state["resp"] = ops.Resp(204, None)
    assert ops.mod.unisolate_machine(CONFIG, {"id": MID}, {}) is True


def test_error_body_raises_connector_error(ops):
    ops.state["resp"] = ops.Resp(403, {"error": {"message": "No active license found"}}, "Forbidden")
    with pytest.raises(ConnectorError) as err:
        ops.mod.get_machine(CONFIG, {"id": MID}, {})
    assert "No active license found" in str(err.value)


def test_delegated_auth_is_refused_for_machine_ops(ops):
    delegated = dict(CONFIG, auth_type="On behalf of User - Delegated Permission")
    with pytest.raises(ConnectorError):
        ops.real_token(delegated)


def test_dispatch_table_lists_every_machine_op(ops):
    expected = {"list_machines", "get_machine", "isolate_machine", "unisolate_machine", "run_av_scan",
                "collect_investigation_package", "restrict_app_execution", "unrestrict_app_execution",
                "get_machine_action"}
    assert set(ops.mod.MACHINE_OPERATIONS) == expected
