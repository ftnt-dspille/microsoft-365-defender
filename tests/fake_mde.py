"""In-process fake of the Microsoft identity platform, Defender XDR and Graph, for offline tests.

Each token carries the scope it was minted for (``tok-<scope>-<n>``). A surface
answers only a token minted for its own scope, so a test catches an operation
that calls the wrong surface. Responses come from the live-captured mocks;
``queue()`` forces the next response (401, 403, 404, 429 with Retry-After).
"""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

from mocks import load_error_fixture, load_mock

TENANT = "00000000-0000-0000-0000-000000000000"
GOOD_SECRET = "fake-secret-value"
DEFENDER = "https://api.security.microsoft.com"
GRAPH = "https://graph.microsoft.com"
SCOPE_NAMES = {
    "https://api.security.microsoft.com/.default": "mtp",
    "https://api.securitycenter.microsoft.com/.default": "wdatp",
    "https://graph.microsoft.com/.default": "graph",
}
REASONS = {200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 400: "Bad Request",
           401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 429: "Too Many Requests"}


class FakeResponse:
    def __init__(self, status: int, body=None, headers=None, text: str | None = None):
        self.status_code = status
        self.headers = headers or {}
        self.text = text if text is not None else ("" if body is None else json.dumps(body))
        self.content = self.text.encode()
        self.reason = REASONS.get(status, "Status")

    def json(self):
        return json.loads(self.text)


class FakeDefender:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.token_calls = 0
        self.tokens_by_scope: dict[str, int] = {}
        self._queued: list[FakeResponse] = []

    def reset(self) -> None:
        self.calls.clear()
        self.token_calls = 0
        self.tokens_by_scope.clear()
        self._queued.clear()

    def queue(self, response: FakeResponse) -> None:
        self._queued.append(response)

    def queue_error(self, key: str, status: int, headers: dict | None = None) -> None:
        self.queue(FakeResponse(status, load_error_fixture(key), headers))

    # -- identity platform -----------------------------------------------------
    def token_request(self, method, url, data=None, **_kw):
        self.token_calls += 1
        scope = SCOPE_NAMES.get((data or {}).get("scope", ""), "other")
        self.tokens_by_scope[scope] = self.tokens_by_scope.get(scope, 0) + 1
        if (data or {}).get("client_secret") != GOOD_SECRET:
            return FakeResponse(401, {"error": "invalid_client", "error_description":
                                      "AADSTS7000215: Invalid client secret provided."})
        return FakeResponse(200, {"access_token": "tok-{0}-{1}".format(scope, self.token_calls),
                                  "expires_in": 3600, "token_type": "Bearer"})

    # -- surfaces ----------------------------------------------------------------
    def request(self, method, url, headers=None, params=None, json=None, **_kw):
        self.calls.append({"method": method, "url": url, "params": params, "json": json,
                           "headers": dict(headers or {})})
        if self._queued:
            return self._queued.pop(0)
        auth = (headers or {}).get("Authorization", "")
        token_scope = auth.split("tok-", 1)[1].rsplit("-", 1)[0] if "tok-" in auth else ""
        parsed = urlparse(url)
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        query.update({k: str(v) for k, v in (params or {}).items()})
        if parsed.netloc == "graph.microsoft.com":
            if token_scope != "graph":
                return FakeResponse(403, load_error_fixture("defender-403-no-ti-roles"))
            return self._graph(method, parsed.path, json)
        if parsed.netloc != "api.security.microsoft.com":
            return FakeResponse(404, load_error_fixture("defender-404-machine-not-found"))
        path = parsed.path
        if not path.startswith("/api/"):
            return FakeResponse(404, load_error_fixture("defender-404-machine-not-found"))
        expected = "mtp" if path.startswith("/api/incidents") else "wdatp"
        if token_scope != expected:
            # A surface answers only the token minted for it, as the real API refuses a wrong-scope token.
            return FakeResponse(403, load_error_fixture("defender-403-no-ti-roles"))
        return self._api(method, path, query, json, token_scope)

    def _graph(self, method, path, body):
        if path == "/v1.0/security/runHuntingQuery" and method == "POST":
            if "DeviceInfo" in str((body or {}).get("Query", "")):
                return FakeResponse(400, load_error_fixture("defender-400-hunting-table"))
            return FakeResponse(200, load_mock("advanced_hunting"))
        return FakeResponse(404, load_error_fixture("defender-404-machine-not-found"))

    def _api(self, method, path, query, body, token_scope):
        parts = [p for p in path.split("/") if p]  # api, <area>, ...
        area = parts[1] if len(parts) > 1 else ""
        if area == "incidents":
            if len(parts) == 2 and method == "GET":
                return self._page(load_mock("list_incidents"), query, "incidents")
            if len(parts) == 3 and method == "GET":
                return FakeResponse(200, load_mock("get_incident"))
            if len(parts) == 3 and method == "PATCH":
                return FakeResponse(200, load_mock("update_incident"))
        if area == "machines":
            if len(parts) == 2 and method == "GET":
                return FakeResponse(200, load_mock("list_machines"))
            if len(parts) == 3 and method == "GET":
                if parts[2] == "0" * 40:
                    return FakeResponse(404, load_error_fixture("defender-404-machine-not-found"))
                return FakeResponse(200, load_mock("get_machine"))
            if len(parts) == 4 and method == "POST":
                return FakeResponse(201, load_mock(ACTION_MOCKS[parts[3]]))
        if area == "machineactions":
            if len(parts) == 3 and method == "GET":
                return FakeResponse(200, load_mock("get_machine_action"))
            if len(parts) == 4 and parts[3] == "cancel":
                return FakeResponse(200, load_mock("cancel_machine_action"))
            if len(parts) == 4 and parts[3] == "getPackageUri":
                return FakeResponse(200, load_mock("get_investigation_package_sas_uri"))
        if area == "alerts":
            if len(parts) == 2 and method == "GET":
                return self._page(load_mock("list_alerts"), query, "alerts")
            if len(parts) == 3 and method == "GET":
                return FakeResponse(200, load_mock("get_alert"))
            if len(parts) == 3 and method == "PATCH":
                return FakeResponse(200, load_mock("update_alert"))
        if area == "indicators":
            if method == "GET":
                return FakeResponse(200, load_mock("list_indicators"))
            if method == "POST":
                return FakeResponse(200, load_mock("submit_indicator"))
            if method == "DELETE":
                return FakeResponse(204)
        if area == "files" and len(parts) >= 3:
            if len(parts) == 3:
                return FakeResponse(200, load_mock("get_file_info"))
            if parts[3] == "machines":
                return FakeResponse(200, load_mock("get_file_related_machines"))
            if parts[3] == "alerts":
                return FakeResponse(200, load_mock("get_file_related_alerts"))
        if path == "/api/alerts" and method == "GET":
            return FakeResponse(200, load_mock("execute_api_request"))
        return FakeResponse(404, load_error_fixture("defender-404-machine-not-found"))

    def _page(self, mock: dict, query: dict, kind: str) -> FakeResponse:
        items = list(mock.get("value", []))
        if "$skiptoken" in query:
            return FakeResponse(200, {"value": items[-1:]})
        page = {"value": items[:1], "@odata.nextLink": "{0}/api/{1}?$skiptoken=page2".format(DEFENDER, kind)}
        return FakeResponse(200, page)


ACTION_MOCKS = {
    "isolate": "isolate_machine",
    "unisolate": "unisolate_machine",
    "runAntiVirusScan": "run_av_scan",
    "collectInvestigationPackage": "collect_investigation_package",
    "restrictCodeExecution": "restrict_app_execution",
    "unrestrictCodeExecution": "unrestrict_app_execution",
    "StopAndQuarantineFile": "stop_and_quarantine_file",
}

STATE = FakeDefender()
