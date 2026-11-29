"""Run every microsoft-365-defender-v2 operation live on a FortiSOAR box.

Usage (repo root, credentials injected by envrun, never printed)::

    PYFSR_INSTANCE=<alias> envrun <path>/.env.m365 -- <python> tools/live_sweep.py

Read operations run first, then the reversible writes (each one reverted), then
the destructive machine actions. Destructive actions run only against the lab
device named in the local params file, and every isolation or restriction is
released in a finally block. A failed release is reported as a failure.

Writes docs/live-sweep-record.json (statuses and sanitised reasons) and the local
run log. Requires the connector configuration named by LIVE_CONFIG on the box.
The stateful operations here (create-then-read chains, machine actions that must
settle, and releases) are not in live.yaml; see its not_live_testable list.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_common as lc  # noqa: E402

TERMINAL = lc.TERMINAL
ACTION_TIMEOUT = 1800  # restrict actions settle to Failed about 15 minutes after creation
RESTRICT_TIMEOUT = 1500  # MDE reported restrict failures about 15 min after the create
POLL_SECONDS = 10
ACTION_GRACE = 60


class OpError(Exception):
    """The operation or the action it started did not succeed."""


class Blocked(Exception):
    """A precondition the tenant or the device cannot meet."""


def run_op(c, op, **params):
    res = c.connectors.execute(lc.CONNECTOR, op, version=lc.VERSION, config=lc.config_name(), params=params)
    if res.status != "Success":
        raise OpError("status %s: %s" % (res.status, res.message))
    return res.data


def read_action(c, action_id):
    """Read a machine action. Defender can answer 404 for a few seconds after the POST that created it,
    so the read is retried for a short grace period before the 404 is a real failure."""
    grace = time.time() + ACTION_GRACE
    while True:
        try:
            return run_op(c, "get_machine_action", id=action_id)
        except Exception as exc:  # noqa: BLE001 - only the read-after-create 404 is retried
            if "404" not in str(exc) or time.time() > grace:
                raise
            time.sleep(POLL_SECONDS)


def wait_action(c, action_id, timeout=ACTION_TIMEOUT):
    deadline = time.time() + timeout
    while True:
        act = read_action(c, action_id)
        if act.get("status") in TERMINAL:
            return act
        if time.time() > deadline:
            raise OpError("action still %s after the wait" % act.get("status"))
        time.sleep(POLL_SECONDS)


def action_error(act):
    code = act.get("errorHResult")
    hex_code = "0x%08X" % (code & 0xFFFFFFFF) if isinstance(code, int) else "none"
    return "action %s, errorHResult %s" % (act.get("status"), hex_code)


def expect_succeeded(act):
    if act.get("status") != "Succeeded":
        raise OpError(action_error(act))
    return act


class Sweep:
    def __init__(self, c, params):
        self.c = c
        self.params = params
        self.ops = []
        self.log = lc.load_run_log()
        self.log["ops"] = []
        self.device = params.get("device_name", "")
        self.device_id = None
        self.ids = {}
        self.failure_detail = {}

    def record(self, op, fn):
        started = lc.now()
        status, reason, detail = lc.FAIL, "", {}
        try:
            detail = fn() or {}
            status = lc.PASS
        except Blocked as exc:
            status, reason = lc.BLOCKED, str(exc)
        except OpError as exc:
            status, reason = lc.FAIL, str(exc)
            detail = self.failure_detail.get(op, {})
        except Exception as exc:  # noqa: BLE001 - a live failure is data, record its class
            status, reason = lc.FAIL, "%s: %s" % (type(exc).__name__, str(exc))
        reason = lc.sanitise(reason, self.params) if status != lc.PASS else ""
        self.ops.append({"op": op, "version": lc.VERSION, "status": status,
                         **({"reason": reason} if reason else {})})
        self.log["ops"].append({"op": op, "status": status, "reason": reason, "started": started,
                                "finished": lc.now(), "detail": detail})
        print("%-34s %s %s" % (op, status, reason[:120]))
        lc.save_run_log(self.log)
        return status

    # ---- read operations -------------------------------------------------
    def list_machines(self):
        data = run_op(self.c, "list_machines", top=50)
        match = [m for m in data.get("value", []) if m.get("computerDnsName") == self.device]
        if not match:
            raise Blocked("lab device not onboarded in the tenant")
        self.device_id = match[0]["id"]
        self.ids["device"] = self.device_id
        return {"machines": len(data.get("value", []))}

    def get_machine(self):
        self.need_device()
        data = run_op(self.c, "get_machine", id=self.device_id)
        return {"healthStatus": data.get("healthStatus"), "osPlatform": data.get("osPlatform")}

    def need_device(self):
        if not self.device_id:
            raise Blocked("lab device not found in list_machines")

    def options(self, op):
        def run():
            data = run_op(self.c, op, top=5)
            if not isinstance(data, list):
                raise OpError("picker did not return a list")
            return {"options": len(data)}
        return run

    def list_incidents(self):
        data = run_op(self.c, "list_incidents", top=20)
        incidents = data.get("value", [])
        self.ids["incidents"] = incidents
        return {"count": len(incidents)}

    def get_incident(self):
        incidents = self.ids.get("incidents") or []
        if not incidents:
            raise Blocked("no incidents in the tenant")
        inc_id = str(incidents[0]["incidentId"])
        data = run_op(self.c, "get_incident", id=inc_id)
        if str(data.get("incidentId")) != inc_id:
            raise OpError("returned incident does not match the requested id")
        return {"incidentId": data.get("incidentId")}

    def list_alerts(self):
        data = run_op(self.c, "list_alerts", top=20)
        alerts = data.get("value", [])
        self.ids["alerts"] = alerts
        return {"count": len(alerts)}

    def get_alert(self):
        alerts = self.ids.get("alerts") or []
        if not alerts:
            raise Blocked("no alerts in the tenant")
        data = run_op(self.c, "get_alert", id=alerts[0]["id"])
        if data.get("id") != alerts[0]["id"]:
            raise OpError("returned alert does not match the requested id")
        return {"status": data.get("status")}

    def list_indicators(self):
        data = run_op(self.c, "list_indicators")
        return {"count": len(data.get("value", []))}

    def file_sha1(self):
        sha1 = self.params.get("file_sha1", "")
        if not sha1:
            raise Blocked("no file sha1 in the params file")
        return sha1

    def get_file_info(self):
        data = run_op(self.c, "get_file_info", sha1=self.file_sha1())
        if data.get("sha1") != self.file_sha1():
            raise OpError("file record does not carry the requested sha1")
        return {"prevalence": data.get("globalPrevalence")}

    def get_file_related_machines(self):
        data = run_op(self.c, "get_file_related_machines", sha1=self.file_sha1())
        self.ids["file_machines"] = len(data.get("value", []))
        return {"machines": self.ids["file_machines"]}

    def get_file_related_alerts(self):
        data = run_op(self.c, "get_file_related_alerts", sha1=self.file_sha1())
        return {"alerts": len(data.get("value", []))}

    def advanced_hunting(self):
        query = "DeviceInfo | where DeviceName == '%s' | take 1" % self.device
        data = run_op(self.c, "advanced_hunting", Query=query)
        if "schema" not in data:
            raise OpError("hunting answer has no schema")
        return {"rows": len(data.get("results", []))}

    def execute_api_request(self):
        data = run_op(self.c, "execute_api_request", method="GET", endpoint="/api/machineactions",
                      params={"$top": 5})
        if "value" not in data:
            raise OpError("GET answer has no value list")
        self.ids["last_actions"] = data["value"]
        return {"rows": len(data["value"])}

    # ---- reversible writes ----------------------------------------------
    def update_incident(self):
        incidents = self.ids.get("incidents") or []
        target = [i for i in incidents if i.get("status") == "Resolved"]
        if not target:
            raise Blocked("no Resolved incident to use as the test subject")
        inc_id = str(target[0]["incidentId"])
        run_op(self.c, "update_incident", id=inc_id, status="In Progress")
        try:
            run_op(self.c, "update_incident", id=inc_id, status="Resolved")
        except OpError as exc:
            raise OpError("status changed but revert failed: %s" % exc)
        return {"incidentId": inc_id, "changed": "In Progress and back to Resolved"}

    def update_alert(self):
        alerts = self.ids.get("alerts") or []
        target = [a for a in alerts if a.get("status") == "Resolved"]
        if not target:
            raise Blocked("no Resolved alert to use as the test subject")
        alert_id = target[0]["id"]
        run_op(self.c, "update_alert", id=alert_id, status="InProgress")
        try:
            run_op(self.c, "update_alert", id=alert_id, status="Resolved")
        except OpError as exc:
            raise OpError("status changed but revert failed: %s" % exc)
        return {"changed": "InProgress and back to Resolved"}

    def submit_indicator(self):
        ip = self.params.get("test_indicator_ip", "")
        if not ip:
            raise Blocked("no test indicator in the params file")
        data = run_op(self.c, "submit_indicator", indicatorValue=ip, indicatorType="IpAddress",
                      action="Audit", title="FortiSOAR connector sweep", severity="Informational",
                      description="Sweep test indicator, deleted in the same run", generateAlert=True)
        self.ids["indicator"] = data.get("id")
        if not self.ids["indicator"]:
            raise OpError("submit answer has no indicator id")
        return {"indicator": "created"}

    def delete_indicator(self):
        indicator_id = self.ids.get("indicator")
        if not indicator_id:
            raise Blocked("no indicator was created")
        run_op(self.c, "delete_indicator", id=indicator_id)
        return {"indicator": "deleted"}

    # ---- destructive, lab device only -----------------------------------
    def cancel_machine_action(self):
        self.need_device()
        for attempt in range(3):
            act_id = run_op(self.c, "run_av_scan", id=self.device_id, scan_type="Quick",
                            comment="FortiSOAR cancel test")["id"]
            status = read_action(self.c, act_id).get("status")
            if status not in ("Pending", "InProgress"):
                print("   scan finished before the cancel (attempt %d): %s" % (attempt + 1, status))
                continue
            run_op(self.c, "cancel_machine_action", id=act_id, comment="FortiSOAR cancel test")
            # Let the action settle before the next scan: a scan started on a device still busy with
            # the cancelled one failed on its own in the 3.0.1 run.
            final = wait_action(self.c, act_id)
            if final.get("status") != "Cancelled":
                raise OpError("cancel accepted but action settled as %s" % final.get("status"))
            return {"cancelled_from": status}
        raise Blocked("scan finished before cancel on every attempt; in-flight window missed")

    def isolate_and_release(self, state):
        self.need_device()
        act = run_op(self.c, "isolate_machine", id=self.device_id, isolation_type="Full",
                     comment="FortiSOAR connector sweep")
        state["isolated"] = True
        state["isolate_action"] = act["id"]
        expect_succeeded(wait_action(self.c, act["id"]))
        return act["id"]

    def get_machine_action(self, state):
        if not state.get("isolate_action"):
            raise Blocked("no machine action to read")
        act = run_op(self.c, "get_machine_action", id=state["isolate_action"])
        if act.get("id") != state["isolate_action"]:
            raise OpError("returned action does not match the requested id")
        return {"status": act.get("status")}

    def unisolate(self, state):
        self.need_device()
        act = run_op(self.c, "unisolate_machine", id=self.device_id, comment="FortiSOAR sweep release")
        expect_succeeded(wait_action(self.c, act["id"]))
        state["isolated"] = False
        return {"released": True}

    def run_av_scan(self):
        self.need_device()
        act = run_op(self.c, "run_av_scan", id=self.device_id, scan_type="Quick",
                     comment="FortiSOAR connector sweep")
        expect_succeeded(wait_action(self.c, act["id"]))
        return {"scan": "succeeded"}

    def collect_investigation_package(self, state):
        self.need_device()
        act = run_op(self.c, "collect_investigation_package", id=self.device_id,
                     comment="FortiSOAR connector sweep")
        state["package_action"] = act["id"]
        expect_succeeded(wait_action(self.c, act["id"]))
        return {"collected": True}

    def get_investigation_package_sas_uri(self, state):
        if not state.get("package_action"):
            raise Blocked("no collected package to read")
        data = run_op(self.c, "get_investigation_package_sas_uri", id=state["package_action"])
        if not data.get("value"):
            raise OpError("answer has no package link")
        return {"link": "present"}

    def restrict_app_execution(self, state):
        self.need_device()
        # The brief authorises one retry: MDE has failed every earlier restrict on this device.
        attempts = []
        for _ in range(2):
            act = run_op(self.c, "restrict_app_execution", id=self.device_id,
                         comment="FortiSOAR connector sweep")
            final = wait_action(self.c, act["id"], timeout=RESTRICT_TIMEOUT)
            attempts.append({"status": final.get("status"), "errorHResult": final.get("errorHResult"),
                             "troubleshootInfo": final.get("troubleshootInfo"),
                             "commands": len(final.get("commands") or []),
                             "lastUpdate": final.get("lastUpdateDateTimeUtc")})
            if final.get("status") == "Succeeded":
                self.failure_detail["restrict_app_execution"] = attempts
                state["restricted"] = True
                state["restrict_action"] = act["id"]
                return {"attempts": len(attempts)}
        self.failure_detail["restrict_app_execution"] = attempts
        raise OpError(action_error(final) + " on %d attempts" % len(attempts))

    def unrestrict_app_execution(self, state):
        self.need_device()
        act = run_op(self.c, "unrestrict_app_execution", id=self.device_id,
                     comment="FortiSOAR sweep release")
        expect_succeeded(wait_action(self.c, act["id"]))
        state["restricted"] = False
        return {"released": True}

    def stop_and_quarantine_file(self):
        # The test hash is not on the lab device (related machines empty) and no file can be placed
        # there, so MDE's answer to the action is the live evidence for this op.
        self.need_device()
        act = run_op(self.c, "stop_and_quarantine_file", id=self.device_id, sha1=self.file_sha1(),
                     comment="FortiSOAR connector sweep")
        expect_succeeded(wait_action(self.c, act["id"]))
        return {"quarantined": True}


def main():
    params = lc.load_params()
    c = lc.client()
    sw = Sweep(c, params)
    state = {}
    steps = [
        ("list_machines", sw.list_machines),
        ("get_machine", sw.get_machine),
        ("get_machine_options", sw.options("get_machine_options")),
        ("get_alert_options", sw.options("get_alert_options")),
        ("get_incident_options", sw.options("get_incident_options")),
        ("list_incidents", sw.list_incidents),
        ("get_incident", sw.get_incident),
        ("list_alerts", sw.list_alerts),
        ("get_alert", sw.get_alert),
        ("list_indicators", sw.list_indicators),
        ("get_file_info", sw.get_file_info),
        ("get_file_related_machines", sw.get_file_related_machines),
        ("get_file_related_alerts", sw.get_file_related_alerts),
        ("advanced_hunting", sw.advanced_hunting),
        ("execute_api_request", sw.execute_api_request),
        ("update_incident", sw.update_incident),
        ("update_alert", sw.update_alert),
        ("submit_indicator", sw.submit_indicator),
        ("delete_indicator", sw.delete_indicator),
    ]
    for op, fn in steps:
        sw.record(op, fn)

    # Destructive group: the device must be released at every exit.
    try:
        sw.record("isolate_machine", lambda: {"action": sw.isolate_and_release(state)})
        sw.record("get_machine_action", lambda: sw.get_machine_action(state))
        sw.record("unisolate_machine", lambda: sw.unisolate(state))
        sw.record("cancel_machine_action", sw.cancel_machine_action)
        sw.record("run_av_scan", sw.run_av_scan)
        sw.record("collect_investigation_package", lambda: sw.collect_investigation_package(state))
        sw.record("get_investigation_package_sas_uri",
                  lambda: sw.get_investigation_package_sas_uri(state))
        sw.record("restrict_app_execution", lambda: sw.restrict_app_execution(state))
        sw.record("unrestrict_app_execution", lambda: sw.unrestrict_app_execution(state))
        sw.record("stop_and_quarantine_file", sw.stop_and_quarantine_file)
    finally:
        if state.get("isolated") and sw.device_id:
            try:
                sw.unisolate(state)
            except Exception as exc:  # noqa: BLE001
                print("RELEASE FAILED (isolation): %s" % lc.sanitise(str(exc), params))
        if state.get("restricted") and sw.device_id:
            try:
                sw.unrestrict_app_execution(state)
            except Exception as exc:  # noqa: BLE001
                print("RELEASE FAILED (restriction): %s" % lc.sanitise(str(exc), params))

    record = lc.load_record()
    record["ops"] = sw.ops
    lc.save_record(record)
    lc.save_run_log(sw.log)
    print("ops recorded: %d" % len(sw.ops))


if __name__ == "__main__":
    main()
