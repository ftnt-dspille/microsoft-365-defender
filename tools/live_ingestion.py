#!/usr/bin/env python3
"""Live proof for the Data Ingestion Wizard collection: Defender incidents become FortiSOAR alerts.

Runs the wizard's own ingest path on one box (trigger_ingestion, the Trigger Ingestion Now button)
and checks the outcome against Defender itself and against the alerts module:

  C1 first pull       every incident in the window becomes one alert, keyed on incidentId, and the
                      last-pull-time watermark advances
  C2 re-pull          nothing new: no new alert records, no duplicates, the watermark still advances
  C3 in-place update  an already-ingested incident changes its alert in place (same record id, no
                      duplicate): the alert status follows the vendor lifecycle (the 2026-12-03
                      mapping decision) while the analyst's own alert STATE is left alone
  C4 mapping preview  the Data Mapping preview (env_setup) runs Return Sample and writes no alerts
                      and does not move the watermark

Expected incidents are read from Defender with the connector's own list_incidents operation over the
same window the playbook reads (lastUpdateTime >= the watermark). Nothing is printed except counts,
ids that are already in the lab seed, statuses and timestamps. The schedule is never enabled here.

Environment (read at run time, never printed):
  PYFSR_INSTANCE  pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG     connector configuration name (default "M365 Lab")
  LIVE_INGEST_EVIDENCE  local evidence file (default scratch/ingestion-evidence.json, gitignored)

Run through make: make ingestion INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_common as lc  # noqa: E402

LABEL = "Microsoft 365 Defender v2"
# The spec's source_id_prefix (playbooks/ingestion_spec.py): alert sourceIds are
# "m365d-<incidentId>", so every window/C3 lookup joins on the prefixed key while
# the connector's own incident ids stay bare.
SOURCE_ID_PREFIX = "m365d-"
# The spec's status_map (playbooks/ingestion_spec.py): the vendor incident lifecycle
# drives the alert status on update (the 2026-12-03 mapping decision); the analyst's
# state, not status, is what a re-read must preserve.
VENDOR_STATUS_TO_ALERT = {"new": "Open", "inprogress": "Investigating", "resolved": "Closed"}
OK_RUN = {"Succeeded", "finished"}
FETCH = "> Microsoft 365 Defender v2 > Fetch"
INGEST = "Microsoft 365 Defender v2 > Ingest"
MACRO_STEM = "Microsoft365Defenderv2LastPullTime_"
BACKFILL_DAYS = 7
WAIT_S = 900
SEED = REPO / "scratch" / "seed.json"
EVIDENCE = Path(os.environ.get("LIVE_INGEST_EVIDENCE") or REPO / "scratch" / "ingestion-evidence.json")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _now_stamp(shift_days: int = 0, shift_seconds: int = 0) -> str:
    t = datetime.now(timezone.utc) + timedelta(days=shift_days, seconds=shift_seconds)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Harness:
    def __init__(self, client):
        self.c = client
        self.config = lc.config_name()
        self.version = self.c.connectors.resolve_version(lc.CONNECTOR)
        status = self.c.connectors.ingestion_status(lc.CONNECTOR, config=self.config, live_schedule=True)
        if not status.configured:
            raise SystemExit("ingestion is not set up for this configuration: run ensure_ingestion first")
        self.status = status
        self.fetch_uuid = status.playbooks.fetch.uuid
        self.ingest_uuid = status.playbooks.ingest.uuid
        self.macro = f"{MACRO_STEM}{self.fetch_uuid.replace('-', '_')}"
        self.results: list[dict] = []
        self.evidence: dict = {"connector": lc.CONNECTOR, "version": self.version, "config": self.config,
                               "schedule_id_present": bool(status.schedule_id),
                               "schedule_enabled_before": status.schedule_enabled,
                               "started": _now_stamp(), "checks": [], "runs": []}

    # --- reads ---------------------------------------------------------------------------------
    def defender(self, op: str, **params):
        out = self.c.connectors.execute(lc.CONNECTOR, op, version=self.version, config=self.config, params=params)
        status = str(getattr(out, "status", None) or "Success").lower()
        if status != "success":
            raise SystemExit(f"{op} refused: {getattr(out, 'message', None) or status}")
        return getattr(out, "data", out)

    def incidents_since(self, stamp: str | None) -> dict[int, str]:
        """incidentId -> lastUpdateTime for every Defender incident the playbook's window reads."""
        params = {"get_all_records": True}
        if stamp:
            params["lastUpdateTime"] = stamp
        rows = self.defender("list_incidents", **params).get("value") or []
        return {int(r["incidentId"]): r.get("lastUpdateTime") for r in rows}

    def watermark(self) -> str | None:
        try:
            return self.c.wf_tools.dynamic_variable(self.macro)
        except Exception:  # noqa: BLE001 - a missing variable is the cold-start state
            return None

    def alerts(self) -> list[dict]:
        """Every alert this connector's wizard writes (source = the connector label)."""
        resp = self.c.get("/api/3/alerts", params={"source": LABEL, "$limit": 1000})
        total = int(resp.get("hydra:totalItems") or 0)
        members = resp.get("hydra:member") or []
        if total > len(members):
            raise SystemExit(f"more than {len(members)} alerts from {LABEL}: raise the page size in the harness")
        return [a for a in members if a.get("source") == LABEL]

    @staticmethod
    def by_source_id(alerts: list[dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for a in alerts:
            out.setdefault(str(a.get("sourceId")), []).append(a)
        return out

    # --- writes that the checks perform --------------------------------------------------------
    def trigger_and_wait(self, label: str) -> dict:
        started = time.time()
        task = self.c.connectors.trigger_ingestion(lc.CONNECTOR, config=self.config)
        task_id = task.get("task_id") if isinstance(task, dict) else getattr(task, "task_id", None)
        node = self.c.playbooks.wait_for_task(task_id, timeout=WAIT_S, poll_interval=5)
        rec = {"label": label, "task_id": task_id, "status": getattr(node, "status", None),
               "pk": getattr(node, "pk", None), "seconds": round(time.time() - started, 1)}
        self.evidence["runs"].append(rec)
        return rec

    def check(self, name: str, ok: bool, **detail) -> None:
        row = {"check": name, "ok": bool(ok), **detail}
        self.evidence["checks"].append(row)
        print(("PASS " if ok else "FAIL ") + name + " " + json.dumps(detail, default=str, sort_keys=True))

    # --- the four checks -----------------------------------------------------------------------
    def run(self) -> int:
        self.check_setup()
        if "--c3c4" in sys.argv:
            by2 = self.by_source_id(self.alerts())
            self.check_in_place(by2)
            self.check_preview(self.alerts(), self.watermark())
            self.evidence["finished"] = _now_stamp()
            EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
            EVIDENCE.write_text(json.dumps(self.evidence, indent=2, default=str))
            failed = [c["check"] for c in self.evidence["checks"] if not c["ok"]]
            print(f"evidence: {EVIDENCE}")
            return 1 if failed else 0
        before = self.alerts()
        base_ids = {str(a["sourceId"]) for a in before if a.get("sourceId")}
        wm0 = self.watermark()
        window1 = wm0 or _now_stamp(shift_days=-BACKFILL_DAYS)
        expected1 = self.incidents_since(window1)

        # C1
        r1 = self.trigger_and_wait("pull")
        after1 = self.alerts()
        by1 = self.by_source_id(after1)
        new1 = {k for k in by1} - base_ids
        ids_expected = {f"{SOURCE_ID_PREFIX}{i}" for i in expected1}
        dups1 = sum(1 for v in by1.values() if len(v) > 1)
        wm1 = self.watermark()
        self.check("C1 pull creates one alert per incident in the window", r1["status"] in OK_RUN
                   and ids_expected <= set(by1) and dups1 == 0 and len(new1) == len(ids_expected - base_ids)
                   and wm1 is not None and (wm0 is None or wm1 > wm0),
                   run=r1["task_id"], run_status=r1["status"], defender_incidents_in_window=len(expected1),
                   alerts_before=len(before), alerts_after=len(after1), alerts_new=len(new1),
                   duplicate_source_ids=dups1, watermark_before=wm0, watermark_after=wm1,
                   window_from=window1)

        # C2 re-pull with nothing new
        expected2 = self.incidents_since(wm1)
        n_before2 = len(after1)
        r2 = self.trigger_and_wait("re-pull")
        after2 = self.alerts()
        by2 = self.by_source_id(after2)
        new_defender = {f"{SOURCE_ID_PREFIX}{i}" for i in expected2} - set(by1)
        wm2 = self.watermark()
        self.check("C2 re-pull creates only genuinely new incidents, no duplicates",
                   r2["status"] in OK_RUN and len(after2) - n_before2 == len(new_defender)
                   and sum(1 for v in by2.values() if len(v) > 1) == 0 and wm2 is not None and wm2 > wm1,
                   run=r2["task_id"], run_status=r2["status"], defender_incidents_in_window=len(expected2),
                   alerts_before=n_before2, alerts_after=len(after2),
                   alerts_new=len(after2) - n_before2, expected_new=len(new_defender),
                   watermark_before=wm1, watermark_after=wm2)

        # C3 in-place update of an ingested incident
        self.check_in_place(by2)

        # C4 mapping preview. Both baselines are re-read here: C3's own ingest run advanced the
        # watermark, and a stale alert count or watermark would blame C3's real runs for the
        # preview's (non-)movement.
        self.check_preview(self.alerts(), self.watermark())

        self.evidence["finished"] = _now_stamp()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(self.evidence, indent=2, default=str))
        failed = [c["check"] for c in self.evidence["checks"] if not c["ok"]]
        print(f"evidence: {EVIDENCE}")
        return 1 if failed else 0

    def check_setup(self) -> None:
        st = self.c.connectors.ingestion_status(lc.CONNECTOR, config=self.config, live_schedule=True)
        self.check("preflight: schedule is disabled", st.schedule_enabled is False and st.configured,
                   version=self.version, configured=st.configured, schedule_enabled=st.schedule_enabled)

    def analyst_status(self, rec_id: str) -> str:
        """A non-default AlertStatus value read from the box (prefers Investigating), never hard-coded."""
        pick = self.c.picklists.get_picklist("AlertStatus")
        values = [i.get("itemValue") for i in (getattr(pick, "picklists", None) or []) if i.get("itemValue")]
        current = self.c.alerts.get(str(rec_id), resolve_picklists=True).get("status")
        if "Investigating" in values and current != "Investigating":
            return "Investigating"
        options = [v for v in values if v not in (current, "Open")]
        if not options:
            raise SystemExit(f"no non-default AlertStatus value on the box: {values}")
        self.evidence["alert_status_values"] = values
        return options[0]

    def check_in_place(self, by_id: dict[str, list[dict]]) -> None:
        seed = json.loads(SEED.read_text()) if SEED.exists() else {}
        target = str(seed.get("resolved_incident_id") or "")
        source_id = f"{SOURCE_ID_PREFIX}{target}"
        if not target or source_id not in by_id:
            self.check("C3 in-place update", False, reason="no ingested seed incident to update",
                       seed_key_present=bool(target))
            return
        alert = by_id[source_id][0]
        aid = alert["@id"] if alert.get("@id") else alert["id"]
        rec_id = alert.get("uuid") or str(alert.get("@id", "")).rsplit("/", 1)[-1]
        analyst = self.analyst_status(rec_id)
        self.c.alerts.update(str(rec_id), {"status": analyst})
        before = self.c.alerts.get(str(rec_id), resolve_picklists=True)
        self.evidence["in_place_target_record"] = str(rec_id)
        orig_status = self.defender("get_incident", id=target).get("status")
        # The scratch incident's pre-test status was InProgress (recorded by the earlier C3 run); an earlier
        # restore left it Resolved, so the baseline is that recorded value, not the current read.
        baseline = "In Progress"
        self.evidence["c3_baseline_status"] = baseline
        self.evidence["c3_status_read_before_restore"] = orig_status
        self.defender("update_incident", id=target, status=baseline)  # known baseline before the change
        try:
            self.defender("update_incident", id=target, status="Resolved")
            # The ingest must read the change: wait (bounded, six reads) until Defender answers Resolved.
            for _ in range(6):
                if self.defender("get_incident", id=target).get("status") == "Resolved":
                    break
                time.sleep(10)
            r3 = self.trigger_and_wait("in-place update")
            after = self.alerts()
            same = [a for a in after if str(a.get("sourceId")) == source_id]
            cur = self.c.alerts.get(str(rec_id), resolve_picklists=True)
            # The 2026-12-03 mapping decision: alert status follows the vendor incident
            # lifecycle (the offline suite pins status in __fieldsToUpdate) and the
            # analyst's own STATE is the create-only field a re-read must not reset.
            # Incident 42 went to Resolved, so the vendor-mapped status is Closed.
            self.check("C3 in-place update keeps the record, follows the vendor status, keeps the state",
                       r3["status"] in OK_RUN and len(same) == 1 and same[0].get("uuid", same[0].get("@id", "").rsplit("/", 1)[-1]) == rec_id
                       and cur.get("status") == VENDOR_STATUS_TO_ALERT["resolved"]
                       and cur.get("status") != analyst
                       and cur.get("state") == before.get("state")
                       and "vendor status Resolved" in (cur.get("description") or ""),
                       run=r3["task_id"], run_status=r3["status"], matching_alerts=len(same),
                       record_id_same=same[0].get("uuid", same[0].get("@id", "").rsplit("/", 1)[-1]) == rec_id if same else None,
                       analyst_status_before=analyst, analyst_status_after=cur.get("status"),
                       state_before=before.get("state"), state_after=cur.get("state"),
                       description_changed=cur.get("description") != before.get("description"),
                       vendor_status_in_description="vendor status Resolved" in (cur.get("description") or ""),
                       vendor_status_restored_to=orig_status)
        finally:
            self.defender("update_incident", id=target, status=baseline)
        # Independent re-read after the restore: the incident must be back at its baseline status.
        api_baseline = "InProgress" if baseline == "In Progress" else baseline
        # Defender can answer the read before the restore has propagated: poll, bounded to six reads.
        reads = []
        for attempt in range(6):
            reread = self.defender("get_incident", id=target).get("status")
            reads.append(reread)
            if reread == api_baseline:
                break
            time.sleep(10)
        self.check("C3 restore: Defender incident is back at its baseline status", reread == api_baseline,
                   incident=target, baseline=api_baseline, reads=reads)

    def check_preview(self, alerts_before: list[dict], wm_before: str | None) -> None:
        """Data Mapping preview: the ingest playbook fired with request.env_setup (the Sentinel method)."""
        ing = self.ingest_uuid
        resp = self.c.post(f"/api/triggers/1/notrigger/{ing}", data={"request": {"env_setup": True}})
        tid = resp.get("task_id") or (resp.get("task_ids") or [None])[0]
        node = self.c.playbooks.wait(tid, timeout=WAIT_S, interval=5)
        tree = self.c.playbooks.run_tree(tid)
        status = getattr(node, "status", None) or getattr(tree, "status", None)
        self.evidence["runs"].append({"label": "mapping preview (env_setup)", "task_id": tid, "status": status,
                                      "pk": getattr(tree, "pk", None)})
        steps = {}
        try:
            steps = self.c.playbooks.run_env(str(tree.pk)).steps
        except Exception:  # noqa: BLE001 - step results need debug logging; the step names still come back
            steps = {}
        raw = steps.get("Return Sample").result if steps.get("Return Sample") else None
        sample = raw.get("sample") if isinstance(raw, dict) else None
        after = self.alerts()
        wm_after = self.watermark()
        names = set(steps)
        create_status = steps.get("Create Record").status if steps.get("Create Record") else "not run"
        create_skipped = create_status in ("not run", "skipped")
        sample_ok = isinstance(sample, dict) and bool(sample.get("name") or sample.get("incidentId"))
        self.check("C4 mapping preview returns a sample, skips Create Record, moves nothing",
                   status in OK_RUN and sample_ok and create_skipped
                   and len(after) == len(alerts_before) and wm_after == wm_before,
                   run=tid, run_status=status, sample_returned=sample_ok, create_record_step=create_status,
                   alerts_before=len(alerts_before), alerts_after=len(after),
                   watermark_before=wm_before, watermark_after=wm_after, steps_seen=sorted(names))

    def _trigger_step_uuid(self) -> str:
        iri = getattr(self.status.playbooks.ingest, "triggerStep", None)
        if not iri:
            raise SystemExit("the ingest playbook carries no triggerStep IRI")
        return str(iri).rsplit("/", 1)[-1]


def reset_setup(c) -> dict:
    """Replace the per-config ingestion clone with one built from the installed sample, schedule disabled."""
    removed = c.connectors.remove_ingestion(lc.CONNECTOR, config=lc.config_name())
    made = c.connectors.ensure_ingestion(lc.CONNECTOR, config=lc.config_name(), cron="*/15 * * * *", enabled=False)
    return {"removed": str(removed)[:200], "existed_after": getattr(made, "existed", None),
            "cloned": getattr(made, "cloned", None)}


def main() -> int:
    if not os.environ.get("PYFSR_INSTANCE"):
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    c = lc.client()  # the one client for this process
    setup = None
    if "--reset" in sys.argv:
        setup = reset_setup(c)
        print("reset", setup, flush=True)
    harness = Harness(c)
    if setup:
        harness.evidence["reset"] = setup
    return harness.run()


if __name__ == "__main__":
    raise SystemExit(main())
