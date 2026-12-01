#!/usr/bin/env python3
"""Set up the Data Ingestion Wizard for the connector on one box, with the schedule left DISABLED.

The wizard's writes (the per-configuration collection, the cloned playbooks, the periodic task and the
data-import record) come from pyfsr's ensure_ingestion: idempotent, so a second run changes nothing.
The schedule is created disabled. Enable it in the Data Ingestion screen when a poller is wanted.

Version drift: the cloned playbooks pin the connector version they were cloned at, and the clone also
carries the sample collection's step structure at clone time - a pin-only patch would leave an outdated
watermark handling in place. When the pins no longer match the installed version the stale wizard
collection, its data-import record and its schedule are removed and the wizard rebuilds from the
current sample collection. That deletes the cloned playbooks, so it only runs when
``LIVE_INGEST_REBUILD=1`` is set; without the flag the tool exits non-zero and says what to do.

Usage (through make): make ingestion-setup INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_common as lc  # noqa: E402

CRON = "*/15 * * * *"  # the cadence once enabled; the schedule is created disabled


def _pinned_step_versions(status) -> set[str]:
    """Connector versions pinned in the deployed ingestion workflows' steps."""
    versions: set[str] = set()
    playbooks = getattr(status, "playbooks", None)
    for key in ("fetch", "create", "ingest"):
        wf = getattr(playbooks, key, None)
        for step in getattr(wf, "steps", None) or []:
            args = step.get("arguments") if isinstance(step, dict) else getattr(step, "arguments", None)
            if isinstance(args, dict) and args.get("version"):
                versions.add(str(args["version"]))
    return versions


def _rebuild(c, config_name: str) -> None:
    """Remove the stale wizard setup, then let ensure_ingestion rebuild it from the current samples."""
    config_id = None
    for row in c.connectors.list_configurations(connector=lc.CONNECTOR):
        get = (lambda k, r=row: r.get(k)) if isinstance(row, dict) else (lambda k, r=row: getattr(r, k, None))
        if get("name") == config_name:
            config_id = get("config_id")
            break
    if not config_id:
        sys.exit(f"configuration {config_name!r} not found; cannot rebuild the wizard collection")
    collection = next((x for x in c.workflow_collections.list()
                       if config_id in str(x.get("name") if isinstance(x, dict) else getattr(x, "name", None))), None)
    if collection is not None:
        uuid = collection.get("uuid") if isinstance(collection, dict) else getattr(collection, "uuid", None)
        c.workflow_collections.delete(uuid, hard=True)
        print(f"removed stale wizard collection {uuid}")
    for meta in c.connectors.ingestion_metadata(config_id):
        resp = c.delete(f"/api/integration/data-import/{meta.id}/", raise_on_status=False)
        print(f"removed data-import record {meta.id} (HTTP {resp.status_code})")
    name = f"Ingestion_{lc.CONNECTOR}_{config_name}_{config_id}"
    for task in c.schedules.list():
        task_name = task.get("name") if isinstance(task, dict) else getattr(task, "name", None)
        if task_name == name:
            task_id = task.get("id") if isinstance(task, dict) else getattr(task, "id", None)
            c.schedules.delete(task_id)
            print(f"removed stale schedule {task_id}")


def main() -> int:
    if not os.environ.get("PYFSR_INSTANCE"):
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    c = lc.client()
    config_name = lc.config_name()
    status = c.connectors.ingestion_status(lc.CONNECTOR, config=config_name, live_schedule=True)
    installed = c.connectors.resolve_version(lc.CONNECTOR)
    pinned = _pinned_step_versions(status)
    if status.configured and installed and pinned and installed not in pinned:
        if os.environ.get("LIVE_INGEST_REBUILD") != "1":
            print(f"ingestion playbooks pin {sorted(pinned)} but {installed} is installed; "
                  "re-run with LIVE_INGEST_REBUILD=1 to remove the stale wizard setup and rebuild",
                  file=sys.stderr)
            return 2
        _rebuild(c, config_name)
    result = c.connectors.ensure_ingestion(lc.CONNECTOR, config=config_name, cron=CRON, enabled=False)
    status = c.connectors.ingestion_status(lc.CONNECTOR, config=config_name, live_schedule=True)
    print(f"existed={result.existed} configured={status.configured} schedule_enabled={status.schedule_enabled}")
    return 0 if status.configured and status.schedule_enabled is False else 1


if __name__ == "__main__":
    raise SystemExit(main())
