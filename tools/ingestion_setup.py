#!/usr/bin/env python3
"""Set up the Data Ingestion Wizard for the connector on one box, with the schedule left DISABLED.

The wizard's writes (the per-configuration collection, the cloned playbooks, the periodic task and the
data-import record) come from pyfsr's ensure_ingestion: idempotent, so a second run changes nothing.
The schedule is created disabled. Enable it in the Data Ingestion screen when a poller is wanted.

Usage (through make): make ingestion-setup INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_common as lc  # noqa: E402

CRON = "*/15 * * * *"  # the cadence once enabled; the schedule is created disabled


def main() -> int:
    if not os.environ.get("PYFSR_INSTANCE"):
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    c = lc.client()
    result = c.connectors.ensure_ingestion(lc.CONNECTOR, config=lc.config_name(), cron=CRON, enabled=False)
    status = c.connectors.ingestion_status(lc.CONNECTOR, config=lc.config_name(), live_schedule=True)
    print(f"existed={result.existed} configured={status.configured} schedule_enabled={status.schedule_enabled}")
    return 0 if status.configured and status.schedule_enabled is False else 1


if __name__ == "__main__":
    raise SystemExit(main())
