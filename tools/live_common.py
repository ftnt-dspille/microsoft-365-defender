"""Shared plumbing for the live sweep and the live playbook runner.

Environment (read at run time, never printed):
  PYFSR_INSTANCE  pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG     connector configuration name or uuid (default "M365 Lab")
  LIVE_PARAMS     local JSON with the lab device name and test values
  LIVE_RUNS       local run log with timestamps (gitignored location)

The sweep's tracked record docs/live-sweep-record.json holds statuses and sanitised
reasons only. Timestamps, identifiers and raw errors go to the local run log. The
harness owns docs/live-record.json (see live.yaml); the sweep never writes it.
"""
from __future__ import annotations

import json
import os
import re
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RECORD = REPO / "docs" / "live-sweep-record.json"
CONNECTOR = "microsoft-365-defender-v2"
VERSION = "3.0.2"
SCRATCH = Path.home() / "PycharmProjects" / "Miscellaneous" / "fortisoar" / "scratch"
DEFAULT_PARAMS = SCRATCH / "live-params" / "microsoft-365-defender-v2.json"
DEFAULT_RUNS = SCRATCH / "live-runs" / "microsoft-365-defender-v2-runs.json"

PASS, FAIL, BLOCKED = "pass", "fail", "blocked"
TERMINAL = {"Succeeded", "Failed", "Cancelled", "TimeOut"}

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX40 = re.compile(r"\b[0-9a-fA-F]{40}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def warn_off():
    warnings.filterwarnings("ignore")


def load_params() -> dict:
    path = Path(os.environ.get("LIVE_PARAMS") or DEFAULT_PARAMS)
    if not path.exists():
        sys.exit("missing live params file at the LIVE_PARAMS path")
    return json.loads(path.read_text())


def run_log_path() -> Path:
    return Path(os.environ.get("LIVE_RUNS") or DEFAULT_RUNS)


def secrets(params: dict) -> list[str]:
    out = [str(v) for v in params.get("redact", []) if v]
    for key in ("M365_TENANT_ID", "M365_CLIENT_ID", "M365_TEST_USER_UPN"):
        if os.environ.get(key):
            out.append(os.environ[key])
    return sorted({s for s in out if len(s) > 3}, key=len, reverse=True)


def sanitise(text: str, params: dict) -> str:
    """Strip identifiers from a reason before it reaches the tracked record."""
    out = str(text)
    for literal in secrets(params):
        out = out.replace(literal, "<redacted>")
    out = _GUID.sub("<guid>", out)
    out = _HEX40.sub("<id>", out)
    out = _IPV4.sub("<ip>", out)
    out = _EMAIL.sub("<email>", out)
    out = re.sub(r"\s+", " ", out).strip()
    return out[:240]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def client():
    from pyfsr.instances import InstanceRegistry
    alias = os.environ.get("PYFSR_INSTANCE")
    if not alias:
        sys.exit("set PYFSR_INSTANCE to the box alias")
    warn_off()
    c = InstanceRegistry.load().client(alias)
    c.timeout = 240
    return c


def config_name() -> str:
    return os.environ.get("LIVE_CONFIG") or "M365 Lab"


def load_record() -> dict:
    if RECORD.exists():
        return json.loads(RECORD.read_text())
    return {"connector": CONNECTOR, "version": VERSION, "ops": [], "branches": []}


def save_record(record: dict) -> None:
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    RECORD.write_text(json.dumps(record, indent=2, sort_keys=False) + "\n")


def load_run_log() -> dict:
    path = run_log_path()
    if path.exists():
        return json.loads(path.read_text())
    return {"ops": [], "branches": []}


def save_run_log(log: dict) -> None:
    path = run_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(log, indent=2, default=str) + "\n")
