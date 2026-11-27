"""Shared fixtures. ``db_path`` is the fsrpb reference DB the compiler reads."""
from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def db_path() -> Path:
    raw = os.environ.get("FSRPB_DB")
    if not raw:
        pytest.skip("set FSRPB_DB to the fsrpb reference database (fsr_reference.db)")
    path = Path(raw).expanduser()
    if not path.is_file():
        pytest.skip(f"FSRPB_DB does not point at a file: {path}")
    return path
