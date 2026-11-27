"""Release metadata is coherent and the sources hold no en or em dashes (FortiSOAR loads them as latin-1)."""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_info_version_has_release_notes_and_is_the_newest():
    version = json.loads((REPO / "info.json").read_text())["version"]
    sections = re.findall(r"^## (\d+\.\d+\.\d+)\s*$", (REPO / "release_notes.md").read_text(), re.M)
    assert sections and sections[0] == version
    assert version == max(sections, key=lambda v: tuple(int(p) for p in v.split(".")))


def test_no_dashes_that_break_latin1_loading():
    banned = (chr(0x2013), chr(0x2014))
    for rel in ("operations.py", "machine_ops.py", "http_layer.py", "constant.py", "microsoft_api_auth.py",
                "connector.py", "info.json"):
        text = (REPO / rel).read_text(encoding="utf-8")
        assert not any(ch in text for ch in banned), rel
