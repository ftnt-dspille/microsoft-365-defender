"""Shipped fixtures are sanitised; error fixtures say whether they are live or synthetic."""
from __future__ import annotations

import re
from pathlib import Path

from mocks import ERROR_FIXTURES, MOCK_FIXTURES, SYNTHETIC_OPS, load_error_fixture

REPO = Path(__file__).resolve().parents[1]
TRACKED = list((REPO / "mocks").rglob("*.json"))
PLACEHOLDER_MACHINE = "0123456789abcdef0123456789abcdef01234567"


def test_no_identity_host_or_link_leaks_into_mocks():
    upn = re.compile(r"[A-Za-z0-9._%+-]+@(?!contoso\.example)[A-Za-z0-9.-]+\.[a-z]{2,}")
    ipv4 = re.compile(r"\b(?!192\.0\.2\.)(?:\d{1,3}\.){3}\d{1,3}\b")
    for path in TRACKED:
        text = path.read_text()
        assert not upn.search(text), path.name + " holds a non-placeholder address"
        assert not ipv4.search(text), path.name + " holds a non-documentation IPv4"
        assert "onmicrosoft" not in text.lower(), path.name
        assert "fortisoar-lab" not in text, path.name
        assert "blob.core.windows.net" not in text and "sig=" not in text, path.name + " holds a SAS link"
        assert "purge (approved" not in text, path.name


def test_timestamps_use_the_sample_day():
    stamp = re.compile(r"\d{4}-\d{2}-\d{2}T")
    for path in (REPO / "mocks" / "microsoft_365_defender").glob("*.json"):
        for found in stamp.findall(path.read_text()):
            assert found == "2026-01-15T", path.name


def test_machine_ids_are_placeholders():
    for path in (REPO / "mocks").rglob("*.json"):
        for raw in re.findall(r'"machineId": "([0-9a-fA-F]{40})"', path.read_text()):
            assert raw == PLACEHOLDER_MACHINE, path.name


def test_synthetic_ops_are_flagged_and_exist():
    assert set(SYNTHETIC_OPS) <= set(MOCK_FIXTURES)
    for op in SYNTHETIC_OPS:
        assert SYNTHETIC_OPS[op], op


def test_error_fixtures_declare_provenance_and_cover_the_codes():
    statuses = set()
    for key in ERROR_FIXTURES:
        fixture = load_error_fixture(key)
        assert fixture["_provenance"].startswith(("live", "synthetic")), key
        statuses.add(fixture["_status"])
    assert {400, 401, 403, 404, 429} <= statuses
    live = [k for k in ERROR_FIXTURES if load_error_fixture(k)["_provenance"].startswith("live")]
    assert {"defender-404-machine-not-found", "defender-403-no-ti-roles"} <= set(live)
