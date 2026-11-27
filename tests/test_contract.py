"""Contract checks: info.json, the typed models, the mocks and the tests agree (the v2 bar)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from fsr_playbooks.connectors.contract import check_mock_results, load_operation_models

from mocks import ERROR_FIXTURES, MOCK_FIXTURES, load_mock
from tools import sdk_stubs

REPO = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-365-defender-v2"


def _info_ops() -> set[str]:
    return {o["operation"] for o in json.loads((REPO / "info.json").read_text())["operations"]}


def test_info_json_is_generated_from_the_models():
    result = subprocess.run([sys.executable, str(REPO / "scripts" / "gen_info.py"), "--check"],
                            cwd=REPO, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_every_operation_has_input_output_mock_and_a_test():
    from typed import OPERATION_MODELS
    ops_table = sdk_stubs.module("operations").operations
    test_text = "\n".join(p.read_text() for p in (REPO / "tests").glob("test_*.py"))
    assert _info_ops() == set(OPERATION_MODELS) == set(ops_table) == set(MOCK_FIXTURES)
    assert len(_info_ops()) == 26
    for op, pair in OPERATION_MODELS.items():
        assert isinstance(pair, tuple) and len(pair) == 2, op
        assert pair[0] is not None and pair[1] is not None, op
        assert op in test_text, op + " is not named by any test"


def test_fsrpb_contract_loads_inputs_and_outputs():
    specs = load_operation_models(REPO)
    assert set(specs) == _info_ops()
    for op, spec in specs.items():
        assert spec.input is not None and spec.output is not None, op


def test_every_mock_validates_through_its_output_model():
    specs = {CONNECTOR: load_operation_models(REPO)}
    doc = {"playbooks": [{"name": "contract", "steps": [
        {"type": "connector", "name": op, "connector": CONNECTOR, "operation": op,
         "mock_result": {"operation": op, "data": load_mock(op)}}
        for op in MOCK_FIXTURES]}]}
    violations, checked = check_mock_results(doc, specs)
    assert violations == []
    assert checked == len(MOCK_FIXTURES) == 26


def test_no_retired_surface_is_used():
    text = "".join((REPO / f).read_text() for f in ("constant.py", "operations.py", "machine_ops.py",
                                                    "http_layer.py"))
    assert "/api/advancedhunting" not in text.lower()
    assert "/beta/" not in text


def test_error_fixtures_cover_the_status_codes():
    statuses = {}
    for key in ERROR_FIXTURES:
        from mocks import load_error_fixture
        fixture = load_error_fixture(key)
        assert "_provenance" in fixture and "_status" in fixture, key
        statuses.setdefault(fixture["_status"], []).append(key)
    for status in (400, 401, 403, 404, 429):
        assert status in statuses, "no error fixture for HTTP {0}".format(status)
