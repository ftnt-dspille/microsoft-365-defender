"""The sample playbooks: every connector step names a registered operation and its mock validates."""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from fsr_playbooks.connectors.contract import check_mock_results, load_operation_models

REPO = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-365-defender-v2"


def _doc():
    return yaml.safe_load((REPO / "playbooks" / "playbooks.yaml").read_text())


def _hand_written_playbooks():
    """Drop the generated per-operation samples ("<Label>: <Operation>"): live-only, no mock_result."""
    label = json.loads((REPO / "info.json").read_text())["label"]
    return [pb for pb in _doc()["playbooks"] if not pb["name"].startswith(label + ": ")]


def _connector_steps():
    for pb in _hand_written_playbooks():
        for step in pb["steps"]:
            if step.get("type") == "connector":
                yield pb["name"], step


def test_every_connector_step_names_a_registered_operation_with_a_mock():
    specs = load_operation_models(REPO)
    steps = [s for _n, s in _connector_steps() if s["connector"] == CONNECTOR]
    assert steps
    for step in steps:
        assert step["operation"] in specs, step["operation"]
        assert "mock_result" in step, step["name"] + " has no mock_result"


def test_connector_step_mocks_validate_against_their_output_models():
    specs = {CONNECTOR: load_operation_models(REPO)}
    # Steps on other connectors (the Graph dev fork the Scenario A/C playbooks call) are not this package's contract.
    doc = {"playbooks": [{"name": pb["name"], "steps": [
        s for s in pb["steps"] if s.get("connector", CONNECTOR) == CONNECTOR]} for pb in _hand_written_playbooks()]}
    violations, checked = check_mock_results(doc, specs)
    assert violations == []
    assert checked >= 1


def test_playbooks_json_names_every_operation_in_the_yaml():
    built = json.loads((REPO / "playbooks" / "playbooks.json").read_text())
    text = json.dumps(built)
    for _name, step in _connector_steps():
        if step["connector"] == CONNECTOR:
            assert step["operation"] in text, step["operation"]
