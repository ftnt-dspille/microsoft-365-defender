"""Offline test fixtures: SDK stubs, the fake identity platform and Defender/Graph surfaces, the connector."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from tools import sdk_stubs  # noqa: E402

import fake_mde  # noqa: E402

ConnectorError = sdk_stubs.ConnectorError
GOOD = fake_mde.GOOD_SECRET


@pytest.fixture
def fake(monkeypatch):
    import requests

    auth = sdk_stubs.module("microsoft_api_auth")
    monkeypatch.setattr(auth, "request", lambda method, url, **kw: fake_mde.STATE.token_request(method, url, **kw))
    monkeypatch.setattr(requests.Session, "request",
                        lambda self, method, url, **kw: fake_mde.STATE.request(method, url, **kw))
    fake_mde.STATE.reset()
    sdk_stubs.module("http_layer")._TOKENS.clear()
    yield fake_mde.STATE
    fake_mde.STATE.reset()


@pytest.fixture
def config():
    return {"auth_type": "Without a User - Application Permission",
            "resource": "https://api.security.microsoft.com",
            "tenant_id": fake_mde.TENANT,
            "client_id": "00000000-0000-0000-0000-0000000000aa",
            "client_secret": GOOD, "verify_ssl": True, "config_id": "cfg-test"}


@pytest.fixture
def connector_info():
    return {"connector_name": "microsoft-365-defender-v2", "connector_version": "3.0.0", "config_id": "cfg-test"}


@pytest.fixture
def ops():
    return sdk_stubs.module("operations")


@pytest.fixture
def http():
    return sdk_stubs.module("http_layer")


@pytest.fixture
def no_sleep(monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(sdk_stubs.module("http_layer"), "sleep", lambda s: slept.append(s))
    return slept
