"""Defender's indicator service wraps the upstream error body in base64; it must read as text."""
import base64
import json

from tools import sdk_stubs

sdk_stubs.install()
_decode_wrapped_error = sdk_stubs.module("http_layer")._decode_wrapped_error


def test_base64_wrapped_upstream_error_is_decoded():
    inner = {"error": {"code": "InvalidInput", "message": "GenerateAlert has to be turned on for Audit action"}}
    blob = base64.b64encode(json.dumps(inner).encode()).decode()
    got = _decode_wrapped_error("Unsuccessful response from https://example.invalid/Upsert/S2S: " + blob)
    assert got.endswith("GenerateAlert has to be turned on for Audit action (InvalidInput)")
    assert "eyJ" not in got


def test_plain_message_is_unchanged():
    assert _decode_wrapped_error("Machine not found") == "Machine not found"
