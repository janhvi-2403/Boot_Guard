"""Unit tests for BootGuard REST API & Dashboard Server (In-Memory Handler)."""

import io
import json
from http import HTTPStatus
from unittest.mock import MagicMock

from src.core.demo_engine import LiveDemoEngine
from src.server import BootGuardRequestHandler


def create_mock_handler(method: str, path: str, body: bytes = b"", headers: dict = None) -> BootGuardRequestHandler:
    """Create a mock BootGuardRequestHandler with in-memory streams to avoid socket restrictions."""
    handler = BootGuardRequestHandler.__new__(BootGuardRequestHandler)
    handler.command = method
    handler.path = path
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    hdrs = {"Content-Length": str(len(body)), "Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    handler.headers = hdrs
    handler.request_version = "HTTP/1.1"
    handler.close_connection = True

    # Mock send_response, send_header, end_headers
    handler.status_code = None
    handler.response_headers = {}

    def mock_send_response(code, message=None):
        handler.status_code = code

    def mock_send_header(keyword, value):
        handler.response_headers[keyword] = value

    def mock_end_headers():
        pass

    handler.send_response = mock_send_response
    handler.send_header = mock_send_header
    handler.end_headers = mock_end_headers

    # Ensure demo engine is initialized
    if BootGuardRequestHandler.demo_engine is None:
        BootGuardRequestHandler.demo_engine = LiveDemoEngine()

    return handler


def test_api_status_endpoint():
    handler = create_mock_handler("GET", "/api/status")
    handler.do_GET()

    assert handler.status_code == HTTPStatus.OK
    assert handler.response_headers.get("Content-Type") == "application/json; charset=utf-8"

    body = json.loads(handler.wfile.getvalue().decode("utf-8"))
    assert body["status"] == "ONLINE"
    assert "version" in body


def test_api_capabilities_endpoint():
    handler = create_mock_handler("GET", "/api/capabilities")
    handler.do_GET()

    assert handler.status_code == HTTPStatus.OK
    body = json.loads(handler.wfile.getvalue().decode("utf-8"))
    assert "tpm" in body
    assert "secure_boot" in body
    assert "ima" in body


def test_api_execute_scenario_clean():
    req_body = json.dumps({"scenario": "clean"}).encode("utf-8")
    handler = create_mock_handler("POST", "/api/scenario", body=req_body)
    handler.do_POST()

    assert handler.status_code == HTTPStatus.OK
    body = json.loads(handler.wfile.getvalue().decode("utf-8"))
    assert body["scenario"] == "clean"
    assert body["trust_score"] == 100
    assert body["status"] == "TRUSTED"
    assert "findings" in body
    assert "timeline" in body
    assert "ai_evaluation" in body


def test_api_execute_scenario_kernel_tamper():
    req_body = json.dumps({"scenario": "kernel_tamper"}).encode("utf-8")
    handler = create_mock_handler("POST", "/api/scenario", body=req_body)
    handler.do_POST()

    assert handler.status_code == HTTPStatus.OK
    body = json.loads(handler.wfile.getvalue().decode("utf-8"))
    assert body["scenario"] == "kernel_tamper"
    assert body["trust_score"] <= 60
    assert body["status"] == "INVESTIGATION_REQUIRED"
    assert body["ai_evaluation"]["anomaly_probability_pct"] >= 70.0


def test_api_auto_rebaseline():
    handler = create_mock_handler("POST", "/api/rebaseline", body=b"{}")
    handler.do_POST()

    assert handler.status_code == HTTPStatus.OK
    body = json.loads(handler.wfile.getvalue().decode("utf-8"))
    assert body["success"] is True
