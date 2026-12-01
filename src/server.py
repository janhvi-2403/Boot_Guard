"""
BootGuard Interactive Dashboard Server.

Provides a lightweight, zero-dependency HTTP server that serves the modern
White & Blue management dashboard and processes live API requests to execute
on-disk security demonstrations, behavioural AI inference, and auto-rebaselining.
"""

import json
import os
import sys
import webbrowser
from http import HTTPStatus
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict, Optional

from src.core.capabilities import audit_host_capabilities
from src.core.demo_engine import LiveDemoEngine


class BootGuardRequestHandler(SimpleHTTPRequestHandler):
    """Handles static web assets and REST API endpoints for BootGuard."""

    demo_engine: Optional[LiveDemoEngine] = None

    def __init__(self, *args, directory: Optional[str] = None, **kwargs):
        if BootGuardRequestHandler.demo_engine is None:
            BootGuardRequestHandler.demo_engine = LiveDemoEngine()
        super().__init__(*args, directory=directory, **kwargs)

    def _send_json_response(self, data: Dict[str, Any], status: int = HTTPStatus.OK):
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(payload)

    def do_OPTIONS(self):
        """Handle CORS pre-flight requests."""
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        """Route GET requests to API endpoints or static assets."""
        parsed_path = self.path.split("?")[0].rstrip("/")

        if parsed_path == "/api/capabilities":
            caps = audit_host_capabilities()
            self._send_json_response(caps)
            return

        if parsed_path == "/api/status":
            self._send_json_response({
                "status": "ONLINE",
                "service": "BootGuard Security Intelligence Engine",
                "version": "1.0.0",
                "os": os.name,
                "platform": sys.platform
            })
            return

        # Serve static dashboard files
        super().do_GET()

    def do_POST(self):
        """Route POST requests to trigger live backend demo executions."""
        parsed_path = self.path.split("?")[0].rstrip("/")

        # Read JSON body safely
        content_length = int(self.headers.get("Content-Length", 0))
        body = b""
        if content_length > 0:
            body = self.rfile.read(content_length)

        try:
            req_data = json.loads(body.decode("utf-8")) if body else {}
        except json.JSONDecodeError:
            self._send_json_response({"error": "Malformed JSON payload"}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed_path == "/api/scenario":
            scenario_id = req_data.get("scenario", "clean")
            try:
                result = self.demo_engine.execute_scenario(scenario_id)
                self._send_json_response(result)
            except Exception as e:
                self._send_json_response({
                    "error": f"Scenario execution failed: {str(e)}",
                    "scenario": scenario_id
                }, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed_path == "/api/custom-action":
            try:
                res = self.demo_engine.execute_custom_action(req_data)
                self._send_json_response(res)
            except Exception as e:
                self._send_json_response({
                    "error": f"Custom action execution failed: {str(e)}"
                }, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed_path == "/api/rebaseline":
            try:
                res = self.demo_engine.auto_rebaseline()
                self._send_json_response(res)
            except Exception as e:
                self._send_json_response({
                    "error": f"Auto-rebaseline failed: {str(e)}"
                }, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self._send_json_response({"error": f"Endpoint not found: {self.path}"}, status=HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args):
        """Clean log output without spamming stdout."""
        sys.stderr.write(f"[HTTP] {self.address_string()} - {format % args}\n")


def create_server(host: str = "127.0.0.1", port: int = 8085, dashboard_dir: Optional[Path] = None) -> HTTPServer:
    """Create and return a configured HTTPServer instance."""
    if dashboard_dir is None:
        dashboard_dir = Path(__file__).resolve().parent.parent / "dashboard"

    class BoundHandler(BootGuardRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(dashboard_dir), **kwargs)

    server = HTTPServer((host, port), BoundHandler)
    return server
