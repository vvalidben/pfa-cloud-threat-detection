"""Local fixture provider for the threat-intelligence pipeline test (Sprint 9).

Serves the SYNTHETIC responses of fixtures/abuseipdb-responses.json at /api/v2/check, like
AbuseIPDB APIv2 (Key header required, rate-limit headers, error bodies), on 127.0.0.1 only.
It runs inside the Wazuh manager container during `python scripts/test_threat_intel.py e2e`
(the adapter then labels every result 'abuseipdb-fixture'). GET /__stats returns the number of
requests per IP, so the test can prove which lookups were cached or never sent.

    python3 stub_abuseipdb.py <responses.json> [port]
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATS: dict[str, int] = {}
LOCK = threading.Lock()


def render(entry: dict, now: float) -> tuple[int, dict, bytes]:
    """Fill the time placeholders of one fixture entry and return (status, headers, body)."""
    recent = dt.datetime.fromtimestamp(now - 86400, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    headers = {k: (str(int(now) + 120) if v == "@reset" else v) for k, v in entry.get("headers", {}).items()}
    body = entry["body"]
    if isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = json.dumps(body).replace('"@recent"', json.dumps(recent)).encode("utf-8")
    return entry["status"], headers, raw


def make_handler(responses: dict):
    default = {"status": 200, "headers": {}, "body": {"data": {"abuseConfidenceScore": 0, "totalReports": 0, "numDistinctUsers": 0,
                                                               "isWhitelisted": False, "lastReportedAt": None}}}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, headers: dict, raw: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/__stats":
                with LOCK:
                    self._send(200, {}, json.dumps(STATS).encode())
                return
            if url.path != "/api/v2/check":
                self._send(404, {}, b'{"errors":[{"detail":"not found","status":404}]}')
                return
            if not self.headers.get("Key"):
                self._send(401, {}, b'{"errors":[{"detail":"Authentication failed (fixture): no Key header.","status":401}]}')
                return
            ip = urllib.parse.parse_qs(url.query).get("ipAddress", [""])[0]
            with LOCK:
                STATS[ip] = STATS.get(ip, 0) + 1
            self._send(*render(responses.get(ip, default), time.time()))

        def log_message(self, *_args) -> None:  # quiet
            return

    return Handler


def main() -> None:
    responses = json.load(open(sys.argv[1], encoding="utf-8"))["responses"]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18089
    ThreadingHTTPServer(("127.0.0.1", port), make_handler(responses)).serve_forever()


if __name__ == "__main__":
    main()
