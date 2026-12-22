"""Run the PFA SOAR service: `python -m soar serve` (in the pfa-soar container, see config/siem/docker-compose.yml).

Environment (from .env through Docker Compose; never in a file of the repository):
  SOAR_INDEXER_PASSWORD, SOAR_WAZUH_API_PASSWORD, MINIO_SOAR_ACCESS_KEY, MINIO_SOAR_SECRET_KEY, SOAR_ADMIN_TOKEN
Paths: settings /config/soar.json, CA /certs/root-ca.pem, state /data (cases, audit log).

HTTP API on :8090 (published on 127.0.0.1 only):
  GET  /health                 GET /cases            GET /cases/<id>          GET /audit/verify
  POST /actions/<id>/approve | /reject | /rollback   {"token", "analyst", "reason"}   (one-time tokens from the e-mail)
  POST /cases/<id>/close       {"analyst", "reason"}                                  (post-incident)
  POST /admin/actions          {"enabled", "analyst"} + header X-Admin-Token          (kill switch)
"""
from __future__ import annotations

import importlib
import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from soar.connectors import Indexer, Mail, MinIO, WazuhAPI
from soar.core import Audit, Engine, Store

DATA = Path(os.environ.get("SOAR_DATA", "/data"))
CONFIG = Path(os.environ.get("SOAR_CONFIG", "/config/soar.json"))
CA = os.environ.get("SOAR_CA", "/certs/root-ca.pem")


def build() -> Engine:
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    env = lambda k: os.environ[k]  # noqa: E731 - a missing secret stops the service at start
    ep = cfg["endpoints"]
    conn = SimpleNamespace(indexer=Indexer(ep["indexer"], "pfa-soar", env("SOAR_INDEXER_PASSWORD"), CA),
                           wazuh=WazuhAPI(ep["wazuh_api"], "pfa-soar", env("SOAR_WAZUH_API_PASSWORD"), CA),
                           minio=MinIO(ep["minio"], env("MINIO_SOAR_ACCESS_KEY"), env("MINIO_SOAR_SECRET_KEY")))
    n = cfg["notification"]
    mail = Mail(n["smtp_host"], n["smtp_port"], n["from"], n["to"])
    playbooks = {pid: importlib.import_module(p["module"]) for pid, p in cfg["playbooks"].items()}
    DATA.mkdir(parents=True, exist_ok=True)
    return Engine(cfg, Store(str(DATA / "soar.db")), Audit(DATA / "audit.jsonl"), conn, playbooks, mail)


def poller(engine: Engine) -> None:
    while True:
        try:
            engine.poll_once()
        except Exception as exc:  # noqa: BLE001 - the SIEM may be restarting: log and retry
            engine.audit.log("poll_failed", error=f"{type(exc).__name__}: {str(exc)[:200]}")
        time.sleep(engine.cfg["poll_seconds"])


def handler(engine: Engine):
    class H(BaseHTTPRequestHandler):
        def _send(self, code: int, obj) -> None:
            raw = json.dumps(obj, default=str, indent=1).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 16384:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                return self._send(200, {"ok": True, "actions_enabled": engine.store.get_state("actions_enabled") == "1",
                                        "checkpoint": engine.store.get_state("checkpoint")})
            if self.path == "/cases":
                rows = engine.store.q("SELECT id, playbook, title, severity, status, target FROM cases ORDER BY created DESC LIMIT 100")
                return self._send(200, [dict(zip(("id", "playbook", "title", "severity", "status", "target"), r)) for r in rows])
            m = re.fullmatch(r"/cases/(PFA-\d{8}-\d{4})", self.path)
            if m:
                c = engine.store.case(m.group(1))
                return self._send(200 if c else 404, c or {"error": "not found"})
            if self.path == "/audit/verify":
                ok, detail = Audit.verify(engine.audit.path)
                return self._send(200, {"intact": ok, "detail": detail})
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self._body()
                m = re.fullmatch(r"/actions/(A-[0-9a-f]{8})/(approve|reject|rollback)", self.path)
                if m:
                    fn = getattr(engine, m.group(2))
                    return self._send(200, fn(m.group(1), body.get("token", ""), body.get("analyst", ""), body.get("reason", "")))
                c = re.fullmatch(r"/cases/(PFA-\d{8}-\d{4})/close", self.path)
                if c:
                    return self._send(200, engine.close(c.group(1), str(body.get("analyst", "")), str(body.get("reason", ""))))
                if self.path == "/admin/actions":
                    if not secrets.compare_digest(self.headers.get("X-Admin-Token", ""), os.environ["SOAR_ADMIN_TOKEN"]):
                        engine.audit.log("kill_switch_refused", actor=str(body.get("analyst")))
                        return self._send(403, {"error": "admin token required"})
                    return self._send(200, engine.set_actions_enabled(bool(body.get("enabled")), str(body.get("analyst") or "unknown")))
                self._send(404, {"error": "not found"})
            except PermissionError as exc:
                self._send(403, {"error": str(exc)})
            except (ValueError, KeyError) as exc:
                self._send(400, {"error": str(exc)})

        def log_message(self, *_a) -> None:
            return

    return H


def main() -> int:
    if sys.argv[1:] != ["serve"]:
        print(__doc__)
        return 2
    engine = build()
    engine.audit.log("service_started", actions_enabled=engine.store.get_state("actions_enabled") == "1")
    threading.Thread(target=poller, args=(engine,), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8090), handler(engine)).serve_forever()  # published on 127.0.0.1 only
    return 0


if __name__ == "__main__":
    sys.exit(main())
