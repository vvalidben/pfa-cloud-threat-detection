#!/usr/bin/env python3
"""PFA SOC console: one local web page showing the live state of the whole platform.

    python scripts/soc_console.py              # http://127.0.0.1:8099 (refreshes every 30 s)
    python scripts/soc_console.py --port 8100

What it shows: SIEM containers, indexer and agents; freshness of every log source; the latest
medium/high alerts; SOAR cases, kill switch and audit chain; the latest notification e-mails;
and the results of every test campaign in reports/*.csv.

Read-only by design: the console sends only GET/search requests (indexer as the read-only
`pfa-viewer`, the manager API as `wazuh-wui` like `siem.py health`, the SOAR and Mailpit on
loopback). It never approves, rolls back or changes anything, and never sends a secret to the
browser. Bound to 127.0.0.1 only; requests with another Host header are refused (DNS rebinding).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import importlib.util
import json
import ssl
import subprocess
import threading
import time
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("siem", ROOT / "scripts" / "siem.py")
siem = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(siem)

SOAR = "http://127.0.0.1:8090"
MAILPIT = "http://127.0.0.1:8025"
DASHBOARD = "https://127.0.0.1:8443"
REPORTS = {  # file -> (label, result column)
    "end-to-end-results.csv": ("End-to-end integration (Sprint 12)", "result"),
    "playbook-test-results.csv": ("Response playbooks, live (Sprint 11)", "result"),
    "attack-test-results.csv": ("Attack simulation (Sprint 10)", "result"),
    "threat-intel-test-results.csv": ("Threat intelligence (Sprint 9)", "verdict"),
    "detection-test-results.csv": ("Detection lifecycle (Sprints 7-8)", "verdict"),
}
CACHE_SECONDS = 15


def _get_json(url: str, timeout: float = 8):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)


def _safe(fn, default):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - one component down must not break the page
        return default if default is not None else {"error": f"{type(exc).__name__}: {str(exc)[:120]}"}


# --------------------------------------------------------------------------- collectors
def platform(env: dict) -> dict:
    checks, agents = [], []
    ps = subprocess.run(siem.COMPOSE + ["ps", "--all", "--format", "json"], capture_output=True, text=True,
                        encoding="utf-8", errors="replace").stdout
    states = {}
    for line in ps.splitlines():
        if line.strip():
            item = json.loads(line)
            states[item["Service"]] = item["State"]
    for svc in ("wazuh.manager", "wazuh.indexer", "wazuh.dashboard", "pfa-soar", "mailpit"):
        if svc in states or svc.startswith("wazuh"):
            checks.append({"name": f"container {svc}", "state": "PASS" if states.get(svc) == "running" else "FAIL",
                           "detail": states.get(svc, "absent")})
    viewer = ("pfa-viewer", env["WAZUH_VIEWER_PASSWORD"])
    try:
        status, body = siem.http("GET", f"{siem.INDEXER}/_cluster/health", *viewer, timeout=8)
        color = body.get("status") if isinstance(body, dict) else None
        checks.append({"name": "indexer cluster", "state": {"green": "PASS", "yellow": "WARN"}.get(color, "FAIL"),
                       "detail": f"HTTP {status} {color}"})
    except (OSError, ssl.SSLError) as exc:
        checks.append({"name": "indexer cluster", "state": "FAIL", "detail": str(exc)[:100]})
    token = _safe(lambda: siem.manager_token(env), "")
    checks.append({"name": "manager API", "state": "PASS" if token else "FAIL", "detail": "TLS, token issued" if token else "no token"})
    if token:
        _, body = siem.http("GET", f"{siem.MANAGER_API}/agents?select=name,status,ip,lastKeepAlive,version&limit=50", "", "",
                            token=token, timeout=8)
        for a in (body.get("data", {}).get("affected_items", []) if isinstance(body, dict) else []):
            if a.get("name") != "wazuh.manager":
                agents.append({"name": a["name"], "id": a.get("id"), "status": a.get("status"), "ip": a.get("ip"),
                               "keepalive": a.get("lastKeepAlive"), "version": a.get("version")})
    return {"checks": checks, "agents": agents}


def sources(env: dict) -> list[dict]:
    viewer = ("pfa-viewer", env["WAZUH_VIEWER_PASSWORD"])
    aggs = {label: {"filter": {"term": {"rule.groups": group}}, "aggs": {"last": {"max": {"field": "timestamp"}}}}
            for label, (group, _) in siem.SOURCES.items()}
    _, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *viewer, timeout=10,
                        body={"size": 0, "query": {"range": {"timestamp": {"gte": "now-7d"}}}, "aggs": aggs})
    out = []
    for label in siem.SOURCES:
        b = body.get("aggregations", {}).get(label, {}) if isinstance(body, dict) else {}
        last = b.get("last", {}).get("value_as_string")
        age = (time.time() - dt.datetime.fromisoformat(last.replace("Z", "+00:00")).timestamp()) if last else None
        out.append({"source": label, "last": last, "count7d": b.get("doc_count", 0), "age_s": age,
                    "state": "PASS" if age is not None and age < 86400 else "WARN"})
    return out


def alerts(env: dict) -> dict:
    viewer = ("pfa-viewer", env["WAZUH_VIEWER_PASSWORD"])
    q = {"size": 25, "sort": [{"timestamp": "desc"}],
         "_source": ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description", "rule.mitre.id"],
         "query": {"bool": {"filter": [{"range": {"rule.level": {"gte": 7}}}, {"range": {"timestamp": {"gte": "now-24h"}}}]}},
         "aggs": {"lv": {"range": {"field": "rule.level", "ranges": [{"key": "low", "to": 7}, {"key": "medium", "from": 7, "to": 12},
                                                                    {"key": "high", "from": 12}]}}}}
    q_all = {"size": 0, "query": {"range": {"timestamp": {"gte": "now-24h"}}}, "aggs": q["aggs"]}
    _, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *viewer, body=q_all, timeout=10)
    counts = {b["key"]: b["doc_count"] for b in body.get("aggregations", {}).get("lv", {}).get("buckets", [])} if isinstance(body, dict) else {}
    q.pop("aggs")
    _, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *viewer, body=q, timeout=10)
    latest = []
    for h in (body.get("hits", {}).get("hits", []) if isinstance(body, dict) else []):
        s = h["_source"]
        latest.append({"ts": s.get("timestamp"), "agent": s.get("agent", {}).get("name"), "rule": s.get("rule", {}).get("id"),
                       "level": s.get("rule", {}).get("level"), "description": s.get("rule", {}).get("description"),
                       "mitre": (s.get("rule", {}).get("mitre") or {}).get("id")})
    return {"counts": counts, "latest": latest}


def soar() -> dict:
    health = _get_json(f"{SOAR}/health")
    cases = _get_json(f"{SOAR}/cases")
    audit = _safe(lambda: _get_json(f"{SOAR}/audit/verify", timeout=20), None)
    return {"ok": health.get("ok"), "actions_enabled": health.get("actions_enabled"), "cases": cases, "audit": audit}


def mail() -> list[dict]:
    msgs = _get_json(f"{MAILPIT}/api/v1/messages?limit=15").get("messages", [])
    return [{"created": m.get("Created"), "subject": m.get("Subject"),
             "kind": "SIEM monitor" if m.get("Subject", "").startswith("[PFA SOC]") else
                     ("SOAR" if m.get("Subject", "").startswith("[PFA SOAR]") else "other")} for m in msgs]


def tests() -> list[dict]:
    out = []
    for name, (label, col) in REPORTS.items():
        path = ROOT / "reports" / name
        if not path.exists():
            continue
        rows = list(csv.DictReader(path.open(encoding="utf-8")))
        counts = Counter((r.get(col) or "").strip() or "(blank)" for r in rows)
        runs = sorted({r.get("run_utc", "") for r in rows if r.get("run_utc")})
        item = {"report": name, "label": label, "total": len(rows), "counts": dict(counts.most_common()),
                "last_run": runs[-1] if runs else None}
        if name == "end-to-end-results.csv":
            by_mode: dict[str, Counter] = {}
            for r in rows:
                by_mode.setdefault(r["mode"], Counter())[r["result"]] += 1
            item["by_mode"] = {m: dict(c) for m, c in by_mode.items()}
            item["not_pass"] = [{"mode": r["mode"], "test": r["test"], "stage": r["stage"], "result": r["result"],
                                 "evidence": r["evidence"][:160]} for r in rows if r["result"] != "PASS"]
        out.append(item)
    return out


# --------------------------------------------------------------------------- cache
_lock = threading.Lock()
_cache: dict = {"at": 0.0, "data": None}


def status() -> dict:
    with _lock:
        if _cache["data"] is None or time.time() - _cache["at"] > CACHE_SECONDS:
            env = siem.load_env()
            started = time.time()
            data = {
                "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "platform": _safe(lambda: platform(env), None),
                "sources": _safe(lambda: sources(env), []),
                "alerts": _safe(lambda: alerts(env), None),
                "soar": _safe(soar, None),
                "mail": _safe(mail, []),
                "tests": _safe(tests, []),
                "links": {"dashboard": DASHBOARD, "mailpit": MAILPIT},
            }
            data["collect_s"] = round(time.time() - started, 1)
            _cache.update(at=time.time(), data=data)
        return _cache["data"]


# --------------------------------------------------------------------------- web
class Handler(BaseHTTPRequestHandler):
    server_version = "pfa-soc-console"
    allowed_hosts: set[str] = set()

    def log_message(self, *_):  # keep the terminal quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
                         "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if self.headers.get("Host", "") not in self.allowed_hosts:
            return self._send(421, b"misdirected request", "text/plain")
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        if path == "/app.css":
            return self._send(200, CSS.encode(), "text/css; charset=utf-8")
        if path == "/app.js":
            return self._send(200, JS.encode(), "text/javascript; charset=utf-8")
        if path == "/api/status":
            return self._send(200, json.dumps(status(), default=str).encode(), "application/json")
        return self._send(404, b"not found", "text/plain")


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PFA SOC Console</title><link rel="icon" href="data:,"><link rel="stylesheet" href="/app.css"></head>
<body>
<header class="top">
  <div class="brand"><span class="logo">&#9670;</span><div><h1>PFA SOC Console</h1>
  <p class="sub">Cloud threat detection platform &middot; live, read-only</p></div></div>
  <div class="top-right">
    <span id="overall" class="pill">loading</span>
    <span id="killswitch" class="pill"></span>
    <a id="lnk-dash" class="btn" target="_blank" rel="noopener">Wazuh dashboard</a>
    <a id="lnk-mail" class="btn" target="_blank" rel="noopener">Mailpit</a>
  </div>
</header>
<main>
  <section class="kpis">
    <div class="kpi"><span class="k-label">Alerts, last 24 h</span><span id="k-total" class="k-val">&ndash;</span><span id="k-total-sub" class="k-sub"></span></div>
    <div class="kpi"><span class="k-label">High severity (level 12+)</span><span id="k-high" class="k-val">&ndash;</span><span class="k-sub">last 24 h</span></div>
    <div class="kpi"><span class="k-label">Open SOAR cases</span><span id="k-cases" class="k-val">&ndash;</span><span id="k-cases-sub" class="k-sub"></span></div>
    <div class="kpi"><span class="k-label">Agents active</span><span id="k-agents" class="k-val">&ndash;</span><span id="k-agents-sub" class="k-sub"></span></div>
    <div class="kpi"><span class="k-label">Log sources fresh (24 h)</span><span id="k-src" class="k-val">&ndash;</span><span id="k-src-sub" class="k-sub"></span></div>
  </section>

  <div class="grid">
    <section class="card"><h2>Platform health</h2><ul id="checks" class="checks"></ul>
      <h3>Agents</h3><table><thead><tr><th>Agent</th><th>IP</th><th>Status</th><th>Last keep-alive</th></tr></thead><tbody id="agents"></tbody></table></section>
    <section class="card"><h2>Log sources</h2>
      <table><thead><tr><th>Source</th><th>Last event</th><th class="num">Events 7 d</th><th></th></tr></thead><tbody id="sources"></tbody></table></section>
  </div>

  <section class="card wide"><h2>Latest medium and high alerts <span class="muted">(level 7+, last 24 h)</span></h2>
    <div class="scroll"><table><thead><tr><th>Time (UTC)</th><th>Agent</th><th>Rule</th><th>Level</th><th>Description</th><th>ATT&amp;CK</th></tr></thead><tbody id="alerts"></tbody></table></div></section>

  <div class="grid">
    <section class="card"><h2>SOAR cases</h2><p id="audit" class="note"></p>
      <div class="scroll short"><table><thead><tr><th>Case</th><th>Playbook</th><th>Title</th><th>Status</th></tr></thead><tbody id="cases"></tbody></table></div></section>
    <section class="card"><h2>Notifications</h2>
      <div class="scroll short"><table><thead><tr><th>Time (UTC)</th><th>From</th><th>Subject</th></tr></thead><tbody id="mail"></tbody></table></div></section>
  </div>

  <section class="card wide"><h2>Test evidence <span class="muted">(reports/*.csv)</span></h2>
    <div id="tests" class="tests"></div>
    <h3>End-to-end stages not passing</h3><div class="scroll short"><table><thead><tr><th>Mode</th><th>Test</th><th>Stage</th><th>Result</th><th>Evidence</th></tr></thead><tbody id="notpass"></tbody></table></div></section>
</main>
<footer><span id="updated">&nbsp;</span></footer>
<script src="/app.js"></script>
</body></html>
"""

CSS = """
:root{--bg:#f5f6f8;--card:#fff;--ink:#1b2430;--muted:#667085;--line:#e4e7ec;--accent:#2f6fde;
--pass:#1a7f4b;--pass-bg:#e6f4ec;--warn:#a15c00;--warn-bg:#fff4e0;--fail:#b42318;--fail-bg:#fdecea;--chip:#eef2f7}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#171e28;--ink:#e6eaf0;--muted:#98a2b3;--line:#273142;
--accent:#6ea0ff;--pass:#4cc38a;--pass-bg:#12301f;--warn:#f0b357;--warn-bg:#35270f;--fail:#ff7b72;--fail-bg:#3a1714;--chip:#212b38}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.top{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:16px 24px;
background:var(--card);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:2}
.brand{display:flex;gap:12px;align-items:center}.logo{font-size:26px;color:var(--accent)}
h1{font-size:18px;margin:0}.sub{margin:0;color:var(--muted);font-size:12px}
.top-right{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.btn{border:1px solid var(--line);border-radius:8px;padding:6px 10px;color:var(--ink);text-decoration:none;font-size:13px}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.pill{border-radius:999px;padding:4px 10px;font-weight:600;font-size:12px;background:var(--chip)}
.PASS{color:var(--pass);background:var(--pass-bg)}.WARN{color:var(--warn);background:var(--warn-bg)}
.FAIL{color:var(--fail);background:var(--fail-bg)}.INFO{color:var(--muted);background:var(--chip)}
main{padding:20px 24px;max-width:1500px;margin:0 auto}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;display:flex;flex-direction:column}
.k-label{color:var(--muted);font-size:12px}.k-val{font-size:30px;font-weight:700;font-variant-numeric:tabular-nums}
.k-sub{color:var(--muted);font-size:12px;min-height:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:16px;margin-bottom:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;min-width:0}
.card.wide{margin-bottom:16px}
h2{font-size:15px;margin:0 0 12px}h3{font-size:13px;margin:16px 0 8px;color:var(--muted)}
.muted{color:var(--muted);font-weight:400;font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--muted);font-weight:600;font-size:12px;border-bottom:1px solid var(--line);padding:6px 8px;
position:sticky;top:0;background:var(--card)}
td{border-bottom:1px solid var(--line);padding:6px 8px;vertical-align:top}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.mono{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:12px}
td .mono,td .pill{white-space:nowrap}
.scroll{max-height:440px;overflow:auto}.scroll.short{max-height:330px}
.checks{list-style:none;margin:0;padding:0;display:grid;gap:6px}
.checks li{display:flex;gap:10px;align-items:center}.checks .detail{color:var(--muted);font-size:12px;margin-left:auto;text-align:right}
.dot{width:9px;height:9px;border-radius:50%;flex:none;background:var(--muted)}
.dot.PASS{background:var(--pass)}.dot.WARN{background:var(--warn)}.dot.FAIL{background:var(--fail)}
.lvl{display:inline-block;min-width:26px;text-align:center;border-radius:6px;padding:1px 6px;font-weight:600}
.note{margin:0 0 10px;color:var(--muted);font-size:12px}
.tests{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
.test{border:1px solid var(--line);border-radius:10px;padding:12px}
.test .t-label{font-weight:600;font-size:13px}.test .t-meta{color:var(--muted);font-size:12px;margin:2px 0 8px}
.bar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--chip);margin-bottom:8px}
.bar span{display:block}.bar .PASS{background:var(--pass)}.bar .FAIL{background:var(--fail)}.bar .WARN{background:var(--warn)}.bar .INFO{background:var(--muted)}
.chips{display:flex;flex-wrap:wrap;gap:6px}.chip{border-radius:6px;padding:2px 8px;font-size:12px;font-weight:600}
footer{color:var(--muted);font-size:12px;text-align:center;padding:8px 0 24px}
@media (max-width:640px){.top,main{padding-left:16px;padding-right:16px}.grid{grid-template-columns:1fr}}
"""

JS = r"""
const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = String(text); return e; };
const row = cells => { const tr = el('tr'); cells.forEach(c => tr.appendChild(c instanceof Node ? (c.tagName === 'TD' ? c : wrap(c)) : el('td', '', c))); return tr; };
const wrap = n => { const td = el('td'); td.appendChild(n); return td; };
const fill = (id, rows, empty, cols) => { const tb = $(id); tb.replaceChildren(); if (!rows.length) { const td = el('td', 'muted', empty); td.colSpan = cols; const tr = el('tr'); tr.appendChild(td); tb.appendChild(tr); } rows.forEach(r => tb.appendChild(r)); };
const verdictClass = v => { v = String(v || '').toUpperCase(); if (v.startsWith('PASS') || v === 'DETECTED' || v === 'OK' || v === 'VERIFIED' || v === 'NO ALERT') return 'PASS'; if (v.startsWith('FAIL') || v === 'MISSED' || v === 'ERROR' || v === 'FALSE POSITIVE') return 'FAIL'; if (v.includes('NOT VERIFIED') || v.startsWith('WARN') || v === 'SKIP' || v === 'REVIEW' || v === 'NOT RUN') return 'WARN'; return 'INFO'; };
const pill = (text, cls) => el('span', 'pill ' + cls, text);
const ago = s => { if (s === null || s === undefined) return 'never'; s = Math.max(0, s); if (s < 90) return Math.round(s) + ' s ago'; if (s < 5400) return Math.round(s / 60) + ' min ago'; if (s < 172800) return Math.round(s / 3600) + ' h ago'; return Math.round(s / 86400) + ' d ago'; };
const since = iso => iso ? (Date.now() - Date.parse(iso)) / 1000 : null;
const short = iso => iso ? String(iso).replace('T', ' ').replace(/\.\d+/, '').replace(/[+]0000|Z$/, '') : '';
const lvlClass = l => l >= 12 ? 'FAIL' : l >= 7 ? 'WARN' : 'INFO';

function render(d) {
  $('lnk-dash').href = d.links.dashboard; $('lnk-mail').href = d.links.mailpit;
  const p = d.platform || {}, checks = p.checks || [], agents = p.agents || [];
  // health
  $('checks').replaceChildren(...checks.map(c => { const li = el('li'); li.append(el('span', 'dot ' + c.state), el('span', '', c.name), el('span', 'detail', c.detail)); return li; }));
  if (p.error) $('checks').appendChild(el('li', 'FAIL', p.error));
  fill('agents', agents.map(a => row([el('span', '', a.name + ' (' + a.id + ')'), el('span', 'mono', a.ip), pill(a.status, a.status === 'active' ? 'PASS' : 'FAIL'), ago(since(a.keepalive))])), 'no agents', 4);
  const active = agents.filter(a => a.status === 'active').length;
  $('k-agents').textContent = agents.length ? active + ' / ' + agents.length : '–';
  $('k-agents-sub').textContent = agents.filter(a => a.status !== 'active').map(a => a.name + ' ' + a.status).join(', ');
  // sources
  const src = d.sources || [];
  fill('sources', src.map(s => row([s.source, el('span', '', s.last ? ago(s.age_s) : 'no event in 7 d'), el('td', 'num', s.count7d.toLocaleString()), pill(s.state === 'PASS' ? 'fresh' : 'quiet', s.state)])), 'unavailable', 4);
  const fresh = src.filter(s => s.state === 'PASS').length;
  $('k-src').textContent = src.length ? fresh + ' / ' + src.length : '–';
  $('k-src-sub').textContent = src.filter(s => s.state !== 'PASS').map(s => s.source.split(' ')[0]).join(', ') ? 'quiet: ' + src.filter(s => s.state !== 'PASS').map(s => s.source.split(' ')[0]).join(', ') : '';
  // alerts
  const al = d.alerts || {}, c = al.counts || {};
  const total = (c.low || 0) + (c.medium || 0) + (c.high || 0);
  $('k-total').textContent = al.counts ? total.toLocaleString() : '–';
  $('k-total-sub').textContent = al.counts ? (c.medium || 0) + ' medium, ' + (c.low || 0) + ' low' : '';
  $('k-high').textContent = al.counts ? (c.high || 0).toLocaleString() : '–';
  fill('alerts', (al.latest || []).map(a => row([el('span', 'mono', short(a.ts)), a.agent, el('span', 'mono', a.rule), el('span', 'lvl ' + lvlClass(a.level), a.level), a.description, el('span', 'mono', (a.mitre || []).join(' '))])), 'no medium/high alert in 24 h', 6);
  // soar
  const so = d.soar || {};
  const cases = so.cases || [];
  const open = cases.filter(x => x.status !== 'closed');
  $('k-cases').textContent = so.cases ? open.length : '–';
  $('k-cases-sub').textContent = so.cases ? cases.length + ' cases in total' : (so.error || 'SOAR unreachable');
  const ks = $('killswitch');
  if (so.error) { ks.className = 'pill FAIL'; ks.textContent = 'SOAR unreachable'; }
  else { ks.className = 'pill ' + (so.actions_enabled ? 'WARN' : 'PASS'); ks.textContent = so.actions_enabled ? 'Response actions ON' : 'Response actions OFF (kill switch)'; }
  const au = so.audit || {};
  $('audit').textContent = so.audit ? (au.intact ? 'Audit log: ' + au.detail : 'Audit log: ' + (au.detail || au.error || 'unknown')) : '';
  $('audit').className = 'note ' + (au.intact ? '' : 'FAIL');
  const order = { 'awaiting-approval': 0, 'needs-attention': 1, investigating: 2, contained: 3, closed: 9 };
  const sorted = [...cases].sort((a, b) => (order[a.status] ?? 5) - (order[b.status] ?? 5) || b.id.localeCompare(a.id));
  fill('cases', sorted.map(x => row([el('span', 'mono', x.id), x.playbook, x.title, pill(x.status, x.status === 'closed' ? 'INFO' : (x.status === 'needs-attention' ? 'FAIL' : 'WARN'))])), 'no case', 4);
  // mail
  fill('mail', (d.mail || []).map(m => row([el('span', 'mono', short(m.created)), pill(m.kind, m.kind === 'SIEM monitor' ? 'WARN' : 'INFO'), m.subject])), 'no e-mail', 3);
  // tests
  $('tests').replaceChildren(...(d.tests || []).map(t => {
    const box = el('div', 'test');
    box.append(el('div', 't-label', t.label), el('div', 't-meta', t.total + ' results · last run ' + (t.last_run || 'n/a') + ' · ' + t.report));
    const bar = el('div', 'bar');
    Object.entries(t.counts).forEach(([k, n]) => { const s = el('span', verdictClass(k)); s.style.width = (100 * n / t.total) + '%'; s.title = k + ': ' + n; bar.appendChild(s); });
    const chips = el('div', 'chips');
    Object.entries(t.counts).forEach(([k, n]) => chips.appendChild(el('span', 'chip ' + verdictClass(k), k + ' ' + n)));
    if (t.by_mode) Object.entries(t.by_mode).forEach(([m, cs]) => chips.appendChild(el('span', 'chip INFO', m + ': ' + (cs.PASS || 0) + '/' + Object.values(cs).reduce((a, b) => a + b, 0))));
    box.append(bar, chips);
    return box;
  }));
  const e2e = (d.tests || []).find(t => t.not_pass) || { not_pass: [] };
  fill('notpass', e2e.not_pass.map(r => row([r.mode, r.test, r.stage, pill(r.result, verdictClass(r.result)), r.evidence])), 'every end-to-end stage passes', 5);
  // overall
  const worst = [...checks.map(c => c.state), ...agents.map(a => a.status === 'active' ? 'PASS' : 'WARN')];
  const ov = worst.includes('FAIL') ? 'FAIL' : worst.includes('WARN') ? 'WARN' : 'PASS';
  $('overall').className = 'pill ' + ov;
  $('overall').textContent = { PASS: 'Platform healthy', WARN: 'Platform degraded', FAIL: 'Platform failing' }[ov];
  $('updated').textContent = 'Data collected ' + short(d.generated) + ' UTC in ' + d.collect_s + ' s · refreshes every 30 s · read-only';
}

async function refresh() {
  try { const r = await fetch('/api/status', { cache: 'no-store' }); render(await r.json()); }
  catch (e) { $('overall').className = 'pill FAIL'; $('overall').textContent = 'Console offline'; }
}
refresh(); setInterval(refresh, 30000);
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8099)
    args = ap.parse_args()
    Handler.allowed_hosts = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"PFA SOC console on http://127.0.0.1:{args.port}  (read-only; Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
