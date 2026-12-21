#!/usr/bin/env python3
"""Deploy and test the PFA alert notifications (Sprint 6): OpenSearch Notifications
channels + Alerting query monitors on wazuh-alerts-*.

    python scripts/alerts.py deploy   # channels + monitors from config/alerts/ (create or update)
    python scripts/alerts.py test     # 1. channel test message, 2. dry-run of every monitor,
                                      # 3. end-to-end: a benign real event must reach the mailbox

Delivery target in the lab: Mailpit (config/siem/docker-compose.yml), API on
http://127.0.0.1:8025 (loopback only). Exit code 0 only if every check passed.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = ROOT / "config" / "alerts"
MAILPIT = "http://127.0.0.1:8025"
DASHBOARD_URL = "https://127.0.0.1:8443/app/dashboards#/view/"
CHANNEL = "pfa-soc-email"

MESSAGE = (
    "PFA SOC alert: {{ctx.monitor.name}}\n"
    "Trigger: {{ctx.trigger.name}} (severity {{ctx.trigger.severity}})\n"
    "Window (UTC): {{ctx.periodStart}} - {{ctx.periodEnd}}\n"
    "Matching events: {{ctx.results.0.hits.total.value}}\n\n"
    "Latest events:\n"
    "{{#ctx.results.0.hits.hits}}- {{_source.timestamp}} | {{_source.agent.name}} | level {{_source.rule.level}} | "
    "rule {{_source.rule.id}} | {{_source.rule.description}}\n{{/ctx.results.0.hits.hits}}\n"
    "Investigate: {DASHBOARD}\n"
    "Runbook: docs/analyst-workflow.md"
)


def load_siem():
    spec = importlib.util.spec_from_file_location("pfa_siem", ROOT / "scripts" / "siem.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def monitor_body(m: dict) -> dict:
    window = m["window_minutes"]
    filters = [{"range": {"timestamp": {"gte": f"{{{{period_end}}}}||-{window}m", "lte": "{{period_end}}",
                                        "format": "epoch_millis"}}}] + m["query"]
    return {
        "type": "monitor", "monitor_type": "query_level_monitor", "name": m["name"], "enabled": True,
        "schedule": {"period": {"interval": m["interval_minutes"], "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": ["wazuh-alerts-*"], "query": {
            "size": 5, "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description"],
            "query": {"bool": {"filter": filters}}}}}],
        "triggers": [{"query_level_trigger": {
            "name": m["name"], "severity": m["severity"],
            "condition": {"script": {"source": m["condition"], "lang": "painless"}},
            "actions": [{"name": "E-mail the SOC", "destination_id": CHANNEL,
                         "subject_template": {"source": "[PFA SOC] {{ctx.monitor.name}} ({{ctx.results.0.hits.total.value}} events)"},
                         "message_template": {"source": MESSAGE.replace("{DASHBOARD}", DASHBOARD_URL + m["dashboard"])},
                         "throttle_enabled": True, "throttle": {"value": m["throttle_minutes"], "unit": "MINUTES"}}]}}],
    }


def mailpit(path: str) -> dict:
    with urllib.request.urlopen(MAILPIT + path, timeout=10) as resp:  # loopback-only lab mail catcher
        return json.loads(resp.read().decode())


def find_monitor(siem, admin, name: str) -> str | None:
    status, body = siem.http("POST", f"{siem.INDEXER}/_plugins/_alerting/monitors/_search", *admin,
                             body={"query": {"match_phrase": {"monitor.name": name}}, "size": 5})
    for hit in body.get("hits", {}).get("hits", []) if isinstance(body, dict) else []:
        if hit["_source"].get("name") == name:
            return hit["_id"]
    return None


def deploy(siem, admin) -> int:
    ok = True
    for item in json.loads((CFG / "channels.json").read_text(encoding="utf-8"))["configs"]:
        cid = item["config_id"]
        status, _ = siem.http("GET", f"{siem.INDEXER}/_plugins/_notifications/configs/{cid}", *admin)
        if status == 200:
            status, body = siem.http("PUT", f"{siem.INDEXER}/_plugins/_notifications/configs/{cid}", *admin,
                                     body={"config": item["config"]})
        else:
            status, body = siem.http("POST", f"{siem.INDEXER}/_plugins/_notifications/configs", *admin, body=item)
        print(f"  channel {cid}: HTTP {status}")
        ok &= status in (200, 201)
    for m in json.loads((CFG / "monitors.json").read_text(encoding="utf-8"))["monitors"]:
        mid = find_monitor(siem, admin, m["name"])
        if mid:
            status, body = siem.http("PUT", f"{siem.INDEXER}/_plugins/_alerting/monitors/{mid}", *admin, body=monitor_body(m))
        else:
            status, body = siem.http("POST", f"{siem.INDEXER}/_plugins/_alerting/monitors", *admin, body=monitor_body(m))
        print(f"  monitor '{m['name']}': HTTP {status}{'' if status in (200, 201) else ' ' + str(body)[:200]}")
        ok &= status in (200, 201)
    return 0 if ok else 1


def test(siem, admin, args) -> int:
    results = []
    # 1. Channel: the Notifications plugin sends a test message through SMTP to Mailpit.
    before = mailpit("/api/v1/messages?limit=1").get("total", 0)
    status, body = siem.http("POST", f"{siem.INDEXER}/_plugins/_notifications/feature/test/{CHANNEL}", *admin, body={})
    delivered = False
    for _ in range(15):
        if mailpit("/api/v1/messages?limit=1").get("total", 0) > before:
            delivered = True
            break
        time.sleep(2)
    results.append(("channel test message delivered to soc@pfa.lab", delivered, f"HTTP {status}"))

    # 2. Every monitor: dry run (query + trigger evaluated now, no e-mail sent).
    for m in json.loads((CFG / "monitors.json").read_text(encoding="utf-8"))["monitors"]:
        mid = find_monitor(siem, admin, m["name"])
        if not mid:
            results.append((f"dry run: {m['name']}", False, "monitor not deployed"))
            continue
        status, body = siem.http("POST", f"{siem.INDEXER}/_plugins/_alerting/monitors/{mid}/_execute?dryrun=true", *admin, body={})
        ir = body.get("input_results", {}) if isinstance(body, dict) else {}
        err = ir.get("error")
        hits = (ir.get("results") or [{}])[0].get("hits", {}).get("total", {}).get("value") if not err else None
        trig = next(iter((body.get("trigger_results") or {}).values()), {}) if isinstance(body, dict) else {}
        results.append((f"dry run: {m['name']}", status == 200 and not err and not trig.get("error"),
                        f"hits={hits} triggered={trig.get('triggered')}" + (f" error={str(err)[:120]}" if err else "")))

    # 3. End to end with a real, benign event: an exec into the shop-api pod (as the
    #    verifier does) -> K8s audit (rule 100114, group pod_exec) -> monitor on its
    #    schedule -> e-mail. Measures detection-to-mailbox latency.
    if not args.skip_e2e:
        name = "PFA - Kubernetes privileged activity (exec, RBAC change, secret read)"
        # Respect the action throttle: if this monitor e-mailed less than `throttle`
        # minutes ago (real activity), a new event is correctly NOT e-mailed again.
        # Wait until the throttle window has passed, otherwise the test proves nothing.
        mid = find_monitor(siem, admin, name)
        throttle_s = next(m["throttle_minutes"] for m in json.loads((CFG / "monitors.json").read_text(encoding="utf-8"))["monitors"]
                          if m["name"] == name) * 60
        status, body = siem.http("GET", f"{siem.INDEXER}/_plugins/_alerting/monitors/alerts?monitorId={mid}&size=5", *admin)
        last = max((a.get("last_notification_time") or 0 for a in body.get("alerts", [])), default=0) if isinstance(body, dict) else 0
        wait_s = (last / 1000 + throttle_s + 5) - time.time()
        if wait_s > 0:
            print(f"  monitor e-mailed {time.time() - last / 1000:.0f} s ago (real activity): waiting {wait_s:.0f} s for the throttle window")
            time.sleep(wait_s)
        before = {m["ID"] for m in mailpit("/api/v1/messages?limit=200").get("messages", [])}
        t0 = time.time()
        marker = f"pfa-alert-test-{int(t0)}"
        cmd = (f"sudo script -qc \"k3s kubectl -n shop exec -it deploy/shop-api -- sh -c 'echo {marker}'\" /dev/null")
        subprocess.run(["ssh", "-i", str(Path.home() / ".ssh" / "pfa_lab_ed25519"), "-o", "BatchMode=yes",
                        "ops@10.10.10.30", cmd], capture_output=True, timeout=90)
        found, latency = None, None
        while time.time() - t0 < args.e2e_wait:
            for msg in mailpit("/api/v1/messages?limit=50").get("messages", []):
                if msg["ID"] not in before and name in msg.get("Subject", ""):
                    found, latency = msg, time.time() - t0
                    break
            if found:
                break
            time.sleep(10)
        results.append(("end-to-end: K8s exec -> alert e-mail in the SOC mailbox", bool(found),
                        f"'{found['Subject']}' after {latency:.0f} s" if found else f"no e-mail within {args.e2e_wait} s"))

    width = max(len(r[0]) for r in results)
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL':5} {name:<{width}}  {detail}")
    passed = all(ok for _, ok, _ in results)
    print("VERDICT:", "notification delivery VERIFIED" if passed else "NOT VERIFIED")
    return 0 if passed else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["deploy", "test"])
    ap.add_argument("--skip-e2e", action="store_true")
    ap.add_argument("--e2e-wait", type=int, default=420)
    args = ap.parse_args()
    siem = load_siem()
    env = siem.load_env()
    admin = ("admin", env["WAZUH_INDEXER_PASSWORD"])
    return deploy(siem, admin) if args.cmd == "deploy" else test(siem, admin, args)


if __name__ == "__main__":
    sys.exit(main())
