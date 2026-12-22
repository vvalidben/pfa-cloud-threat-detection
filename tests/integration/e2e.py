#!/usr/bin/env python3
"""Sprint 12 end-to-end integration tests against the running lab (not in CI: CI has no lab).

    python tests/integration/e2e.py chains            # 3 full chains: cloud event -> ... -> approved response
    python tests/integration/e2e.py integrations      # every integration once (agents, K8s audit, Falco, Suricata, replay, TI, dashboard)
    python tests/integration/e2e.py faults [--only F2a,F5]
    python tests/integration/e2e.py review            # IAM, network, secrets, retention, cost evidence
    python tests/integration/e2e.py report            # rebuild reports/end-to-end-results.csv from the evidence

Every stage is checked against the real component that owns it (VM log file, indexer, rule, monitor e-mail, SOAR case,
SOAR e-mail, target system). A stage without direct evidence is FAIL or NOT VERIFIED, never PASS. Triggers run from WSL
through the Sprint 10 attacker (allow-list enforced). Evidence: reports/raw/e2e-<mode>-<utc>.json (git-ignored).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import importlib.util
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "reports" / "raw"
CSV_OUT = ROOT / "reports" / "end-to-end-results.csv"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rl = _load("pfa_run_live", ROOT / "tests" / "playbooks" / "run_live.py")
sim, td, siem = rl.sim, rl.td, rl.siem
SOAR, MAILPIT = rl.SOAR, rl.MAILPIT
COMPOSE = siem.COMPOSE


def iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class E2E(rl.Run):
    def __init__(self, mode: str) -> None:
        super().__init__()
        self.mode = mode
        self.rows: list[dict] = []
        self.admin = ("admin", self.env["WAZUH_INDEXER_PASSWORD"])

    # ---- evidence helpers
    def stage(self, test: str, stage: str, ok: bool | None, evidence, t: float | None = None) -> bool:
        res = "PASS" if ok else ("NOT VERIFIED" if ok is None else "FAIL")
        self.rows.append({"test": test, "stage": stage, "result": res, "at": iso(t) if t else "", "evidence": str(evidence)[:300]})
        print(f"  {res:12} {test:4} {stage:34} {str(evidence)[:120]}")
        return bool(ok)

    def search(self, filters: list[dict], since: float, size: int = 5, rules: list[str] | None = None) -> list[dict]:
        f = [{"range": {"timestamp": {"gte": int((since - 5) * 1000), "format": "epoch_millis"}}}] + filters
        if rules:
            f.append({"terms": {"rule.id": rules}})
        st, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *self.admin,
                             body={"size": size, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": f}}}, timeout=60)
        return [h["_source"] for h in body.get("hits", {}).get("hits", [])] if st == 200 else []

    def wait_search(self, filters, since, rules=None, timeout=240, size=5) -> list[dict]:
        end = time.time() + timeout
        while time.time() < end:
            hits = self.search(filters, since, size, rules)
            if hits:
                return hits
            time.sleep(8)
        return []

    def vm(self, host: str, cmd: str) -> str:
        return self.c.attack([{"id": f"vm-{host}-{time.time_ns()}", "op": "ssh", "host": host, "command": cmd}])["steps"][0].get("out", "")

    def mail_any(self, needle: str, since: float, timeout: float = 300, subject_prefix: str = "") -> dict | None:
        """First e-mail created after `since` whose subject or text contains `needle` (Mailpit API, read-only)."""
        import urllib.request
        end = time.time() + timeout
        while time.time() < end:
            with urllib.request.urlopen(f"{MAILPIT}/api/v1/messages?limit=100", timeout=10) as r:
                for m in json.load(r)["messages"]:
                    created = dt.datetime.fromisoformat(m["Created"].replace("Z", "+00:00")).timestamp()
                    if created < since - 2:
                        continue
                    with urllib.request.urlopen(f"{MAILPIT}/api/v1/message/{m['ID']}", timeout=10) as r2:
                        full = json.load(r2)
                    if full["Subject"].startswith(subject_prefix) and (needle in full["Subject"] or needle in full.get("Text", "")):
                        return {"subject": full["Subject"], "created": created, "text": full.get("Text", "")}
            time.sleep(10)
        return None

    def last_alert_monitor_mail(self) -> float:
        """Time of the newest SIEM alert-monitor e-mail in Mailpit, including e-mails sent before this run
        (another test may have just started a 10 min throttle). Silence monitors are not counted."""
        import urllib.request
        with urllib.request.urlopen(f"{MAILPIT}/api/v1/messages?limit=100", timeout=10) as r:
            times = [dt.datetime.fromisoformat(m["Created"].replace("Z", "+00:00")).timestamp()
                     for m in json.load(r)["messages"]
                     if m["Subject"].startswith("[PFA SOC]") and not any(w in m["Subject"] for w in ("stalled", "silent"))]
        return max(times, default=0.0)

    def soar_case(self, needle: str, since: float, timeout: float = 180) -> dict | None:
        end = time.time() + timeout
        while time.time() < end:
            _, cases = rl.http("GET", f"{SOAR}/cases")
            for c in cases or []:
                if needle in c["title"]:
                    _, full = rl.http("GET", f"{SOAR}/cases/{c['id']}")
                    if sim.parse_ts(full["timeline"][0]["ts"]) >= since - 5:
                        return full
            time.sleep(8)
        return None

    def save(self) -> Path:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        RAW.mkdir(parents=True, exist_ok=True)
        out = RAW / f"e2e-{self.mode}-{stamp}.json"
        out.write_text(json.dumps({"utc": stamp, "mode": self.mode, "marker": self.m, "rows": self.rows}, indent=1, default=str), encoding="utf-8")
        build_csv()
        return out

    # ------------------------------------------------------------------ full chains
    def chain(self, name: str, event, collect, ingest_filters, detect_rules, case_needle, approve_check, rollback_check, cleanup=None,
              mon_needle: str = "") -> None:
        """One chain; each stage needs its own evidence. Response approval uses the analyst e-mail like a human.
        The SIEM monitors throttle for 10 minutes: a chain waits until the newest monitor e-mail (from any run) is 10.5 min old."""
        last = max(getattr(self, "last_monitor_mail", 0.0) or 0.0, self.last_alert_monitor_mail())
        if last:
            wait = last + 630 - time.time()
            if wait > 0:
                print(f"  waiting {wait:.0f} s for the monitor throttle (10 min) to expire")
                time.sleep(wait)
        t0 = time.time()
        ok = self.stage(name, "1 cloud event", *event())
        ok &= self.stage(name, "2 log collection (source host file)", *collect())
        hits = self.wait_search(ingest_filters, t0)
        ok &= self.stage(name, "3 SIEM ingestion (indexed)", bool(hits), f"{len(hits)} docs, first rule {hits[0]['rule']['id']} at {hits[0]['timestamp']}" if hits else "nothing indexed",
                         sim.parse_ts(hits[0]["timestamp"]) if hits else None)
        det = self.wait_search(ingest_filters, t0, rules=detect_rules, timeout=60)
        ok &= self.stage(name, "4 detection engine (rule fired)", bool(det), f"{det[0]['rule']['id']} level {det[0]['rule']['level']}: {det[0]['rule']['description'][:90]}" if det else "no detection rule",
                         sim.parse_ts(det[0]["timestamp"]) if det else None)
        # only the SIEM's own monitor e-mails ("[PFA SOC] ..."), never the SOAR's case e-mail
        mon = self.mail_any(mon_needle, t0, timeout=300, subject_prefix="[PFA SOC]") if det else None
        if mon:
            self.last_monitor_mail = mon["created"]
        ok &= self.stage(name, "5 security alert (SIEM monitor e-mail)", bool(mon), mon["subject"] if mon else "no monitor e-mail within 5 min (check the 10 min throttle)",
                         mon["created"] if mon else None)
        case = self.soar_case(case_needle, t0)
        ok &= self.stage(name, "6 incident created (SOAR case)", bool(case), f"{case['id']} {case['status']} via rule {case['data']['first_alert']['rule']}" if case else "no case",
                         sim.parse_ts(case["timeline"][0]["ts"]) if case else None)
        msg = self.mail("approval required", t0) if case else None
        good = bool(msg and case and case["id"] in msg[0])
        ok &= self.stage(name, "7 notification (analyst e-mail)", good, msg[0] if msg else "no SOAR e-mail", time.time() if good else None)
        if not good:
            return
        aid, tok = re.search(r"approve (A-[0-9a-f]{8}) --token (\S+)", msg[1]).groups()
        st, out = rl.http("POST", f"{SOAR}/actions/{aid}/approve", {"token": tok, "analyst": "pfa-e2e-analyst", "reason": f"e2e {self.m}"})
        obs, eff = approve_check()
        self.stage(name, "8 approved response (executed + effective)", st == 200 and out.get("status") == "executed" and eff,
                   f"SOAR {out.get('status')} verified={out.get('verified')}; independent check: {obs}", time.time())
        rb = self.mail(f"{case['id']}: action executed", t0)
        rbt = re.search(r"rollback (A-[0-9a-f]{8}) --token (\S+)", rb[1]).group(2) if rb else ""
        st, back = rl.http("POST", f"{SOAR}/actions/{aid}/rollback", {"token": rbt, "analyst": "pfa-e2e-analyst", "reason": f"e2e rollback {self.m}"})
        obs, eff = rollback_check()
        self.stage(name, "9 rollback (restored)", st == 200 and back.get("status") == "rolled_back" and eff, f"SOAR {back.get('status')}; independent check: {obs}", time.time())
        rl.http("POST", f"{SOAR}/cases/{case['id']}/close", {"analyst": "pfa-e2e-analyst", "reason": f"e2e {self.m} finished"})
        if cleanup:
            cleanup()

    def chains(self) -> None:
        m = self.m
        # ---- C1 storage: a cloud storage control-plane change (MinIO = the lab's S3, AL-01)
        b, obj = f"{m}-c1", "e2e.txt"
        public = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::{b}/*"]}]}
        anon = lambda: self.c.attack([{"id": f"c1-anon-{time.time_ns()}", "op": "s3", "identity": "anonymous", "method": "GET", "path": f"/{b}/{obj}"}])["steps"][0]["status"]

        def c1_event():
            r = self.c.attack([{"id": "c1-mb", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/"},
                               {"id": "c1-put", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/{obj}", "body": "e2e test object - no data\n"},
                               {"id": "c1-pol", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/", "query": {"policy": ""}, "body": public}])
            return r["steps"][-1]["status"] == 204, f"PutBucketPolicy public-read on {b}: HTTP {r['steps'][-1]['status']}", r["steps"][-1]["t0"]

        def c1_collect():
            out = self.vm("vm-k3s", f"sleep 3; sudo grep -c '{b}' /var/log/pfa/minio-audit.json || true")
            n = int((out.strip().splitlines() or ["0"])[-1] or 0)
            return n > 0, f"{n} MinIO audit records for {b} in /var/log/pfa/minio-audit.json (Fluent Bit output on vm-k3s)", time.time()

        def c1_cleanup():
            self.c.attack([{"id": "c1-c1", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/", "query": {"policy": ""}},
                           {"id": "c1-c2", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/{obj}"},
                           {"id": "c1-c3", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/"}])
        print("C1 cloud storage exposure (PB-02)")
        self.chain("C1", c1_event, c1_collect, [{"term": {"data.api.bucket": b}}], ["101120"], f"bucket {b}",
                   lambda: (lambda s: (f"anonymous read HTTP {s}", s == 403))(anon()),
                   lambda: (lambda s: (f"anonymous read HTTP {s}", s == 200))(anon()), c1_cleanup, mon_needle=b)

        # ---- C2 identity: a disposable identity probes IAM (refused AddUser)
        user, secret = f"{m}-user", __import__("secrets").token_urlsafe(24)
        self.kubectl_job(f"{m}-add", ["admin", "user", "add", "lab", user, "$(TEST_SECRET)"], secret)
        self.kubectl_job(f"{m}-pol", ["admin", "policy", "attach", "lab", "readonly", "--user", user])
        self.c.secrets["minio_test"] = [user, secret]
        loc = lambda: self.c.attack([{"id": f"c2-loc-{time.time_ns()}", "op": "s3", "identity": "test", "method": "GET", "path": "/shop-invoices/",
                                      "query": {"location": ""}}])["steps"][0]["status"]

        def c2_event():
            r = self.c.attack([{"id": "c2-adduser", "op": "s3", "identity": "test", "method": "PUT", "path": "/minio/admin/v3/add-user",
                                "query": {"accessKey": f"{m}-x"}, "body": "{}"}])
            return r["steps"][0]["status"] == 403, f"AddUser by {user}: HTTP {r['steps'][0]['status']} (refused, as expected)", r["steps"][0]["t0"]

        def c2_collect():
            out = self.vm("vm-k3s", f"sleep 3; sudo grep -c '{user}' /var/log/pfa/minio-audit.json || true")
            n = int((out.strip().splitlines() or ["0"])[-1] or 0)
            return n > 0, f"{n} MinIO audit records for {user} in /var/log/pfa/minio-audit.json", time.time()
        print("C2 suspicious IAM activity (PB-01)")
        self.chain("C2", c2_event, c2_collect, [{"term": {"data.accessKey": user}}], ["101153"], f"minio-user {user}",
                   lambda: (lambda s: (f"identity refused: HTTP {s}", s == 403))(loc()),
                   lambda: (lambda s: (f"identity works again: HTTP {s}", s == 200))(loc()),
                   lambda: self.kubectl_job(f"{m}-rm", ["admin", "user", "remove", "lab", user]), mon_needle=user)

        # ---- C3 host: suspicious process on a lab VM
        reach = lambda: self.vm("vm-web", "timeout 3 bash -c '</dev/tcp/10.10.10.30/6443' 2>/dev/null && echo REACH_OK || echo REACH_BLOCKED")

        def c3_event():
            out = self.vm("vm-web", f"sudo cp /bin/true /tmp/{m}; sudo /tmp/{m}; sudo rm -f /tmp/{m}; echo DONE")
            return "DONE" in out, f"marked binary run from /tmp on vm-web as root", time.time()

        def c3_collect():
            out = self.vm("vm-web", f"sleep 2; sudo grep -c 'COMMAND=/tmp/{m}' /var/log/auth.log; sudo grep -c '/tmp/{m}' /var/log/audit/audit.log")
            n = [int(x) for x in re.findall(r"^\d+$", out, re.M)]
            return len(n) == 2 and min(n) > 0, f"auth.log sudo lines {n[0] if n else '?'}, audit.log records {n[1] if len(n) > 1 else '?'} on vm-web", time.time()
        print("C3 suspicious process on a VM (PB-03)")
        self.chain("C3", c3_event, c3_collect, [{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": f"/tmp/{m}"}}], ["101231", "101235"],
                   "Suspected compromised VM vm-web",
                   lambda: (lambda o: (o.strip(), "REACH_BLOCKED" in o))(reach()),
                   lambda: (lambda o: (o.strip(), "REACH_OK" in o))(reach()), mon_needle=f"/tmp/{m}")


def build_csv() -> None:
    rows = []
    for f in sorted(RAW.glob("e2e-*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        rows += [{"run_utc": d["utc"], "mode": d["mode"], **r, "evidence_file": f.name} for r in d["rows"]]
    newest_run = {r["test"]: r["run_utc"] for r in rows}  # files are sorted by time: the last run of each test wins
    latest: dict[tuple, dict] = {}
    for r in rows:  # every stage of a test comes from that test's newest run (no stale stages of older runs)
        if r["run_utc"] == newest_run[r["test"]]:
            latest[(r["test"], r["stage"])] = {**r, "evidence": " | ".join(str(r["evidence"]).splitlines())}
    with CSV_OUT.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["run_utc", "mode", "test", "stage", "result", "at", "evidence", "evidence_file"], lineterminator="\n")
        w.writeheader()
        w.writerows(sorted(latest.values(), key=lambda r: (r["mode"], r["test"], r["stage"])))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=["chains", "integrations", "faults", "review", "report"])
    p.add_argument("--only")
    args = p.parse_args()
    if args.mode == "report":
        build_csv()
        return 0
    r = E2E(args.mode)
    r.c.preflight()
    admin = {"X-Admin-Token": r.env["SOAR_ADMIN_TOKEN"]}
    was = rl.http("GET", f"{SOAR}/health")[1].get("actions_enabled")
    rl.http("POST", f"{SOAR}/admin/actions", {"enabled": True, "analyst": "pfa-e2e"}, admin)
    try:
        if args.mode == "chains":
            r.chains()
        else:
            import faults_and_review as fr
            getattr(fr, args.mode)(r, set(args.only.split(",")) if args.only else None)
    finally:
        # always back to the safe default (off), never to a remembered state: two concurrent runs once left it on
        rl.http("POST", f"{SOAR}/admin/actions", {"enabled": False, "analyst": "pfa-e2e"}, admin)
        out = r.save()
    n = sum(x["result"] == "PASS" for x in r.rows)
    print(f"{args.mode}: {n}/{len(r.rows)} PASS; evidence {out.relative_to(ROOT).as_posix()} (git-ignored); summary {CSV_OUT.relative_to(ROOT).as_posix()}")
    return 0 if n == len(r.rows) else 1


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main())
