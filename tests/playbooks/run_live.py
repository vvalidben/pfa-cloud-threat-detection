#!/usr/bin/env python3
"""Live tests of the three playbooks against the running SOAR and the lab (Sprint 11, authorized scenarios).

    python tests/playbooks/run_live.py [--only PB-01,PB-02,PB-03]

Per playbook: a safe lab scenario raises the real detection (triggers run from WSL through the Sprint 10 attacker,
allow-list enforced) -> the SOAR opens a case and e-mails the analyst -> the runner checks that NOTHING changed before
approval -> reads the approval token from the e-mail (Mailpit, like the analyst) -> a wrong token is refused ->
approves -> verifies the containment independently -> rolls back with the rollback token from the second e-mail ->
verifies the restore -> cleans up. The kill switch is enabled only for the run and restored afterwards.

Evidence: reports/raw/playbook-live-<utc>.json (git-ignored; tokens never stored) and reports/playbook-test-results.csv.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import importlib.util
import json
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOAR, MAILPIT = "http://127.0.0.1:8090", "http://127.0.0.1:8025"
MC = "cgr.dev/chainguard/minio-client@sha256:691a77d4c8d07b48e5a3a7c5b0fb33345ac405c5dfc925ba2daeb6b55f117fc9"
CSV_OUT = ROOT / "reports" / "playbook-test-results.csv"

_spec = importlib.util.spec_from_file_location("pfa_simulate", ROOT / "tests" / "attack-simulations" / "simulate.py")
sim = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = sim
_spec.loader.exec_module(sim)
td, siem = sim.td, sim.siem


def http(method: str, url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class Run:
    def __init__(self) -> None:
        self.c = sim.Campaign(allow_logging=False)
        self.c.marker = f"pfa-dettest-ir-{secrets.token_hex(2)}"
        self.m = self.c.marker
        self.checks: list[dict] = []
        self.timings: dict[str, dict] = {}
        self.env = self.c.env

    def check(self, pb: str, name: str, expected: str, observed, ok: bool) -> bool:
        self.checks.append({"playbook": pb, "check": name, "expected": expected, "observed": str(observed)[:200], "result": "PASS" if ok else "FAIL"})
        print(f"  {'PASS' if ok else 'FAIL'}  {pb} {name}: {str(observed)[:110]}")
        return ok

    # ---- analyst mailbox (Mailpit API, read-only)
    def mail(self, must: str, since: float, timeout: float = 240) -> tuple[str, str] | None:
        end = time.time() + timeout
        while time.time() < end:
            with urllib.request.urlopen(f"{MAILPIT}/api/v1/messages?limit=50", timeout=10) as r:
                for m in json.load(r)["messages"]:
                    created = dt.datetime.fromisoformat(m["Created"].replace("Z", "+00:00")).timestamp()
                    if created >= since - 2 and must in m["Subject"]:
                        with urllib.request.urlopen(f"{MAILPIT}/api/v1/message/{m['ID']}", timeout=10) as r2:
                            full = json.load(r2)
                        return full["Subject"], full["Text"]
            time.sleep(5)
        return None

    def kubectl_job(self, name: str, args: list[str], secret: str | None = None) -> str:
        """Operator setup in the allow-listed namespace storage: one mc command with the MinIO root credentials."""
        env_from = [{"secretRef": {"name": "minio-root"}}] + ([{"secretRef": {"name": name}}] if secret else [])
        sc = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
        job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name, "namespace": "storage", "labels": {"pfa-sim": "disposable"}},
               # restart the SAME pod on failure (like minio-bootstrap): a new pod can be refused by the network-policy
               # controller for a few seconds until its IP is synced ("connection refused", Sprint 11 live test)
               "spec": {"backoffLimit": 6, "template": {"metadata": {"labels": {"pfa-sim": "disposable"}}, "spec": {
                   "restartPolicy": "OnFailure", "automountServiceAccountToken": False,
                   "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                   "containers": [{"name": "mc", "image": MC, "args": args, "envFrom": env_from, "securityContext": sc,
                                   "env": [{"name": "MC_CONFIG_DIR", "value": "/tmp/mc"}], "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}],
                   "volumes": [{"name": "tmp", "emptyDir": {}}]}}}}
        if secret:
            td.kubectl("-n", "storage", "create", "secret", "generic", name, f"--from-literal=TEST_SECRET={secret}")
        td.run(["kubectl", "--kubeconfig", str(td.KUBECONFIG), "apply", "-f", "-"], stdin=json.dumps(job))
        rc, out = td.run(["kubectl", "--kubeconfig", str(td.KUBECONFIG), "-n", "storage", "wait", "--for=condition=complete",
                          f"job/{name}", "--timeout=150s"], timeout=200)
        _, logs = td.kubectl("-n", "storage", "logs", f"job/{name}")
        td.kubectl("-n", "storage", "delete", "job", name, "--wait=true")
        if secret:
            td.kubectl("-n", "storage", "delete", "secret", name)
        return f"rc={rc} {logs[-6000:]}"

    # ---- one playbook
    def drive(self, pb: str, subject_part: str, t0: float, before_ok, after_ok, restored_ok) -> None:
        msg = self.mail(subject_part, t0)
        if not self.check(pb, "case opened and analyst notified", "e-mail '(approval required)'", msg[0] if msg else "no e-mail", bool(msg and "approval required" in msg[0])):
            return
        cid = re.search(r"(PFA-\d{8}-\d{4})", msg[0]).group(1)
        aid, tok = re.search(r"approve (A-[0-9a-f]{8}) --token (\S+)", msg[1]).groups()
        t_mail = time.time()
        self.check(pb, "nothing changed before approval", "target unchanged", *before_ok())
        st, out = http("POST", f"{SOAR}/actions/{aid}/approve", {"token": "not-the-token", "analyst": "pfa-test-analyst", "reason": "wrong token test"})
        self.check(pb, "wrong approval token refused", "HTTP 403", f"HTTP {st} {out.get('error')}", st == 403)
        ta = time.time()
        st, out = http("POST", f"{SOAR}/actions/{aid}/approve", {"token": tok, "analyst": "pfa-test-analyst", "reason": f"live test {self.m}"})
        tb = time.time()
        self.check(pb, "approved action executed and verified by the SOAR", "executed, verified", f"{out.get('status')} verified={out.get('verified')} {out.get('verification')}",
                   st == 200 and out.get("status") == "executed" and bool(out.get("verified")))
        self.check(pb, "containment effective (independent check)", "contained", *after_ok())
        rb_mail = self.mail(f"{cid}: action executed", ta)
        rb = re.search(r"rollback (A-[0-9a-f]{8}) --token (\S+)", rb_mail[1]).group(2) if rb_mail else ""
        tr = time.time()
        st, back = http("POST", f"{SOAR}/actions/{aid}/rollback", {"token": rb, "analyst": "pfa-test-analyst", "reason": f"live test rollback {self.m}"})
        tr2 = time.time()
        self.check(pb, "rollback executed and verified", "rolled_back, verified", f"{back.get('status')} verified={back.get('verified')}",
                   st == 200 and back.get("status") == "rolled_back" and bool(back.get("verified")))
        self.check(pb, "previous state restored (independent check)", "restored", *restored_ok())
        st, case = http("GET", f"{SOAR}/cases/{cid}")
        tl = {e["event"]: e["ts"] for e in case.get("timeline", [])}
        alert_ts = sim.parse_ts(case["data"]["first_alert"]["timestamp"])
        created = sim.parse_ts(tl.get("case_created"))
        self.timings[pb] = {"case": cid, "action": aid, "alert_to_case_s": round(created - alert_ts, 1) if created else None,
                            "trigger_to_email_s": round(t_mail - t0, 1), "approve_to_contained_s": round(tb - ta, 1),
                            "rollback_s": round(tr2 - tr, 1), "timeline": [e["event"] for e in case.get("timeline", [])]}
        self.check(pb, "audit trail complete in the case", "approval_requested, action_executed, action_rolled_back",
                   self.timings[pb]["timeline"], all(e in tl for e in ("approval_requested", "action_executed", "action_rolled_back")))
        st, closed = http("POST", f"{SOAR}/cases/{cid}/close", {"analyst": "pfa-test-analyst", "reason": f"live test {self.m} finished"})
        self.check(pb, "case closed (post-incident)", "closed", closed.get("status"), st == 200 and closed.get("status") == "closed")

    def pb01(self) -> None:
        user, secret = f"{self.m}-user", secrets.token_urlsafe(24)
        print(f"PB-01 setup: disposable MinIO user {user} with the built-in readonly policy")
        out = self.kubectl_job(f"{self.m}-add", ["admin", "user", "add", "lab", user, "$(TEST_SECRET)"], secret)
        out2 = self.kubectl_job(f"{self.m}-pol", ["admin", "policy", "attach", "lab", "readonly", "--user", user])
        self.check("PB-01", "disposable identity created (readonly policy)", "rc=0 rc=0", f"{out.split()[0]} {out2.split()[0]}",
                   out.startswith("rc=0") and out2.startswith("rc=0"))
        self.c.secrets["minio_test"] = [user, secret]
        loc = lambda: self.c.attack([{"id": f"pb1-loc-{time.time_ns()}", "op": "s3", "identity": "test", "method": "GET", "path": "/shop-invoices/",
                                      "query": {"location": ""}, "ua": f"{self.m}-check"}])["steps"][0]["status"]
        t0 = time.time()
        self.c.attack([{"id": "pb1-trigger", "op": "s3", "identity": "test", "method": "PUT", "path": "/minio/admin/v3/add-user",
                        "query": {"accessKey": f"{self.m}-x"}, "body": "{}", "ua": f"{self.m}-trigger"}])
        self.drive("PB-01", f"minio-user {user}", t0,
                   lambda: (lambda s: (f"user still works: HTTP {s}", s == 200))(loc()),
                   lambda: (lambda s: (f"user refused: HTTP {s}", s == 403))(loc()),
                   lambda: (lambda s: (f"user works again: HTTP {s}", s == 200))(loc()))
        out = self.kubectl_job(f"{self.m}-rm", ["admin", "user", "remove", "lab", user])
        self.check("PB-01", "cleanup: disposable identity removed", "rc=0", out.split()[0], out.startswith("rc=0"))

    def pb02(self) -> None:
        b, obj = f"{self.m}-pb2", "exposure-test.txt"
        public = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::{b}/*"]}]}
        anon = lambda: self.c.attack([{"id": f"pb2-anon-{time.time_ns()}", "op": "s3", "identity": "anonymous", "method": "GET", "path": f"/{b}/{obj}"}])["steps"][0]["status"]
        t0 = time.time()
        self.c.attack([{"id": "pb2-mb", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/"},
                       {"id": "pb2-put", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/{obj}", "body": "PFA playbook test object - no data\n"},
                       {"id": "pb2-public", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/", "query": {"policy": ""}, "body": public, "ua": f"{self.m}-trigger"}])
        self.drive("PB-02", f"bucket {b}", t0,
                   lambda: (lambda s: (f"anonymous read HTTP {s}", s == 200))(anon()),
                   lambda: (lambda s: (f"anonymous read HTTP {s}", s == 403))(anon()),
                   lambda: (lambda s: (f"anonymous read HTTP {s} (re-exposed by the rollback, as designed)", s == 200))(anon()))
        res = self.c.attack([{"id": "pb2-c1", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/", "query": {"policy": ""}},
                             {"id": "pb2-c2", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/{obj}"},
                             {"id": "pb2-c3", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/"},
                             {"id": "pb2-c4", "op": "s3", "identity": "root", "method": "HEAD", "path": f"/{b}/"}])
        self.check("PB-02", "cleanup: policy, object and bucket deleted", "HEAD 404", f"HEAD {res['steps'][-1]['status']}", res["steps"][-1]["status"] == 404)

    def pb03(self) -> None:
        reach = lambda: self.c.attack([{"id": f"pb3-reach-{time.time_ns()}", "op": "ssh", "host": "vm-web", "command":
                                        "timeout 3 bash -c '</dev/tcp/10.10.10.30/6443' 2>/dev/null && echo REACH_OK || echo REACH_BLOCKED; "
                                        "sudo iptables -S 2>/dev/null | grep -c PFA-ISO || true"}])["steps"][0]["out"]
        t0 = time.time()
        self.c.attack([{"id": "pb3-trigger", "op": "ssh", "host": "vm-web", "command": f"sudo cp /bin/true /tmp/{self.m}; sudo /tmp/{self.m}; sudo rm -f /tmp/{self.m}"}])
        self.drive("PB-03", "Suspected compromised VM vm-web", t0,
                   lambda: (lambda o: (o.replace("\n", " "), "REACH_OK" in o))(reach()),
                   lambda: (lambda o: (f"{o.replace(chr(10), ' ')} (SSH from 10.10.10.1 still works)", "REACH_BLOCKED" in o))(reach()),
                   lambda: (lambda o: (o.replace("\n", " "), "REACH_OK" in o and o.strip().endswith("0")))(reach()))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--only")
    args = p.parse_args()
    only = set(args.only.split(",")) if args.only else {"PB-01", "PB-02", "PB-03"}
    r = Run()
    r.c.preflight()
    st, health = http("GET", f"{SOAR}/health")
    if st != 200:
        raise SystemExit("SOAR not reachable on 127.0.0.1:8090")
    admin = {"X-Admin-Token": r.env["SOAR_ADMIN_TOKEN"]}
    was = health["actions_enabled"]
    http("POST", f"{SOAR}/admin/actions", {"enabled": True, "analyst": "pfa-test-harness"}, admin)
    print(f"live playbook tests {r.m}; kill switch enabled for the run (was {'on' if was else 'off'})")
    try:
        for pb in ("PB-01", "PB-02", "PB-03"):
            if pb in only:
                print(pb)
                try:
                    getattr(r, pb.lower().replace("-", ""))()
                except Exception as exc:  # noqa: BLE001 - record and go on to the next playbook
                    r.check(pb, "scenario completed", "no exception", f"{type(exc).__name__}: {exc}", False)
    finally:
        http("POST", f"{SOAR}/admin/actions", {"enabled": was, "analyst": "pfa-test-harness"}, admin)
        st, audit = http("GET", f"{SOAR}/audit/verify")
        r.check("ALL", "kill switch restored", "off" if not was else "on", http("GET", f"{SOAR}/health")[1]["actions_enabled"], http("GET", f"{SOAR}/health")[1]["actions_enabled"] == was)
        r.check("ALL", "audit log hash chain intact", "intact", audit.get("detail"), bool(audit.get("intact")))
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw = ROOT / "reports" / "raw" / f"playbook-live-{stamp}.json"
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_text(json.dumps({"utc": stamp, "marker": r.m, "checks": r.checks, "timings": r.timings}, indent=1), encoding="utf-8")
    with CSV_OUT.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["run_utc", "playbook", "check", "expected", "observed", "result"], lineterminator="\n")
        w.writeheader()
        w.writerows({"run_utc": stamp, **c} for c in r.checks)
    n = sum(c["result"] == "PASS" for c in r.checks)
    print(f"timings: {json.dumps(r.timings)}")
    print(f"playbook live tests: {n}/{len(r.checks)} passed; evidence {raw.relative_to(ROOT).as_posix()} (git-ignored); {CSV_OUT.relative_to(ROOT).as_posix()}")
    return 0 if n == len(r.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
