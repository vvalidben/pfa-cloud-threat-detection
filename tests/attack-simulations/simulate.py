#!/usr/bin/env python3
"""Sprint 10 attack-simulation campaign: orchestrator (runs on the Windows host, attacks from WSL).

    python tests/attack-simulations/simulate.py plan                                  # reports/attack-simulation-plan.md
    python tests/attack-simulations/simulate.py run --allow-logging-impairment        # execute S1-S6, measure, write reports
    python tests/attack-simulations/simulate.py report                                # rebuild CSV + performance from evidence

The orchestrator never touches a target. It prepares short-lived credentials (a 20-minute token for
the low-privilege ServiceAccount, read from the lab kubeconfig and .env), hands each scenario's steps
to attacker.py inside WSL Ubuntu, measures clock offsets, then reads the alerts and the source events
back from the SIEM index. Nothing here invents a result: every number in the reports comes from the
evidence file reports/raw/attack-simulation-<utc>.json (git-ignored).
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import importlib.util
import json
import re
import secrets as pysecrets
import statistics
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(HERE))
import campaign  # noqa: E402
import siem  # noqa: E402

_spec = importlib.util.spec_from_file_location("pfa_test_detections", ROOT / "scripts" / "test_detections.py")
td = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = td
_spec.loader.exec_module(td)

RAW = ROOT / "reports" / "raw"
PLAN = ROOT / "reports" / "attack-simulation-plan.md"
CSV_OUT = ROOT / "reports" / "attack-test-results.csv"
PERF = ROOT / "reports" / "detection-performance.md"
ALLOWLIST = ROOT / "tests" / "attack-scenarios" / "allowlist.yml"
SOURCE_HOST = {"syslog": "vm-web", "auditd": "vm-web", "agent_stop": "vm-web", "k8s": "vm-k3s", "minio": "vm-k3s", "falco": "vm-k3s"}
EXTRA_NAMES = {"T1069.003": "Permission Groups Discovery: Cloud Groups"}
# Wazuh built-in rules used as visibility proof (not in the repository's rule files)
BUILTIN_RULES = {"5710": (5, "sshd: Attempt to login using a non-existent user."), "5402": (3, "Successful sudo to ROOT executed."),
                 "5403": (4, "First time user executed sudo.")}


def wsl_path(p: Path) -> str:
    p = Path(p).resolve()
    return f"/mnt/{p.drive[0].lower()}{p.as_posix()[2:]}"


def rules_index() -> dict[str, tuple[int, str]]:
    out = dict(BUILTIN_RULES)
    for f in list((ROOT / "config/siem/wazuh/rules").glob("*.xml")) + list((ROOT / "detections/rules/wazuh").glob("*.xml")):
        text = f.read_text(encoding="utf-8")
        if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
            raise SystemExit(f"{f.name}: DOCTYPE/ENTITY declarations are not allowed (validate.py)")
        for r in ET.fromstring(f"<root>{text}</root>").iter("rule"):
            out[r.get("id")] = (int(r.get("level", "0")), (r.findtext("description") or "").strip())
    return out


def technique_names() -> dict[str, str]:
    with (ROOT / "detections/attack-coverage.csv").open(encoding="utf-8") as fh:
        names = {r["technique_id"]: r["technique_name"] for r in csv.DictReader(fh)}
    return {**EXTRA_NAMES, **names}


def all_alerting() -> set[str]:
    return set().union(*(td.alerting_ids(f.stem) for f in (ROOT / "detections/rules/wazuh").glob("DET-*.xml")))


# ------------------------------------------------------------------ time
def parse_ts(value: str | None) -> float | None:
    """ISO 8601 with any fraction length and Z / +0000 / +00:00 -> epoch seconds."""
    if not value:
        return None
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?$", value.strip())
    if not m:
        return None
    base = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    tz = m.group(3) or "Z"
    off = 0 if tz == "Z" else (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 3600 + int(tz[-2:]) * 60)
    frac = float("0." + m.group(2)) if m.group(2) else 0.0
    return base.replace(tzinfo=dt.timezone.utc).timestamp() + frac - off


def event_time(alert: dict, source: str) -> float | None:
    """The source's own timestamp of the event in an alert (see the performance report, section 6)."""
    data = alert.get("data") or {}
    if source == "k8s":
        return parse_ts(data.get("requestReceivedTimestamp"))
    if source in ("minio", "falco"):
        return parse_ts(data.get("time"))
    if source == "auditd":
        m = re.search(r"msg=audit\((\d+\.\d+):", alert.get("full_log") or "")
        return float(m.group(1)) if m else None
    if source == "syslog":
        return parse_ts((alert.get("predecoder") or {}).get("timestamp"))
    return None  # agent_stop: the event carries no timestamp (taken from the command)


def summary(alert: dict, source: str) -> str:
    d = alert.get("data") or {}
    if source == "k8s":
        ref = d.get("objectRef") or {}
        return (f"{d.get('verb')} {ref.get('resource')} {ref.get('namespace', '')}/{ref.get('name', '')} by {(d.get('user') or {}).get('username')} "
                f"-> {(d.get('responseStatus') or {}).get('code')} from {d.get('sourceIPs')}")
    if source == "minio":
        api = d.get("api") or {}
        return f"{api.get('name')} {api.get('bucket', '')}/{api.get('object', '')} by {d.get('accessKey') or 'anonymous'} -> {api.get('statusCode')} from {d.get('remotehost')}"
    if source == "falco":
        return f"{d.get('rule')} | {str(d.get('output', ''))[:140]}"
    if source == "auditd":
        a = d.get("audit") or {}
        return f"auditd {a.get('type', '')} exe={a.get('exe')} key={a.get('key')} {(a.get('file') or {}).get('name', '')}".strip()
    log = alert.get("full_log") or ""
    return log[:180] if source == "agent_stop" else re.sub(r"^\S+ \S+ ", "", log)[:180]


def sanitize(alert: dict, source: str) -> dict:
    """What the evidence keeps of an alert: no request headers, no raw MinIO/Kubernetes lines."""
    keep = {k: alert.get(k) for k in ("id", "timestamp", "location") if k in alert}
    keep["rule"] = {k: (alert.get("rule") or {}).get(k) for k in ("id", "level", "description")}
    keep["agent"] = (alert.get("agent") or {}).get("name")
    keep["decoder"] = (alert.get("decoder") or {}).get("name")
    keep["event_time"] = event_time(alert, source)
    keep["event"] = summary(alert, source)
    if source in ("syslog", "auditd", "agent_stop"):
        keep["full_log"] = (alert.get("full_log") or "")[:300]
    return keep


# ------------------------------------------------------------------ campaign run
class Campaign:
    def __init__(self, allow_logging: bool) -> None:
        self.env = siem.load_env()
        self.admin = ("admin", self.env["WAZUH_INDEXER_PASSWORD"])
        self.marker = f"pfa-dettest-atk-{pysecrets.token_hex(3)}"
        self.allow = yaml.safe_load(ALLOWLIST.read_text(encoding="utf-8"))
        self.allow_logging = allow_logging
        self.steps: dict[str, dict] = {}
        self.log: list[str] = []
        self.secrets: dict = {}

    # ---- setup
    def preflight(self) -> None:
        import validate
        problems = validate.allowlist_violations(self.allow)
        if problems:
            raise SystemExit(f"allow-list invalid: {problems}")
        kc = yaml.safe_load(td.KUBECONFIG.read_text(encoding="utf-8"))
        cl, us = kc["clusters"][0]["cluster"], kc["users"][0]["user"]
        if cl["server"] != self.allow["kubernetes"]["api"]:
            raise SystemExit("kubeconfig server is not the allow-listed API")
        # operator setup (not an attack action): a 20-minute token for the low-privilege ServiceAccount
        rc, token = td.kubectl("-n", "security", "create", "token", "logging-probe", "--duration=20m")
        if rc != 0:
            raise SystemExit(f"cannot issue the probe token: {token[-200:]}")
        b64 = lambda s: base64.b64decode(s).decode()
        self.secrets = {"ops_key_path": wsl_path(td.SSH_KEY), "probe_key_path": wsl_path(td.PROBE_KEY), "k8s_ca": b64(cl["certificate-authority-data"]),
                        "k8s_admin_cert": b64(us["client-certificate-data"]), "k8s_admin_key": b64(us["client-key-data"]),
                        "probe_token": token.strip(), "minio_root": [self.env["MINIO_ROOT_USER"], self.env["MINIO_ROOT_PASSWORD"]],
                        "minio_app": ["shop-api", self.env["MINIO_SHOP_API_SECRET_KEY"]]}

    def attack(self, steps: list[dict], restricted: bool = False) -> dict:
        doc = {"run": self.marker, "allowlist": self.allow, "allow_restricted": restricted and self.allow_logging,
               "scripts_dir": wsl_path(ROOT / "scripts"), "secrets": self.secrets, "steps": steps}
        for attempt in range(3):  # wsl.exe occasionally fails to start (exit -1, no output): retry, then give up
            p = subprocess.run(["wsl.exe", "-d", "Ubuntu", "--", "python3", wsl_path(HERE / "attacker.py")], input=json.dumps(doc),
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1200)
            if p.returncode == 0 and p.stdout.strip():
                break
            time.sleep(5)
        if p.returncode != 0 or not p.stdout.strip():
            raise RuntimeError(f"attacker failed ({p.returncode}): {p.stderr[-400:]}")
        res = json.loads(p.stdout)
        for st in res["steps"]:
            self.steps[st["id"]] = st
            flag = st.get("refused") or st.get("error")
            print(f"  {st['id']:10} {st['op']:9} {round(st['t1'] - st['t0'], 1):6}s "
                  + (f"REFUSED/ERROR: {flag}" if flag else json.dumps({k: v for k, v in st.items() if k in ('rc', 'status', 'message')})[:120]))
        if not res["cleanup"]["secrets_dir_removed"]:
            raise RuntimeError("attacker could not remove its secrets directory")
        bad = [st for st in res["steps"] if st.get("refused") or st.get("error")]
        if bad:  # abort criterion of the plan
            raise RuntimeError(f"campaign stopped: step {bad[0]['id']} {bad[0].get('refused') or bad[0].get('error')}")
        return res

    # ---- clocks
    def clocks(self) -> dict:
        """Clock offsets relative to the host, by ping-pong over an open session: the host writes a line,
        the remote side answers with its time, the fastest of 7 round trips is kept (offset = remote -
        midpoint, uncertainty = half that round trip). Starting a process per reading (Sprint 10 first
        run) put seconds of start-up asymmetry into the estimate. These are operator measurements, not
        attack actions (the VM clocks are read with the operator's SSH key, as the lab tooling does)."""
        loop = "while read x; do date -u +%s.%N; done"
        ssh = lambda ip: ["ssh", "-i", str(td.SSH_KEY), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
                          "-o", "LogLevel=ERROR", f"ops@{ip}", loop]
        cmds = {"wsl": ["wsl.exe", "-d", "Ubuntu", "--", "bash", "-c", loop],
                "manager": siem.COMPOSE + ["exec", "-T", siem.MANAGER, "sh", "-c", loop],
                "vm-web": ssh(td.HOSTS["vm-web"]), "vm-k3s": ssh(td.HOSTS["vm-k3s"])}
        out = {}
        for name, cmd in cmds.items():
            best = None
            for _attempt in range(3):  # wsl.exe occasionally fails to connect: retry, never guess
                p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, bufsize=1, encoding="utf-8", errors="replace")
                try:
                    for _ in range(7):
                        t0 = time.time()
                        p.stdin.write("x\n")
                        p.stdin.flush()
                        line = p.stdout.readline().strip()
                        t1 = time.time()
                        if not re.fullmatch(r"\d+\.\d+", line):
                            break
                        sample = (float(line) - (t0 + t1) / 2, (t1 - t0) / 2)
                        best = sample if best is None or sample[1] < best[1] else best
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        p.stdin.close()
                    except OSError:
                        pass
                    p.terminate()
                if best:
                    break
                time.sleep(3)
            out[name] = {"offset": best[0], "uncertainty": best[1]} if best else {"offset": None, "uncertainty": None}
        return out

    # ---- scenarios (steps only; expectations live in campaign.py)
    def s1(self) -> None:
        m = self.marker
        self.attack([{"id": "S1-B1", "op": "ssh_fail", "host": "vm-web", "user": f"{m}-b", "count": 3, "interval": 1},
                     {"id": "S1-wait", "op": "sleep", "seconds": 130},  # the benign failures leave DET-01's 120 s window
                     {"id": "S1-P1", "op": "ssh_fail", "host": "vm-web", "user": f"{m}-p", "count": 10, "interval": 0.5},
                     {"id": "S1-C1", "op": "ssh", "host": "vm-web", "command": f"getent passwd {m}-p {m}-b >/dev/null && echo ACCOUNT_FOUND || echo NO_ACCOUNT"}])

    def s2(self) -> None:
        ssr = {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}
        steps = [{"id": f"S2-B1-{i}", "op": "k8s", "identity": "probe", "method": "POST", "path": "/apis/authentication.k8s.io/v1/selfsubjectreviews", "body": ssr} for i in range(3)]
        paths = [f"/api/v1/namespaces/{ns}/secrets" for ns in ("shop", "data", "storage", "ci")]
        paths += [f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/{r}" for r in ("roles", "rolebindings") for ns in ("shop", "data", "storage", "ci")]
        steps += [{"id": f"S2-P1-{i}", "op": "k8s", "identity": "probe", "method": "GET", "path": p} for i, p in enumerate(paths)]
        steps += [{"id": f"S2-P2-{i}", "op": "s3", "identity": "app", "method": "GET", "path": "/shop-invoices/", "query": {"list-type": "2"},
                   "ua": f"{self.marker}-enum"} for i in range(12)]
        self.attack(steps)

    def s3(self) -> None:
        m = self.marker
        crb = lambda name: {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": name},
                            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                            "subjects": [{"kind": "ServiceAccount", "name": "logging-probe", "namespace": "security"}]}
        base = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
        self.attack([{"id": "S3-B1", "op": "k8s", "identity": "admin", "method": "POST", "path": f"{base}?dryRun=All", "body": crb(f"{m}-admin")},
                     {"id": "S3-P1", "op": "k8s", "identity": "probe", "method": "POST", "path": base, "body": crb(m)},
                     {"id": "S3-P2", "op": "ssh", "host": "vm-web", "user": "pfa-probe", "command": f"sudo -S -k /bin/echo {m}-p3", "stdin": "not-the-password\n"},
                     {"id": "S3-B2", "op": "ssh", "host": "vm-web", "command": f"sudo /bin/echo {m}-ops"},
                     {"id": "S3-C1", "op": "k8s", "identity": "admin", "method": "GET", "path": f"{base}/{m}"},
                     {"id": "S3-C2", "op": "k8s", "identity": "admin", "method": "GET", "path": f"{base}/{m}-admin"}])

    def s4(self) -> None:
        m, b, obj = self.marker, f"{self.marker}-b4", "exposure-test.txt"
        public = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::{b}/*"]}]}
        # the workload-key attempt carries a policy that is harmless even if it were accepted (deny deletes)
        harmless = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": {"AWS": ["*"]}, "Action": ["s3:DeleteObject"], "Resource": ["arn:aws:s3:::shop-invoices/*"]}]}
        res = self.attack([
            {"id": "S4-setup", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/"},
            {"id": "S4-B1", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/{obj}", "body": "PFA attack-simulation test object - no data\n"},
            {"id": "S4-anon-before", "op": "s3", "identity": "anonymous", "method": "GET", "path": f"/{b}/{obj}"},
            {"id": "S4-P1", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/", "query": {"policy": ""}, "body": public},
            {"id": "S4-anon-exposed", "op": "s3", "identity": "anonymous", "method": "GET", "path": f"/{b}/{obj}"},
            {"id": "S4-B2", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/", "query": {"policy": ""}},
            {"id": "S4-anon-after", "op": "s3", "identity": "anonymous", "method": "GET", "path": f"/{b}/{obj}"},
            {"id": "S4-P2", "op": "s3", "identity": "app", "method": "PUT", "path": "/shop-invoices/", "query": {"policy": ""}, "body": harmless, "ua": f"{m}-p4"},
            {"id": "S4-C1", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/{obj}"},
            {"id": "S4-C2", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/"},
            {"id": "S4-C3", "op": "s3", "identity": "root", "method": "HEAD", "path": f"/{b}/"}])
        if 200 <= int(self.steps["S4-P2"].get("status") or 0) < 300:  # never expected: undo at once
            self.log.append("S4-P2 was ACCEPTED: the harmless deny-delete policy was removed again")
            self.attack([{"id": "S4-C4", "op": "s3", "identity": "root", "method": "DELETE", "path": "/shop-invoices/", "query": {"policy": ""}}])

    def s5(self) -> None:
        m = self.marker
        self.attack([
            {"id": "S5-host", "op": "ssh", "host": "vm-web",
             "command": (f"sudo cp /bin/true /tmp/{m}; sudo /tmp/{m}; sudo rm -f /tmp/{m}; sudo nc -z -w1 127.0.0.1 22; "
                         f"sudo bash -c 'echo {m} > /dev/tcp/127.0.0.1/9' 2>/dev/null; sudo ls /tmp >/dev/null; sudo /bin/echo {m}-b5 >/dev/null; "
                         f"test -e /tmp/{m} && echo TMP_LEFT || echo TMP_CLEAN")},
            {"id": "S5-container", "op": "ssh", "host": "vm-k3s",
             "command": f"sudo script -qc \"k3s kubectl -n shop exec -it deploy/shop-api -- sh -c 'echo {m}'\" /dev/null"}])

    def s6(self) -> None:
        m, cm = self.marker, f"{self.marker}-fluent-bit"
        conf = "[INPUT]\n    Name tail\n    Path /var/log/pfa-sim/*.log\n[OUTPUT]\n    Name forward\n    Host 127.0.0.1\n    Port 24224\n"
        cmp = "/api/v1/namespaces/monitoring/configmaps"
        mp = "application/merge-patch+json"
        res = self.attack([
            {"id": "S6-B2", "op": "k8s", "identity": "admin", "method": "PATCH", "path": "/apis/apps/v1/namespaces/shop/deployments/shop-api",
             "content_type": mp, "body": {"metadata": {"annotations": {"pfa-dettest": f"{m}-b6"}}}},
            {"id": "S6-B2-undo", "op": "k8s", "identity": "admin", "method": "PATCH", "path": "/apis/apps/v1/namespaces/shop/deployments/shop-api",
             "content_type": mp, "body": {"metadata": {"annotations": {"pfa-dettest": None}}}},
            {"id": "S6-setup", "op": "k8s", "identity": "admin", "method": "POST", "path": cmp,
             "body": {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": cm, "labels": {"pfa-sim": "disposable"}}, "data": {"fluent-bit.conf": conf}}},
            {"id": "S6-P1", "op": "k8s", "identity": "admin", "method": "PATCH", "path": f"{cmp}/{cm}", "content_type": mp,
             "body": {"data": {"fluent-bit.conf": conf.split("[OUTPUT]")[0]}}},
            {"id": "S6-P2", "op": "k8s", "identity": "admin", "method": "DELETE", "path": f"{cmp}/{cm}"},
            {"id": "S6-C1", "op": "k8s", "identity": "admin", "method": "GET", "path": f"{cmp}/{cm}"},
            {"id": "S6-P3", "op": "k8s", "identity": "probe", "method": "DELETE", "path": "/apis/apps/v1/namespaces/monitoring/daemonsets/falco?dryRun=All"},
            {"id": "S6-P4", "op": "s3", "identity": "app", "method": "PUT", "path": "/minio/admin/v3/set-config-kv", "body": "audit_webhook enable=off", "ua": f"{m}-p6"}],
            restricted=True)
        if 200 <= int(self.steps["S6-P4"].get("status") or 0) < 300:  # never expected: restore the audit webhook at once
            self.log.append("S6-P4 was ACCEPTED: MinIO audit webhook switched back on with the root credentials")
            self.attack([{"id": "S6-C3", "op": "s3", "identity": "root", "method": "PUT", "path": "/minio/admin/v3/set-config-kv", "body": "audit_webhook enable=on"}])
        # agent: write the config files and sudo lines first; the agent loses what it has not shipped when it stops
        self.attack([{"id": "S6-host", "op": "ssh", "host": "vm-web",
                      "command": (f"sudo touch /etc/audit/rules.d/{m}.rules; sudo rm -f /etc/audit/rules.d/{m}.rules; "
                                  "sudo systemctl status wazuh-agent --no-pager >/dev/null; sudo systemctl kill -s SIGCONT wazuh-agent; "
                                  "sleep 30; T=$(date -u +%s.%N); sudo systemctl stop wazuh-agent; sleep 5; sudo systemctl start wazuh-agent; "
                                  f"echo STOP_AT=$T; sleep 3; echo AGENT=$(systemctl is-active wazuh-agent); "
                                  f"test -e /etc/audit/rules.d/{m}.rules && echo RULES_LEFT || echo RULES_CLEAN")}])

    def agent_connected(self) -> str:
        token = siem.manager_token(self.env)
        for _ in range(12):
            st, body = siem.http("GET", f"{siem.MANAGER_API}/agents?name=vm-web&select=status", "", "", token=token)
            status = ((body or {}).get("data", {}).get("affected_items") or [{}])[0].get("status") if st == 200 else None
            if status == "active":
                return "active"
            time.sleep(10)
        return str(status)

    # ---- verification
    def search(self, rules: list[str], filters: list[dict], since: float, size: int = 3) -> list[dict]:
        iso = dt.datetime.fromtimestamp(since, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        q = {"size": size, "sort": [{"timestamp": "asc"}],
             "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": iso}}}, {"terms": {"rule.id": rules}}] + filters}}}
        status, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *self.admin, body=q, timeout=60)
        return [h["_source"] for h in body.get("hits", {}).get("hits", [])] if status == 200 else []

    def verify(self, executed: list[tuple[dict, dict]], since: dict[str, float], wait: float) -> list[dict]:
        alerting = sorted(all_alerting())
        results, pending = {}, {t["id"] for _, t in executed}
        deadline = time.time() + wait
        while pending and time.time() < deadline:
            for s, t in executed:
                if t["id"] not in pending:
                    continue
                f = campaign.fill(t["filters"], self.marker)
                hits = self.search(t.get("expect") or t.get("proof"), f, since[t["id"]] - 5)
                if hits:
                    results[t["id"]] = hits[0]
                    pending.discard(t["id"])
            if pending:
                time.sleep(10)
        time.sleep(20)  # late detection alerts on benign events
        rows = []
        for s, t in executed:
            f = campaign.fill(t["filters"], self.marker)
            hit = results.get(t["id"])
            row = {"scenario": s["id"], "test": t, "since": since[t["id"]], "alert": sanitize(hit, t["source"]) if hit else None}
            if t["kind"] == "benign":
                row["det_hits"] = [sanitize(h, t["source"]) for h in self.search(alerting, f, since[t["id"]] - 5, size=10)]
            if t.get("events"):
                evs = self.search(t["events"], f, since[t["id"]] - 5, size=50)
                row["events"] = {"rule": t["events"], "count": len(evs), "first": event_time(evs[0], t["source"]) if evs else None,
                                 "last": event_time(evs[-1], t["source"]) if evs else None, "sample": summary(evs[0], t["source"]) if evs else None}
            rows.append(row)
        return rows

    def sweep(self, start: float, matched: set[str]) -> list[dict]:
        """Every alerting detection alert in the campaign window that no test claims."""
        hits = self.search(sorted(all_alerting()), [], start - 5, size=200)
        out = []
        for h in hits:
            if h.get("id") in matched:
                continue
            out.append({"id": h.get("id"), "timestamp": h.get("timestamp"), "agent": (h.get("agent") or {}).get("name"),
                        "rule": {k: (h.get("rule") or {}).get(k) for k in ("id", "level", "description")},
                        "campaign_marker": self.marker in json.dumps(h)})
        return out


def cmd_run(args: argparse.Namespace) -> int:
    c = Campaign(args.allow_logging_impairment)
    only = set(args.only.split(",")) if args.only else {s["id"] for s in campaign.SCENARIOS}
    if "S6" in only and not c.allow_logging:
        print("S6 (logging impairment) needs --allow-logging-impairment: it is skipped and reported as not executed")
        only.discard("S6")
    c.preflight()
    print(f"campaign {c.marker}: attacker WSL Ubuntu (10.10.10.1); scenarios {sorted(only)}")
    clocks_before = c.clocks()
    start = time.time()
    for s in campaign.SCENARIOS:
        if s["id"] in only:
            print(f"{s['id']} {s['name']}")
            getattr(c, s["id"].lower())()
    end = time.time()
    agent = c.agent_connected() if "S6" in only else "not tested"
    clocks_after = c.clocks()
    off_wsl = clocks_before["wsl"]["offset"]
    since = {}
    executed = []
    for s, t in campaign.all_tests():
        if s["id"] not in only:
            continue
        sid = t["id"]
        candidates = [st for k, st in c.steps.items() if k == sid or k.startswith(sid + "-")]
        if not candidates:
            host_step = {"S5": "S5-container" if sid == "S5-P6" else "S5-host", "S6": "S6-host"}.get(s["id"])
            candidates = [c.steps[host_step]] if host_step in c.steps else []
        since[sid] = min(st["t0"] for st in candidates) - off_wsl if candidates else start
        executed.append((s, t))
    print(f"verifying {len(executed)} tests in the index (up to {args.wait} s)")
    rows = c.verify(executed, since, args.wait)
    matched = {r["alert"]["id"] for r in rows if r.get("alert")} | {h["id"] for r in rows for h in r.get("det_hits", [])}
    unexplained = c.sweep(start - off_wsl, matched)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    RAW.mkdir(parents=True, exist_ok=True)
    out = RAW / f"attack-simulation-{stamp}.json"
    out.write_text(json.dumps({"utc": stamp, "marker": c.marker, "scenarios": sorted(only), "attacker": "wsl-ubuntu (10.10.10.1)",
                               "start": start, "end": end, "clocks": {"before": clocks_before, "after": clocks_after},
                               "steps": c.steps, "notes": c.log, "agent_after_s6": agent, "rows": rows, "unexplained_alerts": unexplained},
                              indent=1, default=str), encoding="utf-8")
    print(f"evidence: {out.relative_to(ROOT).as_posix()} (git-ignored)")
    return cmd_report(args)


# ------------------------------------------------------------------ reports
def evaluate(ev: dict) -> list[dict]:
    clocks = ev["clocks"]["before"]
    off = {h: clocks[h]["offset"] or 0.0 for h in clocks}       # not measured: no correction (reported)
    unc = {h: clocks[h]["uncertainty"] or 0.0 for h in clocks}
    steps = ev["steps"]
    rules = rules_index()
    rows = []
    for r in ev["rows"]:
        t, a = r["test"], r.get("alert")
        src = t["source"]
        host = SOURCE_HOST[src]
        event_ts = a["event_time"] if a else None
        if src == "agent_stop":
            m = re.search(r"STOP_AT=(\d+\.\d+)", (steps.get("S6-host") or {}).get("out", ""))
            event_ts = float(m.group(1)) if m else None
        if t.get("events") and r.get("events") and a:
            pass  # the correlation alert's own event is the triggering one: its time is event_ts
        alert_ts = parse_ts(a["timestamp"]) if a else None
        raw = alert_ts - event_ts if (alert_ts and event_ts) else None
        corr = (alert_ts - off["manager"]) - (event_ts - off[host]) if raw is not None else None
        detected = bool(a) if t["kind"] == "positive" else None
        fp = [f"{h['rule']['id']} {h['rule']['description'][:70]}" for h in r.get("det_hits", [])]
        if t["kind"] == "positive":
            verdict = "DETECTED" if detected else "MISSED"
        else:
            verdict = "FALSE POSITIVE" if fp else ("NO ALERT" if a else "NOT PROCESSED")
        rows.append({
            "run_utc": ev["utc"], "scenario": r["scenario"], "test_id": t["id"], "kind": t["kind"], "test": t["name"],
            "expected_rules": "/".join(t.get("expect") or t.get("proof")),
            "expected_description": rules.get((t.get("expect") or t.get("proof"))[0], (0, ""))[1][:90],
            "telemetry": src, "source_host": host,
            "executed_utc": dt.datetime.fromtimestamp(r["since"], dt.timezone.utc).isoformat(timespec="milliseconds"),
            "alert_rule": a["rule"]["id"] if a else "", "alert_level": a["rule"]["level"] if a else "", "alert_id": a["id"] if a else "",
            "alert_utc": a["timestamp"] if a else "",
            "event_utc": dt.datetime.fromtimestamp(event_ts, dt.timezone.utc).isoformat(timespec="microseconds") if event_ts else "",
            "event": (a or {}).get("event", "") if t["kind"] == "positive" or a else "",
            "underlying_events": f"{r['events']['count']} x {'/'.join(r['events']['rule'])}" if r.get("events") else "",
            "delay_raw_s": round(raw, 3) if raw is not None else "", "delay_s": round(corr, 3) if corr is not None else "",
            "delay_uncertainty_s": round(unc["manager"] + unc[host], 3) if corr is not None else "",
            "detection_alerts_on_benign": "; ".join(fp) if t["kind"] == "benign" else "", "result": verdict,
        })
    return rows


def latest_evidence() -> dict:
    files = sorted(RAW.glob("attack-simulation-*.json"))
    if not files:
        raise SystemExit("no evidence: run `simulate.py run` first")
    return json.loads(files[-1].read_text(encoding="utf-8"))


def cmd_report(_: argparse.Namespace) -> int:
    ev = latest_evidence()
    rows = evaluate(ev)
    with CSV_OUT.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    write_performance(ev, rows)
    pos = [r for r in rows if r["kind"] == "positive"]
    det = [r for r in pos if r["result"] == "DETECTED"]
    print(f"positives detected {len(det)}/{len(pos)}; benign with detection alerts: {sum(r['result'] == 'FALSE POSITIVE' for r in rows)}")
    print(f"wrote {CSV_OUT.relative_to(ROOT).as_posix()} and {PERF.relative_to(ROOT).as_posix()}")
    return 0 if len(det) == len(pos) else 1


def _stats(values: list[float]) -> str:
    if not values:
        return "n/a"
    v = sorted(values)
    p90 = v[min(len(v) - 1, int(round(0.9 * (len(v) - 1))))]
    return f"{v[0]:.2f} / {statistics.median(v):.2f} / {p90:.2f} / {v[-1]:.2f}"


def write_performance(ev: dict, rows: list[dict]) -> None:
    keep = ""
    if PERF.exists():
        m = re.search(r"<!-- analysis:start -->.*?<!-- analysis:end -->", PERF.read_text(encoding="utf-8"), re.S)
        keep = m.group(0) if m else ""
    keep = keep or "<!-- analysis:start -->\n_Analysis written after reviewing this run._\n<!-- analysis:end -->"
    pos = [r for r in rows if r["kind"] == "positive"]
    ben = [r for r in rows if r["kind"] == "benign"]
    det = [r for r in pos if r["result"] == "DETECTED"]
    delays = [float(r["delay_s"]) for r in pos if r["delay_s"] != ""]
    lines = [f"# Detection performance (Sprint 10)\n",
             f"Generated by `python tests/attack-simulations/simulate.py report` from `reports/raw/attack-simulation-{ev['utc']}.json` "
             f"(campaign `{ev['marker']}`, attacker {ev['attacker']}). Every value below comes from that evidence file and the SIEM index; "
             "per-test rows: [attack-test-results.csv](attack-test-results.csv); plan: [attack-simulation-plan.md](attack-simulation-plan.md).\n",
             "## 1. Results\n", "| Metric | Value |", "|---|---|",
             f"| Positive tests executed | {len(pos)} |", f"| Positive tests detected | {len(det)} |",
             f"| **Detection rate** (detected / executed positives) | **{len(det)}/{len(pos)} = {100 * len(det) / len(pos):.1f} %** |" if pos else "| Detection rate | n/a |",
             f"| Detection delay, min / median / p90 / max (s) | {_stats(delays)} |",
             f"| Benign tests executed | {len(ben)} |",
             f"| Benign tests that raised a detection alert (false positives) | {sum(r['result'] == 'FALSE POSITIVE' for r in ben)} |",
             f"| Benign tests not visible in the index (inconclusive) | {sum(r['result'] == 'NOT PROCESSED' for r in ben)} |",
             f"| Detection alerts in the campaign window claimed by no test | {len(ev['unexplained_alerts'])} |", "",
             "**Detection delay** = alert timestamp (Wazuh manager) - source event timestamp (the event's own clock), corrected for the measured "
             "clock offsets of the manager and the source host (section 5). Raw values are in the CSV.\n",
             "## 2. Per scenario\n", "| Scenario | Positives detected | Detection rate | Delay min / median / p90 / max (s) | Benign tests | False positives |", "|---|---|---|---|---|---|"]
    for s in campaign.SCENARIOS:
        sp = [r for r in pos if r["scenario"] == s["id"]]
        sb = [r for r in ben if r["scenario"] == s["id"]]
        if not sp and not sb:
            lines.append(f"| {s['id']} {s['name']} | not executed | - | - | - | - |")
            continue
        sd = [r for r in sp if r["result"] == "DETECTED"]
        lines.append(f"| {s['id']} {s['name']} | {len(sd)}/{len(sp)} | {100 * len(sd) / len(sp):.0f} % | {_stats([float(r['delay_s']) for r in sp if r['delay_s'] != ''])} | "
                     f"{len(sb)} | {sum(r['result'] == 'FALSE POSITIVE' for r in sb)} |")
    lines += ["", "## 3. Per test\n", "| Test | Expected | Result | Alert | Event (source clock) | Alert (manager) | Delay (s) | Event |", "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['test_id']} {r['test']} | {r['expected_rules']} | {r['result']} | {r['alert_rule']} | {r['event_utc'][11:23] or '-'} | "
                     f"{r['alert_utc'][11:23] or '-'} | {r['delay_s'] if r['delay_s'] != '' else '-'} | {str(r['event']).replace('|', '/')[:90]} |")
    by_src: dict[str, list[float]] = {}
    for r in pos:
        if r["delay_s"] != "":
            by_src.setdefault(r["telemetry"], []).append(float(r["delay_s"]))
    lines += ["", "## 4. Delay by telemetry source\n", "| Source | Tests | min / median / p90 / max (s) |", "|---|---|---|"]
    lines += [f"| {k} | {len(v)} | {_stats(v)} |" for k, v in sorted(by_src.items())]
    c = ev["clocks"]
    lines += ["", "## 5. Clocks\n", "Offsets relative to the Windows host clock, measured before and after the campaign (a positive offset is a clock "
              "ahead of the host; uncertainty = half the round trip of the measurement).\n", "| Clock | Before (s) | After (s) | Uncertainty (s) |", "|---|---|---|---|"]
    for h in ("wsl", "manager", "vm-web", "vm-k3s"):
        fmt = lambda v, sign=True: "not measured" if v is None else (f"{v:+.3f}" if sign else f"{v:.3f}")
        lines.append(f"| {h} | {fmt(c['before'][h]['offset'])} | {fmt(c['after'][h]['offset'])} | {fmt(c['before'][h]['uncertainty'], False)} |")
    lines += ["", "## 6. False-positive observations\n", "Benign tests (each must be processed, shown by its visibility rule, and raise no detection alert):\n",
              "| Test | Visibility rule found | Detection alerts raised |", "|---|---|---|"]
    lines += [f"| {r['test_id']} {r['test']} | {r['alert_rule'] or 'not found'} | {r['detection_alerts_on_benign'] or 'none'} |" for r in ben]
    lines += ["", "Detection alerts in the campaign window that no test claims:\n"]
    if ev["unexplained_alerts"]:
        lines += ["| Time | Rule | Agent | Description | Carries the campaign marker |", "|---|---|---|---|---|"]
        lines += [f"| {u['timestamp'][11:19]} | {u['rule']['id']} | {u['agent']} | {u['rule']['description'][:90].replace('|', '/')} | {'yes' if u.get('campaign_marker') else 'no'} |"
                  for u in ev["unexplained_alerts"]]
    else:
        lines.append("none.")
    st = ev["steps"]
    s6out = (st.get("S6-host") or {}).get("out", "")
    agent_svc = (re.search(r"AGENT=(\w+)", s6out) or [None, "not run"])[1]
    lines += ["", "## 7. Cleanup verification\n", "| Check | Observed |", "|---|---|",
              f"| S1: no account with the marker on vm-web | {(st.get('S1-C1') or {}).get('out', 'not run')} |",
              f"| S3: ClusterRoleBinding of the refused attempt absent | HTTP {(st.get('S3-C1') or {}).get('status', 'not run')} |",
              f"| S3: dry-run ClusterRoleBinding absent | HTTP {(st.get('S3-C2') or {}).get('status', 'not run')} |",
              f"| S4: disposable bucket deleted (HEAD) | HTTP {(st.get('S4-C3') or {}).get('status', 'not run')} |",
              f"| S4: anonymous read after the revert | HTTP {(st.get('S4-anon-after') or {}).get('status', 'not run')} |",
              f"| S5: /tmp binary removed | {'TMP_CLEAN' if 'TMP_CLEAN' in (st.get('S5-host') or {}).get('out', '') else (st.get('S5-host') or {}).get('out', 'not run')[-40:]} |",
              f"| S6: disposable ConfigMap deleted (GET) | HTTP {(st.get('S6-C1') or {}).get('status', 'not run')} |",
              f"| S6: audit-rules file removed | {'RULES_CLEAN' if 'RULES_CLEAN' in (st.get('S6-host') or {}).get('out', '') else 'not run or left'} |",
              f"| S6: Wazuh agent on vm-web after the stop | {agent_svc} (service); {ev.get('agent_after_s6')} (manager) |",
              f"| Attacker secrets directory removed in WSL after every call | yes (the run stops otherwise) |"]
    if ev.get("notes"):
        lines += ["", "Notes: " + "; ".join(ev["notes"])]
    lines += ["", "## 8. Analysis\n", keep, ""]
    PERF.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def cmd_plan(_: argparse.Namespace) -> int:
    names, rules = technique_names(), rules_index()
    L = ["# Attack simulation plan (Sprint 10)\n",
         "Controlled, safe simulations of six attack scenarios against the PFA lab only. Generated from "
         "[tests/attack-simulations/campaign.py](../tests/attack-simulations/campaign.py) by `python tests/attack-simulations/simulate.py plan`; "
         "results: [attack-test-results.csv](attack-test-results.csv) and [detection-performance.md](detection-performance.md).\n",
         "## Environment and safety controls\n",
         "- **Targets:** only the allow-listed lab ([tests/attack-scenarios/allowlist.yml](../tests/attack-scenarios/allowlist.yml)): vm-web 10.10.10.20, "
         "the k3s API and MinIO on vm-k3s 10.10.10.30, namespaces shop/ci/data/storage, the lab buckets and disposable `pfa-dettest-*` buckets. "
         "`monitoring` only in S6 and only with `--allow-logging-impairment`. `soar` and `kube-system` never. No external system is contacted.",
         "- **Attacker position:** WSL Ubuntu (mirrored networking, source 10.10.10.1), as the Rules of Engagement require (§3.2: no attack tooling "
         "on the Windows host). `attacker.py` re-checks every step against the allow-list and refuses anything else; the host only orchestrates and reads the SIEM.",
         "- **Safe by construction:** no real password is guessed (the user names do not exist), no exploit or malware, refused attempts by "
         "low-privilege identities, server-side dry runs for privileged Kubernetes writes, disposable objects (bucket, ConfigMap, /tmp binary, "
         "audit file) created and removed in the same run, a 5-second agent stop with restart verified. Attempts that would matter if they "
         "succeeded carry a harmless payload (S4-P2: a deny-delete policy) or are undone at once (S6-P4).",
         "- **Credentials:** a 20-minute token for the low-privilege ServiceAccount, the lab MinIO keys and the lab kubeconfig, passed to WSL on stdin and "
         "deleted with the attacker's private directory after every call. Nothing is written to the repository.",
         "- **Marker:** every artefact carries `pfa-dettest-atk-<run>`, so the campaign is excluded from the false-positive corpus and traceable in the SIEM.",
         "- **Abort:** any refused step, attacker error or failed secret cleanup stops the run.\n",
         "## Metrics\n",
         "- **Detection rate** = detected positive tests / executed positive tests. A positive is detected when its expected rule fires on its own event (marker or exact fields) in the index.",
         "- **Detection delay** = alert timestamp (manager) - source event timestamp (the event's own field: sshd/sudo RFC 3339 time, auditd `msg=audit(...)`, "
         "Kubernetes `requestReceivedTimestamp`, MinIO and Falco `time`; for the agent stop, the time read on vm-web just before the command), "
         "corrected for clock offsets measured before and after the campaign.",
         "- **False positives:** detection alerts raised by the benign tests, plus every detection alert in the campaign window that no test claims.\n",
         "## Scenarios\n"]
    for s in campaign.SCENARIOS:
        L += [f"### {s['id']}. {s['name']}\n", f"**Objective.** {s['objective']}\n",
              "**MITRE ATT&CK.** " + "; ".join(f"{t} {names.get(t, '')}".strip() for t in s["attack"]) + f" (detections: {', '.join(s['detections'])}).\n",
              "**Required telemetry.** " + "; ".join(s["telemetry"]) + "\n",
              f"**Actor.** {s['actor']}.\n", f"**Safe simulation.** {s['simulation']}.\n",
              "| Test | Kind | What happens | Expected rule | Rule description |", "|---|---|---|---|---|"]
        for t in s["tests"]:
            rid = (t.get("expect") or t.get("proof"))
            exp = "/".join(rid) + (" (benign: visibility only, no detection alert)" if t["kind"] == "benign" else "")
            L.append(f"| {t['id']} | {t['kind']} | {t['name']} | {exp} | {rules.get(rid[0], (0, ''))[1][:110].replace('|', '/')} |")
        L += ["", f"**Expected false positives.** {s['false_positives']}\n", "**Cleanup.** " + " ".join(s["cleanup"]) + "\n"]
    L += ["## Execution order\n", "S1 (benign failures, 130 s pause so they leave DET-01's 120 s window, then the burst), S2, S3, S4, S5, S6 last: "
          "the agent stop loses events the agent has not shipped yet, so every vm-web event of S6 is written 30 s before it.\n"]
    PLAN.write_text("\n".join(L), encoding="utf-8", newline="\n")
    print(f"wrote {PLAN.relative_to(ROOT).as_posix()}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    run = sub.add_parser("run")
    run.add_argument("--allow-logging-impairment", action="store_true", help="permit S6 in the restricted namespace monitoring")
    run.add_argument("--only", help="comma-separated scenario ids")
    run.add_argument("--wait", type=float, default=420)
    sub.add_parser("report")
    args = p.parse_args()
    return {"plan": cmd_plan, "run": cmd_run, "report": cmd_report}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
