#!/usr/bin/env python3
"""Test the PFA detection rules (Sprint 7) against the running SIEM.

    python scripts/test_detections.py logtest [--only DET-01,DET-07]
        Replays tests/detections/DET-xx/{positive,negative}.json through wazuh-logtest (the
        manager's own rule engine, same ruleset as live analysis). One session per case, so
        correlation state (DET-01) never leaks between cases; sessions are deleted after use
        (each one holds a full copy of the ruleset in the manager's memory).
          positive case: some event must produce one of `expect` (a DET alert); with
                         `expect_first_at` the first alert must come exactly at that event
                         (e.g. the 8th failure of a correlation, not the 7th)
          negative case: the LAST event must produce one of `expect` (the benign rule it should
                         fall to) AND no event may produce any alerting rule of the detection

    python scripts/test_detections.py live [--only ...] [--wait 240]
        Generates real, benign events in the lab (allow-listed lab hosts only, see
        tests/attack-scenarios/allowlist.yml) and replays the real CloudTrail records of the
        test files through the LS-15 replay path, then requires the alerts in wazuh-alerts-*:
          positive scenario: an alert with one of the DET rule ids and the run's marker
          benign scenario:   the event's normal (visibility) alert with the marker is indexed,
                             proving it was processed, and NO alert of the detection has it
        Nothing is left behind: test buckets, annotations and tokens are removed or expire.
        Evidence: reports/raw/detection-tests-<UTC>.json (git-ignored).

A rule is validated only by these results, never because it parses (validate.py does that).
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests" / "detections"
RULES = ROOT / "detections" / "rules" / "wazuh"
META = ROOT / "detections" / "metadata"
REPLAY_FILE = Path(os.environ.get("PFA_REPLAY_DIR", r"C:\pfa-lab\replay")) / "cloudtrail-replay.json"
REPLAY_LOCATION = "/var/pfa/replay/cloudtrail-replay.json"
HOSTS = {"vm-web": "10.10.10.20", "vm-k3s": "10.10.10.30"}
MINIO = "http://10.10.10.30:30900"
SSH_KEY = Path.home() / ".ssh" / "pfa_lab_ed25519"
PROBE_KEY = Path.home() / ".ssh" / "pfa_lab_probe_ed25519"
KUBECONFIG = Path.home() / ".kube" / "pfa-lab.kubeconfig"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


siem = _load("pfa_siem", ROOT / "scripts" / "siem.py")
replay = _load("pfa_replay", ROOT / "scripts" / "replay-cloudtrail.py")
sys.path.insert(0, str(ROOT / "scripts"))
import lab_s3  # noqa: E402


# --------------------------------------------------------------------------- shared helpers
def implemented() -> list[str]:
    import yaml
    out = []
    for path in sorted(META.glob("DET-*.yml")):
        meta = yaml.safe_load(path.read_text(encoding="utf-8"))
        if meta.get("status") in ("implemented", "validated"):
            out.append(meta["id"])
    return out


def alerting_ids(det: str) -> set[str]:
    """Rule ids of a detection that raise an alert (level > 0)."""
    text = (RULES / f"{det}.xml").read_text(encoding="utf-8")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():  # same guard as validate.py
        raise SystemExit(f"{det}.xml: DOCTYPE/ENTITY declarations are not allowed")
    tree = ET.fromstring(f"<root>{text}</root>")  # repository file, entity-free (checked above)
    return {r.get("id") for r in tree.iter("rule") if int(r.get("level", "0")) > 0}


def event_text(event, case: dict, run_id: str) -> str:
    if case.get("wrap") == "cloudtrail":  # real CloudTrail record, wrapped like the aws-s3 wodle
        return json.dumps(replay.wazuh_aws_message(event["record"], event["file"], run_id), separators=(",", ":"))
    return event if isinstance(event, str) else json.dumps(event, separators=(",", ":"))


def cases(det: str, kind: str) -> list[dict]:
    path = TESTS / det / f"{kind}.json"
    return json.loads(path.read_text(encoding="utf-8"))["cases"] if path.exists() else []


# --------------------------------------------------------------------------- logtest
class Logtest:
    def __init__(self) -> None:
        self.env = siem.load_env()
        self.token = siem.manager_token(self.env)
        if not self.token:
            raise SystemExit("manager API not reachable")

    def run(self, events: list[str], fmt: str, location: str) -> list[dict]:
        session, out = None, []
        try:
            for ev in events:
                body = {"event": ev, "log_format": fmt, "location": location}
                if session:
                    body["token"] = session
                status, resp = siem.http("PUT", f"{siem.MANAGER_API}/logtest", "", "", token=self.token,
                                         body=body, timeout=60)
                data = resp.get("data", {}) if isinstance(resp, dict) else {}
                session = data.get("token") or session
                rule = data.get("output", {}).get("rule", {})
                out.append({"status": status, "rule": rule.get("id"), "level": rule.get("level"),
                            "description": rule.get("description"),
                            "warnings": [m for m in data.get("messages", []) if "WARNING" in m or "ERROR" in m]})
        finally:
            if session:
                siem.http("DELETE", f"{siem.MANAGER_API}/logtest/sessions/{session}", "", "", token=self.token)
        return out


def cmd_logtest(dets: list[str]) -> tuple[int, list[dict]]:
    lt, results = Logtest(), []
    for det in dets:
        alerting = alerting_ids(det)
        for kind in ("positive", "negative"):
            for case in cases(det, kind):
                evs = [event_text(e, case, "logtest") for e in case["events"]]
                out = lt.run(evs, case.get("log_format", "json"), case.get("location", "/var/log/pfa/test.json"))
                last = out[-1]["rule"] if out else None
                fired = sorted({o["rule"] for o in out if o["rule"] in alerting})
                if kind == "positive":
                    hits = [i for i, o in enumerate(out) if o["rule"] in case["expect"]]
                    at = case.get("expect_first_at")  # 1-based event number of the first alert
                    ok = bool(hits) and (at is None or hits[0] + 1 == at)
                    got = out[hits[0]]["rule"] if hits else last
                    where = f"event {hits[0] + 1}/{len(out)}" if hits else "never"
                else:
                    ok = last in case["expect"] and not fired
                    got, where = last, f"event {len(out)}/{len(out)}"
                results.append({"det": det, "kind": kind, "case": case["name"], "origin": case.get("origin", ""),
                                "events": len(evs), "expect": case["expect"], "got": got, "where": where,
                                "level": out[-1]["level"] if out else None,
                                "det_alerts_fired": fired, "ok": ok,
                                "warnings": sorted({w for o in out for w in o["warnings"]})})
    return (0 if results and all(r["ok"] for r in results) else 1), results


# --------------------------------------------------------------------------- live
def run(cmd: list[str], timeout: float = 90, stdin: str | None = None) -> tuple[int, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin)
    return p.returncode, (p.stdout + p.stderr).strip()


def ssh(host: str, command: str, user: str = "ops", key: Path = SSH_KEY, stdin: str | None = None) -> tuple[int, str]:
    return run(["ssh", "-i", str(key), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "ConnectTimeout=8", f"{user}@{HOSTS[host]}", command], stdin=stdin)


def kubectl(*args: str, cfg: Path = KUBECONFIG) -> tuple[int, str]:
    return run(["kubectl", "--kubeconfig", str(cfg), *args])


@dataclass
class Expect:
    det: str
    kind: str            # positive | negative
    name: str
    rules: list[str]     # positive: DET rule ids; negative: the benign rule that proves processing
    filters: list[dict]  # extra OpenSearch filters (marker, agent, event name...)
    t0: float
    found: dict | None = None
    det_hits: list[dict] = field(default_factory=list)
    ok: bool = False
    silent: bool = False                                   # benign by design: produces no alert
    proof: list["Expect"] = field(default_factory=list)    # later records of the same replay write


class Live:
    def __init__(self, wait: float) -> None:
        self.env = siem.load_env()
        self.admin = ("admin", self.env["WAZUH_INDEXER_PASSWORD"])
        self.run_id = secrets.token_hex(4)
        self.marker = f"pfa-dettest-{self.run_id}"
        self.wait = wait
        self.expects: list[Expect] = []
        self.notes: list[str] = []

    # ---- bookkeeping
    def expect(self, det, kind, name, rules, filters, t0, silent=False) -> "Expect":
        e = Expect(det, kind, name, list(rules), filters, t0, silent=silent)
        self.expects.append(e)
        return e

    def search(self, rule_ids, filters, t0, size=3) -> list[dict]:
        since = dt.datetime.fromtimestamp(t0 - 5, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        q = {"size": size, "sort": [{"timestamp": "desc"}],
             "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "agent.name"],
             "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}},
                                           {"terms": {"rule.id": list(rule_ids)}}] + filters}}}
        status, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *self.admin, body=q)
        return [h["_source"] for h in body.get("hits", {}).get("hits", [])] if status == 200 else []

    def verify(self) -> None:
        deadline = time.time() + self.wait
        pending = [e for e in self.expects if not e.silent]
        while pending and time.time() < deadline:
            for e in list(pending):
                hits = self.search(e.rules, e.filters, e.t0)
                if hits:
                    e.found = hits[0]
                    pending.remove(e)
            if pending:
                time.sleep(10)
        time.sleep(15)  # let any late DET alert of a benign scenario arrive before judging it
        for e in self.expects:
            alerting = sorted(alerting_ids(e.det))
            e.det_hits = self.search(alerting, e.filters, e.t0, size=5) if e.kind == "negative" else []
            if e.silent:  # nothing to find; processed if a LATER line of the same write was indexed
                e.ok = any(p.found for p in e.proof) and not e.det_hits
            else:
                e.ok = bool(e.found) and not e.det_hits

    # ---- event generators (each one benign, scoped to lab identities and the run marker)
    def replay_cases(self, det: str) -> None:
        """Replay the real CloudTrail records of the test files through the LS-15 path.
        Benign cases are written first: an indexed positive written after them proves the
        manager read past them (needed for benign records that raise no alert at all)."""
        lines, plans = [], []
        for kind in ("negative", "positive"):
            for case in cases(det, kind):
                if case.get("wrap") != "cloudtrail":
                    continue
                rid = f"{self.run_id}-{det.lower()}-{kind[0]}{len(plans)}"
                for ev in case["events"]:
                    lines.append(event_text(ev, case, rid))
                plans.append((kind, case, rid))
        if not lines:
            return
        t0 = time.time()
        with REPLAY_FILE.open("a", encoding="utf-8", newline="\n") as out:
            for line in lines:
                out.write(line + "\n")
        made = []
        for kind, case, rid in plans:
            silent = case.get("live") == "silent"
            made.append(self.expect(det, kind, f"CloudTrail replay: {case['name']}", [] if silent else case["expect"],
                                    [{"term": {"data.aws.log_info.replay_run": rid}}], t0, silent=silent))
        for i, e in enumerate(made):
            if e.silent:
                e.proof = [p for p in made[i + 1:] if p.kind == "positive"]

    def det01(self) -> None:
        # benign first: 3 failures (below the 8/120 s threshold); the counter must expire
        # before the positive burst, so wait out the 120 s window.
        user_b = f"{self.marker}-b"
        t0 = time.time()
        for _ in range(3):
            ssh("vm-web", "true", user=user_b, key=PROBE_KEY)
        self.expect("DET-01", "negative", "3 SSH failures from one source (below threshold)", ["5710"],
                    [{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": user_b}}], t0)
        self.notes.append("DET-01: waiting 130 s so the benign failures leave the 120 s window")
        time.sleep(130)
        t1 = time.time()
        for _ in range(9):
            ssh("vm-web", "true", user=self.marker, key=PROBE_KEY)
        self.expect("DET-01", "positive", "9 SSH failures from one source in < 120 s", ["101010"],
                    [{"term": {"agent.name": "vm-web"}}, {"term": {"data.srcip": "10.10.10.1"}}], t1)

    def det07(self, probe_cfg: Path) -> None:
        t0 = time.time()
        rc, out = kubectl("create", "clusterrolebinding", self.marker, "--clusterrole=cluster-admin",
                          "--serviceaccount=security:logging-probe", cfg=probe_cfg)
        self.notes.append(f"DET-07 probe RBAC escalation attempt: rc={rc} {'forbidden' if 'forbidden' in out.lower() else out[-120:]}")
        # a denied create carries no objectRef.name (the body is never decoded on a 403)
        self.expect("DET-07", "positive", "K8s: low-privilege SA tries to bind cluster-admin (403)", ["101071"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.objectRef.resource": "clusterrolebindings"}},
                     {"term": {"data.verb": "create"}},
                     {"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}], t0)
        # approved identity, server-side dry run: authorised, audited with the roleRef, nothing stored
        rc, out = kubectl("create", "clusterrolebinding", f"{self.marker}-admin", "--clusterrole=cluster-admin",
                          "--serviceaccount=security:logging-probe", "--dry-run=server")
        self.expect("DET-07", "negative", "K8s: approved admin binds cluster-admin (server dry run)", ["100113"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"match_phrase": {"full_log": f"{self.marker}-admin"}}], t0)
        rc, out = ssh("vm-web", f"sudo -S -k /bin/echo {self.marker}", user="pfa-probe", key=PROBE_KEY,
                      stdin="not-the-password\n")
        self.expect("DET-07", "positive", "Linux: sudo by a user not in sudoers", ["101072"],
                    [{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": self.marker}}], t0)
        ssh("vm-web", f"sudo /bin/echo {self.marker}-ops")
        self.expect("DET-07", "negative", "Linux: sudo by an administrator", ["5402", "5403"],
                    [{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": f"{self.marker}-ops"}}], t0)
        self.replay_cases("DET-07")

    def det12(self) -> None:
        root = (self.env["MINIO_ROOT_USER"], self.env["MINIO_ROOT_PASSWORD"])
        app = ("shop-api", self.env["MINIO_SHOP_API_SECRET_KEY"])
        bucket, obj = self.marker, "exposure-test.txt"
        t0 = time.time()
        steps = []
        s = lambda *a, k=root, **kw: lab_s3.request(MINIO, *a, access_key=k[0], secret_key=k[1], user_agent=self.marker, **kw)[0]
        steps.append(("create bucket", s("PUT", f"/{bucket}/")))
        steps.append(("put object", s("PUT", f"/{bucket}/{obj}", body=b"PFA detection test object - no data\n")))
        steps.append(("get bucket policy (benign read)", s("GET", f"/{bucket}/", {"policy": ""})))
        steps.append(("anonymous GET before (expect 403)", lab_s3.request(MINIO, "GET", f"/{bucket}/{obj}")[0]))
        policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]},
                                                          "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::{bucket}/*"]}]}
        steps.append(("put public-read bucket policy", s("PUT", f"/{bucket}/", {"policy": ""}, body=json.dumps(policy).encode())))
        steps.append(("anonymous GET after (exposure: expect 200)", lab_s3.request(MINIO, "GET", f"/{bucket}/{obj}")[0]))
        steps.append(("delete bucket policy", s("DELETE", f"/{bucket}/", {"policy": ""})))
        steps.append(("anonymous GET after revert (expect 403)", lab_s3.request(MINIO, "GET", f"/{bucket}/{obj}")[0]))
        steps.append(("delete object", s("DELETE", f"/{bucket}/{obj}")))
        steps.append(("delete bucket", s("DELETE", f"/{bucket}/")))
        self.notes.append("DET-12 MinIO exposure steps: " + "; ".join(f"{n}={c}" for n, c in steps))
        flt = [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.api.bucket": bucket}}]
        self.expect("DET-12", "positive", "MinIO: test bucket made public (anonymous read proven)", ["101120"],
                    flt + [{"term": {"data.api.name": "PutBucketPolicy"}}], t0)
        self.expect("DET-12", "negative", "MinIO: bucket policy removed (revert)", ["100142"],
                    flt + [{"term": {"data.api.name": "DeleteBucketPolicy"}}], t0)
        self.expect("DET-12", "negative", "MinIO: object written to a private bucket", ["100143"],
                    flt + [{"term": {"data.api.name": "PutObject"}}], t0)
        code = s("PUT", "/shop-invoices/", {"policy": ""}, k=app, body=json.dumps(policy).encode())
        self.notes.append(f"DET-12 workload key PutBucketPolicy on shop-invoices: HTTP {code}")
        self.expect("DET-12", "positive", "MinIO: workload key tries to change a bucket policy (403)", ["101121"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.userAgent": self.marker}},
                     {"term": {"data.api.bucket": "shop-invoices"}}], t0)
        self.replay_cases("DET-12")

    def det15(self, probe_cfg: Path) -> None:
        app = ("shop-api", self.env["MINIO_SHOP_API_SECRET_KEY"])
        t0 = time.time()
        code = lab_s3.request(MINIO, "PUT", "/minio/admin/v3/add-user", {"accessKey": f"{self.marker}-user"}, body=b"{}",
                              access_key=app[0], secret_key=app[1], user_agent=self.marker)[0]
        self.notes.append(f"DET-15 workload key AddUser: HTTP {code}")
        self.expect("DET-15", "positive", "MinIO: workload key tries to create a user (403)", ["101153"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.userAgent": self.marker}},
                     {"term": {"data.api.name": "AddUser"}}], t0)
        rc, out = kubectl("-n", "security", "create", "token", self.marker, cfg=probe_cfg)
        self.notes.append(f"DET-15 probe token request: rc={rc} {'forbidden' if 'forbidden' in out.lower() else out[-120:]}")
        self.expect("DET-15", "positive", "K8s: low-privilege SA requests a token for another SA (403)", ["101155"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"match_phrase": {"full_log": self.marker}}], t0)
        rc, out = kubectl("-n", "security", "create", "token", "default", "--duration=10m")
        self.notes.append(f"DET-15 admin token for security/default (10 min, discarded): rc={rc}")
        self.expect("DET-15", "positive", "K8s: token minted for security/default outside the approved pattern", ["101154"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.objectRef.name": "default"}},
                     {"term": {"data.objectRef.subresource": "token"}}], t0)
        self.replay_cases("DET-15")

    def det16(self, probe_cfg: Path) -> None:
        t0 = time.time()
        rc, out = kubectl("-n", "monitoring", "annotate", "daemonset", "fluent-bit", f"pfa-dettest={self.marker}", "--overwrite")
        self.notes.append(f"DET-16 annotate fluent-bit DaemonSet: rc={rc}")
        self.expect("DET-16", "positive", "K8s: logging DaemonSet modified (annotation)", ["101162"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"match_phrase": {"full_log": self.marker}}], t0)
        rc, out = kubectl("-n", "monitoring", "annotate", "daemonset", "fluent-bit", "pfa-dettest-")
        self.notes.append(f"DET-16 annotation removed: rc={rc}")
        rc, out = kubectl("-n", "monitoring", "delete", "daemonset", "falco", "--dry-run=server", cfg=probe_cfg)
        self.notes.append(f"DET-16 probe delete falco (server dry run): rc={rc} {'forbidden' if 'forbidden' in out.lower() else out[-120:]}")
        self.expect("DET-16", "positive", "K8s: low-privilege SA tries to delete the Falco DaemonSet (403)", ["101163"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.objectRef.name": "falco"}},
                     {"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}], t0)
        rc, out = kubectl("-n", "shop", "annotate", "deployment", "shop-api", f"pfa-dettest={self.marker}-shop", "--overwrite")
        kubectl("-n", "shop", "annotate", "deployment", "shop-api", "pfa-dettest-")
        self.expect("DET-16", "negative", "K8s: application Deployment modified (not logging)", ["100116"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"match_phrase": {"full_log": f"{self.marker}-shop"}}], t0)
        app = ("shop-api", self.env["MINIO_SHOP_API_SECRET_KEY"])
        code = lab_s3.request(MINIO, "PUT", "/minio/admin/v3/set-config-kv", body=b"audit_webhook enable=off",
                              access_key=app[0], secret_key=app[1], user_agent=self.marker)[0]
        self.notes.append(f"DET-16 workload key SetConfigKV (audit_webhook enable=off): HTTP {code}")
        self.expect("DET-16", "positive", "MinIO: workload key tries to switch the audit webhook off (403)", ["101166"],
                    [{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.userAgent": self.marker}}], t0)
        self.replay_cases("DET-16")

    def probe_kubeconfig(self, tmp: Path) -> Path:
        """Token-only kubeconfig for the low-privilege probe SA (as verify-cloud-logging.py)."""
        import yaml
        rc, token = kubectl("-n", "security", "create", "token", "logging-probe", "--duration=10m")
        if rc != 0:
            raise SystemExit(f"cannot issue the probe token: {token[-200:]}")
        cluster = yaml.safe_load(KUBECONFIG.read_text(encoding="utf-8"))["clusters"][0]
        cfg = {"apiVersion": "v1", "kind": "Config", "clusters": [cluster],
               "users": [{"name": "probe", "user": {"token": token.strip()}}],
               "contexts": [{"name": "probe", "context": {"cluster": cluster["name"], "user": "probe"}}],
               "current-context": "probe"}
        path = tmp / "probe.kubeconfig"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return path


def cmd_live(dets: list[str], wait: float) -> tuple[int, list[dict], Live]:
    live = Live(wait)
    with tempfile.TemporaryDirectory() as tmp:
        probe = live.probe_kubeconfig(Path(tmp))
        if "DET-07" in dets:
            live.det07(probe)
        if "DET-12" in dets:
            live.det12()
        if "DET-15" in dets:
            live.det15(probe)
        if "DET-16" in dets:
            live.det16(probe)
        if "DET-01" in dets:  # last: it waits out a correlation window
            live.det01()
    live.verify()
    results = [{"det": e.det, "kind": e.kind, "case": e.name, "expect": e.rules or ["(no alert)"],
                "got": e.found["rule"]["id"] if e.found else ("silent, processed" if e.silent and e.ok else None),
                "alert": e.found, "det_alerts_on_benign": e.det_hits, "ok": e.ok} for e in live.expects]
    return (0 if results and all(r["ok"] for r in results) else 1), results, live


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["logtest", "live"])
    ap.add_argument("--only", default="", help="comma-separated DET ids (default: every implemented detection)")
    ap.add_argument("--wait", type=float, default=240, help="live: seconds to wait for alerts")
    args = ap.parse_args()
    dets = [d.strip() for d in args.only.split(",") if d.strip()] or implemented()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if args.mode == "logtest":
        rc, results = cmd_logtest(dets)
        extra = {}
    else:
        rc, results, live = cmd_live(dets, args.wait)
        extra = {"run_id": live.run_id, "marker": live.marker, "notes": live.notes}
        for n in live.notes:
            print("  note:", n)
    width = max((len(r["case"]) for r in results), default=10)
    for r in results:
        warn = f"  warnings={r['warnings']}" if r.get("warnings") else ""
        extra_det = f"  DET ALERTS ON BENIGN: {[h['rule']['id'] for h in r['det_alerts_on_benign']]}" if r.get("det_alerts_on_benign") else ""
        fired = f"  DET fired: {r['det_alerts_fired']}" if r.get("det_alerts_fired") and r["kind"] == "negative" else ""
        where = f" ({r['where']})" if r.get("where") and r["kind"] == "positive" else ""
        print(f"{'PASS' if r['ok'] else 'FAIL'}  {r['det']}  {r['kind']:8}  {r['case']:<{width}}  expect {'/'.join(r['expect'])} got {r['got']}{where}{fired}{extra_det}{warn}")
    passed = sum(r["ok"] for r in results)
    print(f"{args.mode}: {passed}/{len(results)} passed")
    out = ROOT / "reports" / "raw" / f"detection-tests-{args.mode}-{stamp}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"mode": args.mode, "utc": stamp, "detections": dets, **extra, "results": results},
                              indent=1, default=str), encoding="utf-8")
    print(f"evidence: {out.relative_to(ROOT).as_posix()} (git-ignored)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
