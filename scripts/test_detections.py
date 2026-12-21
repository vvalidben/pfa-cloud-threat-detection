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
        if meta.get("status") in ("implemented", "deployed", "tested", "verified"):
            out.append(meta["id"])
    return out


def alerting_ids(det: str) -> set[str]:
    """Rule ids of a detection that raise an alert (level > 0)."""
    text = (RULES / f"{det}.xml").read_text(encoding="utf-8")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():  # same guard as validate.py
        raise SystemExit(f"{det}.xml: DOCTYPE/ENTITY declarations are not allowed")
    tree = ET.fromstring(f"<root>{text}</root>")  # repository file, entity-free (checked above)
    return {r.get("id") for r in tree.iter("rule") if is_alerting(r)}


def is_alerting(rule: ET.Element) -> bool:
    """Level > 0 and not an expected-activity or context rule (those keep visibility only)."""
    groups = set((rule.findtext("group") or "").replace(" ", "").split(","))
    return int(rule.get("level", "0")) > 0 and not groups & {"pfa_expected", "pfa_context"}


def event_text(event, case: dict, run_id: str) -> str:
    if case.get("wrap") == "cloudtrail":  # real CloudTrail record, wrapped like the aws-s3 wodle
        return json.dumps(replay.wazuh_aws_message(event["record"], event["file"], run_id), separators=(",", ":"))
    return event if isinstance(event, str) else json.dumps(event, separators=(",", ":"))


def cases(det: str, kind: str) -> list[dict]:
    path = TESTS / det / f"{kind}.json"
    return json.loads(path.read_text(encoding="utf-8"))["cases"] if path.exists() else []


# --------------------------------------------------------------------------- logtest
class Logtest:
    """wazuh-logtest through the manager API. The API allows 300 requests per minute
    (api.yaml max_request_per_minute): above it every call answers HTTP 429, which earlier test
    runs misread as "no rule". Calls are paced to 270 per minute and a 429 is waited out."""
    RATE = 270

    def __init__(self) -> None:
        self.env = siem.load_env()
        self.token = siem.manager_token(self.env)
        if not self.token:
            raise SystemExit("manager API not reachable")
        self._calls: list[float] = []

    def _pace(self) -> None:
        now = time.time()
        self._calls = [c for c in self._calls if now - c < 60]
        if len(self._calls) >= self.RATE:
            time.sleep(60 - (now - self._calls[0]) + 0.5)
        self._calls.append(time.time())

    def _call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict | str]:
        for attempt in range(8):
            self._pace()
            status, resp = siem.http(method, f"{siem.MANAGER_API}{path}", "", "", token=self.token, body=body, timeout=60)
            if status == 401:  # token expired (15 min): renew
                self.token = siem.manager_token(self.env)
                continue
            if status != 429:
                return status, resp
            time.sleep(15)
        return status, resp

    def run(self, events: list[str], fmt: str, location: str) -> list[dict]:
        session, out = None, []
        try:
            for ev in events:
                body = {"event": ev, "log_format": fmt, "location": location}
                if session:
                    body["token"] = session
                status, resp = self._call("PUT", "/logtest", body)
                data = resp.get("data", {}) if isinstance(resp, dict) else {}
                session = data.get("token") or session
                rule = data.get("output", {}).get("rule", {})
                out.append({"status": status, "rule": rule.get("id"), "level": rule.get("level"),
                            "description": rule.get("description"),
                            "warnings": [m for m in data.get("messages", []) if "WARNING" in m or "ERROR" in m]})
        finally:
            if session:
                self._call("DELETE", f"/logtest/sessions/{session}")
        return out


def _timeframe(det: str) -> int | None:
    """Largest correlation window of a detection (seconds), or None."""
    tree = ET.fromstring(f"<root>{(RULES / f'{det}.xml').read_text(encoding='utf-8')}</root>")
    frames = [int(r.get("timeframe")) for r in tree.iter("rule") if r.get("timeframe")]
    return max(frames) if frames else None


def cmd_logtest(dets: list[str]) -> tuple[int, list[dict]]:
    """Every case through wazuh-logtest. An answer without a rule (the manager overloaded or
    restarting) is an infrastructure ERROR, retried twice, never counted as a detection result.
    A correlation case that took longer than the rule's time window is INCONCLUSIVE: logtest
    correlates on processing time, so a slow manager can make a correct rule miss."""
    lt, results = Logtest(), []
    for det in dets:
        alerting = alerting_ids(det)
        window = _timeframe(det)
        for kind in ("positive", "negative"):
            for case in cases(det, kind):
                evs = [event_text(e, case, "logtest") for e in case["events"]]
                for attempt in range(3):
                    started = time.time()
                    out = lt.run(evs, case.get("log_format", "json"), case.get("location", "/var/log/pfa/test.json"))
                    elapsed = round(time.time() - started, 1)
                    if out and all(o["status"] == 200 and o["rule"] for o in out):
                        break
                    time.sleep(10 * (attempt + 1))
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
                if not (out and all(o["status"] == 200 and o["rule"] for o in out)):
                    verdict = "ERROR"      # no answer from the rule engine: not a detection result
                elif ok:
                    verdict = "PASS"
                elif case.get("expect_first_at") and window and elapsed > window:
                    verdict = "INCONCLUSIVE"  # replay slower than the correlation window
                else:
                    verdict = "FAIL"
                results.append({"det": det, "kind": kind, "case": case["name"], "origin": case.get("origin", ""),
                                "events": len(evs), "expect": case["expect"], "got": got, "where": where,
                                "level": out[-1]["level"] if out else None, "seconds": elapsed,
                                "det_alerts_fired": fired, "ok": verdict == "PASS", "verdict": verdict,
                                "warnings": sorted({w for o in out for w in o["warnings"]})})
    return (0 if results and all(r["ok"] for r in results) else 1), results


# --------------------------------------------------------------------------- corpus (false positives)
# Real lab telemetry from the index, replayed through the full ruleset: every detection alert it
# raises is a false-positive candidate (the lab ran no attack outside the marked tests).
CORPUS = {  # rule id -> max events (benign telemetry; Suricata, ufw and PAM are sampled)
    "100110": 0, "100111": 400, "100112": 400, "100113": 400, "100114": 400, "100115": 400, "100116": 400,
    "100141": 400, "100142": 400, "100143": 400, "100131": 400, "100151": 300, "100152": 300, "100120": 100,
    "5402": 800, "5403": 100, "5407": 100, "5715": 500, "5501": 150, "5502": 150, "5503": 50,
    "100101": 100, "100102": 100, "100103": 100, "80710": 100, "100104": 300, "100105": 50,
    "100106": 900, "100107": 900, "501": 50, "502": 50, "503": 50, "504": 50, "506": 50,
    "100171": 400, "100172": 50, "100173": 20,  # LS-16 enrichment (Sprint 9): real lookups only
}
# Not benign: attack simulations of Sprints 7-8 and the verifier's canary identity
# (docs/cloud-audit-logging.md §7), whose refused calls are deliberate (DET-19 live scenario).
# abuseipdb-fixture: enrichment from the e2e fixture provider (test data, not a reputation).
TEST_MARKERS = ("pfa-dettest", "pfa-falco-check", "system:serviceaccount:security:logging-probe", "abuseipdb-fixture")


def _format(src: dict) -> str:
    name = (src.get("decoder") or {}).get("name", "")
    return "json" if name == "json" else "audit" if name == "auditd" else "syslog"


def cmd_corpus(window_minutes: int = 10) -> tuple[int, list[dict], dict]:
    env = siem.load_env()
    admin = ("admin", env["WAZUH_INDEXER_PASSWORD"])
    events = []
    for rid, limit in CORPUS.items():
        if not limit:
            continue
        body = {"size": limit, "sort": [{"timestamp": "asc"}], "_source": ["timestamp", "full_log", "location", "decoder", "agent.name", "rule.id"],
                "query": {"bool": {"filter": [{"term": {"rule.id": rid}}, {"exists": {"field": "full_log"}}],
                                   "must_not": [{"term": {"rule.groups": "pfa_det"}}]}}}
        if limit < 500:  # spread the sample over the whole period
            body["sort"] = [{"_script": {"type": "number", "order": "asc", "script": {"source": "doc['timestamp'].value.toInstant().toEpochMilli() % 7919"}}}]
        status, resp = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *admin, body=body, timeout=120)
        for h in resp.get("hits", {}).get("hits", []) if status == 200 else []:
            src = h["_source"]
            if any(m in src.get("full_log", "") for m in TEST_MARKERS):
                continue
            events.append(src)
    events.sort(key=lambda s: s["timestamp"])
    windows: dict[tuple, list[dict]] = {}
    for src in events:
        ts = dt.datetime.fromisoformat(src["timestamp"].replace("Z", "+00:00").replace("+0000", "+00:00"))
        key = (ts.strftime("%Y%m%d%H"), ts.minute // window_minutes, src.get("location", ""), _format(src))
        windows.setdefault(key, []).append(src)
    lt = Logtest()
    alerting = {rid: det for det in sorted(f.stem for f in RULES.glob("DET-*.xml")) for rid in alerting_ids(det)}  # every deployed rule file
    hits, errors, per_rule = [], 0, {}
    for (_, _, location, fmt), group in sorted(windows.items()):
        out = lt.run([s["full_log"] for s in group], fmt, location)
        for src, o in zip(group, out):
            if o["status"] != 200 or not o["rule"]:
                errors += 1
                continue
            per_rule[src["rule"]["id"]] = per_rule.get(src["rule"]["id"], 0) + 1
            if o["rule"] in alerting:
                hits.append({"det": alerting[o["rule"]], "rule": o["rule"], "level": o["level"], "description": o["description"],
                             "original_rule": src["rule"]["id"], "timestamp": src["timestamp"], "agent": (src.get("agent") or {}).get("name"),
                             "event": src["full_log"][:600]})
    summary = {"events": len(events), "windows": len(windows), "errors": errors, "replayed_by_rule": per_rule,
               "det_alerts": len(hits), "by_rule": {}}
    for h in hits:
        summary["by_rule"][h["rule"]] = summary["by_rule"].get(h["rule"], 0) + 1
    return (0 if not hits and not errors else 1), hits, summary


# --------------------------------------------------------------------------- deployed / report
MANAGER_CONTAINER = "pfa-siem-wazuh.manager-1"
REPORT = ROOT / "reports" / "detection-test-results.csv"


def cmd_deployed() -> tuple[int, list[dict]]:
    """Is every rule of every detection file loaded by the running manager? The manager API
    lists the rules it parsed (id, level, file); the manager log must show no rule-load warning
    for them since the last ruleset (re)load."""
    lt = Logtest()
    log = subprocess.run(["docker", "exec", MANAGER_CONTAINER, "sh", "-c",
                          "grep -n -E 'analysisd: INFO: (Started|Reloading ruleset)|analysisd: WARNING|analysisd: ERROR' /var/ossec/logs/ossec.log | tail -400"],
                         capture_output=True, text=True, timeout=60).stdout.splitlines()
    since = max((i for i, ln in enumerate(log) if "Started" in ln or "Reloading ruleset" in ln), default=0)
    warnings = log[since:]
    results = []
    for path in sorted(RULES.glob("DET-*.xml")):
        det = path.stem
        tree = ET.fromstring(f"<root>{path.read_text(encoding='utf-8')}</root>")
        want = {r.get("id"): r.get("level") for r in tree.iter("rule")}
        status, resp = lt._call("GET", f"/rules?rule_ids={','.join(want)}&limit=500")
        items = resp.get("data", {}).get("affected_items", []) if isinstance(resp, dict) else []
        loaded = {str(i["id"]): i for i in items if i.get("filename") == f"zz_pfa_det_{det}.xml"}
        missing = [r for r in want if r not in loaded]
        wrong = [r for r, lv in want.items() if r in loaded and str(loaded[r].get("level")) != lv]
        warn = [w for w in warnings if any(f"'{r}'" in w for r in want)]
        ok = status == 200 and not missing and not wrong and not warn
        results.append({"det": det, "kind": "deployment", "case": f"{len(want)} rules loaded from zz_pfa_det_{det}.xml",
                        "expect": sorted(want), "got": sorted(loaded), "missing": missing, "level_mismatch": wrong,
                        "warnings": warn[:5], "ok": ok, "verdict": "PASS" if ok else "FAIL"})
    return (0 if all(r["ok"] for r in results) else 1), results


def _latest(pattern: str) -> list[Path]:
    return sorted((ROOT / "reports" / "raw").glob(pattern))


def cmd_report() -> int:
    """reports/detection-test-results.csv from the evidence files only (never typed by hand):
    for each detection the newest deployment check, the newest logtest run that covered it,
    the newest live run that covered it, and the newest false-positive corpus replay."""
    import csv
    rows: list[list] = []
    def add(stage, det, r, run, evidence):
        rows.append([det, stage, r.get("kind", ""), r.get("case", ""), (r.get("origin") or "").split(":")[0],
                     "/".join(r.get("expect") or []) if isinstance(r.get("expect"), list) else r.get("expect", ""),
                     r.get("got") if not isinstance(r.get("got"), list) else len(r["got"]),
                     r.get("verdict") or ("PASS" if r.get("ok") else "FAIL"), r.get("seconds", ""), run, evidence])
    dets = sorted(f.stem for f in RULES.glob("DET-*.xml"))
    for mode, stage in (("deployed", "deployed"), ("logtest", "tested"), ("live", "verified")):
        files = _latest(f"detection-tests-{mode}-*.json")
        for det in dets:
            for f in reversed(files):
                data = json.loads(f.read_text(encoding="utf-8"))
                mine = [r for r in data["results"] if r["det"] == det]
                if mine:
                    for r in mine:
                        add(stage, det, r, data["utc"], f.name)
                    break
    # DET-18 lives in the threat-intelligence pipeline: its live evidence is the DECLARED runs of
    # scripts/test_threat_intel.py live --expect (a real AbuseIPDB lookup; the e2e fixture runs and
    # undeclared connectivity checks are not live evidence). Latest result per case.
    if "DET-18" in dets:
        det18, latest = alerting_ids("DET-18"), {}
        for f in _latest("threat-intel-live-*.json"):
            data = json.loads(f.read_text(encoding="utf-8"))
            for c in data["cases"]:
                if c.get("declared"):
                    latest[c["name"]] = (c, data["utc"], f.name)
        for c, utc, name in latest.values():
            got = sorted({a["rule"] for a in c.get("ti_alerts", [])})
            add("verified", "DET-18", {"kind": "positive" if c["expect_ti"] in det18 else "negative",
                                       "case": f"AbuseIPDB live: {c['ip']} ({(c.get('observed') or {}).get('verdict', 'no enrichment')})",
                                       "origin": "real", "expect": [c["expect_ti"]], "got": "/".join(got) or "none",
                                       "verdict": c["verdict"]}, utc, name)
    corpus = _latest("detection-corpus-*.json")
    if corpus:
        data = json.loads(corpus[-1].read_text(encoding="utf-8"))
        s = data["summary"]
        by_det: dict[str, int] = {}
        for h in data["det_alerts"]:
            by_det[h["det"]] = by_det.get(h["det"], 0) + 1
        clean = s["errors"] == 0
        # A replay proves nothing for a detection whose rules were not deployed yet when it ran
        # (Sprint 9: DET-18 would have shown a vacuous "0 alerts, PASS").
        first_deployed: dict[str, str] = {}
        for f in _latest("detection-tests-deployed-*.json"):
            dep = json.loads(f.read_text(encoding="utf-8"))
            for r in dep["results"]:
                if r["verdict"] == "PASS":
                    first_deployed.setdefault(r["det"], dep["utc"])
        for det in dets:
            n = by_det.get(det, 0)
            if det not in first_deployed or first_deployed[det] > data["utc"]:
                add("fp-corpus", det, {"kind": "false-positive replay", "case": "latest corpus replay predates this detection's deployment",
                                       "origin": "real", "expect": ["0 alerts"], "got": "not replayed", "verdict": "NOT RUN"},
                    data["utc"], corpus[-1].name)
                continue
            add("fp-corpus", det, {"kind": "false-positive replay", "case": f"{s['events']} real lab events replayed ({s['errors']} engine errors)",
                                   "origin": "real", "expect": ["0 alerts"], "got": f"{n} alerts",
                                   "verdict": ("PASS" if n == 0 else "REVIEW") if clean else "INCONCLUSIVE"}, data["utc"], corpus[-1].name)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    with REPORT.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["detection", "stage", "kind", "case", "origin", "expected", "observed", "verdict", "seconds", "run_utc", "evidence"])
        w.writerows(rows)
    summary: dict[tuple, int] = {}
    for r in rows:
        summary[(r[0], r[1], r[7])] = summary.get((r[0], r[1], r[7]), 0) + 1
    for det in dets:
        print(det, {f"{st}:{v}": n for (d, st, v), n in sorted(summary.items()) if d == det})
    print(f"wrote {REPORT.relative_to(ROOT).as_posix()} ({len(rows)} rows)")
    return 0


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

    # ------------------------------------------------------------------ Sprint 8 scenarios
    def _k8s(self, *filters):
        return [{"term": {"agent.name": "vm-k3s"}}] + list(filters)

    def _web(self, *filters):
        return [{"term": {"agent.name": "vm-web"}}] + list(filters)

    def _mp(self, text):
        return {"match_phrase": {"full_log": text}}

    def det19(self, probe_cfg: Path) -> None:
        t0 = time.time()
        for i in range(12):  # 12 refused reads by the probe ServiceAccount within seconds
            kubectl("-n", ["data", "shop", "storage", "default"][i % 4], "get", "secrets", cfg=probe_cfg)
        self.expect("DET-19", "positive", "K8s: 12 refused API calls by one ServiceAccount in seconds", ["101190"],
                    self._k8s({"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}), t0)
        app = ("shop-api", self.env["MINIO_SHOP_API_SECRET_KEY"])
        t1 = time.time()
        codes = [lab_s3.request(MINIO, "GET", "/shop-invoices/", {"list-type": "2"}, access_key=app[0], secret_key=app[1],
                                user_agent=f"{self.marker}-enum")[0] for _ in range(12)]
        self.notes.append(f"DET-19 workload key from the host, 12 listings: HTTP {sorted(set(codes))}")
        # refused requests are not DET-14 events (successful use only): rule 100141, counted here
        self.expect("DET-19", "positive", "MinIO: 12 refused calls by the workload key from the host", ["101191"],
                    self._k8s({"term": {"data.userAgent": f"{self.marker}-enum"}}), t1)
        self.replay_cases("DET-19")

    def det03(self) -> None:
        user = f"pdt{self.run_id}"  # short: Linux user names
        t0 = time.time()
        rc, out = ssh("vm-web", f"sudo useradd -M -s /usr/sbin/nologin {user} && sudo usermod -aG adm {user} && "
                                f"sudo usermod -aG users {user} && sudo userdel {user}; id {user} 2>&1 | head -1")
        self.notes.append(f"DET-03 throwaway user {user} created, added to adm and users, deleted: {out[-60:]}")
        self.expect("DET-03", "positive", "Linux: local user created (no shell, no password, deleted at once)", ["101031"],
                    self._web(self._mp(user), {"term": {"rule.id": "101031"}}), t0)
        adm = self.expect("DET-03", "positive", "Linux: user added to the adm group", ["101032"], self._web(self._mp(user)), t0)
        # 2946 is level 2 (never indexed): silent by design; the adm event of the same command proves processing
        benign = self.expect("DET-03", "negative", "Linux: user added to the ordinary group users", [],
                             self._web(self._mp(f"'{user}' to group 'users'")), t0, silent=True)
        benign.proof = [adm]
        rc, out = kubectl("-n", "kube-system", "create", "serviceaccount", f"{self.marker}-sa", "--dry-run=server")
        self.expect("DET-03", "positive", "K8s: ServiceAccount created in kube-system (server dry run)", ["101034"],
                    self._k8s(self._mp(f"{self.marker}-sa")), t0)
        kubectl("-n", "shop", "create", "serviceaccount", f"{self.marker}-app", "--dry-run=server")
        self.expect("DET-03", "negative", "K8s: ServiceAccount created in shop (server dry run)", ["100113"],
                    self._k8s(self._mp(f"{self.marker}-app")), t0)
        self.replay_cases("DET-03")

    def det13(self) -> None:
        root = (self.env["MINIO_ROOT_USER"], self.env["MINIO_ROOT_PASSWORD"])
        bucket = f"{self.marker}-b13"
        s = lambda *a, **kw: lab_s3.request(MINIO, *a, access_key=root[0], secret_key=root[1], user_agent=self.marker, **kw)[0]
        t0 = time.time()
        steps = [("create bucket", s("PUT", f"/{bucket}/"))]
        puts = [s("PUT", f"/{bucket}/obj-{i:02d}.txt", body=b"pfa detection test\n") for i in range(35)]
        steps.append(("35 PutObject", sorted(set(puts))))
        policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"],
                                                          "Resource": [f"arn:aws:s3:::{bucket}/*"]}]}
        steps.append(("public policy", s("PUT", f"/{bucket}/", {"policy": ""}, body=json.dumps(policy).encode())))
        steps.append(("anonymous GET", lab_s3.request(MINIO, "GET", f"/{bucket}/obj-00.txt", user_agent=f"{self.marker}-anon")[0]))
        steps.append(("policy removed", s("DELETE", f"/{bucket}/", {"policy": ""})))
        for i in range(35):
            s("DELETE", f"/{bucket}/obj-{i:02d}.txt")
        steps.append(("bucket deleted", s("DELETE", f"/{bucket}/")))
        self.notes.append("DET-13 steps: " + "; ".join(f"{n}={c}" for n, c in steps))
        self.expect("DET-13", "positive", "MinIO: 35 object writes by one key in seconds", ["101130"],
                    self._k8s({"term": {"data.api.bucket": bucket}}), t0)
        self.expect("DET-13", "positive", "MinIO: anonymous read of a temporarily public test bucket", ["101131"],
                    self._k8s({"term": {"data.userAgent": f"{self.marker}-anon"}}), t0)

    def det22(self) -> None:
        t0 = time.time()
        ssh("vm-web", "curl -s -m 3 -o /dev/null http://203.0.113.10/; curl -s -m 3 -o /dev/null http://203.0.113.10:4444/; "
                      f"getent hosts {self.marker}.ngrok-free.app; getent hosts ntp.ubuntu.com; true")
        self.notes.append("DET-22: vm-web -> 203.0.113.10:80 and :4444 (blocked by the host), DNS for a marked ngrok name and ntp.ubuntu.com")
        flt = lambda port: self._web({"term": {"data.dest_ip": "203.0.113.10"}}, {"term": {"data.dest_port": port}})
        self.expect("DET-22", "positive", "vm-web connects to a public IP on 80 (documentation range, blocked)", ["101220"], flt("80"), t0)
        self.expect("DET-22", "positive", "vm-web connects to a public IP on 4444", ["101221"], flt("4444"), t0)
        self.expect("DET-22", "positive", "vm-web resolves an ngrok name", ["101222"],
                    self._web({"term": {"data.dns.rrname": f"{self.marker}.ngrok-free.app"}}), t0)
        self.expect("DET-22", "negative", "vm-web resolves ntp.ubuntu.com", ["100107"],
                    self._web({"term": {"data.dns.rrname": "ntp.ubuntu.com"}}), t0)

    def det06(self) -> None:
        img = ("docker.io/library/postgres:17.12-alpine"
               "@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428")
        t0 = time.time()
        priv = {"spec": {"hostPID": True, "containers": [{"name": "p", "image": img, "securityContext": {"privileged": True}}]}}
        rc, out = kubectl("-n", "shop", "run", f"{self.marker}-priv", f"--image={img}", "--restart=Never",
                          f"--overrides={json.dumps(priv)}", "--dry-run=server")
        self.notes.append(f"DET-06 privileged pod in shop (server dry run): rc={rc} {out[-140:]}")
        self.expect("DET-06", "positive", "K8s: privileged hostPID pod in shop (server dry run; admitted or refused)", ["101060", "101061"],
                    self._k8s(self._mp(f"{self.marker}-priv")), t0)
        kubectl("-n", "kube-system", "create", "deployment", f"{self.marker}-ks", f"--image={img}", "--dry-run=server")
        self.expect("DET-06", "positive", "K8s: Deployment created in kube-system by the operator (server dry run)", ["101062"],
                    self._k8s(self._mp(f"{self.marker}-ks")), t0)
        ok = {"spec": {"securityContext": {"runAsNonRoot": True, "runAsUser": 70, "seccompProfile": {"type": "RuntimeDefault"}},
                       "containers": [{"name": "p", "image": img, "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}]}}
        kubectl("-n", "shop", "run", f"{self.marker}-ok", f"--image={img}", "--restart=Never", f"--overrides={json.dumps(ok)}", "--dry-run=server")
        self.expect("DET-06", "negative", "K8s: restricted pod in shop (server dry run)", ["100116"], self._k8s(self._mp(f"{self.marker}-ok")), t0)
        self.replay_cases("DET-06")

    def det23(self) -> None:
        t0 = time.time()
        m = self.marker
        ssh("vm-web", f"sudo cp /bin/true /tmp/{m}; sudo /tmp/{m}; sudo rm -f /tmp/{m}; "
                      f"sudo nc -z -w1 127.0.0.1 22; sudo bash -c 'echo {m} > /dev/tcp/127.0.0.1/9' 2>/dev/null; "
                      f"sudo touch /var/log/{m}.log; sudo rm -f /var/log/{m}.log; sudo ls /tmp >/dev/null; true")
        self.notes.append("DET-23: on vm-web a marked copy of /bin/true run from /tmp, nc -z to localhost, /dev/tcp to a closed local port, own /var/log file removed")
        self.expect("DET-23", "positive", "sudo: program run from /tmp", ["101231"], self._web(self._mp(f"COMMAND=/tmp/{m}")), t0)
        self.expect("DET-23", "positive", "auditd: root executed a binary from /tmp", ["101235"], self._web({"term": {"data.audit.exe": f"/tmp/{m}"}}), t0)
        self.expect("DET-23", "positive", "sudo: nc -z (port scan)", ["101234"], self._web(self._mp("nc -z -w1 127.0.0.1 22")), t0)
        self.expect("DET-23", "positive", "auditd: root executed netcat", ["101236"], self._web({"prefix": {"data.audit.exe": "/usr/bin/nc"}}), t0)
        self.expect("DET-23", "positive", "sudo: /dev/tcp redirection", ["101230"], self._web(self._mp(f"echo {m} > /dev/tcp/")), t0)
        self.expect("DET-23", "positive", "sudo: file removed in /var/log", ["101233"], self._web(self._mp(f"/var/log/{m}.log")), t0)
        self.expect("DET-23", "positive", "auditd: file in /var/log removed by a human", ["101237"], self._web(self._mp(f"{m}.log"), {"term": {"rule.id": "101237"}}), t0)
        self.expect("DET-23", "negative", "sudo: ls /tmp", ["5402", "5403"], self._web(self._mp("COMMAND=/usr/bin/ls /tmp")), t0)

    def det24(self, probe_cfg: Path) -> None:
        t0 = time.time()
        m = self.marker
        ssh("vm-web", f"sudo ufw allow from 10.10.10.1 to any port 65001 proto tcp comment {m} >/dev/null; "
                      "sudo ufw delete allow from 10.10.10.1 to any port 65001 proto tcp >/dev/null; "
                      f"sudo iptables -I INPUT -s 127.0.0.2 -p tcp --dport 65002 -j ACCEPT -m comment --comment {m}; "
                      f"sudo iptables -D INPUT -s 127.0.0.2 -p tcp --dport 65002 -j ACCEPT -m comment --comment {m}; "
                      "sudo ufw status >/dev/null; true")
        self.notes.append("DET-24: ufw rule on unused port 65001 and iptables rule for 127.0.0.2:65002, added then removed")
        self.expect("DET-24", "positive", "sudo: ufw rule added (unused port, removed at once)", ["101241"], self._web(self._mp(f"comment {m}")), t0)
        self.expect("DET-24", "positive", "sudo: iptables rule inserted (removed at once)", ["101241"], self._web(self._mp(f"iptables -I INPUT -s 127.0.0.2")), t0)
        self.expect("DET-24", "positive", "auditd: root ran iptables -I", ["101242"], self._web({"term": {"rule.id": "101242"}}), t0)
        self.expect("DET-24", "negative", "sudo: ufw status", ["5402", "5403"], self._web(self._mp("COMMAND=/usr/sbin/ufw status")), t0)
        np = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": f"{m}-np", "namespace": "shop"},
              "spec": {"podSelector": {"matchLabels": {"pfa-dettest": "none"}}, "policyTypes": ["Ingress"]}}
        run(["kubectl", "--kubeconfig", str(KUBECONFIG), "create", "-f", "-", "--dry-run=server"], stdin=json.dumps(np))
        self.expect("DET-24", "positive", "K8s: NetworkPolicy created (server dry run)", ["101243"], self._k8s(self._mp(f"{m}-np")), t0)
        rc, names = kubectl("-n", "shop", "get", "networkpolicy", "-o", "name")
        target = names.splitlines()[0].split("/")[-1] if rc == 0 and names else "shop-api"
        kubectl("-n", "shop", "delete", "networkpolicy", target, "--dry-run=server")
        self.expect("DET-24", "positive", f"K8s: NetworkPolicy {target} deleted (server dry run)", ["101244"],
                    self._k8s({"term": {"data.objectRef.resource": "networkpolicies"}}, {"term": {"data.verb": "delete"}},
                              {"term": {"data.user.username": "system:admin"}}), t0)
        kubectl("-n", "shop", "delete", "networkpolicy", target, "--dry-run=server", cfg=probe_cfg)
        self.expect("DET-24", "positive", "K8s: NetworkPolicy deletion refused for the probe ServiceAccount", ["101245"],
                    self._k8s({"term": {"data.objectRef.resource": "networkpolicies"}},
                              {"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}), t0)
        self.replay_cases("DET-24")

    def det09(self) -> None:
        t0 = time.time()
        ssh("vm-k3s", f"sudo script -qc \"k3s kubectl -n shop exec -it deploy/shop-api -- sh -c 'echo {self.marker}'\" /dev/null")
        kubectl("-n", "shop", "exec", "deploy/shop-api", "--", "sh", "-c", f"find / -name id_rsa 2>/dev/null; echo {self.marker}")
        self.notes.append("DET-09: interactive shell in shop-api (marked, not a sanctioned test marker) and a private-key search")
        self.expect("DET-09", "positive", "Falco: interactive shell in a workload container", ["101092"], self._k8s(self._mp(f"echo {self.marker}")), t0)
        self.expect("DET-09", "positive", "Falco Warning or higher during a private-key search", ["101091", "101090"],
                    self._k8s({"terms": {"rule.groups": ["falco"]}}), t0)

    def det14(self, probe_cfg: Path) -> None:
        app = ("shop-api", self.env["MINIO_SHOP_API_SECRET_KEY"])
        t0 = time.time()
        # a read-only GET of an object the workload wrote (name taken from its own audit trail)
        q = {"size": 1, "sort": [{"timestamp": "desc"}], "_source": ["data.api.object"],
             "query": {"bool": {"filter": [{"term": {"rule.id": "100143"}}, {"term": {"data.accessKey": "shop-api"}},
                                           {"term": {"data.api.name": "PutObject"}}]}}}
        status, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *self.admin, body=q)
        hits = body.get("hits", {}).get("hits", []) if status == 200 else []
        obj = hits[0]["_source"]["data"]["api"]["object"] if hits else "none"
        code = lab_s3.request(MINIO, "GET", f"/shop-invoices/{obj}", access_key=app[0], secret_key=app[1], user_agent=f"{self.marker}-np")[0]
        self.notes.append(f"DET-14 workload key used from the host to read shop-invoices/{obj[:12]}...: HTTP {code}")
        self.expect("DET-14", "positive", "MinIO: workload key used from the host network", ["101140"],
                    self._k8s({"term": {"data.userAgent": f"{self.marker}-np"}}), t0)
        rc, token = kubectl("-n", "shop", "create", "token", "default", "--duration=10m")
        if rc == 0:
            import yaml
            cluster = yaml.safe_load(KUBECONFIG.read_text(encoding="utf-8"))["clusters"][0]
            cfg = {"apiVersion": "v1", "kind": "Config", "clusters": [cluster], "users": [{"name": "u", "user": {"token": token.strip()}}],
                   "contexts": [{"name": "c", "context": {"cluster": cluster["name"], "user": "u"}}], "current-context": "c"}
            path = probe_cfg.parent / "shop-default.kubeconfig"
            path.write_text(json.dumps(cfg), encoding="utf-8")
            kubectl("auth", "whoami", cfg=path)  # allowed for every token: a SUCCESSFUL use from outside
            path.unlink()
        self.notes.append(f"DET-14 token for shop/default (10 min) used from the host: rc={rc}")
        self.expect("DET-14", "positive", "K8s: workload ServiceAccount token used from the host", ["101141"],
                    self._k8s({"term": {"data.user.username": "system:serviceaccount:shop:default"}}), t0)
        kubectl("-n", "security", "get", "secrets", cfg=probe_cfg)
        self.expect("DET-14", "negative", "K8s: the verifier's probe token from the host (excluded)", ["100112", "101190"],
                    self._k8s({"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}), t0)
        self.replay_cases("DET-14")

    def det21(self) -> None:
        t0 = time.time()
        m = self.marker
        # The agent loses what it has not shipped when it stops (verified 2026-12-21): the config
        # writes and the sudo commands go first, the stop comes 30 s later. The sudo rule is
        # checked with "systemctl kill -s SIGCONT wazuh-agent" (matches 101214, harmless to a
        # running process): the line of a real "systemctl stop" is written as the agent dies.
        rc, out = ssh("vm-web", f"sudo touch /etc/audit/rules.d/{m}.rules; sudo rm -f /etc/audit/rules.d/{m}.rules; "
                                f"test -d /etc/rsyslog.d && (sudo touch /etc/rsyslog.d/{m}.conf; sudo rm -f /etc/rsyslog.d/{m}.conf; echo rsyslog-ok); "
                                "sudo systemctl status wazuh-agent --no-pager >/dev/null; sudo systemctl kill -s SIGCONT wazuh-agent; "
                                "sleep 30; sudo systemctl stop wazuh-agent; sleep 5; sudo systemctl start wazuh-agent; systemctl is-active wazuh-agent")
        self.notes.append(f"DET-21: audit and rsyslog config files touched and removed, wazuh-agent stopped 5 s on vm-web: {out[-40:]}")
        self.expect("DET-21", "positive", "Wazuh agent stopped (vm-web, 5 s)", ["101210"], [self._mp("vm-web")], t0)
        self.expect("DET-21", "positive", "sudo: systemctl kill wazuh-agent (harmless SIGCONT)", ["101214"], self._web(self._mp("systemctl kill -s SIGCONT wazuh-agent")), t0)
        self.expect("DET-21", "positive", "auditd: audit rules directory written", ["101212"], self._web(self._mp(f"{m}.rules")), t0)
        if "rsyslog-ok" in out:
            self.expect("DET-21", "positive", "auditd: rsyslog configuration written", ["101213"], self._web(self._mp(f"{m}.conf")), t0)
        self.expect("DET-21", "negative", "sudo: systemctl status wazuh-agent", ["5402", "5403"],
                    self._web(self._mp("systemctl status wazuh-agent")), t0)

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
        for det, fn in (("DET-19", lambda: live.det19(probe)), ("DET-03", live.det03), ("DET-13", live.det13),
                        ("DET-22", live.det22), ("DET-06", live.det06), ("DET-23", live.det23),
                        ("DET-24", lambda: live.det24(probe)), ("DET-09", live.det09), ("DET-14", lambda: live.det14(probe))):
            if det in dets:
                fn()
        if "DET-21" in dets:  # after the other vm-web scenarios: it stops the agent for 5 s
            live.det21()
        if "DET-01" in dets:  # last: it waits out a correlation window
            live.det01()
    live.verify()
    results = [{"det": e.det, "kind": e.kind, "case": e.name, "expect": e.rules or ["(no alert)"],
                "got": e.found["rule"]["id"] if e.found else ("silent, processed" if e.silent and e.ok else None),
                "alert": e.found, "det_alerts_on_benign": e.det_hits, "ok": e.ok} for e in live.expects]
    return (0 if results and all(r["ok"] for r in results) else 1), results, live


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["logtest", "live", "corpus", "deployed", "report"])
    ap.add_argument("--only", default="", help="comma-separated DET ids (default: every implemented detection)")
    ap.add_argument("--wait", type=float, default=240, help="live: seconds to wait for alerts")
    args = ap.parse_args()
    dets = [d.strip() for d in args.only.split(",") if d.strip()] or implemented()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if args.mode == "report":
        return cmd_report()
    if args.mode == "deployed":
        rc, results = cmd_deployed()
        for r in results:
            print(f"{r['verdict']:5} {r['det']}  {r['case']}" + (f"  missing={r['missing']}" if r["missing"] else "") + (f"  warnings={r['warnings']}" if r["warnings"] else ""))
        out = ROOT / "reports" / "raw" / f"detection-tests-deployed-{stamp}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"mode": "deployed", "utc": stamp, "results": results}, indent=1), encoding="utf-8")
        print(f"evidence: {out.relative_to(ROOT).as_posix()} (git-ignored)")
        return rc
    if args.mode == "corpus":
        rc, hits, summary = cmd_corpus()
        out = ROOT / "reports" / "raw" / f"detection-corpus-{stamp}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"mode": "corpus", "utc": stamp, "summary": summary, "det_alerts": hits}, indent=1), encoding="utf-8")
        print(json.dumps({k: v for k, v in summary.items() if k != "replayed_by_rule"}, indent=1))
        for h in hits[:40]:
            print(f"  {h['det']} {h['rule']} <- {h['original_rule']} {h['timestamp'][:19]} {h['agent']}: {h['description'][:110]}")
        print(f"evidence: {out.relative_to(ROOT).as_posix()} (git-ignored)")
        return rc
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
        print(f"{r.get('verdict', 'PASS' if r['ok'] else 'FAIL'):12} {r['det']}  {r['kind']:8}  {r['case']:<{width}}  expect {'/'.join(r['expect'])} got {r['got']}{where}{fired}{extra_det}{warn}")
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
