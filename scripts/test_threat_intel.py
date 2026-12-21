#!/usr/bin/env python3
"""Threat-intelligence pipeline tests against the running SIEM (Sprint 9, docs/threat-intelligence.md).

    python scripts/test_threat_intel.py e2e             # whole pipeline, local fixture provider, no Internet
    python scripts/test_threat_intel.py live --ip X     # ONE real AbuseIPDB lookup (needs ABUSEIPDB_API_KEY)
    python scripts/test_threat_intel.py report          # rebuild reports/threat-intel-test-results.csv from the evidence

e2e: real source events (CloudTrail records of the detection tests, replayed through LS-15 with a
documentation-range source IP) raise real detection alerts; wazuh-integratord runs the deployed
integration, which queries a fixture provider started inside the manager on 127.0.0.1 (synthetic
responses, tests/threat-intel/fixtures/abuseipdb-responses.json); the enrichment events must reach
the index linked to their source alert. Failure cases (outage, HTTP 429, no key) must leave every
source alert indexed. The deployed settings and key are restored afterwards.

Evidence: reports/raw/threat-intel-<mode>-<utc>.json (git-ignored) and the summary
reports/threat-intel-test-results.csv (committed).
"""
from __future__ import annotations

import argparse
import copy
import csv
import datetime as dt
import importlib.util
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import siem  # noqa: E402

spec = importlib.util.spec_from_file_location("pfa_test_detections", ROOT / "scripts" / "test_detections.py")
td = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = td
spec.loader.exec_module(td)

EXEC = siem.COMPOSE + ["exec", "-T", siem.MANAGER]
TI_ETC = "/var/ossec/etc/pfa-threat-intel"
STUB_DIR = "/tmp/pfa-ti-e2e"
PORT = 18089
PY = "/var/ossec/framework/python/bin/python3"
RAW = ROOT / "reports" / "raw"
CSV_OUT = ROOT / "reports" / "threat-intel-test-results.csv"


def sh(script: str, stdin: str | None = None, user: str | None = None, check: bool = True) -> str:
    cmd = siem.COMPOSE + ["exec", "-T", "-u", user, siem.MANAGER] if user else EXEC
    res = subprocess.run(cmd + ["sh", "-c", script], input=stdin, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and res.returncode != 0:
        raise RuntimeError(f"manager command failed ({res.returncode}): {res.stderr.strip()[-300:]}")
    return res.stdout


def record(det: str, event_name: str, n: int = 0) -> tuple[dict, str]:
    """A real CloudTrail record from the detection tests (single-event positive case)."""
    found = [c for c in td.cases(det, "positive") if c.get("wrap") == "cloudtrail" and len(c["events"]) == 1
             and c["events"][0]["record"].get("eventName") == event_name]
    case = found[n]
    return copy.deepcopy(case["events"][0]), case["expect"][0]


class Run:
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.env = siem.load_env()
        self.admin = ("admin", self.env["WAZUH_INDEXER_PASSWORD"])
        self.run_id = f"pfa-dettest-ti-{secrets.token_hex(3)}"  # test marker: excluded from the FP corpus
        self.cases: list[dict] = []
        self.t0 = time.time()

    # ---- source events
    def inject(self, name: str, det: str, event_name: str, ip: str, expect_ti: str | None, verdict: str | None = None,
               bucket: str = "pfa-replay:ti-e2e", note: str = "") -> dict:
        ev, source_rule = record(det, event_name)
        ev["record"]["sourceIPAddress"] = ip
        rid = f"{self.run_id}-{len(self.cases)}"
        msg = td.replay.wazuh_aws_message(ev["record"], ev["file"], rid)
        msg["aws"]["log_info"]["s3bucket"] = bucket
        with td.REPLAY_FILE.open("a", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(msg, separators=(",", ":")) + "\n")
        case = {"name": name, "ip": ip, "source_rule": source_rule, "replay_run": rid, "expect_ti": expect_ti,
                "expect_verdict": verdict, "note": note, "written": time.time()}
        self.cases.append(case)
        return case

    # ---- index
    def search(self, filters: list[dict], size: int = 5) -> list[dict]:
        since = dt.datetime.fromtimestamp(self.t0 - 5, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        q = {"size": size, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}}] + filters}}}
        status, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *self.admin, body=q, timeout=60)
        return [h["_source"] for h in body.get("hits", {}).get("hits", [])] if status == 200 else []

    def verify(self, cases: list[dict], wait: float = 240) -> None:
        deadline = time.time() + wait
        pending = list(cases)
        while pending and time.time() < deadline:
            for c in list(pending):
                if not c.get("source"):
                    hits = self.search([{"term": {"data.aws.log_info.replay_run": c["replay_run"]}}, {"term": {"rule.id": c["source_rule"]}}], 1)
                    c["source"] = hits[0] if hits else None
                if c.get("source") and c["expect_ti"]:
                    hits = self.search([{"term": {"data.threat_intel.alert.id": c["source"]["id"]}}])
                    if any(h["rule"]["id"] == c["expect_ti"] for h in hits):
                        c["enrichment"] = [h for h in hits if h["rule"]["id"] == c["expect_ti"]][0]
                        pending.remove(c)
                elif c.get("source") and time.time() - c["written"] > 45:
                    pending.remove(c)  # nothing expected: give the integration 45 s to (not) act
            if pending:
                time.sleep(8)
        for c in cases:
            src = c.get("source")
            extra = self.search([{"term": {"data.threat_intel.alert.id": src["id"]}}]) if src else []
            c["ti_alerts"] = [{"rule": h["rule"]["id"], "level": h["rule"]["level"], "status": h["data"]["threat_intel"].get("status"),
                               "verdict": h["data"]["threat_intel"].get("verdict"), "cache": h["data"]["threat_intel"].get("cache")} for h in extra]
            e = c.get("enrichment")
            if not src:
                c["verdict"], c["why"] = "FAIL", "source alert not indexed (detection pipeline interrupted?)"
            elif c["expect_ti"] is None:
                ok = not extra
                c["verdict"], c["why"] = ("PASS", "source alert indexed, no enrichment (as designed)") if ok else ("FAIL", f"unexpected enrichment {c['ti_alerts']}")
            elif not e:
                c["verdict"], c["why"] = "FAIL", f"no {c['expect_ti']} linked to source alert {src['id']} (saw {c['ti_alerts']})"
            else:
                t = e["data"]["threat_intel"]
                ok = c["expect_verdict"] is None or t.get("verdict") == c["expect_verdict"]
                lag = (dt.datetime.strptime(e["timestamp"][:19], "%Y-%m-%dT%H:%M:%S") - dt.datetime.strptime(src["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")).total_seconds()
                c["enrichment_lag_s"] = lag
                c["observed"] = {k: t.get(k) for k in ("provider", "status", "verdict", "confidence", "cache", "detail")} | {
                    "abuse_confidence": (t.get("reputation") or {}).get("abuse_confidence"), "indicator": t.get("indicator")}
                c["verdict"] = "PASS" if ok else "FAIL"
                c["why"] = f"{c['expect_ti']} {t.get('status')} {t.get('verdict') or ''} linked to source alert {src['id']} ({lag:.0f} s)"

    # ---- fixture provider and deployed settings
    def stub_up(self) -> None:
        sh(f"rm -rf {STUB_DIR}; mkdir -p {STUB_DIR}; chmod 755 {STUB_DIR}")
        for f in ("tests/threat-intel/stub_abuseipdb.py", "tests/threat-intel/fixtures/abuseipdb-responses.json"):
            sh(f"cat > {STUB_DIR}/{Path(f).name}; chmod 644 {STUB_DIR}/{Path(f).name}", stdin=(ROOT / f).read_text(encoding="utf-8"))
        subprocess.run(siem.COMPOSE + ["exec", "-d", "-T", "-u", "wazuh", siem.MANAGER, PY, f"{STUB_DIR}/stub_abuseipdb.py",
                                       f"{STUB_DIR}/abuseipdb-responses.json", str(PORT)], check=True, capture_output=True)
        for _ in range(20):
            if self.stats() is not None:
                return
            time.sleep(1)
        raise RuntimeError("fixture provider did not start")

    def stats(self) -> dict | None:
        out = sh(f"{PY} -c \"import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:{PORT}/__stats',timeout=3).read().decode())\"",
                 check=False).strip()
        try:
            return json.loads(out)
        except ValueError:
            return None

    def configure(self, cache: str, key: str) -> None:
        cfg = json.loads((ROOT / "config/threat-intel/threat-intel.json").read_text(encoding="utf-8"))
        cfg["api"]["base_url"] = f"http://127.0.0.1:{PORT}/api/v2"
        cfg["cache_path"] = f"/var/ossec/queue/pfa-threat-intel/{cache}"
        sh(f"cat > {TI_ETC}/threat-intel.json && chown root:wazuh {TI_ETC}/threat-intel.json && chmod 640 {TI_ETC}/threat-intel.json",
           stdin=json.dumps(cfg, indent=1))
        sh(f"umask 027; cat > {TI_ETC}/abuseipdb.key && chown root:wazuh {TI_ETC}/abuseipdb.key", stdin=key)

    def restore(self) -> str:
        sh(f"cp /pfa-threat-intel/threat-intel.json {TI_ETC}/threat-intel.json; chown root:wazuh {TI_ETC}/threat-intel.json; chmod 640 {TI_ETC}/threat-intel.json; "
           f"kill $(pgrep -f '[s]tub_abuseipdb') 2>/dev/null; rm -rf {STUB_DIR} /var/ossec/queue/pfa-threat-intel/e2e-*; true", check=False)
        return siem.sync_threat_intel_key(self.env)

    # ---- evidence
    def save(self, extra: dict) -> Path:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        RAW.mkdir(parents=True, exist_ok=True)
        out = RAW / f"threat-intel-{self.mode}-{stamp}.json"
        out.write_text(json.dumps({"mode": self.mode, "utc": stamp, "run_id": self.run_id, "cases": self.cases, **extra}, indent=1, default=str),
                       encoding="utf-8")
        build_csv()
        return out


def _rows(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [{"run_utc": data["utc"], "mode": data["mode"], "case": c["name"], "ip": c["ip"], "source_rule": c["source_rule"],
             "expected_ti_rule": c["expect_ti"] or "none", "expected_verdict": c["expect_verdict"] or "",
             "observed": "; ".join(f"{a['rule']} {a['status']} {a['verdict'] or ''} {a['cache'] or ''}".strip() for a in c.get("ti_alerts", [])) or "no enrichment",
             "source_alert_indexed": "yes" if c.get("source") else "no", "enrichment_lag_s": c.get("enrichment_lag_s", ""),
             "verdict": c["verdict"], "evidence": path.name} for c in data["cases"]]


def build_csv() -> int:
    """reports/threat-intel-test-results.csv from the evidence files only: the latest e2e run and
    the latest result of every live case (one row per looked-up IP)."""
    files = sorted(RAW.glob("threat-intel-*.json"))
    rows = [r for f in [f for f in files if "-e2e-" in f.name][-1:] for r in _rows(f)]
    live: dict[str, dict] = {}
    for f in (f for f in files if "-live-" in f.name):
        for r in _rows(f):
            live[r["case"]] = r
    rows += list(live.values())
    if not rows:
        return 0
    with CSV_OUT.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {CSV_OUT.relative_to(ROOT).as_posix()} ({len(rows)} rows)")
    return len(rows)


def cmd_e2e(_: argparse.Namespace) -> int:
    r = Run("e2e")
    if "wazuh-integratord is running" not in sh("/var/ossec/bin/wazuh-control status", check=False):  # exits 1: clusterd is off
        print("wazuh-integratord is not running: is the <integration> block deployed (siem.py bootstrap)?")
        return 2
    key_state, stats_after = "", {}
    try:
        r.stub_up()
        r.configure(f"e2e-{r.run_id}.sqlite", "pfa-e2e-fixture-key-not-a-secret")
        print(f"fixture provider up on 127.0.0.1:{PORT} in the manager; integration pointed at it (run {r.run_id})")
        phase1 = [
            r.inject("malicious IP enriched (DET-18 logic, fixture child)", "DET-15", "CreateUser", "203.0.113.66", "101189", "malicious"),
            r.inject("suspicious IP enriched (context)", "DET-07", "AttachUserPolicy", "203.0.113.67", "101189", "suspicious"),
            r.inject("IP without reports enriched", "DET-06", "CreateKeyPair", "203.0.113.68", "100171", "no_reports"),
            r.inject("provider outage (HTTP 503): status event, source alert kept", "DET-24", "CreateSecurityGroup", "198.51.100.50", "100172"),
            r.inject("private IP: never sent", "DET-03", "CreateRole", "10.10.10.30", None),
            r.inject("flaws.cloud replay marker: never sent", "DET-15", "CreateAccessKey", "203.0.113.70", None, bucket="pfa-replay:flaws.cloud"),
        ]
        r.verify(phase1)
        cached = r.inject("same IP, other rule: served from the cache", "DET-12", "PutBucketPolicy", "203.0.113.66", "101189", "malicious")
        r.verify([cached])
        cached["expect_cache"] = "hit"
        if (cached.get("observed") or {}).get("cache") != "hit":
            cached["verdict"], cached["why"] = "FAIL", f"cache {(cached.get('observed') or {}).get('cache')}, expected hit"
        limited = r.inject("provider rate limit (HTTP 429): status event, source alert kept", "DET-12", "PutBucketAcl", "198.51.100.29", "100172")
        r.verify([limited])
        paused = r.inject("lookup during the 429 pause: not sent, source alert kept", "DET-15", "CreateLoginProfile", "203.0.113.69", None)
        r.verify([paused])
        stats = r.stats() or {}
        r.configure(f"e2e-{r.run_id}-nokey.sqlite", "")
        disabled = r.inject("no API key: 'disabled' status, source alert kept", "DET-24", "AuthorizeSecurityGroupIngress", "203.0.113.71", "100173")
        r.verify([disabled])
        stats_after = r.stats() or {}
        # provider-side proof: which IPs were actually requested
        expected_calls = {"203.0.113.66": 1, "203.0.113.67": 1, "203.0.113.68": 1, "198.51.100.50": 2, "198.51.100.29": 1}
        calls_ok = stats == expected_calls and stats_after == stats
        r.cases.append({"name": "provider saw exactly the expected requests (cache, retry, skips, pause, no key)", "ip": "-",
                        "source_rule": "-", "expect_ti": None, "expect_verdict": None, "source": True,
                        "verdict": "PASS" if calls_ok else "FAIL", "why": f"requests {stats} then {stats_after}, expected {expected_calls}"})
    finally:
        key_state = r.restore()
        print(f"deployed settings restored; API key: {key_state}")
    for c in r.cases:
        print(f"{c['verdict']:5} {c['name']:70} {c['why']}")
    out = r.save({"provider_requests": stats_after, "key_after": key_state})
    n = sum(c["verdict"] == "PASS" for c in r.cases)
    print(f"threat-intel e2e: {n}/{len(r.cases)} passed\nevidence: {out.relative_to(ROOT).as_posix()} (git-ignored); summary {CSV_OUT.relative_to(ROOT).as_posix()}")
    return 0 if n == len(r.cases) else 1


def cmd_live(args: argparse.Namespace) -> int:
    """One real lookup. With --expect the run is a declared test case (it feeds DET-18's
    'verified' stage in reports/detection-test-results.csv): PASS only if that rule is linked to the
    source alert and, for a benign expectation, no DET-18 alerting rule is. Without --expect it is a
    connectivity check of the integration (any enrichment passes) and is not used as DET-18 evidence."""
    r = Run("live")
    if not (r.env.get("ABUSEIPDB_API_KEY") or "").strip():
        print("live integration PENDING: ABUSEIPDB_API_KEY is empty in .env (free key: abuseipdb.com -> Account -> API).")
        return 2
    det18 = td.alerting_ids("DET-18")
    print(f"sending ONE lookup of {args.ip} to AbuseIPDB through the deployed integration"
          + (f" (declared expectation: {args.expect})" if args.expect else " (connectivity check)"))
    name = f"live lookup of {args.ip}" + (f", expect {args.expect}" if args.expect else "")
    c = r.inject(name, "DET-15", "CreateUser", args.ip, args.expect or "100171", None, note="labelled test event (AL-02)")
    c["declared"] = bool(args.expect)
    r.verify(r.cases, wait=300)
    if c.get("source"):
        hits = r.search([{"term": {"data.threat_intel.alert.id": c["source"]["id"]}}])
        c["ti_alerts"] = [{"rule": h["rule"]["id"], "level": h["rule"]["level"], "status": h["data"]["threat_intel"].get("status"),
                           "verdict": h["data"]["threat_intel"].get("verdict"), "cache": h["data"]["threat_intel"].get("cache")} for h in hits]
        got = {a["rule"] for a in c["ti_alerts"]}
        if hits:
            t = hits[-1]["data"]["threat_intel"]
            rep = t.get("reputation") or {}
            c["observed"] = {"provider": t.get("provider"), "verdict": t.get("verdict"), "confidence": t.get("confidence"), "cache": t.get("cache"),
                             "abuse_confidence": rep.get("abuse_confidence"), "total_reports": rep.get("total_reports"), "country": rep.get("country")}
            c["why"] = (f"{sorted(got)} {t.get('verdict')} abuse confidence {rep.get('abuse_confidence')} "
                        f"({rep.get('total_reports')} reports, confidence {t.get('confidence')}, cache {t.get('cache')})")
        if not args.expect:
            c["verdict"] = "PASS" if hits else "FAIL"
        elif args.expect not in det18 and got & det18:
            c["verdict"] = "FAIL"
            c["why"] = f"benign expectation {args.expect} but DET-18 fired: {sorted(got)}"
    print(f"{c['verdict']:5} {c['name']} {c['why']}")
    out = r.save({})
    print(f"evidence: {out.relative_to(ROOT).as_posix()} (git-ignored)")
    return 0 if c["verdict"] == "PASS" else 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("e2e")
    sub.add_parser("report")
    live = sub.add_parser("live")
    live.add_argument("--ip", required=True, help="public IP to look up (it is sent to AbuseIPDB)")
    live.add_argument("--expect", help="declared final rule, e.g. 101180 (DET-18) or 100171 (enriched, no DET-18)")
    args = p.parse_args()
    return {"e2e": cmd_e2e, "live": cmd_live, "report": lambda _a: 0 if build_csv() else 1}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
