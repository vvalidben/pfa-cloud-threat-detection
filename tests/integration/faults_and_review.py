"""Sprint 12: integration checks, fault injection and review evidence (driven by tests/integration/e2e.py).

Every fault test restores what it broke in a `finally` block (containers started again, agent restarted, settings
restored), and records PASS only on direct evidence. A behaviour that works but loses data is a FAIL, not a note.
"""
from __future__ import annotations

import json
import re
import subprocess
import time

from e2e import COMPOSE, SOAR, rl, siem, sim, td


def compose(*args: str, timeout: int = 300) -> str:
    p = subprocess.run(COMPOSE + list(args), capture_output=True, text=True, timeout=timeout)
    return (p.stdout + p.stderr).strip()


def manager(cmd: str) -> str:
    return compose("exec", "-T", siem.MANAGER, "sh", "-c", cmd)


def wait_until(fn, timeout: float, step: float = 5) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if fn():
                return True
        except Exception:  # noqa: BLE001 - the component is still coming back
            pass
        time.sleep(step)
    return False


def indexer_up(r) -> bool:
    try:  # a stopped indexer refuses the connection: that means "down", not a test error
        st, body = siem.http("GET", f"{siem.INDEXER}/_cluster/health", *r.admin, timeout=10)
    except OSError:
        return False
    return st == 200 and body.get("status") in ("green", "yellow")


def soar_audit(since: float, event: str) -> list[dict]:
    out = subprocess.run(["docker", "exec", "pfa-siem-pfa-soar-1", "tail", "-n", "400", "/data/audit.jsonl"], capture_output=True, text=True).stdout
    recs = [json.loads(x) for x in out.splitlines() if x.strip()]
    return [x for x in recs if x["event"] == event and sim.parse_ts(x["ts"]) >= since - 2]


def close_cases(needle: str, reason: str) -> None:
    _, cases = rl.http("GET", f"{SOAR}/cases")
    for c in cases or []:
        if needle in c["title"] and c["status"] != "closed":
            rl.http("POST", f"{SOAR}/cases/{c['id']}/close", {"analyst": "pfa-e2e", "reason": reason})


def replay(r, det: str, event_name: str, run: str, ip: str | None = None, copies: int = 1, bucket: str = "pfa-replay:e2e") -> None:
    found = [c for c in td.cases(det, "positive") if c.get("wrap") == "cloudtrail" and len(c["events"]) == 1
             and c["events"][0]["record"].get("eventName") == event_name]
    ev = json.loads(json.dumps(found[0]["events"][0]))
    if ip:
        ev["record"]["sourceIPAddress"] = ip
    msg = td.replay.wazuh_aws_message(ev["record"], ev["file"], run)
    msg["aws"]["log_info"]["s3bucket"] = bucket
    line = json.dumps(msg, separators=(",", ":")) + "\n"
    with td.REPLAY_FILE.open("a", encoding="utf-8", newline="\n") as out:
        out.write(line * copies)


def raw_minio(r, bucket: str) -> list[str]:
    """API names of the MinIO audit records for `bucket` in the collector's output file on vm-k3s."""
    out = r.vm("vm-k3s", f"sudo grep '{bucket}' /var/log/pfa/minio-audit.json | grep -o '\"name\":\"[A-Za-z]*\"' | cut -d'\"' -f4")
    return out.split()


# ------------------------------------------------------------------ integrations (task 2)
def integrations(r, only) -> None:
    m = r.m
    t0 = time.time()
    st, body = rl.http("GET", f"{SOAR}/health")
    r.stage("I1", "SOAR service and SIEM intake", st == 200 and bool(body.get("checkpoint")), f"health {body}")
    tok = siem.manager_token(r.env)
    st, ag = siem.http("GET", f"{siem.MANAGER_API}/agents?select=name,status&limit=10", "", "", token=tok)
    agents = {a["name"]: a["status"] for a in ag.get("data", {}).get("affected_items", [])}
    r.stage("I2", "agents connected (vm-web, vm-k3s)", agents.get("vm-web") == "active" and agents.get("vm-k3s") == "active", agents)
    r.stage("I2", "agent vm-bastion (VM powered off)", None, f"status {agents.get('vm-bastion')}: VM off by design (memory), not verified")
    # Kubernetes audit -> Fluent Bit -> agent -> indexer
    r.c.attack([{"id": "i3", "op": "k8s", "identity": "probe", "method": "GET", "path": "/api/v1/namespaces/shop/secrets"}])
    hits = r.wait_search([{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.objectRef.resource": "secrets"}},
                          {"term": {"data.user.username": "system:serviceaccount:security:logging-probe"}}], t0, timeout=120)
    r.stage("I3", "Kubernetes API audit -> SIEM", bool(hits), f"rule {hits[0]['rule']['id']} at {hits[0]['timestamp']}" if hits else "not indexed")
    # Falco -> Fluent Bit -> agent -> indexer
    r.vm("vm-k3s", f"sudo script -qc \"k3s kubectl -n shop exec -it deploy/shop-api -- sh -c 'echo {m}-falco'\" /dev/null")
    # Falco's own event (its log file), not the Kubernetes audit record of the exec that also carries the marker
    hits = r.wait_search([{"term": {"agent.name": "vm-k3s"}}, {"term": {"location": "/var/log/pfa/falco.json"}},
                          {"match_phrase": {"full_log": f"{m}-falco"}}], t0, timeout=120)
    r.stage("I4", "Falco runtime events -> SIEM", bool(hits), f"rule {hits[0]['rule']['id']} at {hits[0]['timestamp']}" if hits else "not indexed")
    # Suricata DNS (vm-web sensor) -> agent -> indexer
    r.vm("vm-web", f"getent hosts {m}.ngrok-free.app; true")
    hits = r.wait_search([{"term": {"agent.name": "vm-web"}}, {"term": {"data.dns.rrname": f"{m}.ngrok-free.app"}}], t0, timeout=120)
    r.stage("I5", "Suricata network sensor -> SIEM", bool(hits), f"rule {hits[0]['rule']['id']} at {hits[0]['timestamp']}" if hits else "not indexed")
    # CloudTrail replay (LS-15) and threat intelligence (live AbuseIPDB) in one event
    run = f"{m}-ti"
    replay(r, "DET-15", "CreateUser", run, ip="149.112.112.112")
    src = r.wait_search([{"term": {"data.aws.log_info.replay_run": run}}], t0, timeout=180)
    r.stage("I6", "CloudTrail replay (LS-15) -> SIEM", bool(src), f"rule {src[0]['rule']['id']}" if src else "not indexed")
    ti = r.wait_search([{"term": {"data.threat_intel.alert.id": src[0]["id"]}}], t0, timeout=120) if src else []
    t = ti[0]["data"]["threat_intel"] if ti else {}
    r.stage("I7", "threat intelligence (live AbuseIPDB)", bool(ti) and t.get("provider") == "abuseipdb" and t.get("status") == "ok",
            f"{ti[0]['rule']['id']} {t.get('status')} {t.get('verdict')} cache {t.get('cache')}" if ti else "no enrichment")
    close_cases("aws-iam", f"e2e {m}: integration check I6/I7 (replayed record)")
    # dashboard
    st = subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "https://127.0.0.1:8443/api/status"], capture_output=True, text=True).stdout
    r.stage("I8", "dashboard reachable (127.0.0.1:8443)", st in ("200", "401"), f"HTTP {st} (401 = login required)")


# ------------------------------------------------------------------ fault injection (tasks 3-9)
def faults(r, only) -> None:
    tests = {"F1": f1_missing_source, "F1b": f1b_pipeline_silent, "F2a": f2a_indexer_down, "F2b": f2b_manager_down, "F3a": f3a_agent_stopped,
             "F3b": f3b_fluentbit_restart, "F4": f4_duplicates, "F5": f5_notification_down, "F6": f6_ti_outage, "F7": f7_action_failure}
    for name, fn in tests.items():
        if only and name not in only:
            continue
        print(name, fn.__doc__.splitlines()[0])
        try:
            fn(r)
        except Exception as exc:  # noqa: BLE001 - record and continue with the next fault
            r.stage(name, "test completed", False, f"{type(exc).__name__}: {exc}")


def f1_missing_source(r) -> None:
    """F1 missing log source: is a source that stops sending noticed?"""
    tok = siem.manager_token(r.env)
    st, ag = siem.http("GET", f"{siem.MANAGER_API}/agents?agents_list=003&select=name,status,lastKeepAlive,disconnection_time", "", "", token=tok)
    a = (ag.get("data", {}).get("affected_items") or [{}])[0]
    r.stage("F1", "silent agent reported by the manager (vm-bastion)", a.get("status") == "disconnected", a)
    hits = r.search([{"term": {"agent.name": "vm-bastion"}}], 0, size=1, rules=["504", "506", "101210"])
    r.stage("F1", "disconnection raised an alert (retention 7 d)", bool(hits) or None,
            f"{hits[0]['rule']['id']} at {hits[0]['timestamp']}" if hits else "no alert in the retained indices (older than retention?)")
    mons = json.loads((sim.ROOT / "config/alerts/monitors.json").read_text(encoding="utf-8"))["monitors"]
    silent = [x["name"] for x in mons if x.get("condition", "").endswith("== 0")]
    r.stage("F1", "silent-source monitors defined", bool(silent), silent)


def f1b_pipeline_silent(r) -> None:
    """F1b missing log source: Fluent Bit stopped until the silence monitor fires (up to 25 min)"""
    m, t0 = f"{r.m}-f1b", time.time()
    pause = '{"spec":{"template":{"spec":{"nodeSelector":{"pfa-pause":"true"}}}}}'
    try:
        rc, out = td.kubectl("-n", "monitoring", "patch", "daemonset", "fluent-bit", "--type", "merge", "-p", pause)
        r.stage("F1b", "Fluent Bit stopped (DaemonSet made unschedulable)", rc == 0, out[-100:], time.time())
        time.sleep(60)
        r.c.attack([{"id": "f1b-mb", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{m}/"},
                    {"id": "f1b-rb", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{m}/"}])
        mon = r.mail_any("Cloud log pipeline silent", t0, timeout=1500, subject_prefix="[PFA SOC]")
        r.stage("F1b", "silent pipeline detected (monitor e-mail)", bool(mon),
                f"{mon['subject']} {mon['created'] - t0:.0f} s after the stop" if mon else "no monitor e-mail within 25 min", mon["created"] if mon else None)
    finally:
        td.kubectl("-n", "monitoring", "patch", "daemonset", "fluent-bit", "--type", "json", "-p",
                   '[{"op":"remove","path":"/spec/template/spec/nodeSelector/pfa-pause"}]')
        rc, out = td.run(["kubectl", "--kubeconfig", str(td.KUBECONFIG), "-n", "monitoring", "rollout", "status", "daemonset/fluent-bit", "--timeout=180s"], timeout=200)
    r.stage("F1b", "Fluent Bit restored", rc == 0, out[-80:])
    tamper = r.wait_search([{"term": {"data.objectRef.name": "fluent-bit"}}], t0, rules=["101162"], timeout=120)
    r.stage("F1b", "the stop itself detected (DET-16 101162)", bool(tamper), tamper[0]["rule"]["description"][:100] if tamper else "no alert")
    hits = r.wait_search([{"term": {"data.api.bucket": m}}], t0, timeout=240, size=10)
    raw = raw_minio(r, m)
    r.stage("F1b", "MinIO events from the outage collected (raw file)", {"PutBucket", "DeleteBucket"} <= set(raw), f"collector output: {raw}")
    r.stage("F1b", "MinIO events from the outage indexed", len(hits) >= 2, f"{len(hits)} of 2 indexed: {[h['data']['api']['name'] for h in hits]}")


def f2a_indexer_down(r) -> None:
    """F2a SIEM unavailability: indexer down for about 2 minutes"""
    m, t0 = f"{r.m}-f2a", time.time()
    try:
        compose("stop", "wazuh.indexer")
        r.stage("F2a", "indexer stopped", not indexer_up(r), "docker compose stop wazuh.indexer")
        r.vm("vm-web", f"sudo /bin/echo {m}; sudo cp /bin/true /tmp/{m}; sudo /tmp/{m}; sudo rm -f /tmp/{m}")
        time.sleep(45)
        n = manager(f"grep -c '{m}' /var/ossec/logs/alerts/alerts.json || true").strip().splitlines()[-1]
        r.stage("F2a", "detection continues without the indexer", int(n or 0) > 0, f"{n} alerts with the marker in the manager's alerts.json")
        r.stage("F2a", "SOAR degrades and keeps running", bool(soar_audit(t0, "poll_failed")) and rl.http("GET", f"{SOAR}/health")[0] == 200,
                f"{len(soar_audit(t0, 'poll_failed'))} poll_failed audit records, /health 200")
    finally:
        compose("start", "wazuh.indexer")
        up = wait_until(lambda: indexer_up(r), 300)
    r.stage("F2a", "indexer back", up, "cluster green/yellow")
    hits = r.wait_search([{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": m}}], t0, timeout=300, size=20)
    r.stage("F2a", "no alert lost (indexed after recovery)", len(hits) >= 3, f"{len(hits)} marker alerts indexed: {sorted({h['rule']['id'] for h in hits})}")
    ids = {h["id"] for h in hits if h["rule"]["id"] in ("101231", "101235")}
    def received() -> list[dict]:
        return [x for x in soar_audit(t0, "alert_received") if x["detail"].get("alert") in ids] if ids else []
    # the SOAR polls every 15 s: give it a few polls after the alerts become searchable
    wait_until(lambda: len(received()) >= len(ids) > 0, 120)
    seen = received()
    r.stage("F2a", "SOAR catches up (trigger alerts handled after recovery)", bool(ids) and len(seen) >= len(ids),
            f"{len(seen)}/{len(ids)} trigger alerts received by the SOAR after recovery (new case or correlated into an open one)")
    close_cases("Suspected compromised VM vm-web", f"e2e {r.m}: F2a indexer outage test")


def f2b_manager_down(r) -> None:
    """F2b SIEM unavailability: Wazuh manager down for about 1 minute (agents must buffer)"""
    m, t0 = f"{r.m}-f2b", time.time()
    try:
        compose("stop", siem.MANAGER)
        time.sleep(10)
        r.vm("vm-web", f"for i in 1 2 3; do sudo /bin/echo {m}-$i; done")
        time.sleep(40)
    finally:
        compose("start", siem.MANAGER)
        up = wait_until(lambda: siem.manager_token(r.env) is not None, 300)
    r.stage("F2b", "manager back", up, "API token obtained")
    hits = r.wait_search([{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": m}}], t0, timeout=300, size=10)
    r.stage("F2b", "events from the outage delivered (agent buffer)", len(hits) >= 3, f"{len(hits)}/3 marker events indexed")


def f3a_agent_stopped(r) -> None:
    """F3a collector failure: Wazuh agent stopped for about 30 s on vm-web"""
    m, t0 = f"{r.m}-f3a", time.time()
    out = r.vm("vm-web", f"sudo systemctl stop wazuh-agent; sleep 3; for i in 1 2 3; do sudo /bin/echo {m}-$i; done; sleep 25; "
                         "sudo systemctl start wazuh-agent; sleep 5; systemctl is-active wazuh-agent")
    r.stage("F3a", "agent restarted", out.strip().endswith("active"), out.strip()[-40:])
    det = r.wait_search([{"term": {"agent.name": "vm-web"}}], t0, rules=["101210"], timeout=180)
    r.stage("F3a", "collector stop detected (DET-21 101210)", bool(det), det[0]["timestamp"] if det else "no alert")
    hits = r.wait_search([{"term": {"agent.name": "vm-web"}}, {"match_phrase": {"full_log": m}}], t0, timeout=240, size=10)
    r.stage("F3a", "events written while the collector was down are collected after restart", len(hits) >= 3, f"{len(hits)}/3 marker events indexed")


def f3b_fluentbit_restart(r) -> None:
    """F3b collector failure: Fluent Bit pod killed on vm-k3s (DaemonSet recreates it)"""
    m, t0 = f"{r.m}-f3b", time.time()
    rc, out = td.kubectl("-n", "monitoring", "delete", "pod", "-l", "app.kubernetes.io/name=fluent-bit", "--wait=false")
    r.stage("F3b", "Fluent Bit pod deleted", rc == 0, out[-120:])
    steps = [{"id": f"f3b-{i}", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{m}/"} for i in range(1)]
    steps += [{"id": "f3b-del", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{m}/"}]
    r.c.attack(steps)
    rc, out = td.run(["kubectl", "--kubeconfig", str(td.KUBECONFIG), "-n", "monitoring", "rollout", "status", "daemonset/fluent-bit", "--timeout=180s"], timeout=200)
    r.stage("F3b", "Fluent Bit back (DaemonSet)", rc == 0, out[-100:])
    hits = r.wait_search([{"term": {"agent.name": "vm-k3s"}}, {"term": {"data.api.bucket": m}}], t0, timeout=240, size=10)
    raw = raw_minio(r, m)
    r.stage("F3b", "MinIO events during the restart collected (raw file)", {"PutBucket", "DeleteBucket"} <= set(raw), f"collector output: {raw}")
    r.stage("F3b", "MinIO events during the restart indexed", len(hits) >= 2, f"{len(hits)} of 2 indexed: {sorted({h['data']['api']['name'] for h in hits})}")


def f4_duplicates(r) -> None:
    """F4 duplicate events: the same CloudTrail record delivered twice"""
    run, t0 = f"{r.m}-f4", time.time()
    replay(r, "DET-15", "CreateAccessKey", run, copies=2)
    hits = r.wait_search([{"term": {"data.aws.log_info.replay_run": run}}], t0, timeout=180, size=10)
    time.sleep(20)
    hits = r.search([{"term": {"data.aws.log_info.replay_run": run}}], t0, size=10)
    r.stage("F4", "both copies processed (no silent drop)", len(hits) == 2, f"{len(hits)} alerts, ids {[h['id'] for h in hits]}")
    time.sleep(30)
    _, cases = rl.http("GET", f"{SOAR}/cases")
    mine = []
    for c in cases or []:
        _, full = rl.http("GET", f"{SOAR}/cases/{c['id']}")
        if {a["alert_id"] for a in full.get("alerts", [])} & {h["id"] for h in hits}:
            mine.append(full)
    one = len(mine) == 1
    r.stage("F4", "one incident for the duplicates (correlated)", one and len(mine[0]["alerts"]) >= 2,
            f"{len(mine)} case(s); alerts in it {len(mine[0]['alerts']) if mine else 0}")
    sent = [e for e in (mine[0]["timeline"] if mine else []) if e["event"] == "notification_sent"]
    r.stage("F4", "one notification for the duplicates", len(sent) == 1, f"{len(sent)} notification(s)")
    for c in mine:
        rl.http("POST", f"{SOAR}/cases/{c['id']}/close", {"analyst": "pfa-e2e", "reason": f"e2e {r.m}: F4 duplicate test"})


def f5_notification_down(r) -> None:
    """F5 notification failure: Mailpit (SMTP) down while a case is opened"""
    t0 = time.time()
    r.c.preflight()  # a fresh 20-minute token: the suite's first one can expire before F5 runs (401, not the 403 DET-15 needs)
    try:
        compose("stop", "mailpit")
        r.c.attack([{"id": "f5", "op": "k8s", "identity": "probe", "method": "POST",
                     "path": "/api/v1/namespaces/shop/serviceaccounts/default/token", "body": {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest"}}])
        case = r.soar_case("logging-probe", t0, timeout=180)
        r.stage("F5", "case still opened while mail is down", bool(case), case["id"] if case else "no case")
        failed = soar_audit(t0, "notification_failed")
        r.stage("F5", "failure recorded and queued", any(x["detail"].get("queued") for x in failed), f"{len(failed)} notification_failed (queued)")
        time.sleep(30)
    finally:
        compose("start", "mailpit")
        wait_until(lambda: subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8025/api/v1/info"],
                                          capture_output=True, text=True).stdout == "200", 120)
    got = r.mail_any(case["id"], t0, timeout=300) if case else None
    r.stage("F5", "notification delivered after recovery (retry)", bool(got), got["subject"] if got else "not delivered within 5 min")
    if case:
        rl.http("POST", f"{SOAR}/cases/{case['id']}/close", {"analyst": "pfa-e2e", "reason": f"e2e {r.m}: F5 notification outage test"})


def f6_ti_outage(r) -> None:
    """F6 threat-intelligence outage: provider unreachable during a lookup"""
    run, t0 = f"{r.m}-f6", time.time()
    cfg = json.loads((sim.ROOT / "config/threat-intel/threat-intel.json").read_text(encoding="utf-8"))
    cfg["api"]["base_url"] = "https://10.10.10.99/api/v2"  # inside the lab range, no host: connection timeout
    try:
        subprocess.run(COMPOSE + ["exec", "-T", siem.MANAGER, "sh", "-c", "cat > /var/ossec/etc/pfa-threat-intel/threat-intel.json"],
                       input=json.dumps(cfg), text=True, check=True, capture_output=True)
        replay(r, "DET-15", "CreateUser", run, ip="8.8.4.4", bucket="pfa-replay:e2e")
        src = r.wait_search([{"term": {"data.aws.log_info.replay_run": run}}], t0, timeout=180)
        r.stage("F6", "detection unaffected (source alert indexed)", bool(src), f"rule {src[0]['rule']['id']}" if src else "not indexed")
        st = r.wait_search([{"term": {"data.threat_intel.alert.id": src[0]["id"]}}], t0, timeout=120) if src else []
        t = st[0]["data"]["threat_intel"] if st else {}
        r.stage("F6", "outage reported as a status event", bool(st) and t.get("status") == "provider_error", f"{st[0]['rule']['id']} {t.get('status')}: {t.get('detail')}" if st else "no status event")
    finally:
        manager("cp /pfa-threat-intel/threat-intel.json /var/ossec/etc/pfa-threat-intel/threat-intel.json; "
                "chown root:wazuh /var/ossec/etc/pfa-threat-intel/threat-intel.json; chmod 640 /var/ossec/etc/pfa-threat-intel/threat-intel.json")
    same = manager("cmp /pfa-threat-intel/threat-intel.json /var/ossec/etc/pfa-threat-intel/threat-intel.json && echo SAME")
    r.stage("F6", "settings restored", "SAME" in same, same[-30:])
    close_cases("aws-iam", f"e2e {r.m}: F6 TI outage test")


def f7_action_failure(r) -> None:
    """F7 response action failure: the bucket disappears between case and approval"""
    b, t0 = f"{r.m}-f7", time.time()
    public = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::{b}/*"]}]}
    r.c.attack([{"id": "f7-mb", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/"},
                {"id": "f7-pol", "op": "s3", "identity": "root", "method": "PUT", "path": f"/{b}/", "query": {"policy": ""}, "body": public}])
    msg = r.mail(f"bucket {b}", t0)
    r.stage("F7", "case and approval request", bool(msg), msg[0] if msg else "no e-mail")
    if not msg:
        return
    r.c.attack([{"id": "f7-del-pol", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/", "query": {"policy": ""}},
                {"id": "f7-rb", "op": "s3", "identity": "root", "method": "DELETE", "path": f"/{b}/"}])
    aid, tok = re.search(r"approve (A-[0-9a-f]{8}) --token (\S+)", msg[1]).groups()
    st, out = rl.http("POST", f"{SOAR}/actions/{aid}/approve", {"token": tok, "analyst": "pfa-e2e-analyst", "reason": f"e2e {r.m}: F7"})
    r.stage("F7", "failure reported, not hidden", st == 200 and out.get("status") == "failed", f"{out.get('status')}: {str(out.get('error'))[:140]}")
    cid = re.search(r"(PFA-\d{8}-\d{4})", msg[0]).group(1)
    case = rl.http("GET", f"{SOAR}/cases/{cid}")[1]
    r.stage("F7", "case flagged for the analyst", case.get("status") == "needs-attention", case.get("status"))
    note = r.mail(f"{cid}: action failed", t0)
    r.stage("F7", "analyst notified of the failure", bool(note), note[0] if note else "no e-mail")
    rl.http("POST", f"{SOAR}/cases/{cid}/close", {"analyst": "pfa-e2e", "reason": f"e2e {r.m}: F7 action failure test"})


# ------------------------------------------------------------------ review evidence (tasks 10-14)
def review(r, only) -> None:
    import review_checks
    review_checks.run(r, only)
