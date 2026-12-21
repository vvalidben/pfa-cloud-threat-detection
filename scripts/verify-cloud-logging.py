"""Verify that the lab (and the optional AWS track) really GENERATE, DELIVER and STORE
security events.

Principle: nothing is reported as working unless a benign test event created by this
script was actually FOUND in the corresponding log. Anything that cannot be checked
is reported as NOT_VERIFIED, never as PASS.

Checks (per target):
  status        audit logging is enabled (auditd rules, k3s audit log, CloudTrail IsLogging...)
  storage       logs are private, encrypted where applicable, with retention configured
  delivery      generated events reached durable storage (file on disk, S3 object)
  availability  generated events are queryable (journal/auditd/audit.log, LookupEvents)

Usage:
  python scripts/verify-cloud-logging.py --target local
  python scripts/verify-cloud-logging.py --target aws --aws-admin-profile pfa-admin --aws-probe-profile pfa-probe
  python scripts/verify-cloud-logging.py --target all --no-generate        # status + storage only

Exit codes: 0 all verified · 1 at least one FAIL · 2 nothing failed but something NOT_VERIFIED.
The full JSON evidence is written to reports/raw/ (git-ignored).
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
PASS, FAIL, NOT_VERIFIED, SKIPPED = "PASS", "FAIL", "NOT_VERIFIED", "SKIPPED"
K8S_AUDIT_LOG = "/var/lib/rancher/k3s/server/logs/audit.log"
PROBE_SA = "system:serviceaccount:security:logging-probe"
CLOSED_TEST_PORT = 2323


# --------------------------------------------------------------------------- results
@dataclass
class Check:
    target: str
    area: str  # status | storage | delivery | availability
    name: str
    result: str
    detail: str = ""
    delay_s: float | None = None
    evidence: dict = field(default_factory=dict)


def verdict(checks: list[Check]) -> tuple[str, int]:
    results = {c.result for c in checks}
    if FAIL in results:
        return "FAILED: at least one logging check failed", 1
    if NOT_VERIFIED in results or not any(c.area == "availability" and c.result == PASS for c in checks):
        return "NOT VERIFIED: do not claim that logging is operational", 2
    return "VERIFIED: every generated test event was found", 0


# --------------------------------------------------------------------------- pure parsers (unit-tested)
UFW_FIELD = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT)=(\S+)")


def parse_ufw_block(line: str) -> dict | None:
    """Parse a kernel '[UFW BLOCK]' line into its fields, or None."""
    if "[UFW BLOCK]" not in line:
        return None
    return dict(UFW_FIELD.findall(line))


def match_k8s_audit(lines: list[str], username: str, since_epoch: float) -> dict:
    """Find the probe's allowed configmap read and denied secrets list in audit JSON lines."""
    found = {"allowed": None, "denied": None}
    for line in lines:
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (ev.get("user") or {}).get("username") != username:
            continue
        ts = _parse_time(ev.get("stageTimestamp") or ev.get("requestReceivedTimestamp"))
        if ts is None or ts < since_epoch:
            continue
        resource = (ev.get("objectRef") or {}).get("resource")
        code = (ev.get("responseStatus") or {}).get("code")
        if resource == "configmaps" and code == 200 and found["allowed"] is None:
            found["allowed"] = ev.get("auditID")
        if resource == "secrets" and code == 403 and found["denied"] is None:
            found["denied"] = ev.get("auditID")
    return found


def evaluate_trail(trail: dict, status: dict, selectors: dict) -> list[tuple[str, bool, str]]:
    adv = selectors.get("AdvancedEventSelectors") or []
    mgmt = any(
        any(fs.get("Field") == "eventCategory" and "Management" in (fs.get("Equals") or []) for fs in sel.get("FieldSelectors", []))
        for sel in adv
    ) or any(s.get("IncludeManagementEvents") for s in selectors.get("EventSelectors") or [])
    return [
        ("trail is logging", bool(status.get("IsLogging")), f"IsLogging={status.get('IsLogging')}"),
        ("no delivery error", not status.get("LatestDeliveryError"), status.get("LatestDeliveryError") or "none"),
        ("multi-region (captures IAM/global events)", bool(trail.get("IsMultiRegionTrail")), f"IsMultiRegionTrail={trail.get('IsMultiRegionTrail')}"),
        ("log file validation (integrity digests)", bool(trail.get("LogFileValidationEnabled")), f"LogFileValidationEnabled={trail.get('LogFileValidationEnabled')}"),
        ("management events selected", mgmt, "advanced/basic selectors include Management"),
    ]


def evaluate_bucket(encryption: dict, pab: dict, policy: str, lifecycle: dict, ownership: dict) -> list[tuple[str, bool, str]]:
    rules = (encryption.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []
    algos = [(r.get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm") for r in rules]
    block = pab.get("PublicAccessBlockConfiguration") or {}
    days = [(r.get("Expiration") or {}).get("Days") for r in lifecycle.get("Rules") or [] if r.get("Status") == "Enabled"]
    owner_rules = (ownership.get("OwnershipControls") or {}).get("Rules") or []
    return [
        ("encrypted at rest", any(a in ("AES256", "aws:kms", "aws:kms:dsse") for a in algos), f"SSE={algos}"),
        ("block public access (4/4)", len(block) == 4 and all(block.values()), json.dumps(block)),
        ("TLS-only bucket policy", "aws:SecureTransport" in (policy or ""), "deny when aws:SecureTransport=false"),
        ("retention lifecycle", any(d and d <= 30 for d in days), f"expiration days={days}"),
        ("ACLs disabled (BucketOwnerEnforced)", any(r.get("ObjectOwnership") == "BucketOwnerEnforced" for r in owner_rules), "ownership controls"),
    ]


def find_cloudtrail_records(records: list[dict], username: str, event_name: str, marker: str | None = None, error: str | None = None) -> dict | None:
    """Return the first CloudTrail record by `username` for `event_name` (optionally with errorCode / UA marker)."""
    for rec in records:
        ident = rec.get("userIdentity") or {}
        name = ident.get("userName") or (ident.get("arn") or "").rsplit("/", 1)[-1]
        if name != username or rec.get("eventName") != event_name:
            continue
        if error is not None and rec.get("errorCode") != error:
            continue
        if marker and marker not in (rec.get("userAgent") or ""):
            continue
        return rec
    return None


def _parse_time(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# --------------------------------------------------------------------------- helpers
def run(cmd: list[str], timeout: int = 60, env: dict | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})}, check=False)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 255, "", str(exc)


def poll(fn: Callable[[], bool], timeout: float, interval: float = 3.0) -> tuple[bool, float]:
    start = time.time()
    while True:
        if fn():
            return True, round(time.time() - start, 1)
        if time.time() - start >= timeout:
            return False, round(time.time() - start, 1)
        time.sleep(interval)


def tcp_open(ip: str, port: int, timeout: float = 3.0, source_port: int = 0) -> bool:
    """TCP connect test; True if the port accepted the connection.

    A fixed source_port makes the attempt unique to one run. If that port cannot be
    bound locally (in use, or inside a Windows excluded port range), OSError is RAISED:
    no packet left the host, so the caller must retry with another port instead of
    reading the silence as "blocked"."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if source_port:
            sock.bind(("", source_port))
        try:
            sock.connect((ip, port))
            return True
        except OSError:
            return False


def probe_from_unique_port(ip: str, port: int, tries: int = 20, connect=None) -> int:
    """Send one TCP attempt to ip:port from a random, locally bindable source port and
    return that port (it identifies this run's packet in ufw and Suricata logs)."""
    connect = connect or tcp_open
    for _ in range(tries):
        sport = run_source_port()
        try:
            connect(ip, port, timeout=2, source_port=sport)
            return sport
        except OSError:
            continue  # port not bindable here: pick another one
    raise RuntimeError(f"no bindable source port found in {tries} tries")


def run_source_port() -> int:
    """Random ephemeral-range source port: identifies THIS run's test connection in
    ufw and Suricata logs, so events left by earlier runs can never satisfy a check."""
    return 40000 + secrets.randbelow(20000)


def load_allowlist() -> dict[str, str]:
    import yaml  # noqa: PLC0415 - dev dependency

    data = yaml.safe_load((ROOT / "tests/attack-scenarios/allowlist.yml").read_text(encoding="utf-8"))
    return {h["name"]: h["ip"] for h in data["hosts"]}


# --------------------------------------------------------------------------- local lab
def siem_query(rule_id: str | tuple[str, ...], since_epoch: float, agent: str | None = None,
               phrase: tuple[str, str] | None = None, match: tuple[str, str] | None = None) -> dict:
    """Search body for wazuh-alerts-*: one PFA ingestion rule, alerts of THIS run only
    (timestamp >= generation time - 5 s), optionally narrowed by agent, a phrase in a
    text field (run id, source port) or a field value."""
    # Several ids: the same event may be claimed by a sibling rule of higher level
    # (Wazuh evaluates siblings by level, highest first).
    rule_filter = {"terms": {"rule.id": list(rule_id)}} if isinstance(rule_id, tuple) else {"term": {"rule.id": rule_id}}
    filters: list[dict] = [rule_filter,
                           {"range": {"timestamp": {"gte": int((since_epoch - 5) * 1000), "format": "epoch_millis"}}}]
    if agent:
        filters.append({"term": {"agent.name": agent}})
    if phrase:
        filters.append({"match_phrase": {phrase[0]: phrase[1]}})
    if match:
        filters.append({"match": {match[0]: match[1]}})
    return {"size": 1, "sort": [{"timestamp": "asc"}], "_source": ["timestamp", "agent.name", "rule.id", "rule.description"],
            "query": {"bool": {"filter": filters}}}


def load_siem_module():
    """scripts/siem.py: .env loading and the TLS client that verifies the deployment CA + hostname."""
    import importlib.util  # noqa: PLC0415

    spec = importlib.util.spec_from_file_location("pfa_siem", ROOT / "scripts" / "siem.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LocalLab:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.hosts = load_allowlist()  # only allow-listed targets are ever contacted (RoE)
        self.checks: list[Check] = []
        # (name, generation epoch, wazuh-alerts query): each generated event must ALSO be
        # found in the SIEM when --siem is given (complete collection + ingestion path).
        self.siem_expect: list[tuple[str, float, dict]] = []

    def expect_in_siem(self, name: str, generated: float, query: dict) -> None:
        self.siem_expect.append((name, generated, query))

    def siem_ingestion(self) -> None:
        if not self.siem_expect:
            self.add("ingestion", "SIEM ingestion of the generated events", NOT_VERIFIED, "no event was generated")
            return
        siem = load_siem_module()
        env = siem.load_env()
        viewer = ("pfa-viewer", env["WAZUH_VIEWER_PASSWORD"])  # read-only analyst account
        pending = {name: (gen, q) for name, gen, q in self.siem_expect}
        found: dict[str, tuple[float, dict]] = {}
        start = time.time()
        while pending and time.time() - start < self.args.siem_wait:
            for name, (gen, query) in list(pending.items()):
                try:
                    status, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *viewer, body=query)
                except OSError as exc:
                    self.add("ingestion", "SIEM indexer reachable", FAIL, str(exc)[:160])
                    return
                hits = body.get("hits", {}).get("hits", []) if status == 200 and isinstance(body, dict) else []
                if hits:
                    src = hits[0]["_source"]
                    latency = (_parse_time(src.get("timestamp")) or time.time()) - gen
                    found[name] = (latency, src)
                    del pending[name]
            if pending:
                time.sleep(5)
        for name, gen, _ in self.siem_expect:
            if name in found:
                latency, src = found[name]
                self.add("ingestion", f"SIEM: {name}", PASS,
                         f"rule {src['rule']['id']} from {src['agent']['name']} in wazuh-alerts at {src['timestamp']}",
                         delay_s=max(latency, 0.0), evidence={"alert": src})
            else:
                self.add("ingestion", f"SIEM: {name}", FAIL,
                         f"not found in wazuh-alerts-* within {self.args.siem_wait:.0f} s")

    def add(self, area: str, name: str, result: str, detail: str = "", **kw) -> None:
        self.checks.append(Check("local", area, name, result, detail, **kw))

    def ssh(self, host: str, command: str, user: str = "ops", key: str | None = None) -> tuple[int, str]:
        key = os.path.expanduser(key or self.args.ssh_key)
        rc, out, err = run(["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                            "-o", "ConnectTimeout=5", f"{user}@{self.hosts[host]}", command], timeout=90)
        return rc, (out + err).strip()

    def count(self, host: str, command: str) -> int:
        rc, out = self.ssh(host, command)
        last = out.splitlines()[-1] if out else ""
        return int(last) if rc == 0 and last.isdigit() else 0

    def run_all(self) -> list[Check]:
        reachable = {h: tcp_open(ip, 22) for h, ip in self.hosts.items()}
        for host, ok in reachable.items():
            self.add("status", f"{host} reachable (SSH)", PASS if ok else NOT_VERIFIED,
                     "TCP 22 open" if ok else "unreachable: lab not deployed or not running")
        if not any(reachable.values()):
            for area, name in [("status", "audit logging enabled on VMs"), ("status", "k3s API audit log"),
                               ("status", "Suricata flow logging"), ("storage", "local log storage private + retention"),
                               ("availability", "benign events found in local logs")]:
                self.add(area, name, NOT_VERIFIED, "lab not deployed (no VM reachable); nothing could be checked")
            return self.checks
        for host in [h for h, ok in reachable.items() if ok]:
            self.status_and_storage(host)
        if self.args.generate:
            self.generate_and_find(reachable)
            if self.args.siem:
                self.siem_ingestion()
        return self.checks

    def status_and_storage(self, host: str) -> None:
        rc, out = self.ssh(host, "systemctl is-active auditd; sudo auditctl -l | grep -c -- '-k pfa_canary'")  # watches are listed as '-k <key>'
        lines = out.splitlines()
        ok = rc == 0 and lines[:1] == ["active"] and lines[-1:] != ["0"]
        self.add("status", f"{host}: auditd active with PFA rules", PASS if ok else FAIL, out[-200:])
        rc, out = self.ssh(host, "sudo ufw status verbose | grep -i '^Logging:'")
        self.add("status", f"{host}: ufw logs blocked connections", PASS if "on" in out.lower() else FAIL, out)
        rc, out = self.ssh(host, "test -f /etc/systemd/journald.conf.d/50-pfa.conf && sudo grep -E '^(num_logs|max_log_file_action)' /etc/audit/auditd.conf && sudo stat -c '%a %U' /var/log/audit/audit.log /var/log/pfa")
        ok = rc == 0 and "ROTATE" in out and re.search(r"^(600|640) root$", out, re.M) and re.search(r"^750 root$", out, re.M)
        self.add("storage", f"{host}: log files private (root-only) + local retention", PASS if ok else FAIL, out.replace("\n", " | "))
        if host == "vm-k3s":
            rc, out = self.ssh(host, f"systemctl is-active k3s; sudo stat -c '%a %U %s' {K8S_AUDIT_LOG}; sudo grep -c 'audit-log-maxage=7' /etc/rancher/k3s/config.yaml; sudo k3s secrets-encrypt status 2>/dev/null | grep -i 'Encryption Status'")
            lines = out.splitlines()
            self.add("status", "vm-k3s: k3s API audit log active", PASS if lines[:1] == ["active"] and len(lines) > 1 and lines[1].startswith("600 root") else FAIL, out.replace("\n", " | "))
            self.add("storage", "vm-k3s: audit retention 7 d + Secrets encrypted at rest",
                     PASS if "1" in lines[2:3] and "enabled" in out.lower() else FAIL, out.replace("\n", " | "))
        if host == "vm-web":
            rc, out = self.ssh(host, "systemctl is-active suricata; sudo stat -c '%a %s' /var/log/suricata/eve.json")
            self.add("status", "vm-web: Suricata flow logging active", PASS if out.startswith("active") else FAIL, out.replace("\n", " | "))

    def generate_and_find(self, reachable: dict[str, bool]) -> None:
        run_id = secrets.token_hex(6)
        t0 = time.time()
        wait = self.args.local_wait
        # 1. Linux: benign login, syslog marker, canary read, failed key auth (bastion).
        #    ausearch needs --input-logs over non-interactive SSH: without a TTY it reads
        #    events from stdin instead of the log file and silently finds nothing.
        #    (A refused 'sudo -n' is NOT logged when no password can be read, so the
        #    benign "denied" event is an SSH login with the wrong key instead.)
        if reachable.get("vm-bastion"):
            rc, out = self.ssh("vm-bastion", f"logger -t pfa-verify run={run_id}; cat /etc/pfa/audit-canary >/dev/null; true",
                               user="pfa-probe", key=self.args.probe_key)
            self.ssh("vm-bastion", "true", user="pfa-probe", key=self.args.ssh_key)  # wrong key: must be refused
            if rc != 0:
                self.add("availability", "Linux events from the probe identity", FAIL, f"probe login failed: {out[-200:]}")
            else:
                self.expect_in_siem("syslog marker (LS-01)", t0, siem_query("100100", t0, "vm-bastion", ("full_log", f"run={run_id}")))
                self.expect_in_siem("SSH login of pfa-probe (LS-01)", t0, siem_query("100101", t0, "vm-bastion"))
                self.expect_in_siem("refused key for pfa-probe (LS-01)", t0, siem_query("100102", t0, "vm-bastion"))
                _, probe_uid = self.ssh("vm-bastion", "id -u pfa-probe")
                self.expect_in_siem("auditd canary read (LS-02)", t0,
                                    siem_query("100103", t0, "vm-bastion", match=("data.audit.auid", probe_uid.strip())))
                since = f"@{int(t0) - 5}"
                for name, cmd in [
                    ("syslog marker (journald)", f"sudo journalctl -t pfa-verify --since {since} | grep -c 'run={run_id}'"),
                    ("SSH login of pfa-probe (auth)", f"sudo journalctl -u ssh --since {since} | grep -c 'Accepted publickey for pfa-probe'"),
                    ("failed key authentication for pfa-probe (auth)", f"sudo journalctl -u ssh --since {since} | grep -cE 'Connection closed by authenticating user pfa-probe|Failed publickey for pfa-probe'"),
                    ("auditd canary read (key pfa_canary)",
                     # raw records: msg=audit(<epoch>.<ms>:<serial>); keep SYSCALL records of THIS run by pfa-probe
                     f"sudo ausearch --input-logs -k pfa_canary --raw 2>/dev/null | awk -F'[(.]' -v t0={int(t0) - 5} "
                     f"-v who=\" auid=$(id -u pfa-probe) \" '/^type=SYSCALL/ && $2 >= t0 && index($0, who) {{n++}} END {{print n+0}}'"),
                ]:
                    ok, delay = poll(lambda c=cmd: self.count("vm-bastion", c) > 0, wait)
                    self.add("availability", f"vm-bastion: {name}", PASS if ok else FAIL, f"run={run_id}", delay_s=delay)
        # 2. Network: blocked connection → ufw log + Suricata flow (vm-web)
        if reachable.get("vm-web"):
            t_net = time.time()
            sport = probe_from_unique_port(self.hosts["vm-web"], CLOSED_TEST_PORT)
            self.expect_in_siem(f"ufw BLOCK TCP/{CLOSED_TEST_PORT} from port {sport} (LS-19)", t_net,
                                siem_query("100104", t_net, "vm-web", ("full_log", f"SPT={sport}")))
            self.expect_in_siem(f"Suricata flow from port {sport} (LS-05)", t_net,
                                siem_query("100105", t_net, "vm-web", match=("data.src_port", str(sport))))
            cmd = (f"sudo journalctl -k --since @{int(t0) - 5} | grep 'UFW BLOCK' "
                   f"| grep 'SPT={sport} ' | grep -c 'DPT={CLOSED_TEST_PORT} '")
            ok, delay = poll(lambda: self.count("vm-web", cmd) > 0, wait)
            self.add("availability", f"vm-web: ufw BLOCK logged for TCP/{CLOSED_TEST_PORT}", PASS if ok else FAIL,
                     f"source port {sport}", delay_s=delay)
            cmd = (f"sudo tail -n 50000 /var/log/suricata/eve.json | grep '\"event_type\":\"flow\"' "
                   f"| grep '\"src_port\":{sport},' | grep -c '\"dest_port\":{CLOSED_TEST_PORT},'")
            ok, delay = poll(lambda: self.count("vm-web", cmd) > 0, max(wait, 150), interval=10)  # flows are emitted after their timeout
            self.add("delivery", f"vm-web: Suricata flow record for TCP/{CLOSED_TEST_PORT}", PASS if ok else FAIL,
                     f"source port {sport}; flow records appear after the flow timeout (~60 s+)", delay_s=delay)
        # 3. Kubernetes API audit: allowed canary read + denied secrets list
        if reachable.get("vm-k3s"):
            self.k8s_events(t0, wait)
        # 4. Workload sources (envs/k8s-workloads, roles/web_legacy): one benign, run-unique
        #    event per source; each must be searchable in the SIEM (--siem).
        if self.args.workloads:
            self.workload_events(run_id, reachable)

    def workload_events(self, run_id: str, reachable: dict[str, bool]) -> None:
        kubeconfig = os.path.expanduser(self.args.kubeconfig)
        kc = ["kubectl", "--kubeconfig", kubeconfig]
        marker = f"pfa-verify-{run_id}"
        if reachable.get("vm-web"):  # LS-04: 404 on a unique path of the legacy site
            t = time.time()
            try:
                urllib.request.urlopen(f"http://{self.hosts['vm-web']}/{marker}", timeout=5)
            except urllib.error.HTTPError:
                pass  # 404 is the expected answer
            except OSError as exc:
                self.add("availability", "LS-04 legacy web request", FAIL, str(exc)[:160])
            self.expect_in_siem("Nginx 404 on the run's path (LS-04)", t,
                                siem_query("100120", t, "vm-web", ("full_log", marker)))
        if not reachable.get("vm-k3s"):
            return
        # LS-10: anonymous request to a bucket named after the run -> 403, audited by MinIO
        t = time.time()
        try:
            urllib.request.urlopen(f"http://{self.hosts['vm-k3s']}:30900/{marker}/", timeout=5)
        except urllib.error.HTTPError:
            pass  # AccessDenied is the expected answer
        except OSError as exc:
            self.add("availability", "LS-10 MinIO request", FAIL, str(exc)[:160])
        self.expect_in_siem("MinIO audit: refused request on the run's bucket (LS-10)", t,
                            siem_query("100141", t, "vm-k3s", match=("data.api.bucket", marker)))
        # LS-11: failed PostgreSQL login of a run-named user, over the network from a
        # short-lived client pod in ns shop (allowed by the NetworkPolicies). Not from
        # inside postgres-0: the image trusts 127.0.0.1 (initdb default), so no password
        # is checked there. The pod waits 10 s: k3s' policy controller needs a few
        # seconds to admit a new pod IP (earlier attempts were rejected immediately).
        t = time.time()
        user = marker.replace("-", "_")
        pg_image = ("docker.io/library/postgres:17.12-alpine"
                    "@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428")
        conn = f"host=postgres.data.svc.cluster.local user={user} dbname=shop password=wrong-on-purpose connect_timeout=5"
        pod = {"spec": {"restartPolicy": "Never",
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 70, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{"name": "p", "image": pg_image,
                                        "command": ["sh", "-c", f'sleep 10; psql "{conn}" -c "select 1"'],
                                        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}]}}
        probe = f"pfa-pgprobe-{run_id}"
        run(kc + ["-n", "shop", "run", probe, "--restart=Never", f"--image={pg_image}", f"--overrides={json.dumps(pod)}"], timeout=60)
        run(kc + ["-n", "shop", "wait", "--for=jsonpath={.status.phase}=Failed", f"pod/{probe}", "--timeout=110s"], timeout=120)
        run(kc + ["-n", "shop", "delete", "pod", probe, "--wait=false"], timeout=60)
        self.expect_in_siem("PostgreSQL: refused login of the run's user (LS-11)", t,
                            siem_query("100152", t, "vm-k3s", ("full_log", user)))
        # LS-09: one order through the API with the run id as User-Agent
        t = time.time()
        order = ("import json,urllib.request; urllib.request.urlopen(urllib.request.Request("
                 f"'http://localhost:8080/api/orders', data=json.dumps({{'items':['TEA-01']}}).encode(), method='POST', "
                 f"headers={{'User-Agent':'{marker}','Content-Type':'application/json'}}), timeout=10)")
        run(kc + ["-n", "shop", "exec", "deploy/shop-api", "--", "python", "-c", order], timeout=60)
        self.expect_in_siem("shop-api order with the run's user agent (LS-09)", t,
                            siem_query("100151", t, "vm-k3s", ("full_log", marker)))
        # LS-07: a shell with a terminal in a container -> Falco "Terminal shell in container".
        # A real TTY is needed (kubectl from a non-interactive session drops -t), so the
        # exec runs on vm-k3s under `script`.
        t = time.time()
        self.ssh("vm-k3s", f"sudo script -qc \"k3s kubectl -n shop exec -it deploy/shop-api -- sh -c 'echo {marker}'\" /dev/null")
        self.expect_in_siem("Falco: terminal shell in shop-api (LS-07)", t,
                            siem_query("100131", t, "vm-k3s", ("full_log", "shell was spawned in a container")))

    def k8s_events(self, t0: float, wait: float) -> None:
        kubeconfig = os.path.expanduser(self.args.kubeconfig)
        if not shutil.which("kubectl") or not os.path.exists(kubeconfig):
            self.add("availability", "Kubernetes API audit events", NOT_VERIFIED, "kubectl or admin kubeconfig missing")
            return
        t_k8s = time.time()  # generation time of the probe's API calls (latency is measured from here)
        rc, token, err = run(["kubectl", "--kubeconfig", kubeconfig, "-n", "security", "create", "token", "logging-probe", "--duration=10m"])
        if rc != 0:
            self.add("availability", "Kubernetes API audit events", FAIL, f"cannot issue probe token: {err[-200:]}")
            return
        import yaml  # noqa: PLC0415

        admin = yaml.safe_load(Path(kubeconfig).read_text(encoding="utf-8"))
        cluster = admin["clusters"][0]
        probe_cfg = {"apiVersion": "v1", "kind": "Config", "clusters": [cluster],
                     "users": [{"name": "probe", "user": {"token": token.strip()}}],
                     "contexts": [{"name": "probe", "context": {"cluster": cluster["name"], "user": "probe"}}],
                     "current-context": "probe"}
        with tempfile.TemporaryDirectory() as tmp:  # token-only kubeconfig, deleted afterwards
            cfg = Path(tmp) / "probe.kubeconfig"
            cfg.write_text(json.dumps(probe_cfg), encoding="utf-8")
            rc_ok, _, _ = run(["kubectl", "--kubeconfig", str(cfg), "-n", "security", "get", "configmap", "audit-canary", "-o", "name"])
            rc_denied, _, err = run(["kubectl", "--kubeconfig", str(cfg), "-n", "security", "get", "secrets"])
        self.add("status", "k8s probe: canary read allowed, secrets denied (RBAC as designed)",
                 PASS if rc_ok == 0 and rc_denied != 0 and "forbidden" in err.lower() else FAIL)
        # Cloud (control-plane) audit events of this run in the SIEM: the allowed read and the denial.
        self.expect_in_siem("K8s API audit: probe get configmap -> 200 (LS-06, cloud audit)", t_k8s,
                            siem_query("100111", t_k8s, "vm-k3s", match=("data.responseStatus.code", "200")))
        self.expect_in_siem("K8s API audit: probe list secrets -> 403 (LS-06, cloud audit)", t_k8s,
                            siem_query(("100111", "100112"), t_k8s, "vm-k3s", match=("data.responseStatus.code", "403")))

        def found() -> bool:
            # -a: a hard power-off can leave NUL bytes in the log (seen 2026-12-20); without it
            # grep only prints "binary file matches" and the source check fails.
            rc, out = self.ssh("vm-k3s", f"sudo grep -aF '\"username\":\"{PROBE_SA}\"' {K8S_AUDIT_LOG} | tail -n 200")
            m = match_k8s_audit(out.splitlines(), PROBE_SA, t0 - 5)
            return bool(m["allowed"] and m["denied"])

        ok, delay = poll(found, wait)
        self.add("availability", "vm-k3s: API audit has the probe's 200 (configmap) and 403 (secrets)", PASS if ok else FAIL, delay_s=delay)


# --------------------------------------------------------------------------- AWS track
class AwsTrack:
    TRAIL = "pfa-lab-trail"

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.checks: list[Check] = []
        self.region = args.region

    def add(self, area: str, name: str, result: str, detail: str = "", **kw) -> None:
        self.checks.append(Check("aws", area, name, result, detail, **kw))

    def aws(self, args: list[str], profile: str, region: str | None = None, env: dict | None = None) -> tuple[int, dict | str]:
        rc, out, err = run(["aws", *args, "--profile", profile, "--region", region or self.region, "--output", "json"], timeout=120, env=env)
        if rc != 0:
            return rc, err.strip()
        try:
            return 0, json.loads(out) if out.strip() else {}
        except json.JSONDecodeError:
            return 0, out

    def run_all(self) -> list[Check]:
        a = self.args
        if not shutil.which("aws") or not a.aws_admin_profile:
            self.add("status", "AWS track", NOT_VERIFIED, "AWS track not activated (no AWS CLI or --aws-admin-profile); see DEC-001")
            return self.checks
        rc, ident = self.aws(["sts", "get-caller-identity"], a.aws_admin_profile)
        if rc != 0:
            self.add("status", "AWS admin session", NOT_VERIFIED, f"no valid session: {str(ident)[-200:]}")
            return self.checks
        self.account = ident["Account"]
        bucket = self.status()
        if bucket:
            self.storage(bucket)
        if a.generate and a.aws_probe_profile and bucket:
            self.generate_and_find(bucket)
        elif a.generate:
            self.add("availability", "CloudTrail test events", NOT_VERIFIED, "no --aws-probe-profile: no event generated")
        return self.checks

    def status(self) -> str | None:
        p = self.args.aws_admin_profile
        rc, trails = self.aws(["cloudtrail", "describe-trails", "--trail-name-list", self.TRAIL], p)
        trail = (trails.get("trailList") or [None])[0] if rc == 0 else None
        if not trail:
            self.add("status", "CloudTrail trail exists", FAIL, str(trails)[-200:])
            return None
        _, st = self.aws(["cloudtrail", "get-trail-status", "--name", self.TRAIL], p)
        _, sel = self.aws(["cloudtrail", "get-event-selectors", "--trail-name", self.TRAIL], p)
        for name, ok, detail in evaluate_trail(trail, st if isinstance(st, dict) else {}, sel if isinstance(sel, dict) else {}):
            self.add("status", f"CloudTrail: {name}", PASS if ok else FAIL, detail)
        return trail["S3BucketName"]

    def storage(self, bucket: str) -> None:
        p = self.args.aws_admin_profile
        results = [self.aws(["s3api", cmd, "--bucket", bucket], p) for cmd in
                   ("get-bucket-encryption", "get-public-access-block", "get-bucket-policy",
                    "get-bucket-lifecycle-configuration", "get-bucket-ownership-controls")]
        enc, pab, pol, life, own = (r if isinstance(r, dict) else {} for _, r in results)
        for name, ok, detail in evaluate_bucket(enc, pab, pol.get("Policy", ""), life, own):
            self.add("storage", f"trail bucket: {name}", PASS if ok else FAIL, detail)
        rc, acct = self.aws(["s3control", "get-public-access-block", "--account-id", self.account], p)
        cfg = acct.get("PublicAccessBlockConfiguration", {}) if isinstance(acct, dict) else {}
        self.add("storage", "account-wide S3 Block Public Access", PASS if cfg and all(cfg.values()) else FAIL, json.dumps(cfg))
        lab = f"pfa-lab-data-{self.account}"
        rc, logging_cfg = self.aws(["s3api", "get-bucket-logging", "--bucket", lab], p)
        target = (logging_cfg.get("LoggingEnabled") or {}).get("TargetBucket") if isinstance(logging_cfg, dict) else None
        self.add("status", "lab-data: S3 server access logging → trail bucket", PASS if target == bucket else FAIL, f"target={target}")

    def generate_and_find(self, bucket: str) -> None:
        probe, admin = self.args.aws_probe_profile, self.args.aws_admin_profile
        run_id = secrets.token_hex(6)
        marker = f"pfa-verify-{run_id}"
        env = {"AWS_SDK_UA_APP_ID": marker}  # tags the probe's calls in userAgent
        t0 = time.time()
        lab = f"pfa-lab-data-{self.account}"
        self.aws(["iam", "get-user"], probe, env=env)                       # allowed, IAM (global → us-east-1)
        rc_denied, _ = self.aws(["iam", "list-users"], probe, env=env)       # denied → AccessDenied event
        self.aws(["s3api", "get-bucket-location", "--bucket", lab], probe, env=env)  # allowed, regional management event
        key = f"canary/{run_id}.txt"
        canary = Path(tempfile.gettempdir()) / f"{marker}.txt"
        canary.write_text("benign canary object\n", encoding="utf-8")
        self.aws(["s3api", "put-object", "--bucket", lab, "--key", key, "--body", str(canary)], probe, env=env)
        canary.unlink(missing_ok=True)
        self.add("status", "probe: denied call really denied (least privilege)", PASS if rc_denied != 0 else FAIL)

        start = dt.datetime.fromtimestamp(t0 - 60, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def lookup(region: str, event: str, error: str | None = None) -> Callable[[], bool]:
            def _fn() -> bool:
                rc, res = self.aws(["cloudtrail", "lookup-events", "--start-time", start, "--lookup-attributes",
                                    f"AttributeKey=EventName,AttributeValue={event}"], admin, region=region)
                recs = [json.loads(e["CloudTrailEvent"]) for e in (res.get("Events", []) if isinstance(res, dict) else [])]
                return find_cloudtrail_records(recs, "logging-probe", event, marker, error) is not None
            return _fn

        wait = self.args.aws_wait
        for region, event, error, label in [("us-east-1", "GetUser", None, "IAM read (global, us-east-1)"),
                                            ("us-east-1", "ListUsers", "AccessDenied", "IAM AccessDenied (global)"),
                                            (self.region, "GetBucketLocation", None, f"S3 management event ({self.region})")]:
            ok, delay = poll(lookup(region, event, error), wait, interval=30)
            self.add("availability", f"CloudTrail LookupEvents: {label}", PASS if ok else FAIL, f"marker={marker}", delay_s=delay)

        ok, delay = poll(lambda: self.delivered(bucket, t0, marker), wait, interval=30)
        self.add("delivery", "CloudTrail log file with the probe's GetUser delivered to S3", PASS if ok else FAIL,
                 "AWS documents an average of about 5 minutes", delay_s=delay)
        self.add("delivery", "S3 server access log for the canary object", NOT_VERIFIED,
                 f"best-effort delivery (often hours); re-check later for key {key}")
        self.aws(["s3api", "delete-object", "--bucket", lab, "--key", key], probe)

    def delivered(self, bucket: str, t0: float, marker: str) -> bool:
        day = dt.datetime.now(dt.timezone.utc)
        prefix = f"AWSLogs/{self.account}/CloudTrail/us-east-1/{day:%Y/%m/%d}/"
        rc, res = self.aws(["s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix], self.args.aws_admin_profile)
        objects = [o for o in (res.get("Contents", []) if isinstance(res, dict) else [])
                   if (_parse_time(o["LastModified"]) or 0) >= t0 - 60]
        for obj in objects:
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "log.json.gz"
                rc, _ = self.aws(["s3api", "get-object", "--bucket", bucket, "--key", obj["Key"], str(dest)], self.args.aws_admin_profile)
                if rc == 0 and dest.exists():
                    records = json.loads(gzip.decompress(dest.read_bytes())).get("Records", [])
                    if find_cloudtrail_records(records, "logging-probe", "GetUser", marker):
                        return True
        return False


# --------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=["local", "aws", "all"], default="local")
    ap.add_argument("--no-generate", dest="generate", action="store_false", help="status/storage checks only")
    ap.add_argument("--ssh-key", default="~/.ssh/pfa_lab_ed25519")
    ap.add_argument("--probe-key", default="~/.ssh/pfa_lab_probe_ed25519")
    ap.add_argument("--kubeconfig", default="~/.kube/pfa-lab.kubeconfig")
    ap.add_argument("--local-wait", type=float, default=120, help="seconds to wait for local events")
    ap.add_argument("--siem", action="store_true",
                    help="also require every generated event to be searchable in the SIEM (wazuh-alerts-*)")
    ap.add_argument("--siem-wait", type=float, default=240, help="seconds to wait for events in the SIEM")
    ap.add_argument("--workloads", action="store_true",
                    help="also generate one event per workload source (Nginx, MinIO, PostgreSQL, shop-api, Falco)")
    ap.add_argument("--aws-admin-profile", default=os.environ.get("PFA_AWS_ADMIN_PROFILE"))
    ap.add_argument("--aws-probe-profile", default=os.environ.get("PFA_AWS_PROBE_PROFILE"))
    ap.add_argument("--region", default=os.environ.get("AWS_REGION", "eu-west-3"))
    ap.add_argument("--aws-wait", type=float, default=900, help="seconds to wait for CloudTrail")
    args = ap.parse_args(argv)

    checks: list[Check] = []
    if args.target in ("local", "all"):
        checks += LocalLab(args).run_all()
    if args.target in ("aws", "all"):
        checks += AwsTrack(args).run_all()

    width = max(len(c.name) for c in checks) + 2
    for c in checks:
        delay = f" ({c.delay_s:.0f}s)" if c.delay_s is not None and c.result == PASS else ""
        print(f"{c.result:12} {c.target:5} {c.area:12} {c.name:<{width}}{delay} {c.detail}"[:240])
    text, code = verdict(checks)
    print(f"\nVERDICT: {text}")

    out_dir = ROOT / "reports" / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report = out_dir / f"logging-verification-{stamp}.json"
    report.write_text(json.dumps({"generated_at": stamp, "verdict": text, "checks": [asdict(c) for c in checks]}, indent=2), encoding="utf-8")
    print(f"evidence: {report.relative_to(ROOT).as_posix()} (git-ignored)")
    return code


if __name__ == "__main__":
    sys.exit(main())
