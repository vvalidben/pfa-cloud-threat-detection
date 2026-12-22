#!/usr/bin/env python3
"""Deploy, bootstrap and health-check the PFA SIEM (Wazuh 4.14.11 single node, DEC-002).

    python scripts/siem.py prepare     # render config/siem/.runtime/ (certs, hashes, secrets), git-ignored
    python scripts/siem.py up          # docker compose up -d (Docker Desktop)
    python scripts/siem.py bootstrap   # wait for health, ISM retention, agent groups, checks
    python scripts/siem.py health      # ingestion health: containers, indexer, manager, agents, per-source freshness
    python scripts/siem.py down        # stop (volumes kept; data survives)

Secrets come from the repository .env (scripts/init_env.py). Nothing secret is printed.
Exit codes: 0 OK, 1 failure, 2 degraded / not verifiable.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import http.client as httpc
import json
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIEM = ROOT / "config" / "siem"
RUNTIME = SIEM / ".runtime"
CERTS = RUNTIME / "certs"
COMPOSE = ["docker", "compose", "--env-file", str(ROOT / ".env"), "-f", str(SIEM / "docker-compose.yml")]
CERT_IMAGE = "wazuh/wazuh-certs-generator:0.0.5"
INDEXER = "https://127.0.0.1:9200"
MANAGER_API = "https://127.0.0.1:55000"
# Name in each server certificate (issued by the deployment CA): verified on every call.
DASHBOARD = "https://127.0.0.1:8443"
TLS_NAMES = {INDEXER: "wazuh.indexer", MANAGER_API: "wazuh.manager", DASHBOARD: "wazuh.dashboard"}
MANAGER = "wazuh.manager"
AGENT_GROUPS = ("lab-linux", "web-sensor", "k3s-node")
REQUIRED = ("WAZUH_INDEXER_PASSWORD", "WAZUH_DASHBOARD_PASSWORD", "WAZUH_API_PASSWORD",
            "WAZUH_ENROLLMENT_PASSWORD", "WAZUH_VIEWER_PASSWORD", "WAZUH_INGEST_PASSWORD")
API_POLICY_KEYS = ("WAZUH_API_PASSWORD", "WAZUH_N8N_API_PASSWORD")
# Source -> rule group set by config/siem/wazuh/rules/pfa_ingestion_rules.xml, and the
# freshness expected without any test traffic (None = only present when tested).
SOURCES = {
    "LS-01 auth/syslog": ("pfa_ls01", None),
    "LS-02 auditd": ("pfa_ls02", None),
    "LS-05 Suricata": ("pfa_ls05", None),
    "LS-06 K8s API audit": ("pfa_ls06", None),
    "LS-19 ufw blocks": ("pfa_ls19", None),
    # Workloads (envs/k8s-workloads, roles/web_legacy; pfa_workload_rules.xml)
    "LS-04 Nginx": ("pfa_ls04", None),
    "LS-07 Falco": ("pfa_ls07", None),
    "LS-09 shop-api": ("pfa_ls09", None),
    "LS-10 MinIO audit": ("pfa_ls10", None),
    "LS-11 PostgreSQL": ("pfa_ls11", None),
    # Built-in AWS rules (0350-amazon_rules.xml); fed by the dataset replay (LS-15) until
    # the AWS track is activated (LS-14).
    "LS-14/15 CloudTrail": ("aws_cloudtrail", None),
}


# --------------------------------------------------------------------------- helpers
def load_env() -> dict[str, str]:
    env_file = ROOT / ".env"
    if not env_file.exists():
        sys.exit("missing .env: run python scripts/init_env.py first")
    env: dict[str, str] = {}
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def api_password_ok(value: str) -> bool:
    """Wazuh API password policy: 8-64 chars, upper, lower, digit and symbol."""
    return (8 <= len(value) <= 64 and bool(re.search("[A-Z]", value)) and bool(re.search("[a-z]", value))
            and bool(re.search("[0-9]", value)) and bool(re.search(r"[^A-Za-z0-9]", value)))


def render(template: str, env: dict[str, str], hasher=None) -> str:
    """Replace {{ENV:KEY}} with the value and {{HASH:KEY}} with hasher(value)."""
    def sub(match: re.Match) -> str:
        kind, key = match.group(1), match.group(2)
        if key not in env:
            raise KeyError(f"{key} missing from .env")
        return env[key] if kind == "ENV" else hasher(env[key])
    return re.sub(r"\{\{(ENV|HASH):([A-Z0-9_]+)\}\}", sub, template)


def bcrypt_hash(password: str) -> str:
    import bcrypt  # noqa: PLC0415 - dev dependency (requirements-dev.txt)
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def run(cmd: list[str], check: bool = True, quiet: bool = False) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and res.returncode != 0:
        tail = (res.stderr or res.stdout).strip()[-800:]
        raise RuntimeError(f"command failed ({res.returncode}): {' '.join(cmd[:4])} ...\n{tail}")
    if not quiet and res.stdout.strip():
        print(res.stdout.strip())
    return res


def tls_context() -> ssl.SSLContext:
    """Full verification (chain + hostname) against the deployment's private CA only."""
    ctx = ssl.create_default_context(cafile=str(CERTS / "root-ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _NamedHTTPS(httpc.HTTPSConnection):
    """Connect to a loopback address but verify the certificate against the service's
    real name (wazuh.indexer / wazuh.manager), sent as SNI and checked as hostname."""

    def __init__(self, host: str, port: int, tls_name: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=tls_context())
        self._tls_name = tls_name

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._tls_name)


def http(method: str, url: str, user: str, password: str, body: dict | None = None,
         token: str | None = None, timeout: float = 15) -> tuple[int, dict | str]:
    base = next(b for b in TLS_NAMES if url.startswith(b))
    parts = urllib.parse.urlsplit(url)
    headers = {"Authorization": f"Bearer {token}" if token else
               "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    if base == DASHBOARD:
        headers["osd-xsrf"] = "true"  # OpenSearch Dashboards refuses API writes without it
    conn = _NamedHTTPS(parts.hostname, parts.port, TLS_NAMES[base], timeout)
    try:
        conn.request(method, parts.path + (f"?{parts.query}" if parts.query else ""), body=data, headers=headers)
        resp = conn.getresponse()
        raw, status = resp.read().decode(errors="replace"), resp.status
    finally:
        conn.close()
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, raw


def manager_token(env: dict[str, str]) -> str | None:
    status, body = http("POST", f"{MANAGER_API}/security/user/authenticate?raw=true",
                        "wazuh-wui", env["WAZUH_API_PASSWORD"])
    return body.strip() if status == 200 and isinstance(body, str) else None


def wait_for(what: str, probe, timeout: int = 600, interval: int = 10) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        try:
            if probe():
                print(f"  ready: {what} ({int(time.time() - start)} s)")
                return True
        except (OSError, ssl.SSLError, httpc.HTTPException):
            pass
        time.sleep(interval)
    print(f"  TIMEOUT: {what} not ready after {timeout} s")
    return False


# --------------------------------------------------------------------------- commands
def cmd_prepare(_: argparse.Namespace) -> int:
    env = load_env()
    bad = [k for k in REQUIRED if env.get(k, "CHANGE_ME") in ("", "CHANGE_ME")]
    if bad:
        print("missing secrets in .env:", ", ".join(bad))
        return 1
    weak = [k for k in API_POLICY_KEYS if k in env and not api_password_ok(env[k])]
    if weak:
        print("Wazuh API password policy not met (8-64, upper, lower, digit, symbol):", ", ".join(weak))
        return 1
    RUNTIME.mkdir(exist_ok=True)
    (RUNTIME / "internal_users.yml").write_text(
        render((SIEM / "indexer" / "internal_users.tmpl.yml").read_text(encoding="utf-8"), env, bcrypt_hash),
        encoding="utf-8", newline="\n")
    (RUNTIME / "authd.pass").write_text(env["WAZUH_ENROLLMENT_PASSWORD"] + "\n", encoding="utf-8", newline="\n")
    print("rendered .runtime/internal_users.yml (bcrypt hashes) and .runtime/authd.pass")
    if (CERTS / "root-ca.pem").exists():
        print("certificates already present (delete .runtime/certs to rotate the whole PKI)")
    else:
        CERTS.mkdir(parents=True, exist_ok=True)
        run(["docker", "run", "--rm", "-e", "CERT_TOOL_VERSION=4.14",
             "-v", f"{CERTS}:/certificates/", "-v", f"{SIEM / 'certs.yml'}:/config/certs.yml:ro", CERT_IMAGE], quiet=True)
        produced = sorted(p.name for p in CERTS.glob("*.pem"))
        print(f"generated private CA + {len(produced)} PEM files in .runtime/certs/")
    ignored = run(["git", "-C", str(ROOT), "check-ignore", "-q", str(RUNTIME / "authd.pass")], check=False, quiet=True)
    if ignored.returncode != 0:
        print("ERROR: config/siem/.runtime/ is NOT git-ignored")
        return 1
    return 0


def cmd_up(_: argparse.Namespace) -> int:
    if not (RUNTIME / "internal_users.yml").exists():
        print("run: python scripts/siem.py prepare")
        return 1
    run(COMPOSE + ["up", "-d"])
    run(COMPOSE + ["ps", "--format", "table {{.Service}}\t{{.State}}\t{{.Ports}}"])
    # The image re-copies the mounted config at every start: always re-run bootstrap.
    return cmd_bootstrap(_)


def cmd_down(_: argparse.Namespace) -> int:
    run(COMPOSE + ["down"])
    return 0


def cmd_bootstrap(_: argparse.Namespace) -> int:
    env = load_env()
    admin = ("admin", env["WAZUH_INDEXER_PASSWORD"])

    def indexer_up() -> bool:
        body = http("GET", f"{INDEXER}/_cluster/health", *admin)[1]
        return isinstance(body, dict) and body.get("status") in ("green", "yellow")

    ok = wait_for("indexer (green/yellow)", indexer_up)
    ok &= wait_for("manager API", lambda: manager_token(env) is not None)
    if not ok:
        return 1

    # Retention (ISM): create or update both policies, then attach to existing indices.
    policies = json.loads((SIEM / "indexer" / "ism" / "pfa-retention.json").read_text(encoding="utf-8"))["policies"]
    for name, policy in policies.items():
        status, current = http("GET", f"{INDEXER}/_plugins/_ism/policies/{name}", *admin)
        if status == 200 and isinstance(current, dict):
            url = (f"{INDEXER}/_plugins/_ism/policies/{name}?if_seq_no={current['_seq_no']}"
                   f"&if_primary_term={current['_primary_term']}")
        else:
            url = f"{INDEXER}/_plugins/_ism/policies/{name}"
        status, _ = http("PUT", url, *admin, body=policy)
        print(f"  ISM policy {name}: HTTP {status}")
        for pattern in policy["policy"]["ism_template"][0]["index_patterns"]:
            http("POST", f"{INDEXER}/_plugins/_ism/add/{pattern}", *admin, body={"policy_id": name})

    # Field-type override for the daily alerts indices (applies to indices created after it).
    template = json.loads((SIEM / "indexer" / "pfa-alerts-template.json").read_text(encoding="utf-8"))
    template.pop("_comment", None)
    status, _ = http("PUT", f"{INDEXER}/_template/pfa-alerts-overrides", *admin, body=template)
    print(f"  index template pfa-alerts-overrides: HTTP {status}")

    # Single node: a replica can never be allocated, so any index created with one keeps
    # the cluster yellow. Set the cluster-wide default (and the ISM history setting) to 0,
    # then fix indices created before. System/plugin indices are protected: only the admin
    # CLIENT CERTIFICATE (mounted in the indexer container) may change them.
    certs = "/usr/share/wazuh-indexer/config/certs"

    def admin_cert_put(path: str, payload: str) -> str:
        return run(COMPOSE + ["exec", "-T", "wazuh.indexer", "curl", "-s", "--cacert", f"{certs}/root-ca.pem",
                              "--cert", f"{certs}/admin.pem", "--key", f"{certs}/admin-key.pem",
                              "--resolve", "wazuh.indexer:9200:127.0.0.1", "-XPUT",
                              "-H", "Content-Type: application/json",
                              f"https://wazuh.indexer:9200/{path}", "-d", payload], check=False, quiet=True).stdout

    out = admin_cert_put("_cluster/settings", '{"persistent":{"cluster.default_number_of_replicas":0,'
                                              '"plugins.index_state_management.history.number_of_replicas":0}}')
    print(f"  cluster default replicas = 0: {'acknowledged' if 'acknowledged' in out else 'FAILED ' + out[:120]}")
    admin_cert_put("_all/_settings?expand_wildcards=all", '{"index":{"number_of_replicas":0}}')

    # pfa-viewer: read-only, plus cluster monitoring for the health checks (built-in
    # static role readall_and_monitor = cluster_monitor + read on all indices).
    status, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/rolesmapping/readall_and_monitor", *admin,
                     body={"users": ["pfa-viewer"], "backend_roles": [], "hosts": []})
    print(f"  role mapping readall_and_monitor -> pfa-viewer: HTTP {status}")

    # pfa-ingest: the manager's writer (Filebeat + indexer connector), least privilege
    # instead of admin (R25). The security index is initialised from internal_users.yml
    # only once, so the user, role and mapping are (re)applied through the REST API.
    role = json.loads((SIEM / "indexer" / "roles" / "pfa_ingest_writer.json").read_text(encoding="utf-8"))
    role.pop("_comment", None)
    s1, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/roles/pfa_ingest_writer", *admin, body=role)
    s2, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/internalusers/pfa-ingest", *admin,
                 body={"password": env["WAZUH_INGEST_PASSWORD"], "backend_roles": [],
                       "description": "PFA manager writer (Filebeat, indexer connector)"})
    s3, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/rolesmapping/pfa_ingest_writer", *admin,
                 body={"users": ["pfa-ingest"], "backend_roles": [], "hosts": []})
    print(f"  writer pfa-ingest (role pfa_ingest_writer): HTTP {s1}/{s2}/{s3}")
    print(f"  SOAR identities: {setup_soar_identities(env, admin)}")
    # The SOAR runs as nobody on a read-only root filesystem: its state volume must belong to that user.
    soar_image = re.search(r"\n  pfa-soar:\n(?:    .*\n)*?    image: (\S+)", (SIEM / "docker-compose.yml").read_text(encoding="utf-8"))
    if soar_image:
        # Docker Desktop bind mounts from Windows are unreadable for non-root users: the deployment CA certificate
        # (public) is copied into the volume, 0644, next to the SOAR's state.
        res = run(["docker", "run", "--rm", "--network", "none", "-v", "pfa-siem_soar_data:/data", "-v", f"{CERTS}:/certs:ro",
                   soar_image.group(1), "sh", "-c",
                   "cp /certs/root-ca.pem /data/root-ca.pem && chmod 644 /data/root-ca.pem && chown -R 65534:65534 /data"],
                  check=False, quiet=True)
        print(f"  SOAR state volume (owner nobody, deployment CA): {'ok' if res.returncode == 0 else 'FAILED ' + res.stderr[-120:]}")

    # Agent groups: the shared agent.conf files are mounted; the groups must exist.
    existing = run(COMPOSE + ["exec", "-T", MANAGER, "/var/ossec/bin/agent_groups", "-l"], quiet=True).stdout
    for group in AGENT_GROUPS:
        if re.search(rf"^\s*{re.escape(group)}\b", existing, re.M):
            print(f"  agent group {group}: present")
        else:
            run(COMPOSE + ["exec", "-T", MANAGER, "/var/ossec/bin/agent_groups", "-a", "-g", group, "-q"], quiet=True)
            print(f"  agent group {group}: created")
    # Sync the mounted configuration into /var/ossec. The image copies /wazuh-config-mount
    # only when the container is CREATED (a restart keeps stale copies) and leaves group
    # directories root:root 755, which stops wazuh-remoted from writing merged.mg.
    # Owner/mode per file; the manager restarts only if something changed.
    files = [("etc/ossec.conf", "root:wazuh", "660"),
             ("etc/local_internal_options.conf", "root:wazuh", "640"),
             ("etc/rules/pfa_ingestion_rules.xml", "wazuh:wazuh", "660"),
             ("etc/rules/pfa_workload_rules.xml", "wazuh:wazuh", "660"),
             ("etc/rules/pfa_tuning_rules.xml", "wazuh:wazuh", "660"),
             ("etc/decoders/pfa_decoders.xml", "wazuh:wazuh", "660"),
             ("etc/authd.pass", "root:wazuh", "640")]
    files += [(f"etc/shared/{g}/agent.conf", "wazuh:wazuh", "660") for g in AGENT_GROUPS]
    # Each changed file is reported by name: "R <file>" (rules/decoders: a ruleset reload is
    # enough) or "C <file>" (configuration: the manager must restart). A full restart re-runs
    # the vulnerability feed updater, which rewrote its 15 GB database at every start and filled
    # the Docker disk on 2026-12-21 (docs/detection-engineering.md, Sprint 8): restart only when
    # needed.
    script = ""
    for rel, owner, mode in files:
        src, dst = f"/wazuh-config-mount/{rel}", f"/var/ossec/{rel}"
        kind = "R" if rel.startswith(("etc/rules/", "etc/decoders/")) else "C"
        script += (f"d=$(dirname {dst}); [ -d $d ] || mkdir -p $d; "
                   f"cmp -s {src} {dst} || {{ cp {src} {dst}; echo '{kind} {rel}'; }}; chown {owner} {dst}; chmod {mode} {dst}; ")
    # Detection rules (detections/rules/wazuh, mounted at /pfa-detections): copied as
    # etc/rules/zz_pfa_det_<file> so they load after the pfa_*.xml rules they extend (Wazuh
    # sorts rule files by name across directories); copies without a source are removed.
    script += ("for s in /pfa-detections/DET-*.xml; do [ -f \"$s\" ] || continue; "
               "d=/var/ossec/etc/rules/zz_pfa_det_$(basename $s); "
               "cmp -s $s $d || { cp $s $d; echo \"R $d\"; }; chown wazuh:wazuh $d; chmod 660 $d; done; "
               "for d in /var/ossec/etc/rules/zz_pfa_det_*.xml; do [ -f \"$d\" ] || continue; "
               "[ -f /pfa-detections/${d##*/zz_pfa_det_} ] || { rm -f $d; echo \"R removed $d\"; }; done; ")
    # Threat-intelligence integration (Sprint 9, mount /pfa-threat-intel): script, settings and
    # cache directory. integratord starts the script afresh for every alert, so a changed script
    # or setting needs no restart ("T"); the launcher is the image's own generic Python launcher.
    script += ("if [ -d /pfa-threat-intel ]; then "
               "e=/var/ossec/etc/pfa-threat-intel; i=/var/ossec/integrations/custom-pfa-threatintel; c=/var/ossec/queue/pfa-threat-intel; "
               "mkdir -p $e $c; chown root:wazuh $e; chmod 750 $e; chown wazuh:wazuh $c; chmod 750 $c; "
               "cmp -s /pfa-threat-intel/threat-intel.json $e/threat-intel.json || { cp /pfa-threat-intel/threat-intel.json $e/; echo 'T threat-intel.json'; }; "
               "cmp -s /pfa-threat-intel/custom-pfa-threatintel.py $i.py || { cp /pfa-threat-intel/custom-pfa-threatintel.py $i.py; echo 'T custom-pfa-threatintel.py'; }; "
               "cmp -s /var/ossec/integrations/virustotal $i || { cp /var/ossec/integrations/virustotal $i; echo 'T custom-pfa-threatintel (launcher)'; }; "
               "chown root:wazuh $e/threat-intel.json $i $i.py; chmod 640 $e/threat-intel.json; chmod 750 $i $i.py; "
               "else echo 'W /pfa-threat-intel not mounted: recreate the manager (siem.py up)'; fi; ")
    script += ("for g in " + " ".join(AGENT_GROUPS) + "; do d=/var/ossec/etc/shared/$g; "
               '[ "$(stat -c %U $d)" = wazuh ] || echo "C owner of $d"; chown wazuh:wazuh $d; chmod 770 $d; done; true')
    changes = [ln for ln in run(COMPOSE + ["exec", "-T", MANAGER, "sh", "-c", script], quiet=True).stdout.splitlines() if ln.strip()]
    for ln in changes:
        print(f"    changed: {ln}")
    # Pre-flight: never reload or restart into a ruleset/configuration analysisd refuses. A rule
    # error stopped the manager for 10 minutes on 2026-12-21 (Sprint 9, docs/threat-intelligence.md);
    # the running daemons keep their previous rules in memory until the file is fixed.
    if any(ln.startswith(("C ", "R ")) for ln in changes):
        test = run(COMPOSE + ["exec", "-T", MANAGER, "/var/ossec/bin/wazuh-analysisd", "-t"], check=False, quiet=True)
        errors = [ln for ln in (test.stdout + test.stderr).splitlines() if "ERROR" in ln or "CRITICAL" in ln]
        if test.returncode != 0 or errors:
            print("  ruleset/configuration test FAILED, manager NOT reloaded or restarted:")
            for ln in errors[-5:]:
                print(f"    {ln.strip()}")
            return 1
        print("  ruleset/configuration test (wazuh-analysisd -t): OK")
    if any("(launcher)" in ln for ln in changes) and not any(ln.startswith("C ") for ln in changes):
        # wazuh-integratord checks that each integration file exists only when it starts: if it
        # started before the launcher was installed it disabled the integration ("File not found
        # inside 'integrations'", Sprint 9). Restart that daemon alone (analysisd keeps running).
        run(COMPOSE + ["exec", "-T", MANAGER, "sh", "-c",
                       "kill $(pidof wazuh-integratord) 2>/dev/null; sleep 1; /var/ossec/bin/wazuh-integratord"], check=False, quiet=True)
        print("  wazuh-integratord restarted (integration launcher installed)")
    if any(ln.startswith("C ") for ln in changes):
        run(COMPOSE + ["exec", "-T", MANAGER, "/var/ossec/bin/wazuh-control", "restart"], quiet=True)
        print("  manager configuration: synced, manager restarted (configuration changed)")
    elif changes:
        token = manager_token(env)
        status, _ = http("PUT", f"{MANAGER_API}/manager/analysisd/reload", "", "", token=token) if token else (0, None)
        if status == 200:
            print("  manager configuration: rules synced, ruleset reloaded (no restart)")
        else:
            run(COMPOSE + ["exec", "-T", MANAGER, "/var/ossec/bin/wazuh-control", "restart"], quiet=True)
            print(f"  manager configuration: rules synced, reload API answered {status}: manager restarted")
    else:
        print("  manager configuration: in sync")
    # Enrollment password file: must be readable by wazuh-authd only.
    run(COMPOSE + ["exec", "-T", MANAGER, "sh", "-c",
         "chown root:wazuh /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass"], quiet=True)
    perms = run(COMPOSE + ["exec", "-T", MANAGER, "stat", "-c", "%a %U:%G", "/var/ossec/etc/authd.pass"], quiet=True).stdout.strip()
    print(f"  authd.pass: {perms}")
    print(f"  threat-intel API key: {sync_threat_intel_key(env)}")
    # Manager-side retention: alerts/archives files older than 7 days (the indexer keeps
    # its own copy under ISM). Wazuh rotates them daily but never deletes them.
    pruned = run(COMPOSE + ["exec", "-T", MANAGER, "sh", "-c",
                            "find /var/ossec/logs/alerts /var/ossec/logs/archives -type f -name '*.gz' -mtime +7 "
                            "-print -delete 2>/dev/null | wc -l"], check=False, quiet=True).stdout.strip()
    print(f"  manager alert/archive files older than 7 days pruned: {pruned or 0}")
    # Ingestion rules loaded?
    rules = run(COMPOSE + ["exec", "-T", MANAGER, "sh", "-c",
                 "grep -c 'id=\"1001' /var/ossec/etc/rules/pfa_ingestion_rules.xml"], check=False, quiet=True).stdout.strip()
    print(f"  ingestion rules file: {rules or 0} rules")
    return 0


def setup_soar_identities(env: dict, admin: tuple) -> str:
    """Least-privilege identities of the SOAR (Sprint 11, config/case-management/): indexer user pfa-soar (read
    wazuh-alerts-*) and Wazuh API user pfa-soar (read agents/inventory, active response on 002/003 only).
    Idempotent: re-applies the role, policies and passwords from the reviewed JSON files."""
    if not env.get("SOAR_INDEXER_PASSWORD") or not env.get("SOAR_WAZUH_API_PASSWORD"):
        return "skipped (SOAR_* passwords missing: python scripts/init_env.py --add-missing)"
    cm = ROOT / "config" / "case-management"
    role = json.loads((cm / "indexer-role-pfa-soar-reader.json").read_text(encoding="utf-8"))
    role.pop("_comment", None)
    s1, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/roles/pfa_soar_reader", *admin, body=role)
    s2, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/internalusers/pfa-soar", *admin,
                 body={"password": env["SOAR_INDEXER_PASSWORD"], "backend_roles": [], "description": "PFA SOAR (read alerts)"})
    s3, _ = http("PUT", f"{INDEXER}/_plugins/_security/api/rolesmapping/pfa_soar_reader", *admin,
                 body={"users": ["pfa-soar"], "backend_roles": [], "hosts": []})
    spec = json.loads((cm / "wazuh-api-rbac-pfa-soar.json").read_text(encoding="utf-8"))
    token = manager_token(env)
    if not token:
        return f"indexer HTTP {s1}/{s2}/{s3}; Wazuh API unavailable"
    api = lambda m, p, b=None: http(m, f"{MANAGER_API}{p}", "", "", token=token, body=b)  # noqa: E731

    def find(kind: str, field: str, name: str) -> int | None:
        st, body = api("GET", f"/security/{kind}?search={name}&limit=50")
        items = (body or {}).get("data", {}).get("affected_items", []) if st == 200 else []
        return next((i["id"] for i in items if i.get(field) == name), None)

    st, body = api("GET", "/security/policies?limit=500")
    existing = (body or {}).get("data", {}).get("affected_items", []) if st == 200 else []
    norm = lambda p: (sorted(p.get("actions", [])), sorted(p.get("resources", [])), p.get("effect"))  # noqa: E731
    pids = []
    for name, pol in spec["policies"].items():
        same_name = next((i for i in existing if i["name"] == name), None)
        # Wazuh refuses a second policy with identical content (code 4009), e.g. a default one: reuse it.
        same_body = next((i for i in existing if norm(i.get("policy") or {}) == norm(pol)), None)
        if same_name:
            pid = same_name["id"]
            if norm(same_name.get("policy") or {}) != norm(pol):
                api("PUT", f"/security/policies/{pid}", {"policy": pol})
        elif same_body:
            pid = same_body["id"]
        else:
            st, body = api("POST", "/security/policies", {"name": name, "policy": pol})
            pid = ((body or {}).get("data", {}).get("affected_items") or [{}])[0].get("id")
        if pid is None:
            return f"Wazuh API policy {name} could not be created: {str(body)[:160]}"
        pids.append(pid)
    rid = find("roles", "name", spec["role"])
    if rid is None:
        st, body = api("POST", "/security/roles", {"name": spec["role"]})
        rid = (body or {}).get("data", {}).get("affected_items", [{}])[0].get("id")
    api("POST", f"/security/roles/{rid}/policies?policy_ids={','.join(str(p) for p in pids)}")
    uid = find("users", "username", spec["user"])
    if uid is None:
        st, body = api("POST", "/security/users", {"username": spec["user"], "password": env["SOAR_WAZUH_API_PASSWORD"]})
        uid = (body or {}).get("data", {}).get("affected_items", [{}])[0].get("id")
    else:  # update the password only if it changed: any user update revokes the SOAR's live tokens
        st, _ = http("POST", f"{MANAGER_API}/security/user/authenticate", spec["user"], env["SOAR_WAZUH_API_PASSWORD"])
        if st != 200:
            api("PUT", f"/security/users/{uid}", {"password": env["SOAR_WAZUH_API_PASSWORD"]})
    st, _ = api("POST", f"/security/users/{uid}/roles?role_ids={rid}")
    return f"indexer pfa-soar HTTP {s1}/{s2}/{s3}; Wazuh API user {spec['user']} (id {uid}) -> role {spec['role']} (id {rid}) -> policies {pids}: HTTP {st}"


def sync_threat_intel_key(env: dict) -> str:
    """Write ABUSEIPDB_API_KEY (.env) to /var/ossec/etc/pfa-threat-intel/abuseipdb.key (0640
    root:wazuh, read by the integration as user wazuh). The key travels on stdin only: never in
    a command line, ossec.conf, the repository or this script's output. An empty key leaves the
    integration running in its 'disabled' state (live lookups pending)."""
    key = (env.get("ABUSEIPDB_API_KEY") or "").strip()
    if any(ch in key for ch in "\r\n"):
        return "REFUSED (ABUSEIPDB_API_KEY contains a line break)"
    shell = ("umask 027; d=/var/ossec/etc/pfa-threat-intel; [ -d $d ] || exit 3; f=$d/abuseipdb.key; "
             "cat > $f.new && chown root:wazuh $f.new && chmod 640 $f.new && "
             "if cmp -s $f.new $f; then rm -f $f.new; echo same; else mv -f $f.new $f; echo changed; fi")
    res = subprocess.run(COMPOSE + ["exec", "-T", MANAGER, "sh", "-c", shell], input=key, capture_output=True,
                         text=True, encoding="utf-8", errors="replace")
    if res.returncode == 3:
        return "not written (integration directory missing)"
    if res.returncode != 0:
        return f"FAILED (exit {res.returncode})"
    state = "present: live lookups enabled" if key else "absent: integration runs in 'disabled' state, live lookups pending"
    return f"{state} ({res.stdout.strip()})"


def check(results: list, name: str, state: str, detail: str = "") -> None:
    results.append((state, name, detail))


def cmd_health(args: argparse.Namespace) -> int:
    env = load_env()
    viewer = ("pfa-viewer", env["WAZUH_VIEWER_PASSWORD"])
    results: list[tuple[str, str, str]] = []

    ps = run(COMPOSE + ["ps", "--format", "json"], check=False, quiet=True).stdout
    states = {}
    for line in ps.splitlines():
        line = line.strip()
        if line:
            item = json.loads(line)
            states[item["Service"]] = item["State"]
    for svc in ("wazuh.manager", "wazuh.indexer", "wazuh.dashboard"):
        check(results, f"container {svc}", "PASS" if states.get(svc) == "running" else "FAIL", states.get(svc, "absent"))

    try:
        status, body = http("GET", f"{INDEXER}/_cluster/health", *viewer)
        color = body.get("status") if isinstance(body, dict) else None
        check(results, "indexer cluster health", "PASS" if color == "green" else ("WARN" if color == "yellow" else "FAIL"),
              f"HTTP {status} {color}")
        status, body = http("GET", f"{INDEXER}/_cat/allocation?format=json", *viewer)
        if status == 200 and body:
            check(results, "indexer disk", "PASS" if int(body[0].get("disk.percent") or 0) < 85 else "WARN",
                  f"{body[0].get('disk.used')} used, {body[0].get('disk.percent')} % of the Docker disk")
    except (OSError, ssl.SSLError) as exc:
        check(results, "indexer reachable", "FAIL", str(exc)[:120])

    token = None
    try:
        token = manager_token(env)
    except (OSError, ssl.SSLError):
        pass
    check(results, "manager API (TLS, wazuh-wui)", "PASS" if token else "FAIL")
    if token:
        status, body = http("GET", f"{MANAGER_API}/agents?select=name,status,group,lastKeepAlive,version&limit=50", "", "", token=token)
        agents = [a for a in body.get("data", {}).get("affected_items", []) if a.get("name") != "wazuh.manager"] if isinstance(body, dict) else []
        for agent in agents:
            check(results, f"agent {agent['name']}", "PASS" if agent.get("status") == "active" else "FAIL",
                  f"{agent.get('status')} groups={','.join(agent.get('group') or [])} v={agent.get('version')} keepalive={agent.get('lastKeepAlive')}")
        if not agents:
            check(results, "agents enrolled", "FAIL", "no agent registered")
        status, body = http("GET", f"{MANAGER_API}/manager/daemons/stats?daemons_list=wazuh-remoted,wazuh-analysisd", "", "", token=token)
        if isinstance(body, dict):
            for item in body.get("data", {}).get("affected_items", []):
                metrics = item.get("metrics", {})
                if item.get("name") == "wazuh-analysisd":
                    dropped = metrics.get("events", {}).get("dropped", {})
                    total_dropped = sum(v for v in dropped.values() if isinstance(v, int)) if isinstance(dropped, dict) else 0
                    check(results, "analysisd dropped events", "PASS" if total_dropped == 0 else "WARN", f"dropped={total_dropped}")
                if item.get("name") == "wazuh-remoted":
                    discarded = metrics.get("messages", {}).get("received_breakdown", {}).get("discarded", 0)
                    check(results, "remoted discarded messages", "PASS" if not discarded else "WARN", f"discarded={discarded}")

    # Per-source freshness: last indexed event per pfa_lsNN group.
    since_h = args.window_hours
    for label, (group, _) in SOURCES.items():
        query = {"size": 1, "sort": [{"timestamp": "desc"}], "_source": ["timestamp", "agent.name", "rule.id"],
                 "query": {"bool": {"filter": [{"term": {"rule.groups": group}},
                                                {"range": {"timestamp": {"gte": f"now-{since_h}h"}}}]}}}
        try:
            status, body = http("POST", f"{INDEXER}/wazuh-alerts-*/_search", *viewer, body=query)
            hits = body.get("hits", {}).get("hits", []) if isinstance(body, dict) else []
        except (OSError, ssl.SSLError):
            hits, status = [], 0
        if hits:
            src = hits[0]["_source"]
            check(results, f"freshness {label}", "PASS", f"last {src['timestamp']} from {src['agent']['name']} (rule {src['rule']['id']})")
        else:
            check(results, f"freshness {label}", "WARN", f"no event in the last {since_h} h (run the verifier to generate one)")

    width = max(len(n) for _, n, _ in results)
    for state, name, detail in results:
        print(f"{state:5} {name:<{width}}  {detail}")
    worst = "FAIL" if any(s == "FAIL" for s, _, _ in results) else ("WARN" if any(s == "WARN" for s, _, _ in results) else "PASS")
    print(f"HEALTH: {worst}  ({dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')})")
    return {"PASS": 0, "WARN": 2, "FAIL": 1}[worst]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("prepare")
    sub.add_parser("up")
    sub.add_parser("down")
    sub.add_parser("bootstrap")
    health = sub.add_parser("health")
    health.add_argument("--window-hours", type=int, default=24)
    args = ap.parse_args()
    return {"prepare": cmd_prepare, "up": cmd_up, "down": cmd_down, "bootstrap": cmd_bootstrap, "health": cmd_health}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
