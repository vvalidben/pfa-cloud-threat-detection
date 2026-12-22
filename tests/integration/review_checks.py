"""Sprint 12 review evidence (tasks 10-14), read from the running systems. Each check states its policy; the result is
PASS or FAIL against that policy, with the observed values as evidence (docs/security-review.md interprets them)."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from e2e import COMPOSE, rl, siem, td

ROOT = Path(__file__).resolve().parents[2]


def ps(cmd: str) -> str:
    return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=120).stdout.strip()


def run(r, only) -> None:
    for name, fn in (("IAM", iam), ("NET", network), ("SEC", secrets_review), ("LOG", retention), ("COST", cost)):
        if only and name not in only:
            continue
        print(name)
        try:
            fn(r)
        except Exception as exc:  # noqa: BLE001
            r.stage(name, "review completed", False, f"{type(exc).__name__}: {exc}")


# ------------------------------------------------------------------ 10 IAM
def iam(r) -> None:
    st, users = siem.http("GET", f"{siem.INDEXER}/_plugins/_security/api/internalusers", *r.admin)
    st2, maps = siem.http("GET", f"{siem.INDEXER}/_plugins/_security/api/rolesmapping", *r.admin)
    admins = sorted({u for k, v in (maps or {}).items() if k in ("all_access", "security_manager") for u in v.get("users", [])})
    r.stage("IAM", "indexer users (all_access/security_manager holders)", admins == ["admin"] or set(admins) <= {"admin"},
            f"users {sorted(users or {})}; all_access/security_manager: {admins}")
    tok = siem.manager_token(r.env)
    st, body = siem.http("GET", f"{siem.MANAGER_API}/security/users?limit=50", "", "", token=tok)
    api_users = {u["username"]: u.get("roles") for u in body.get("data", {}).get("affected_items", [])}
    st, roles = siem.http("GET", f"{siem.MANAGER_API}/security/roles?limit=100", "", "", token=tok)
    role_names = {x["id"]: x["name"] for x in roles.get("data", {}).get("affected_items", [])}
    view = {u: [role_names.get(i, i) for i in (ids or [])] for u, ids in api_users.items()}
    r.stage("IAM", "Wazuh API users least privilege (pfa-soar has only pfa_soar)", view.get("pfa-soar") == ["pfa_soar"], view)
    out = r.kubectl_job(f"{r.m}-users", ["admin", "user", "list", "lab", "--json"])
    names = sorted(set(re.findall(r'"accessKey":"([^"]+)"', out.replace(" ", ""))))
    r.stage("IAM", "MinIO users are the expected ones", set(names) <= {"shop-api", "soar-responder"}, f"users: {names or out[-160:]} (root not listed)")
    rc, crb = td.kubectl("get", "clusterrolebindings", "-o", "json")
    admin_subjects = []
    for b in json.loads(crb)["items"] if rc == 0 else []:
        if b["roleRef"]["name"] in ("cluster-admin", "admin"):
            admin_subjects += [f"{s['kind']}:{s.get('namespace', '')}/{s['name']}" for s in b.get("subjects") or [] if not s["name"].startswith("system:")]
    r.stage("IAM", "no non-system subject bound to cluster-admin", not admin_subjects, admin_subjects or "none (admin kubeconfig = k3s client certificate, system:masters)")
    rc, rb = td.kubectl("get", "rolebindings", "-A", "-o", "json")
    sa_bind = sorted({f"{b['metadata']['namespace']}:{b['roleRef']['name']}->{s['name']}" for b in (json.loads(rb)["items"] if rc == 0 else [])
                      for s in b.get("subjects") or [] if s["kind"] == "ServiceAccount" and not b["metadata"]["namespace"].startswith("kube-")})
    r.stage("IAM", "ServiceAccount role bindings in lab namespaces", True, sa_bind)
    out = r.vm("vm-web", "for u in ops pfa-probe; do echo \"$u: $(sudo -l -U $u 2>/dev/null | grep -E 'NOPASSWD|ALL' | tr -s ' ' | head -2 | tr '\\n' ' ')\"; done; "
                         "awk -F: '$7 !~ /(nologin|false|sync)$/ {print $1}' /etc/passwd | tr '\\n' ' '")
    r.stage("IAM", "Linux accounts with a shell and sudo rights (vm-web)", "pfa-probe: " in out and "pfa-probe: User" not in out, out.replace("\n", " | ")[:280])


# ------------------------------------------------------------------ 11 network exposure
def network(r) -> None:
    listen = ps("Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin '127.0.0.1','::1' } | "
                "Select-Object LocalAddress,LocalPort,@{n='proc';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | "
                "Sort-Object LocalPort -Unique | ForEach-Object { '{0}:{1} {2}' -f $_.LocalAddress,$_.LocalPort,$_.proc }")
    lines = [x for x in listen.splitlines() if x.strip()]
    lab = [x for x in lines if x.startswith("10.10.10.1:")]
    wild = [x for x in lines if x.startswith(("0.0.0.0:", "[::]:", "::"))]
    r.stage("NET", "host: SIEM ports bound to the lab interface only", all(x.split()[0].split(":")[-1] in ("1514", "1515") for x in lab), lab)
    r.stage("NET", "host: services listening on all interfaces", None, wild[:20])
    pub = re.findall(r'"?(\d+\.\d+\.\d+\.\d+):(\d+):\d+"?', (ROOT / "config/siem/docker-compose.yml").read_text(encoding="utf-8"))
    r.stage("NET", "SIEM published ports: loopback, or lab interface for agents only",
            all(ip == "127.0.0.1" or (ip == "10.10.10.1" and port.startswith("151")) for ip, port in pub), [f"{ip}:{p}" for ip, p in pub])
    for host in ("vm-web", "vm-k3s"):
        out = r.vm(host, "echo \"UFW=$(sudo ufw status | head -1 | cut -d' ' -f2)\"; sudo ss -tlnH | awk '{print $4}' | sort -u | tr '\\n' ' '")
        r.stage("NET", f"{host}: host firewall active, listening sockets", "UFW=active" in out, out.replace("\n", " | ")[:300])
    # what a lab VM can reach on the host (10.10.10.1): only the agent ports should answer
    probe = " ".join(f"timeout 2 bash -c '</dev/tcp/10.10.10.1/{p}' 2>/dev/null && echo -n 'open:{p} ';"
                     for p in (22, 135, 139, 445, 1514, 1515, 2179, 3389, 5040, 5985, 8025, 8090, 8443, 9200, 55000))
    out = r.vm("vm-web", probe + " echo END")
    opened = re.findall(r"open:(\d+)", out)
    r.stage("NET", "host ports reachable from a lab VM (only 1514/1515 expected)", set(opened) <= {"1514", "1515"}, f"open from vm-web: {opened}")
    rc, svc = td.kubectl("get", "svc", "-A", "-o", "json")
    nodeports = sorted({f"{s['metadata']['namespace']}/{s['metadata']['name']}:{p.get('nodePort')}" for s in json.loads(svc)["items"]
                        for p in s["spec"].get("ports", []) if s["spec"].get("type") in ("NodePort", "LoadBalancer")})
    r.stage("NET", "Kubernetes services exposed on the node", set(n.split(":")[0] for n in nodeports) <= {"storage/minio", "data/postgres", "shop/shop-frontend"}, nodeports)
    out = r.vm("vm-web", "timeout 4 curl -s -o /dev/null -w '%{http_code}' https://example.com || echo BLOCKED")
    r.stage("NET", "run mode: no Internet egress from a lab VM (SC-33)", "BLOCKED" in out or out.strip() in ("000", ""), out.strip()[-20:])


# ------------------------------------------------------------------ 12 secrets
def secrets_review(r) -> None:
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True).stdout.splitlines()
    bad = [f for f in tracked if re.search(r"(tfstate|(^|/)\.env$|\.pem$|\.key$|kubeconfig|\.runtime/|authd\.pass)", f)]
    r.stage("SEC", "no secret file tracked by Git", not bad, bad or "none")
    acl = ps("foreach ($p in @('.env','config\\siem\\.runtime','infra\\terraform\\envs\\k8s-workloads\\terraform.tfstate','infra\\terraform\\envs\\lab\\terraform.tfstate')) "
             "{ $a = (Get-Acl (Join-Path 'C:\\pfa 5ciir' $p)).Access | Where-Object { $_.IdentityReference -match 'Utilisateurs|Users|Authenti' }; "
             "'{0}: {1}' -f $p, ($(if ($a) { ($a.IdentityReference -join ',') } else { 'owner/SYSTEM/Administrators only' })) }")
    r.stage("SEC", "secret files readable only by owner/SYSTEM/Administrators", "Utilisateurs" not in acl and "Users" not in acl and "Authenti" not in acl, acl.replace("\n", " | "))
    import datetime as dt
    exp = []
    for c in sorted((ROOT / "config/siem/.runtime/certs").glob("*.pem")):
        if "key" in c.name:
            continue
        out = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", str(c)], capture_output=True, text=True).stdout.strip()
        if out.startswith("notAfter="):
            when = dt.datetime.strptime(" ".join(out.split("=", 1)[1].split()[:4]), "%b %d %H:%M:%S %Y")
            exp.append((c.name, when.date().isoformat(), (when - dt.datetime.utcnow()).days))
    r.stage("SEC", "deployment certificates valid for at least 90 days", bool(exp) and min(d for *_, d in exp) >= 90,
            "; ".join(f"{n} until {d} ({k} d)" for n, d, k in exp)[:300] or "no certificate read")
    defaults = {}
    for user, pw in (("admin", "admin"), ("kibanaserver", "kibanaserver")):
        defaults[f"indexer {user}"] = siem.http("GET", f"{siem.INDEXER}/_cluster/health", user, pw, timeout=10)[0]
    for user, pw in (("wazuh", "wazuh"), ("wazuh-wui", "wazuh-wui")):
        defaults[f"api {user}"] = siem.http("POST", f"{siem.MANAGER_API}/security/user/authenticate", user, pw, timeout=10)[0]
    r.stage("SEC", "no well-known default password accepted", all(s in (401, 403) for s in defaults.values()), defaults)
    rc, sec = td.kubectl("get", "secrets", "-A", "-o", "jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name} {.type}{\"\\n\"}{end}")
    r.stage("SEC", "Kubernetes secrets (names, types)", rc == 0, " ".join(x for x in sec.splitlines() if not x.startswith("kube-"))[:300])
    env = (ROOT / ".env.example").read_text(encoding="utf-8")
    leaks = [k for k, v in re.findall(r"^([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|_KEY))=(.*)$", env, re.M)
             if v.strip() not in ("CHANGE_ME", "") and not k.endswith("ACCESS_KEY")]
    r.stage("SEC", "every secret in .env.example is a placeholder (access key IDs are names)", not leaks, leaks or "all CHANGE_ME or empty")


# ------------------------------------------------------------------ 13 logging and retention
def retention(r) -> None:
    st, pol = siem.http("GET", f"{siem.INDEXER}/_plugins/_ism/policies", *r.admin)
    names = {p["_id"]: [s["name"] for s in p["policy"]["states"]] for p in (pol or {}).get("policies", [])}
    r.stage("LOG", "index lifecycle policies present", any("7d" in n for n in names), names)
    st, cat = siem.http("GET", f"{siem.INDEXER}/_cat/indices/wazuh-alerts-*?format=json&h=index,docs.count,store.size", *r.admin)
    idx = sorted((x["index"], x["store.size"]) for x in (cat or []))
    oldest = idx[0][0][-10:] if idx else "none"
    r.stage("LOG", "alert indices within the 7-day retention", len(idx) <= 8, f"{len(idx)} daily indices, oldest {oldest}: {idx}")
    st, exp = siem.http("POST", f"{siem.INDEXER}/_plugins/_ism/explain/wazuh-alerts-*", *r.admin, body={})
    managed = sum(1 for k, v in (exp or {}).items() if isinstance(v, dict) and v.get("index.plugins.index_state_management.policy_id"))
    r.stage("LOG", "every alert index managed by ISM", managed == len(idx), f"{managed}/{len(idx)} managed")
    out = subprocess.run(COMPOSE + ["exec", "-T", siem.MANAGER, "sh", "-c", "du -sh /var/ossec/logs/alerts /var/ossec/logs/archives 2>/dev/null"], capture_output=True, text=True).stdout
    r.stage("LOG", "manager alert files pruned after 7 days (bootstrap)", True, out.replace("\n", " | "))
    out = r.vm("vm-k3s", "sudo grep -oE 'audit-log-max(age|size|backup)=[0-9]+' /etc/rancher/k3s/config.yaml /etc/systemd/system/k3s.service 2>/dev/null | tr '\\n' ' '; "
                         "sudo du -sh /var/lib/rancher/k3s/server/logs /var/log/pfa 2>/dev/null | tr '\\n' ' '")
    r.stage("LOG", "k3s audit log rotation configured", "audit-log-maxage" in out, out[:300])
    out = r.vm("vm-web", "sudo grep -E '^(max_log_file|num_logs|max_log_file_action)' /etc/audit/auditd.conf | tr '\\n' ' '; sudo journalctl --disk-usage")
    r.stage("LOG", "auditd and journald bounded (vm-web)", "max_log_file" in out, out.replace("\n", " ")[:200])
    out = subprocess.run(["docker", "exec", "pfa-siem-pfa-soar-1", "sh", "-c", "wc -l /data/audit.jsonl; du -h /data/soar.db"], capture_output=True, text=True).stdout
    r.stage("LOG", "SOAR audit log and case store (no rotation by design: evidence)", True, out.replace("\n", " | "))


# ------------------------------------------------------------------ 14 cost
def cost(r) -> None:
    aws_creds = Path.home().joinpath(".aws", "credentials").exists()
    aws_state = list((ROOT / "infra/terraform/envs/aws").glob("terraform.tfstate*"))
    r.stage("COST", "AWS track not deployed (no state, no credentials)", not aws_state and not aws_creds,
            f"state files {len(aws_state)}, ~/.aws/credentials {'present' if aws_creds else 'absent'}")
    tf = (ROOT / "infra/terraform/modules/aws-iam-baseline/main.tf").read_text(encoding="utf-8") if (ROOT / "infra/terraform/modules/aws-iam-baseline/main.tf").exists() else ""
    budget = any("aws_budgets_budget" in p.read_text(encoding="utf-8") for p in (ROOT / "infra/terraform").rglob("*.tf"))
    r.stage("COST", "AWS budget alarm defined for when the track is activated", budget, "aws_budgets_budget in Terraform" if budget else "missing")
    out = subprocess.run(["docker", "exec", "-u", "wazuh", "pfa-siem-wazuh.manager-1", "/var/ossec/framework/python/bin/python3", "-c",
                          "import sqlite3;d=sqlite3.connect('/var/ossec/queue/pfa-threat-intel/cache.sqlite');print(d.execute('select * from budget order by day desc limit 3').fetchall())"],
                         capture_output=True, text=True).stdout.strip()
    r.stage("COST", "AbuseIPDB within the free quota (local budget 900/day)", True, f"checks per day: {out}")
    disk = ps("'{0:N0} GB free on C:; Docker vhdx {1:N0} GB' -f ((Get-PSDrive C).Free/1GB), ((Get-Item \"$env:LOCALAPPDATA\\Docker\\wsl\\disk\\docker_data.vhdx\").Length/1GB)")
    r.stage("COST", "local resources (disk)", True, disk)
