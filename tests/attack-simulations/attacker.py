#!/usr/bin/env python3
"""Attacker-side executor for the Sprint 10 campaign. Runs INSIDE WSL Ubuntu, never on the Windows
host (Rules of Engagement §3.2: attack tooling runs in lab VMs or WSL). Stdlib only.

The orchestrator (simulate.py, on the host) sends one JSON document on stdin:
    {"run": marker, "allowlist": {...}, "allow_restricted": bool, "scripts_dir": "/mnt/c/.../scripts",
     "secrets": {...}, "steps": [{"id": ..., "op": ..., ...}, ...]}
and receives on stdout: {"steps": [{"id", "op", "t0", "t1", ...result}], "cleanup": {...}}.

Every step is checked against tests/attack-scenarios/allowlist.yml (passed in by the orchestrator)
BEFORE it runs; a step whose target is not allowed is refused and reported, never executed.
Secrets arrive on stdin only. Keys and certificates are written to a private 0700 directory that
is removed when the process ends (reported in "cleanup").
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True  # never write __pycache__ into the repository through /mnt/c


class Refused(Exception):
    pass


# ------------------------------------------------------------------ allow-list
def host_ip(allow: dict, name: str, port: int) -> str:
    hosts = {h["name"]: h for h in allow.get("hosts", [])}
    if name not in hosts:
        raise Refused(f"host {name} is not in the allow-list")
    h = hosts[name]
    ip = ipaddress.ip_address(h["ip"])
    if ip not in ipaddress.ip_network(allow["lab_cidr"]) or str(ip) in allow.get("never_target", []):
        raise Refused(f"{name} {ip} is outside the lab or never a target")
    if port not in h.get("ports", []):
        raise Refused(f"port {port} of {name} is not allow-listed")
    return str(ip)


def check_k8s(allow: dict, path: str, allow_restricted: bool) -> None:
    k8s = allow["kubernetes"]
    m = re.search(r"/namespaces/([^/?]+)", path)
    if m:
        ns = m.group(1)
        if ns in k8s.get("forbidden_namespaces", []):
            raise Refused(f"namespace {ns} is forbidden")
        if ns in k8s.get("namespaces", []):
            return
        if ns in k8s.get("restricted_namespaces", []) and allow_restricted:
            return
        raise Refused(f"namespace {ns} is not allow-listed" + (" (restricted: needs the explicit flag)" if ns in k8s.get("restricted_namespaces", []) else ""))
    resource = path.split("?")[0].rstrip("/").split("/")
    if not any(r in k8s.get("cluster_scoped", []) for r in resource):
        raise Refused(f"cluster-scoped path {path} is not allow-listed")


def check_s3(allow: dict, path: str) -> None:
    if path.startswith("/minio/admin/"):
        return  # admin API of the allow-listed MinIO itself
    bucket = path.lstrip("/").split("/")[0]
    mn = allow["minio"]
    if bucket and bucket not in mn.get("buckets", []) and not bucket.startswith(mn.get("disposable_bucket_prefix", "\0")):
        raise Refused(f"bucket {bucket} is not allow-listed")


# ------------------------------------------------------------------ operations
class Attacker:
    def __init__(self, doc: dict, tmp: str) -> None:
        self.doc, self.tmp = doc, tmp
        self.allow = doc["allowlist"]
        s = doc["secrets"]
        self.keys = {}
        for name in ("ops", "probe"):
            src = s.get(f"{name}_key_path")
            if src:
                dst = os.path.join(tmp, f"{name}_key")
                shutil.copyfile(src, dst)
                os.chmod(dst, 0o600)
                self.keys[name] = dst
        self.known_hosts = os.path.join(tmp, "known_hosts")
        self.ca = self._write("ca.pem", s.get("k8s_ca"))
        self.admin_cert = self._write("admin.crt", s.get("k8s_admin_cert"))
        self.admin_key = self._write("admin.key", s.get("k8s_admin_key"))
        sys.path.insert(0, doc["scripts_dir"])
        import lab_s3  # noqa: E402 - the repository's stdlib SigV4 client
        self.s3 = lab_s3

    def _write(self, name: str, content: str | None) -> str | None:
        if not content:
            return None
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(path, 0o600)
        return path

    def _ssh(self, host: str, user: str, key: str, command: str, stdin: str | None = None, timeout: float = 120):
        ip = host_ip(self.allow, host, 22)
        cmd = ["ssh", "-i", self.keys[key], "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
               "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "LogLevel=ERROR",
               f"{user}@{ip}", command]
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()

    def op_sleep(self, st: dict) -> dict:
        time.sleep(float(st["seconds"]))
        return {}

    def op_ssh_fail(self, st: dict) -> dict:
        """Failed logins for a user that does not exist (sshd: 'Invalid user'); the probe key is offered."""
        codes = []
        for _ in range(int(st["count"])):
            rc, _ = self._ssh(st["host"], st["user"], "probe", "true", timeout=20)
            codes.append(rc)
            time.sleep(float(st.get("interval", 0.5)))
        return {"rc": codes}

    def op_ssh(self, st: dict) -> dict:
        user = st.get("user", "ops")
        rc, out = self._ssh(st["host"], user, "probe" if user == "pfa-probe" else "ops", st["command"], st.get("stdin"))
        return {"rc": rc, "out": out[-400:]}

    def op_k8s(self, st: dict) -> dict:
        check_k8s(self.allow, st["path"], bool(self.doc.get("allow_restricted")))
        api = self.allow["kubernetes"]["api"]
        ctx = ssl.create_default_context(cafile=self.ca)
        headers = {"Accept": "application/json", "User-Agent": f"pfa-attack-sim/{self.doc['run']}"}
        if st["identity"] == "admin":
            ctx.load_cert_chain(self.admin_cert, self.admin_key)
        else:
            headers["Authorization"] = f"Bearer {self.doc['secrets']['probe_token']}"
        body = None
        if "body" in st:
            body = json.dumps(st["body"]).encode()
            headers["Content-Type"] = st.get("content_type", "application/json")
        req = urllib.request.Request(api + st["path"], data=body, headers=headers, method=st["method"])
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                return {"status": r.status}
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("message", "")[:160]
            except ValueError:
                msg = ""
            return {"status": e.code, "message": msg}

    def op_s3(self, st: dict) -> dict:
        check_s3(self.allow, st["path"])
        # root / app (shop-api) / test (a disposable pfa-dettest-* user created for the run); anonymous otherwise
        cred = self.doc["secrets"].get(f"minio_{st.get('identity')}") if st.get("identity") in ("root", "app", "test") else None
        body = st.get("body", "")
        status, _ = self.s3.request(self.allow["minio"]["endpoint"], st["method"], st["path"], st.get("query"),
                                    body=body.encode() if isinstance(body, str) else json.dumps(body).encode(),
                                    access_key=cred[0] if cred else None, secret_key=cred[1] if cred else None,
                                    user_agent=st.get("ua", f"pfa-attack-sim/{self.doc['run']}"))
        return {"status": status}

    def run(self) -> list[dict]:
        out = []
        for st in self.doc["steps"]:
            rec = {"id": st.get("id"), "op": st["op"], "t0": time.time()}
            try:
                rec.update(getattr(self, f"op_{st['op']}")(st))
            except Refused as exc:
                rec["refused"] = str(exc)
            except Exception as exc:  # noqa: BLE001 - report, keep going
                rec["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            rec["t1"] = time.time()
            out.append(rec)
        return out


def main() -> int:
    doc = json.load(sys.stdin)
    tmp = tempfile.mkdtemp(prefix="pfa-atk-")
    os.chmod(tmp, 0o700)
    result: dict = {"attacker": {"position": "wsl-ubuntu", "clock_start": time.time()}}
    try:
        result["steps"] = Attacker(doc, tmp).run()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        result["cleanup"] = {"secrets_dir_removed": not os.path.exists(tmp)}
    json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
