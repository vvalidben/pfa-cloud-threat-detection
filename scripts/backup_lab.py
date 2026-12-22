#!/usr/bin/env python3
"""Back up and restore-test the lab state that is NOT reproducible from Git (Sprint 12, docs/backup-and-recovery.md).

    python scripts/backup_lab.py backup             # -> C:\\pfa-lab\\backups\\<utc>\\ (owner-only ACL)
    python scripts/backup_lab.py verify [<dir>]     # restore into a throwaway container and check it (default: newest)

Backed up: .env (all secrets), the SIEM certificates (config/siem/.runtime), the Terraform states, the SOAR case store
(consistent SQLite copy) and its hash-chained audit log, and the alert monitors as deployed in the indexer.
NOT backed up (documented): the alert indices themselves (no snapshot repository is configured on this single-node
lab; 7-day retention), VM disks (rebuilt from Terraform + Ansible), Docker images (pinned digests).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import siem  # noqa: E402

DEST = Path(r"C:\pfa-lab\backups")
SOAR = "pfa-siem-pfa-soar-1"
IMAGE = "python:3.12.8-alpine3.21@sha256:ba13ef990f6e5d13014e9e8d04c02a8fdb0fe53d6dccf6e19147f316e6cc3a84"


def restrict(path: Path) -> None:
    """Owner, SYSTEM and Administrators only (the backup holds every lab secret)."""
    me = subprocess.run(["powershell", "-NoProfile", "-Command", "\"$env:USERDOMAIN\\$env:USERNAME\""], capture_output=True, text=True).stdout.strip()
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"],
                   check=True, capture_output=True)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def backup() -> int:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = DEST / stamp
    out.mkdir(parents=True)
    restrict(DEST)
    files = {".env": ROOT / ".env"}
    for f in (ROOT / "infra/terraform/envs").glob("*/terraform.tfstate"):
        files[f"terraform/{f.parent.name}.tfstate"] = f
    for rel, src in files.items():
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out / rel)
    shutil.copytree(ROOT / "config/siem/.runtime", out / "siem-runtime")
    # SOAR: SQLite online backup inside the container (consistent while the service runs), then copy out
    subprocess.run(["docker", "exec", SOAR, "python", "-c",
                    "import sqlite3; s=sqlite3.connect('/data/soar.db'); d=sqlite3.connect('/data/soar-backup.db'); s.backup(d); d.close()"], check=True)
    (out / "soar").mkdir()
    for name, dst in (("/data/soar-backup.db", "soar.db"), ("/data/audit.jsonl", "audit.jsonl")):
        subprocess.run(["docker", "cp", f"{SOAR}:{name}", str(out / "soar" / dst)], check=True, capture_output=True)
    subprocess.run(["docker", "exec", SOAR, "rm", "-f", "/data/soar-backup.db"], check=True)
    env = siem.load_env()
    st, body = siem.http("POST", f"{siem.INDEXER}/_plugins/_alerting/monitors/_search", "admin", env["WAZUH_INDEXER_PASSWORD"],
                         body={"size": 100, "query": {"match_all": {}}})
    (out / "monitors.json").write_text(json.dumps([h["_source"] for h in body.get("hits", {}).get("hits", [])], indent=1), encoding="utf-8")
    manifest = {str(p.relative_to(out)).replace("\\", "/"): sha(p) for p in out.rglob("*") if p.is_file()}
    (out / "MANIFEST.json").write_text(json.dumps({"utc": stamp, "files": manifest}, indent=1), encoding="utf-8")
    print(f"backup {out}: {len(manifest)} files, owner-only ACL")
    return 0


def verify(target: Path | None) -> int:
    target = target or sorted(p for p in DEST.iterdir() if p.is_dir())[-1]
    man = json.loads((target / "MANIFEST.json").read_text(encoding="utf-8"))
    bad = [f for f, h in man["files"].items() if sha(target / f) != h]
    print(f"{'PASS' if not bad else 'FAIL'} manifest: {len(man['files'])} files, {len(bad)} changed {bad[:3]}")
    # restore the SOAR store into a throwaway container (no network, read-only source) and check it
    soar = target / "soar"
    check = ("import sqlite3, json, hashlib, sys\n"
             "db = sqlite3.connect('/r/soar.db'); cases = db.execute('select count(*) from cases').fetchone()[0]\n"
             "prev, n = '0'*64, 0\n"
             "for n, line in enumerate(open('/r/audit.jsonl'), 1):\n"
             "    rec = json.loads(line); h = rec.pop('hash')\n"
             "    assert rec['prev'] == prev and hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() == h, n\n"
             "    prev = h\n"
             "print(json.dumps({'cases': cases, 'audit_records': n}))\n")
    p = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{soar}:/r:ro", IMAGE, "python", "-c", check], capture_output=True, text=True)
    ok = p.returncode == 0
    restored = json.loads(p.stdout) if ok else {}
    live = subprocess.run(["docker", "exec", SOAR, "python", "-c",
                           "import sqlite3;print(sqlite3.connect('/data/soar.db').execute('select count(*) from cases').fetchone()[0])"],
                          capture_output=True, text=True).stdout.strip()
    print(f"{'PASS' if ok else 'FAIL'} SOAR restore in a throwaway container: {restored or p.stderr[-200:]}; live cases now {live}")
    env_ok = "WAZUH_INDEXER_PASSWORD=" in (target / ".env").read_text(encoding="utf-8")
    print(f"{'PASS' if env_ok else 'FAIL'} .env restorable (keys present, values not printed)")
    return 0 if ok and not bad and env_ok else 1


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("backup", "verify"):
        print(__doc__)
        sys.exit(2)
    sys.exit(backup() if sys.argv[1] == "backup" else verify(Path(sys.argv[2]) if len(sys.argv) > 2 else None))
