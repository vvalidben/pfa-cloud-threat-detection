#!/usr/bin/env python3
"""Analyst command line for the PFA SOAR (runs on the host, talks to http://127.0.0.1:8090).

    python playbooks/soarctl.py cases                      # open cases
    python playbooks/soarctl.py show PFA-20261222-0001      # full case: enrichment, investigation, actions, timeline
    python playbooks/soarctl.py approve A-1a2b3c4d --token <from the e-mail> --analyst alice --reason "confirmed"
    python playbooks/soarctl.py reject  A-1a2b3c4d --token <...> --analyst alice --reason "planned change"
    python playbooks/soarctl.py rollback A-1a2b3c4d --token <rollback token from the e-mail> --analyst alice --reason "..."
    python playbooks/soarctl.py close PFA-20261222-0001 --analyst alice --reason "lessons learned recorded"
    python playbooks/soarctl.py actions on|off --analyst alice     # kill switch (needs SOAR_ADMIN_TOKEN from .env)
    python playbooks/soarctl.py audit                       # verify the hash chain of the audit log
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = os.environ.get("SOAR_URL", "http://127.0.0.1:8090")


def call(method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, object]:
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def admin_token() -> str:
    if os.environ.get("SOAR_ADMIN_TOKEN"):
        return os.environ["SOAR_ADMIN_TOKEN"]
    env = Path(__file__).resolve().parents[1] / ".env"
    for line in env.read_text(encoding="utf-8").splitlines():
        if line.startswith("SOAR_ADMIN_TOKEN="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("SOAR_ADMIN_TOKEN not found (.env)")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cases")
    sub.add_parser("audit")
    show = sub.add_parser("show")
    show.add_argument("case")
    for name in ("approve", "reject", "rollback"):
        s = sub.add_parser(name)
        s.add_argument("action")
        s.add_argument("--token", required=True)
        s.add_argument("--analyst", required=True)
        s.add_argument("--reason", required=True)
    close = sub.add_parser("close")
    close.add_argument("case")
    close.add_argument("--analyst", required=True)
    close.add_argument("--reason", required=True)
    act = sub.add_parser("actions")
    act.add_argument("state", choices=["on", "off"])
    act.add_argument("--analyst", required=True)
    a = p.parse_args()
    if a.cmd == "cases":
        code, out = call("GET", "/cases")
    elif a.cmd == "show":
        code, out = call("GET", f"/cases/{a.case}")
    elif a.cmd == "audit":
        code, out = call("GET", "/audit/verify")
    elif a.cmd == "close":
        code, out = call("POST", f"/cases/{a.case}/close", {"analyst": a.analyst, "reason": a.reason})
    elif a.cmd == "actions":
        code, out = call("POST", "/admin/actions", {"enabled": a.state == "on", "analyst": a.analyst}, {"X-Admin-Token": admin_token()})
    else:
        code, out = call("POST", f"/actions/{a.action}/{a.cmd}", {"token": a.token, "analyst": a.analyst, "reason": a.reason})
    print(json.dumps(out, indent=1, default=str))
    return 0 if code == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
