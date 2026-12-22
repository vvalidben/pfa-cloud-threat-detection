"""PB-03 Suspected compromised virtual machine (Sprint 11, docs/playbook-operations.md section 4.3).

Trigger   suspicious host activity: DET-23 (processes), DET-03 Linux rules (local privileged identities), DET-21 host
          rules (audit/logging tampering). Not 101210 (agent stopped): an agent that is down cannot be isolated.
Enrich    host information from the Wazuh API (pfa-soar: agent:read, syscollector:read): OS, IP, status, groups,
          network interfaces, listening ports.
Investigate  process and authentication context from the SIEM for that agent: root executions (auditd), sudo
          commands, SSH logins and failures, other detections. (The process inventory of syscollector is off on the
          lab VMs, so live process context comes from the telemetry; the isolation script snapshots `ps`/`ss`.)
Action    agent on the allow-list (002 vm-web, 003 vm-bastion) only: isolate with the Wazuh active response
          `!pfa-isolate` AFTER approval (keeps the agent link and SSH from 10.10.10.1; auto-release after the TTL).
Rollback  release the isolation (same active response, argument `release`).
"""
from __future__ import annotations

import time

from soar.core import related, summarize

ID, NAME = "PB-03", "Suspected compromised virtual machine"


def target(alert: dict) -> dict | None:
    agent = alert.get("agent") or {}
    if not agent.get("id") or agent["id"] == "000":
        return None
    return {"type": "agent", "id": agent["id"], "name": agent.get("name")}


def enrich(ctx) -> dict:
    a = ctx.conn.wazuh.agent(ctx.target["id"])
    out = {"agent": a}
    for kind in ("netaddr", "ports"):
        try:
            out[kind] = ctx.conn.wazuh.inventory(ctx.target["id"], kind, 30)
        except Exception as exc:  # noqa: BLE001 - inventory is optional context
            out[kind] = f"unavailable: {exc}"
    if isinstance(out.get("ports"), list):
        out["listening"] = sorted({f"{p.get('protocol')}/{(p.get('local') or {}).get('port')} {p.get('process', '')}".strip()
                                   for p in out["ports"] if p.get("state") in ("listening", None)})[:30]
        del out["ports"]
    return out


def investigate(ctx) -> dict:
    events = related(ctx, [{"term": {"agent.id": ctx.target["id"]}}], size=500)
    sudo, execs, logins, failures = [], set(), set(), {}
    for e in events:
        d, r = e.get("data") or {}, e.get("rule") or {}
        groups = set(r.get("groups") or [])
        log = e.get("full_log") or ""
        if "sudo" in groups and "COMMAND=" in log:
            sudo.append(f"{d.get('srcuser') or d.get('dstuser')}: {log.split('COMMAND=', 1)[1][:120]}")
        if (d.get("audit") or {}).get("exe"):
            execs.add(d["audit"]["exe"])
        if r.get("id") in ("5715", "5501"):
            logins.add(f"{d.get('dstuser') or d.get('srcuser')} from {d.get('srcip', 'local')}")
        if r.get("id") in ("5710", "5716", "5760", "5503", "5758"):
            failures[d.get("srcip", "local")] = failures.get(d.get("srcip", "local"), 0) + 1
    s = summarize(events)
    s.update({"sudo_commands": sudo[-20:], "root_executables": sorted(execs)[:30], "logins": sorted(logins)[:20], "auth_failures_by_source": failures})
    return s


def title(ctx) -> str:
    return f"Suspected compromised VM {ctx.target.get('name')} (agent {ctx.target['id']})"


def description(ctx) -> str:
    inv = ctx.investigation
    return (f"Trigger: {ctx.alert['rule']['description']}. {inv.get('events', '?')} events from this host in the context window; "
            f"detections: {[d['rule'] for d in inv.get('detections', [])]}; {len(inv.get('sudo_commands', []))} sudo commands, "
            f"{len(inv.get('root_executables', []))} distinct root executables.")


def observables(ctx) -> list[dict]:
    a = (ctx.enrichment.get("agent") or {})
    out = [{"dataType": "hostname", "data": ctx.target.get("name")}]
    if a.get("ip"):
        out.append({"dataType": "ip", "data": a["ip"]})
    return out + [{"dataType": "filename", "data": x} for x in ctx.investigation.get("root_executables", [])[:10] if x.startswith(("/tmp", "/dev/shm", "/var/tmp"))]


def proposed_action(ctx) -> dict | None:
    if (ctx.enrichment.get("agent") or {}).get("status") not in (None, "active"):
        return None
    return {"name": "isolate-host", "target": ctx.target["id"], "host": ctx.target.get("name"),
            "ttl_seconds": ctx.cfg["isolation"]["ttl_seconds"],
            "impact": (f"{ctx.target.get('name')} loses all network access except the Wazuh agent link and SSH from "
                       f"{ctx.cfg['isolation']['management_ip']}; services on it stop answering; auto-release after "
                       f"{ctx.cfg['isolation']['ttl_seconds']} s"),
            "rollback": "release the isolation (firewall chains removed, timer cancelled)"}


def recommendations(ctx) -> list[str]:
    if ctx.target["id"] == "001":
        return ["vm-k3s runs the cluster and most log sources: contain the affected workloads (NetworkPolicy, scale to 0) instead of the VM."]
    return ["Host not on the containment allow-list, or its agent is not active: isolate by hand from Hyper-V if needed."]


def _ar(ctx, params: dict, action: str) -> dict:
    res = ctx.conn.wazuh.active_response(params["target"], ctx.cfg["isolation"]["command"],
                                         [action, ctx.case_id or "none", str(params.get("ttl_seconds", 3600))])
    return {"affected": res.get("affected_items"), "failed": res.get("failed_items")}


def execute(ctx, params: dict) -> tuple[dict, dict]:
    before = ctx.conn.wazuh.agent(params["target"])
    res = _ar(ctx, params, "isolate")
    if not res["affected"]:
        raise RuntimeError(f"active response not delivered: {res['failed']}")
    return {"agent_before": {k: before.get(k) for k in ("status", "lastKeepAlive")}}, res


def verify(ctx, params: dict, rollback: bool, state: dict | None = None) -> tuple[bool, str]:
    """The agent must stay connected through the isolation (its link to the manager is kept); network isolation
    itself is checked from the host by the test harness (tests/playbooks/run_live.py)."""
    time.sleep(20)
    a = ctx.conn.wazuh.agent(params["target"])
    return a.get("status") == "active", f"agent {a.get('name')} status {a.get('status')}, last keep-alive {a.get('lastKeepAlive')}"


def rollback(ctx, params: dict, state: dict | None) -> dict:
    res = _ar(ctx, params, "release")
    if not res["affected"]:
        raise RuntimeError(f"active response not delivered: {res['failed']}")
    return res
