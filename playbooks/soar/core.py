"""PFA SOAR engine (Sprint 11): intake, cases, approvals, actions, rollback, audit.

Flow for every trigger alert (docs/playbook-operations.md):
  intake (indexer poll) -> route to a playbook -> target + allow-list -> correlate with an open case
  -> enrichment -> investigation -> case -> notification -> approval request (high-impact actions only)
  -> [analyst approves with the one-time token] -> kill-switch / rate-limit / alert re-verification
  -> evidence -> action -> verification -> notification (+ one-time rollback token) -> [rollback].

Safety rules enforced here, not left to the playbooks:
- no high-impact action without an approval that matches a one-time token (stored as a SHA-256 hash),
  is not expired, and names the analyst; rejected, expired and invalid attempts are audited;
- targets outside the allow-list never get an action (a case and a recommendation only);
- kill switch: while actions are disabled an approved action is a dry run;
- one action per target per rate-limit window; the alert is re-read from the indexer before acting;
- every step is wrapped: a failing connector marks the step, the case goes on, the poller never dies;
- an append-only, hash-chained audit log (/data/audit.jsonl) plus a timeline per case.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SEVERITY = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def now() -> float:
    return time.time()


def iso(ts: float | None = None) -> str:
    return dt.datetime.fromtimestamp(ts if ts is not None else now(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------ audit
class Audit:
    """Append-only JSON lines; every record carries the hash of the previous one."""

    def __init__(self, path: Path) -> None:
        self.path, self.lock = path, threading.Lock()
        self.prev, self.seq = "0" * 64, 0
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                self.prev, self.seq = rec["hash"], rec["seq"]

    def log(self, event: str, actor: str = "soar", case: str | None = None, action: str | None = None, **detail: Any) -> dict:
        with self.lock:
            self.seq += 1
            rec = {"seq": self.seq, "ts": iso(), "event": event, "actor": actor, "case": case, "action": action,
                   "detail": detail, "prev": self.prev}
            rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
            self.prev = rec["hash"]
            return rec

    @staticmethod
    def verify(path: Path) -> tuple[bool, str]:
        prev, n = "0" * 64, 0
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            rec = json.loads(line)
            claimed = rec.pop("hash")
            if rec["prev"] != prev or hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != claimed:
                return False, f"chain broken at record {n} (seq {rec.get('seq')})"
            prev = claimed
        return True, f"{n} records, chain intact"


# ------------------------------------------------------------------ store
class Store:
    def __init__(self, path: str) -> None:
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.RLock()
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, playbook TEXT, title TEXT, severity INTEGER, status TEXT,
                target_type TEXT, target TEXT, created REAL, updated REAL, data TEXT);
            CREATE TABLE IF NOT EXISTS alerts (alert_id TEXT PRIMARY KEY, case_id TEXT, rule_id TEXT, ts TEXT);
            CREATE TABLE IF NOT EXISTS actions (id TEXT PRIMARY KEY, case_id TEXT, playbook TEXT, name TEXT, target TEXT, params TEXT,
                status TEXT, token_hash TEXT, requested REAL, expires REAL, decided_by TEXT, decided_at REAL, reason TEXT,
                executed_at REAL, result TEXT, rollback_hash TEXT, rollback_state TEXT);
            CREATE TABLE IF NOT EXISTS timeline (case_id TEXT, ts TEXT, event TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, subject TEXT, template TEXT,
                attempts INTEGER, next_try REAL, created REAL);""")

    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            cur = self.db.execute(sql, args)
            return cur.fetchall()

    def get_state(self, key: str, default: str | None = None) -> str | None:
        rows = self.q("SELECT value FROM state WHERE key=?", (key,))
        return rows[0][0] if rows else default

    def set_state(self, key: str, value: str) -> None:
        self.q("INSERT OR REPLACE INTO state VALUES (?,?)", (key, value))

    def next_case_id(self) -> str:
        day = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
        with self.lock:
            n = int(self.get_state(f"seq:{day}", "0")) + 1
            self.set_state(f"seq:{day}", str(n))
        return f"PFA-{day}-{n:04d}"

    def timeline(self, case_id: str, event: str, detail: Any = None) -> None:
        self.q("INSERT INTO timeline VALUES (?,?,?,?)", (case_id, iso(), event, json.dumps(detail, default=str)))

    def case(self, case_id: str) -> dict | None:
        rows = self.q("SELECT id, playbook, title, severity, status, target_type, target, created, updated, data FROM cases WHERE id=?", (case_id,))
        if not rows:
            return None
        r = rows[0]
        out = dict(zip(("id", "playbook", "title", "severity", "status", "target_type", "target", "created", "updated"), r[:9]))
        out["data"] = json.loads(r[9])
        out["alerts"] = [dict(zip(("alert_id", "rule_id", "ts"), a)) for a in self.q("SELECT alert_id, rule_id, ts FROM alerts WHERE case_id=?", (case_id,))]
        out["actions"] = [self.action(a[0], public=True) for a in self.q("SELECT id FROM actions WHERE case_id=?", (case_id,))]
        out["timeline"] = [dict(zip(("ts", "event", "detail"), (t[0], t[1], json.loads(t[2])))) for t in
                           self.q("SELECT ts, event, detail FROM timeline WHERE case_id=? ORDER BY rowid", (case_id,))]
        return out

    def action(self, action_id: str, public: bool = False) -> dict | None:
        cols = ("id", "case_id", "playbook", "name", "target", "params", "status", "token_hash", "requested", "expires", "decided_by",
                "decided_at", "reason", "executed_at", "result", "rollback_hash", "rollback_state")
        rows = self.q(f"SELECT {', '.join(cols)} FROM actions WHERE id=?", (action_id,))
        if not rows:
            return None
        a = dict(zip(cols, rows[0]))
        for k in ("params", "result", "rollback_state"):
            a[k] = json.loads(a[k]) if a[k] else None
        if public:
            a.pop("token_hash"), a.pop("rollback_hash"), a.pop("rollback_state")
        return a

    def update_action(self, action_id: str, **fields: Any) -> None:
        sets = ", ".join(f"{k}=?" for k in fields)
        vals = [json.dumps(v, default=str) if k in ("params", "result", "rollback_state") else v for k, v in fields.items()]
        self.q(f"UPDATE actions SET {sets} WHERE id=?", (*vals, action_id))


# ------------------------------------------------------------------ investigation helper
def alert_epoch(alert: dict) -> float:
    ts = alert.get("timestamp") or iso()
    try:
        return dt.datetime.strptime(ts[:23] + ts[-5:], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return now()


def related(ctx: "Context", filters: list[dict], size: int = 200) -> list[dict]:
    """Alerts around the trigger (context window before it, 5 minutes after) matching `filters`."""
    t = alert_epoch(ctx.alert)
    rng = {"gte": int((t - 60 * ctx.cfg["context_window_minutes"]) * 1000), "lte": int((t + 300) * 1000), "format": "epoch_millis"}
    return ctx.conn.indexer.search({"size": size, "sort": [{"timestamp": "asc"}],
                                    "query": {"bool": {"filter": [{"range": {"timestamp": rng}}] + filters}}})


def summarize(events: list[dict]) -> dict:
    by_rule: dict[str, dict] = {}
    for e in events:
        r = e.get("rule") or {}
        b = by_rule.setdefault(r.get("id"), {"rule": r.get("id"), "level": r.get("level"), "description": (r.get("description") or "")[:110], "count": 0})
        b["count"] += 1
    det = [b for b in by_rule.values() if int(b["level"] or 0) >= 9]
    return {"events": len(events), "first": events[0]["timestamp"] if events else None, "last": events[-1]["timestamp"] if events else None,
            "by_rule": sorted(by_rule.values(), key=lambda b: -b["count"])[:15], "detections": det}


# ------------------------------------------------------------------ engine
@dataclass
class Context:
    """What a playbook sees: the alert, its target, the connectors and the settings."""
    alert: dict
    target: dict
    cfg: dict
    conn: Any
    case_id: str | None = None
    enrichment: dict = field(default_factory=dict)
    investigation: dict = field(default_factory=dict)


class Engine:
    def __init__(self, cfg: dict, store: Store, audit: Audit, conn: Any, playbooks: dict[str, Any], mail: Any) -> None:
        self.cfg, self.store, self.audit, self.conn, self.playbooks, self.mail = cfg, store, audit, conn, playbooks, mail
        self.route = {rid: pid for pid, p in cfg["playbooks"].items() for rid in p["rules"]}
        if self.store.get_state("actions_enabled") is None:
            self.store.set_state("actions_enabled", "1" if cfg.get("actions_enabled_default") else "0")

    # ---- intake
    def poll_once(self) -> int:
        start = float(self.store.get_state("checkpoint", str(now() - 60 * self.cfg["lookback_minutes_on_first_start"])))
        alerts = self.conn.indexer.search({"size": 100, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gt": int((start - 2) * 1000), "format": "epoch_millis"}}}, {"terms": {"rule.id": sorted(self.route)}}]}}})
        n = 0
        for alert in alerts:
            try:
                n += bool(self.handle_alert(alert))
            except Exception as exc:  # noqa: BLE001 - one bad alert must not stop intake
                self.audit.log("alert_error", alert=alert.get("id"), error=f"{type(exc).__name__}: {exc}", trace=traceback.format_exc()[-600:])
        if alerts:
            last = alerts[-1]["timestamp"]
            ts = dt.datetime.strptime(last[:23] + last[-5:], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
            self.store.set_state("checkpoint", str(max(ts, start)))
        self.retry_outbox()
        self.expire_approvals()
        return n

    def handle_alert(self, alert: dict) -> str | None:
        aid, rid = alert.get("id"), (alert.get("rule") or {}).get("id")
        if not aid or self.store.q("SELECT 1 FROM alerts WHERE alert_id=?", (aid,)):
            return None  # duplicate
        pid = self.route.get(rid)
        if not pid:
            return None
        pb = self.playbooks[pid]
        target = pb.target(alert)
        if not target:
            self.audit.log("alert_ignored", alert=aid, rule=rid, reason="no target in the alert")
            return None
        self.audit.log("alert_received", alert=aid, rule=rid, playbook=pid, target=target)
        window = now() - 60 * self.cfg["correlation_window_minutes"]
        open_case = self.store.q("SELECT id FROM cases WHERE playbook=? AND target=? AND status NOT IN ('closed') AND updated>?",
                                 (pid, target["id"], window))
        if open_case:  # same playbook, same target, recent: one case, one notification
            cid = open_case[0][0]
            self.store.q("INSERT INTO alerts VALUES (?,?,?,?)", (aid, cid, rid, alert.get("timestamp")))
            self.store.q("UPDATE cases SET updated=? WHERE id=?", (now(), cid))
            self.store.timeline(cid, "alert_correlated", {"alert": aid, "rule": rid})
            self.audit.log("alert_correlated", case=cid, alert=aid, rule=rid)
            return cid
        ctx = Context(alert=alert, target=target, cfg=self.cfg, conn=self.conn)
        ctx.target["containable"], ctx.target["why"] = self.containable(pid, target)
        ctx.enrichment = self.step(pb.enrich, ctx, "enrichment")
        ctx.investigation = self.step(pb.investigate, ctx, "investigation")
        cid = self.create_case(pid, pb, ctx)
        ctx.case_id = cid
        action = pb.proposed_action(ctx) if ctx.target["containable"] else None
        token = self.request_approval(cid, pid, action) if action else None
        self.notify_case(cid, pb, ctx, action, token)
        return cid

    def step(self, fn, ctx: Context, name: str) -> dict:
        try:
            out = fn(ctx) or {}
            self.audit.log(f"{name}_done", target=ctx.target, keys=sorted(out))
            return out
        except Exception as exc:  # noqa: BLE001 - degrade, never stop the playbook
            self.audit.log(f"{name}_failed", target=ctx.target, error=f"{type(exc).__name__}: {exc}")
            return {"error": f"{type(exc).__name__}: {exc}"}

    def containable(self, pid: str, target: dict) -> tuple[bool, str]:
        al = self.cfg["allow_list"]
        kind, tid = target["type"], target["id"]
        if kind == "minio-user":
            rules = al["minio_identities"]
        elif kind == "minio-bucket":
            rules = al["buckets"]
        elif kind == "agent":
            ok = tid in al["agents"]["allow"]
            return ok, "agent on the containment allow-list" if ok else f"agent {tid} is not containable (allow-list: {sorted(al['agents']['allow'])})"
        else:
            return False, f"no automated response for {kind} identities: recommendation only"
        if tid in rules.get("never", []):
            return False, f"{tid} is on the never-act list"
        ok = any(re.fullmatch(p, tid) for p in rules["allow_patterns"])
        return ok, "on the containment allow-list" if ok else f"{tid} is not on the containment allow-list"

    def create_case(self, pid: str, pb: Any, ctx: Context) -> str:
        cid = self.store.next_case_id()
        level = int((ctx.alert.get("rule") or {}).get("level", 0))
        sev = 4 if level >= 14 else 3 if level >= 12 else 2 if level >= 9 else 1
        title = pb.title(ctx)
        data = {"description": pb.description(ctx), "tags": [pid, f"rule:{ctx.alert['rule']['id']}", "pfa-soar"], "tlp": "AMBER", "pap": "AMBER",
                "observables": pb.observables(ctx), "target": ctx.target, "enrichment": ctx.enrichment, "investigation": ctx.investigation,
                "first_alert": {"id": ctx.alert.get("id"), "timestamp": ctx.alert.get("timestamp"), "rule": ctx.alert.get("rule", {}).get("id"),
                                "description": ctx.alert.get("rule", {}).get("description"), "agent": (ctx.alert.get("agent") or {}).get("name")}}
        self.store.q("INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (cid, pid, title, sev, "awaiting-approval" if ctx.target["containable"] else "investigating",
                      ctx.target["type"], ctx.target["id"], now(), now(), json.dumps(data, default=str)))
        self.store.q("INSERT INTO alerts VALUES (?,?,?,?)", (ctx.alert["id"], cid, ctx.alert["rule"]["id"], ctx.alert.get("timestamp")))
        self.store.timeline(cid, "case_created", {"playbook": pid, "severity": SEVERITY[sev], "target": ctx.target})
        self.audit.log("case_created", case=cid, playbook=pid, severity=SEVERITY[sev], target=ctx.target)
        return cid

    # ---- approvals
    def request_approval(self, cid: str, pid: str, action: dict) -> str:
        """The token is NOT created here: it is issued when the notification is actually sent (see _deliver)."""
        aid = f"A-{secrets.token_hex(4)}"
        self.store.q("INSERT INTO actions (id, case_id, playbook, name, target, params, status, token_hash, requested, expires) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (aid, cid, pid, action["name"], action["target"], json.dumps(action), "pending", None, now(),
                      now() + 60 * self.cfg["approval_ttl_minutes"]))
        self.store.timeline(cid, "approval_requested", {"action": aid, "name": action["name"], "target": action["target"]})
        self.audit.log("approval_requested", case=cid, action=aid, name=action["name"], target=action["target"], impact=action["impact"])
        return aid

    def expire_approvals(self) -> None:
        for (aid, cid) in self.store.q("SELECT id, case_id FROM actions WHERE status='pending' AND expires<?", (now(),)):
            self.store.update_action(aid, status="expired")
            self.store.timeline(cid, "approval_expired", {"action": aid})
            self.audit.log("approval_expired", case=cid, action=aid)

    def _check(self, action_id: str, token: str, analyst: str, reason: str, status: str, hash_field: str) -> dict:
        a = self.store.action(action_id)
        if not a:
            raise PermissionError("unknown action")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{1,63}", analyst or "") or not (reason or "").strip():
            raise PermissionError("an analyst name and a reason are required")
        if a["status"] != status:
            raise PermissionError(f"action is {a['status']}, not {status}")
        if not a[hash_field] or not secrets.compare_digest(a[hash_field], h(token or "")):
            self.audit.log("approval_invalid_token", actor=analyst, case=a["case_id"], action=action_id)
            raise PermissionError("invalid token")
        if status == "pending" and a["expires"] < now():
            self.store.update_action(action_id, status="expired")
            self.audit.log("approval_expired", actor=analyst, case=a["case_id"], action=action_id)
            raise PermissionError("approval expired")
        return a

    def reject(self, action_id: str, token: str, analyst: str, reason: str) -> dict:
        a = self._check(action_id, token, analyst, reason, "pending", "token_hash")
        self.store.update_action(action_id, status="rejected", decided_by=analyst, decided_at=now(), reason=reason)
        self.store.q("UPDATE cases SET status='investigating', updated=? WHERE id=?", (now(), a["case_id"]))
        self.store.timeline(a["case_id"], "action_rejected", {"action": action_id, "by": analyst, "reason": reason})
        self.audit.log("action_rejected", actor=analyst, case=a["case_id"], action=action_id, reason=reason)
        return {"status": "rejected"}

    def approve(self, action_id: str, token: str, analyst: str, reason: str) -> dict:
        a = self._check(action_id, token, analyst, reason, "pending", "token_hash")
        cid, pb = a["case_id"], self.playbooks[a["playbook"]]
        self.store.update_action(action_id, status="approved", decided_by=analyst, decided_at=now(), reason=reason)
        self.audit.log("action_approved", actor=analyst, case=cid, action=action_id, reason=reason)
        recent = self.store.q("SELECT id FROM actions WHERE target=? AND status IN ('executed','rolled_back') AND executed_at>?",
                              (a["target"], now() - 60 * self.cfg["rate_limit_minutes"]))
        if recent:
            return self._finish(a, "refused", {"why": f"rate limit: {a['target']} was acted on within {self.cfg['rate_limit_minutes']} min"}, analyst)
        case = self.store.case(cid)
        first = case["data"]["first_alert"]["id"]
        try:
            alert = self.conn.indexer.get_alert(first)
        except Exception as exc:  # noqa: BLE001
            return self._finish(a, "failed", {"why": f"could not re-verify the alert: {exc}"}, analyst)
        if not alert:
            return self._finish(a, "refused", {"why": f"alert {first} is not in the SIEM (forged or deleted): no action"}, analyst)
        ctx = Context(alert=alert, target=case["data"]["target"], cfg=self.cfg, conn=self.conn, case_id=cid,
                      enrichment=case["data"]["enrichment"], investigation=case["data"]["investigation"])
        if self.store.get_state("actions_enabled") != "1":
            return self._finish(a, "dry_run", {"would": a["params"], "why": "kill switch: actions are disabled"}, analyst)
        try:
            evidence, result = pb.execute(ctx, a["params"])
            ok, verification = pb.verify(ctx, a["params"], rollback=False, state=evidence)
        except Exception as exc:  # noqa: BLE001
            return self._finish(a, "failed", {"error": f"{type(exc).__name__}: {exc}"}, analyst)
        self.store.update_action(action_id, rollback_state=evidence)  # rollback token issued when the e-mail is sent
        return self._finish(a, "executed", {"result": result, "verified": ok, "verification": verification}, analyst, rollback=True)

    def _finish(self, a: dict, status: str, result: dict, analyst: str, rollback: bool = False) -> dict:
        cid = a["case_id"]
        self.store.update_action(a["id"], status=status, executed_at=now(), result=result)
        case_status = {"executed": "contained" if result.get("verified") else "needs-attention", "failed": "needs-attention"}.get(status, "investigating")
        self.store.q("UPDATE cases SET status=?, updated=? WHERE id=?", (case_status, now(), cid))
        self.store.timeline(cid, f"action_{status}", {"action": a["id"], **result})
        self.audit.log(f"action_{status}", actor=analyst, case=cid, action=a["id"], name=a["name"], target=a["target"], result=result)
        lines = [f"Action {a['id']} ({a['name']} on {a['target']}) approved by {analyst}: {status.upper()}", "", json.dumps(result, indent=1, default=str)]
        if rollback:
            lines += ["", "Rollback (restores the previous state; needs this one-time token):",
                      f"  {self.cfg['approval_command']} rollback {a['id']} --token {{{{rollback:{a['id']}}}}} --analyst <name> --reason \"...\""]
        self.send(cid, f"[PFA SOAR] {cid}: action {status}", "\n".join(lines))
        return {"status": status, **result}

    def rollback(self, action_id: str, token: str, analyst: str, reason: str) -> dict:
        a = self._check(action_id, token, analyst, reason, "executed", "rollback_hash")
        cid, pb = a["case_id"], self.playbooks[a["playbook"]]
        case = self.store.case(cid)
        ctx = Context(alert=case["data"]["first_alert"], target=case["data"]["target"], cfg=self.cfg, conn=self.conn, case_id=cid)
        self.audit.log("rollback_approved", actor=analyst, case=cid, action=action_id, reason=reason)
        try:
            result = pb.rollback(ctx, a["params"], a["rollback_state"])
            ok, verification = pb.verify(ctx, a["params"], rollback=True, state=a["rollback_state"])
        except Exception as exc:  # noqa: BLE001
            self.audit.log("rollback_failed", actor=analyst, case=cid, action=action_id, error=str(exc))
            self.store.timeline(cid, "rollback_failed", {"action": action_id, "error": str(exc)})
            return {"status": "rollback_failed", "error": str(exc)}
        self.store.update_action(action_id, status="rolled_back", rollback_hash=None)
        self.store.q("UPDATE cases SET status='investigating', updated=? WHERE id=?", (now(), cid))
        self.store.timeline(cid, "action_rolled_back", {"action": action_id, "by": analyst, "verified": ok, "verification": verification})
        self.audit.log("action_rolled_back", actor=analyst, case=cid, action=action_id, result=result, verified=ok, verification=verification)
        self.send(cid, f"[PFA SOAR] {cid}: action {action_id} rolled back", f"Rolled back by {analyst}: {reason}\n\n{json.dumps(result, default=str)}")
        return {"status": "rolled_back", "result": result, "verified": ok, "verification": verification}

    def close(self, case_id: str, analyst: str, reason: str) -> dict:
        """Post-incident: an analyst closes the case (pending approvals are withdrawn); new alerts open a new case."""
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{1,63}", analyst or "") or not (reason or "").strip():
            raise PermissionError("an analyst name and a reason are required")
        if not self.store.case(case_id):
            raise PermissionError("unknown case")
        for (aid,) in self.store.q("SELECT id FROM actions WHERE case_id=? AND status='pending'", (case_id,)):
            self.store.update_action(aid, status="withdrawn", decided_by=analyst, decided_at=now(), reason="case closed")
        self.store.q("UPDATE cases SET status='closed', updated=? WHERE id=?", (now(), case_id))
        self.store.timeline(case_id, "case_closed", {"by": analyst, "reason": reason})
        self.audit.log("case_closed", actor=analyst, case=case_id, reason=reason)
        return {"case": case_id, "status": "closed"}

    def set_actions_enabled(self, enabled: bool, analyst: str) -> dict:
        self.store.set_state("actions_enabled", "1" if enabled else "0")
        self.audit.log("kill_switch", actor=analyst, actions_enabled=enabled)
        return {"actions_enabled": enabled}

    # ---- notification
    def _fill(self, template: str) -> str:
        """Issue the one-time tokens of a message at delivery time. Only their hashes are stored, so a message waiting
        in the outbox holds no usable token; every attempt issues fresh ones and the previous ones die."""
        issued: dict[tuple[str, str], str] = {}  # one token per action per message (approve and reject lines share it)

        def approval(m: re.Match) -> str:
            if ("a", m.group(1)) in issued:
                return issued[("a", m.group(1))]
            tok = issued[("a", m.group(1))] = secrets.token_urlsafe(24)
            a = self.store.action(m.group(1))
            if a and a["status"] in ("pending", "expired"):  # the approval clock starts when the analyst can see it
                self.store.update_action(m.group(1), token_hash=h(tok), status="pending", expires=now() + 60 * self.cfg["approval_ttl_minutes"])
            return tok

        def rollback(m: re.Match) -> str:
            if ("r", m.group(1)) in issued:
                return issued[("r", m.group(1))]
            tok = issued[("r", m.group(1))] = secrets.token_urlsafe(24)
            a = self.store.action(m.group(1))
            if a and a["status"] == "executed":
                self.store.update_action(m.group(1), rollback_hash=h(tok))
            return tok
        template = re.sub(r"\{\{approval:(A-[0-9a-f]{8})\}\}", approval, template)
        return re.sub(r"\{\{rollback:(A-[0-9a-f]{8})\}\}", rollback, template)

    def _deliver(self, subject: str, template: str) -> None:
        self.mail.send(subject, self._fill(template))

    def send(self, cid: str, subject: str, template: str) -> None:
        try:
            self._deliver(subject, template)
            self.store.timeline(cid, "notification_sent", {"subject": subject})
            self.audit.log("notification_sent", case=cid, subject=subject)
        except Exception as exc:  # noqa: BLE001 - the case exists even if mail is down: queue and retry
            self.store.q("INSERT INTO outbox (case_id, subject, template, attempts, next_try, created) VALUES (?,?,?,?,?,?)",
                         (cid, subject, template, 1, now() + 60, now()))
            self.store.timeline(cid, "notification_failed", {"error": str(exc), "queued": True})
            self.audit.log("notification_failed", case=cid, error=str(exc), queued=True)

    def retry_outbox(self) -> int:
        """Retry queued notifications (backoff 1, 2, 4 ... 15 min); the templates hold no token (see _fill)."""
        sent = 0
        for oid, cid, subject, template, attempts in self.store.q(
                "SELECT id, case_id, subject, template, attempts FROM outbox WHERE next_try<=? ORDER BY id", (now(),)):
            try:
                self._deliver(subject, template)
            except Exception as exc:  # noqa: BLE001
                self.store.q("UPDATE outbox SET attempts=?, next_try=? WHERE id=?", (attempts + 1, now() + min(60 * 2 ** attempts, 900), oid))
                self.audit.log("notification_retry_failed", case=cid, attempts=attempts + 1, error=str(exc)[:160])
                continue
            self.store.q("DELETE FROM outbox WHERE id=?", (oid,))
            self.store.timeline(cid, "notification_sent", {"subject": subject, "after_attempts": attempts + 1})
            self.audit.log("notification_sent", case=cid, subject=subject, after_attempts=attempts + 1)
            sent += 1
        return sent

    def notify_case(self, cid: str, pb: Any, ctx: Context, action: dict | None, token: str | None) -> None:
        c = self.store.case(cid)
        lines = [f"Case {cid} [{SEVERITY[c['severity']]}] {c['title']}", f"Playbook {c['playbook']} - status {c['status']}", "",
                 c["data"]["description"], "", "Target: " + json.dumps(ctx.target), "", "Enrichment:", json.dumps(ctx.enrichment, indent=1, default=str)[:2500],
                 "", "Investigation:", json.dumps(ctx.investigation, indent=1, default=str)[:3500], ""]
        if action and token:
            aid, tok = token, f"{{{{approval:{token}}}}}"
            lines += [f"PROPOSED ACTION {aid}: {action['name']} on {action['target']}", f"Impact: {action['impact']}", f"Rollback: {action['rollback']}",
                      f"Nothing happens without approval. The approval expires in {self.cfg['approval_ttl_minutes']} min.", "",
                      f"  approve: {self.cfg['approval_command']} approve {aid} --token {tok} --analyst <name> --reason \"...\"",
                      f"  reject:  {self.cfg['approval_command']} reject {aid} --token {tok} --analyst <name> --reason \"...\""]
        else:
            lines += ["No automated action: " + ctx.target.get("why", "")] + [f"Recommendation: {r}" for r in pb.recommendations(ctx)]
        self.send(cid, f"[PFA SOAR] {cid}: {c['title']}" + (" (approval required)" if action else ""), "\n".join(lines))
