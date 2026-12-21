#!/usr/bin/env python3
"""PFA threat-intelligence enrichment (Sprint 9): AbuseIPDB IP reputation for Wazuh alerts.

wazuh-integratord runs this for every alert at or above the level set in ossec.conf
(<integration><name>custom-pfa-threatintel</name>), through the launcher copied from the
image (/var/ossec/integrations/custom-pfa-threatintel, run by the manager's Python 3.10):

    custom-pfa-threatintel <alert.json> [api_key] [hook_url] ...

Only the alert file is used. The API key is read from a 0640 root:wazuh file that
`scripts/siem.py bootstrap` writes from the ABUSEIPDB_API_KEY environment variable (.env,
git-ignored) through stdin: it is never in ossec.conf, in a command line or in a log.

Contract (docs/threat-intelligence.md):
- Never raises, always exits 0. The alert that triggered the lookup is already written and
  indexed; this script only ADDS an enrichment event (LS-16) through the manager queue. A
  provider outage, a quota, a bad key or a bug here cannot stop or delay detection.
- Only public, routable IPs taken from an explicit field allow-list are sent, and only the
  IP itself. Private, reserved, multicast, documentation and known-good addresses are never
  sent, nor the IPs of the anonymised flaws.cloud replay (they belong to unrelated hosts).
- Results are cached in SQLite (24 h); a daily budget, Retry-After / X-RateLimit headers
  and an authentication pause keep the free quota and avoid hammering a failing API.
- It never blocks anything: the event says what the reputation is, the analyst decides.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INTEGRATION = "pfa-threat-intel"
WAZUH = os.environ.get("WAZUH_PATH", "/var/ossec")
CONFIG_PATH = os.environ.get("PFA_TI_CONFIG", f"{WAZUH}/etc/pfa-threat-intel/threat-intel.json")
LOG_FILE = f"{WAZUH}/logs/integrations.log"
SOCKET_ADDR = f"{WAZUH}/queue/sockets/queue"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

DEFAULTS: dict = {
    "provider": "abuseipdb",
    "api": {"base_url": "https://api.abuseipdb.com/api/v2", "timeout_s": 5, "retries": 1, "max_age_days": 90},
    "key_file": f"{WAZUH}/etc/pfa-threat-intel/abuseipdb.key",
    "cache_path": f"{WAZUH}/queue/pfa-threat-intel/cache.sqlite",
    "ttl_s": {"result": 86400, "error": 600, "not_applicable": 604800},
    "budget": {"daily_checks": 900, "reserve_remaining": 50},
    "verdict": {"malicious_min": 75, "suspicious_min": 25, "recent_days": 30, "high_conf_reporters": 3, "medium_conf_reporters": 2},
    "ip_fields": [],
    "skip": {"rule_groups": ["pfa_threat_intel"], "field_values": {}},
    "known_good": [],
    "max_ips_per_alert": 3,
    "emit_interval_s": 600,
    "status_interval_s": {"disabled": 3600, "auth_error": 3600, "budget_exhausted": 3600, "rate_limited": 0, "provider_error": 600},
    "debug": False,
}


# ------------------------------------------------------------------ configuration
def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load_config(path: str = CONFIG_PATH) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = _merge(DEFAULTS, json.load(fh))
    cfg["_known_good"] = {str(ipaddress.ip_address(x)) for x in cfg["known_good"]}
    return cfg


def fixture_mode(cfg: dict) -> bool:
    """The provider is a local fixture server (tests): label every result as such."""
    return (urllib.parse.urlsplit(cfg["api"]["base_url"]).hostname or "") in LOOPBACK_HOSTS


def provider_label(cfg: dict) -> str:
    return f"{cfg['provider']}-fixture" if fixture_mode(cfg) else cfg["provider"]


def read_key(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


# ------------------------------------------------------------------ what to look up
def _get(obj, dotted: str):
    for part in dotted.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def skip_reason(alert: dict, cfg: dict) -> str | None:
    """Alerts never enriched: our own events (no loops) and data that must not be sent."""
    if _get(alert, "data.integration") == INTEGRATION:
        return "own enrichment event"
    groups = set((alert.get("rule") or {}).get("groups") or [])
    if groups & set(cfg["skip"]["rule_groups"]):
        return "rule group excluded"
    for field, values in cfg["skip"]["field_values"].items():
        if _get(alert, field) in values:
            return f"{field} excluded"
    return None


def eligible(value, cfg: dict) -> tuple[str | None, str]:
    """Return (normalised ip, '') if the value may be sent to the provider, else (None, reason)."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None, "not an IP"  # e.g. CloudTrail sourceIPAddress = cloudformation.amazonaws.com
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if fixture_mode(cfg) and any(ip in n for n in DOC_NETS):
        return str(ip), ""  # documentation ranges: test data, only ever sent to the local fixture
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        return None, "not routable"
    if ip.is_private or not ip.is_global:
        return None, "not public"
    if str(ip) in cfg["_known_good"]:
        return None, "known good"
    return str(ip), ""


def indicators(alert: dict, cfg: dict) -> list[dict]:
    found, seen = [], set()
    for spec in cfg["ip_fields"]:
        raw = _get(alert, spec["field"])
        for value in raw if isinstance(raw, list) else [raw]:
            if value is None:
                continue
            ip, _ = eligible(value, cfg)
            if ip and ip not in seen:
                seen.add(ip)
                found.append({"type": "ip", "value": ip, "role": spec["role"], "field": spec["field"]})
    return found[: cfg["max_ips_per_alert"]]


# ------------------------------------------------------------------ cache and state
class Store:
    """SQLite shared by the concurrent integratord children: cache, budget, pauses, dedupe."""

    def __init__(self, path: str) -> None:
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS cache (ip TEXT PRIMARY KEY, kind TEXT, payload TEXT, fetched REAL, expires REAL);"
            "CREATE TABLE IF NOT EXISTS budget (day TEXT PRIMARY KEY, used INTEGER);"
            "CREATE TABLE IF NOT EXISTS pause (name TEXT PRIMARY KEY, until REAL, detail TEXT);"
            "CREATE TABLE IF NOT EXISTS emitted (key TEXT PRIMARY KEY, at REAL, suppressed INTEGER);")

    def cached(self, ip: str, now: float):
        row = self.db.execute("SELECT kind, payload, fetched FROM cache WHERE ip=? AND expires>?", (ip, now)).fetchone()
        return (row[0], json.loads(row[1]), row[2]) if row else None

    def put(self, ip: str, kind: str, payload: dict, ttl: float, now: float) -> None:
        self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?,?,?)", (ip, kind, json.dumps(payload), now, now + ttl))

    def take_budget(self, limit: int, now: float) -> bool:
        day = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%d")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            used = (self.db.execute("SELECT used FROM budget WHERE day=?", (day,)).fetchone() or [0])[0]
            if used >= limit:
                return False
            self.db.execute("INSERT OR REPLACE INTO budget VALUES (?,?)", (day, used + 1))
            return True
        finally:
            self.db.execute("COMMIT")

    def used_today(self, now: float) -> int:
        day = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%d")
        return (self.db.execute("SELECT used FROM budget WHERE day=?", (day,)).fetchone() or [0])[0]

    def pause(self, name: str, until: float, detail: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO pause VALUES (?,?,?)", (name, until, detail))

    def paused(self, now: float):
        row = self.db.execute("SELECT name, until, detail FROM pause WHERE until>? ORDER BY until DESC", (now,)).fetchone()
        return row

    def gate(self, key: str, interval: float, now: float) -> tuple[bool, int]:
        """True (and the number of repeats suppressed since) if `key` may be emitted now."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT at, suppressed FROM emitted WHERE key=?", (key,)).fetchone()
            if row and interval and now - row[0] < interval:
                self.db.execute("UPDATE emitted SET suppressed=suppressed+1 WHERE key=?", (key,))
                return False, 0
            self.db.execute("INSERT OR REPLACE INTO emitted VALUES (?,?,0)", (key, now))
            return True, (row[1] if row else 0)
        finally:
            self.db.execute("COMMIT")


# ------------------------------------------------------------------ provider
def https_transport(url: str, headers: dict, timeout: float):
    """GET with full TLS verification. The manager's Python has no system CA store
    (ssl default context: 0 certificates), so the bundled certifi CA file is used."""
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in (err.headers or {}).items()}, err.read()


class AbuseIPDB:
    def __init__(self, cfg: dict, key: str, transport=https_transport, sleep=time.sleep) -> None:
        self.cfg, self.key, self.transport, self.sleep = cfg, key, transport, sleep

    def check(self, ip: str) -> dict:
        """One reputation check. Returns {kind, data?, status?, headers?, error?};
        kind: ok | rate_limited | auth_error | not_applicable | provider_error."""
        api = self.cfg["api"]
        scheme = urllib.parse.urlsplit(api["base_url"]).scheme
        if scheme != "https" and not fixture_mode(self.cfg):
            return {"kind": "provider_error", "error": "refused: base_url is not https"}
        url = f"{api['base_url'].rstrip('/')}/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": api["max_age_days"]})
        headers = {"Key": self.key, "Accept": "application/json", "User-Agent": "pfa-soc-threat-intel/1.0"}
        last: dict = {}
        for attempt in range(int(api["retries"]) + 1):
            try:
                status, hdrs, body = self.transport(url, headers, float(api["timeout_s"]))
            except (OSError, ValueError) as exc:  # timeout, DNS, refused, TLS
                last = {"kind": "provider_error", "error": f"{type(exc).__name__}: {exc}"[:200]}
            else:
                if status == 200:
                    try:
                        return {"kind": "ok", "data": json.loads(body)["data"], "status": status, "headers": hdrs}
                    except (ValueError, KeyError, TypeError) as exc:
                        return {"kind": "provider_error", "status": status, "headers": hdrs, "error": f"bad JSON: {exc}"[:200]}
                if status == 429:
                    return {"kind": "rate_limited", "status": status, "headers": hdrs, "error": _errors(body)}
                if status in (401, 403):
                    return {"kind": "auth_error", "status": status, "headers": hdrs, "error": _errors(body)}
                if status in (400, 404, 422):
                    return {"kind": "not_applicable", "status": status, "headers": hdrs, "error": _errors(body)}
                last = {"kind": "provider_error", "status": status, "headers": hdrs, "error": _errors(body)}
                if status < 500:
                    return last
            if attempt < int(api["retries"]):
                self.sleep(1)
        return last


def _errors(body: bytes) -> str:
    try:
        return "; ".join(e.get("detail", "") for e in json.loads(body).get("errors", []))[:200]
    except (ValueError, AttributeError, TypeError):
        return (body or b"")[:120].decode("utf-8", "replace")


# ------------------------------------------------------------------ interpretation
def classify(data: dict, cfg: dict, now: float) -> dict:
    """AbuseIPDB's abuseConfidenceScore (0-100) is the reputation. `confidence` is how far
    the verdict can be trusted: more distinct reporters and recent reports = higher."""
    v = cfg["verdict"]
    score = int(data.get("abuseConfidenceScore") or 0)
    reports = int(data.get("totalReports") or 0)
    reporters = int(data.get("numDistinctUsers") or 0)
    last = data.get("lastReportedAt")
    recent = False
    if last:
        try:
            when = dt.datetime.fromisoformat(str(last).replace("Z", "+00:00")).timestamp()
            recent = now - when <= v["recent_days"] * 86400
        except ValueError:
            recent = False
    if data.get("isWhitelisted"):
        verdict, confidence = "known_good", "medium"
    elif score >= v["malicious_min"]:
        verdict = "malicious"
        confidence = "high" if reporters >= v["high_conf_reporters"] and recent else "medium"
    elif score >= v["suspicious_min"]:
        verdict = "suspicious"
        confidence = "medium" if reporters >= v["medium_conf_reporters"] and recent else "low"
    elif reports:
        verdict, confidence = "low_risk", "low"
    else:
        verdict, confidence = "no_reports", "low"  # absence of reports is weak evidence
    reputation = {"abuse_confidence": score, "total_reports": reports, "distinct_reporters": reporters,
                  "last_reported": last, "country": data.get("countryCode"), "usage_type": data.get("usageType"),
                  "isp": data.get("isp"), "domain": data.get("domain"), "is_tor": bool(data.get("isTor")),
                  "is_whitelisted": bool(data.get("isWhitelisted")), "recent": recent}
    return {"verdict": verdict, "confidence": confidence, "reputation": reputation}


def _iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def alert_ref(alert: dict) -> dict:
    rule = alert.get("rule") or {}
    return {"id": alert.get("id"), "timestamp": alert.get("timestamp"), "rule_id": rule.get("id"),
            "rule_level": rule.get("level"), "rule_description": (rule.get("description") or "")[:200],
            "mitre_ids": ((rule.get("mitre") or {}).get("id") or [])[:6], "agent": (alert.get("agent") or {}).get("name")}


# ------------------------------------------------------------------ processing
def process(alert: dict, cfg: dict, store: Store, client: AbuseIPDB | None, now: float) -> list[dict]:
    """Return the events to send for this alert (enrichment and/or status). Pure apart from `store`."""
    if skip_reason(alert, cfg):
        return []
    found = indicators(alert, cfg)
    if not found:
        return []
    events: list[dict] = []
    ref = alert_ref(alert)
    provider = provider_label(cfg)

    def status(kind: str, detail: str, until: float | None = None) -> None:
        ok, repeats = store.gate(f"status:{kind}", cfg["status_interval_s"].get(kind, 600), now)
        if ok:
            ti = {"provider": provider, "status": kind, "detail": detail[:200], "suppressed_repeats": repeats,
                  "action": "none: detection continues without reputation", "alert": ref}
            if until:
                ti["until"] = _iso(until)
            events.append({"integration": INTEGRATION, "threat_intel": ti})

    for ind in found:
        ip = ind["value"]
        ok, repeats = store.gate(f"enrich:{ip}:{ref['rule_id']}", cfg["emit_interval_s"], now)
        if not ok:
            continue  # same IP, same rule, inside the window: counted, reported with the next event
        hit = store.cached(ip, now)
        source = "hit"
        if hit and hit[0] == "ok":
            data, fetched = hit[1], hit[2]
        elif hit:  # cached error / not applicable: no new request before it expires
            continue
        else:
            source = "miss"
            pause = store.paused(now)
            if pause:
                continue  # rate-limited, out of budget or bad key: already reported once
            if client is None or not client.key:
                status("disabled", "no API key configured (ABUSEIPDB_API_KEY empty): live lookups pending")
                continue
            if not store.take_budget(int(cfg["budget"]["daily_checks"]), now):
                tomorrow = (dt.datetime.fromtimestamp(now, dt.timezone.utc) + dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
                store.pause("budget", tomorrow, "local daily budget used")
                status("budget_exhausted", f"local daily budget of {cfg['budget']['daily_checks']} checks used", tomorrow)
                continue
            res = client.check(ip)
            hdrs = res.get("headers") or {}
            kind = res["kind"]
            if kind == "rate_limited":
                until = now + _retry_after(hdrs, now)
                store.pause("rate_limited", until, res.get("error") or "HTTP 429")
                status("rate_limited", f"HTTP 429 from the provider: {res.get('error') or 'quota reached'}", until)
                continue
            if kind == "auth_error":
                store.pause("auth_error", now + 3600, f"HTTP {res.get('status')}")
                status("auth_error", f"HTTP {res.get('status')}: key refused ({res.get('error') or 'no detail'})", now + 3600)
                continue
            if kind == "not_applicable":
                store.put(ip, "not_applicable", {"error": res.get("error")}, cfg["ttl_s"]["not_applicable"], now)
                continue
            if kind == "provider_error":
                store.put(ip, "error", {"error": res.get("error")}, cfg["ttl_s"]["error"], now)
                status("provider_error", f"{res.get('status') or 'no response'}: {res.get('error') or ''}")
                continue
            data, fetched = res["data"], now
            store.put(ip, "ok", data, cfg["ttl_s"]["result"], now)
            remaining = hdrs.get("x-ratelimit-remaining")
            if remaining is not None and str(remaining).isdigit() and int(remaining) <= int(cfg["budget"]["reserve_remaining"]):
                until = now + _retry_after(hdrs, now)
                store.pause("budget", until, f"provider quota nearly used ({remaining} left)")
                status("budget_exhausted", f"provider quota nearly used: {remaining} checks left, lookups paused", until)
        c = classify(data, cfg, now)
        events.append({"integration": INTEGRATION, "threat_intel": {
            "provider": provider, "status": "ok", "indicator": ind, **c, "cache": source,
            "checked_at": _iso(fetched), "max_age_days": cfg["api"]["max_age_days"], "suppressed_repeats": repeats,
            "action": "none: enrichment only, no automatic block", "alert": ref}})
    return events


def _retry_after(hdrs: dict, now: float) -> float:
    ra = str(hdrs.get("retry-after", "")).strip()
    if ra.isdigit():
        return max(1.0, float(ra))
    reset = str(hdrs.get("x-ratelimit-reset", "")).strip()
    if reset.isdigit() and float(reset) > now:
        return float(reset) - now
    return 3600.0


# ------------------------------------------------------------------ output
def queue_message(event: dict, agent: dict | None) -> str:
    """Same framing as the bundled integrations: keeps the agent of the original alert."""
    body = json.dumps(event, separators=(",", ":"))
    if not agent or agent.get("id") in (None, "000"):
        return f"1:{INTEGRATION}:{body}"
    location = "[{0}] ({1}) {2}".format(agent.get("id"), agent.get("name"), agent.get("ip", "any"))
    location = location.replace("|", "||").replace(":", "|:")
    return f"1:{location}->{INTEGRATION}:{body}"


def send(message: str, path: str = SOCKET_ADDR) -> None:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(path)
        sock.send(message.encode("utf-8"))
    finally:
        sock.close()


def log(message: str) -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} {INTEGRATION}: {message}\n")
    except OSError:
        pass


def main(argv: list[str]) -> int:
    try:
        if len(argv) < 2:
            log("bad arguments")
            return 0
        cfg = load_config()
        with open(argv[1], encoding="utf-8") as fh:
            alert = json.load(fh)
        if skip_reason(alert, cfg) or not indicators(alert, cfg):
            return 0  # the common case: nothing to look up, no file or network touched
        key = read_key(cfg["key_file"])
        store = Store(cfg["cache_path"])
        client = AbuseIPDB(cfg, key) if key else None
        for event in process(alert, cfg, store, client, time.time()):
            send(queue_message(event, alert.get("agent")))
            if cfg.get("debug"):
                log(f"sent {event['threat_intel']['status']} for alert {alert.get('id')}")
    except Exception as exc:  # noqa: BLE001 - must never break the integrator
        log(f"error (alert left unenriched): {type(exc).__name__}: {str(exc)[:200]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
